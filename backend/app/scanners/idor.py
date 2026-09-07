from __future__ import annotations

import re
import uuid

from app.scanners.base import BaseScanner, FindingDraft, ScanContext

_ID_PLACEHOLDER = re.compile(r"\{(\w*id\w*)\}", re.IGNORECASE)
_NUMERIC_PROBES = [1, 2, 3, 10, 100]


class IDORScanner(BaseScanner):
    """
    Tests API1:2023 (Broken Object Level Authorization).

    Two tiers:
      1. Single-identity heuristic (original): flags endpoints where ID
         guessing succeeds with no 401/403 anywhere -- catches "no auth
         check at all," but can't prove cross-user access.
      2. Two-identity differential (new): if ctx.secondary_auth_header is
         set, fetches an object as user A, then requests the SAME object ID
         as user B. A 200 for user B is a confirmed cross-user IDOR, not a
         heuristic -- this is the actual OWASP API1 test.
    """

    module_name = "idor"

    async def run(self) -> list[FindingDraft]:
        findings: list[FindingDraft] = []
        client = self.ctx.client
        assert client is not None

        for endpoint in self.ctx.endpoints:
            match = _ID_PLACEHOLDER.search(endpoint)
            if not match:
                continue

            results = []
            for probe_id in [*_NUMERIC_PROBES, str(uuid.uuid4())]:
                path = _ID_PLACEHOLDER.sub(str(probe_id), endpoint, count=1)
                url = self.url_for(path)
                try:
                    resp = await client.get(url, headers=self.ctx.headers())
                except Exception:
                    continue
                results.append((probe_id, resp.status_code, len(resp.content)))

            if results:
                heuristic_finding = self._heuristic_check(endpoint, results)
                if heuristic_finding:
                    findings.append(heuristic_finding)

            if self.ctx.secondary_auth_header:
                cross_user_finding = await self._cross_user_check(endpoint, results)
                if cross_user_finding:
                    findings.append(cross_user_finding)

        return findings

    def _heuristic_check(self, endpoint: str, results: list[tuple]) -> FindingDraft | None:
        success_hits = [r for r in results if r[1] in (200, 201)]
        not_found_hits = [r for r in results if r[1] == 404]
        forbidden_hits = [r for r in results if r[1] in (401, 403)]

        if len(success_hits) >= 3 and not forbidden_hits:
            distinct_lengths = len({r[2] for r in success_hits})
            return FindingDraft(
                module=self.module_name,
                owasp_category="API1:2023",
                title="Object accessible via ID guessing without ownership check",
                severity="high" if distinct_lengths > 1 else "medium",
                endpoint=endpoint,
                method="GET",
                description=(
                    f"Substituting {len(success_hits)} different IDs all returned success "
                    "with the same identity, none rejected with 401/403."
                ),
                evidence={
                    "probed_ids": [str(r[0]) for r in success_hits],
                    "status_codes": [r[1] for r in results],
                    "distinct_response_lengths": distinct_lengths,
                },
                remediation=(
                    "Verify the authenticated user owns/is permitted the requested resource "
                    "(e.g. `WHERE id = :id AND owner_id = :current_user_id`). Return 404, "
                    "not 403, for inaccessible objects."
                ),
            )
        elif success_hits and not_found_hits and not forbidden_hits:
            return FindingDraft(
                module=self.module_name,
                owasp_category="API1:2023",
                title="Endpoint distinguishes existence but not ownership",
                severity="medium",
                endpoint=endpoint,
                method="GET",
                description=(
                    "Some probed IDs returned success, others 404, none 401/403 -- "
                    "existence is gated but ownership may not be."
                ),
                evidence={"status_codes": [r[1] for r in results]},
                remediation="Add an explicit authorization check scoped to the current user.",
            )
        return None

    async def _cross_user_check(self, endpoint: str, user_a_results: list[tuple]) -> FindingDraft | None:
        """
        Takes an object ID user A could successfully read, then requests the
        SAME id as user B. A 200 for user B confirms cross-user IDOR.
        """
        client = self.ctx.client
        secondary_headers = self.ctx.secondary_headers()
        if not secondary_headers:
            return None

        readable_by_a = [r for r in user_a_results if r[1] in (200, 201)]
        if not readable_by_a:
            return None

        probe_id = readable_by_a[0][0]
        path = _ID_PLACEHOLDER.sub(str(probe_id), endpoint, count=1)
        url = self.url_for(path)

        try:
            resp_b = await client.get(url, headers=secondary_headers)
        except Exception:
            return None

        if resp_b.status_code in (200, 201):
            return FindingDraft(
                module=self.module_name,
                owasp_category="API1:2023",
                title="Confirmed cross-user IDOR",
                severity="critical",
                endpoint=endpoint,
                method="GET",
                description=(
                    f"Object ID `{probe_id}`, readable by the primary identity, was ALSO "
                    f"readable by a second, distinct identity (status {resp_b.status_code}). "
                    "This is a confirmed authorization bypass, not a heuristic guess."
                ),
                evidence={"probe_id": str(probe_id), "user_b_status": resp_b.status_code},
                remediation=(
                    "Add an ownership check on this route: verify the requesting user's ID "
                    "matches the resource's owner before returning it."
                ),
            )
        return None