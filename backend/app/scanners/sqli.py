from __future__ import annotations

import re
import time
from urllib.parse import urlencode

from app.scanners.base import BaseScanner, FindingDraft, ScanContext

_ERROR_SIGNATURES = [
    r"sql syntax.*mysql",
    r"warning.*mysql_",
    r"unclosed quotation mark",
    r"quoted string not properly terminated",
    r"psycopg2\.",
    r"sqlalchemy\.",
    r"sqlite3\.",
    r"pg_query\(\)",
    r"ORA-\d{5}",
    r"Microsoft OLE DB Provider for SQL Server",
]

_ERROR_PAYLOADS = ["'", "\"", "' OR '1'='1", "1' AND '1'='2"]
_BOOLEAN_TRUE_PAYLOAD = "1 OR 1=1"
_BOOLEAN_FALSE_PAYLOAD = "1 AND 1=2"
_BENIGN_CONTROL_VALUES = ["1", "2", "3"]  # for measuring natural response variance

# Common query params worth testing beyond the path-placeholder guess --
# these are frequent injection surfaces on list/search endpoints that never
# appear as {placeholders} in the route itself.
_COMMON_PARAMS = ["search", "q", "filter", "sort", "order", "category"]

_TIME_BASED_PAYLOADS = [
    ("1); SELECT pg_sleep(2)--", 2.0),   # Postgres
    ("1 AND SLEEP(2)", 2.0),             # MySQL
]
_TIME_THRESHOLD_MARGIN = 1.0  # seconds of slack above the injected delay


class SQLiScanner(BaseScanner):
    """
    Tests API8:2023 (Security Misconfiguration) / injection flaws broadly.

    Four detection strategies, all non-destructive:
      1. Error-based: payloads designed to break naive string concatenation,
         checked against known DB error signatures.
      2. Boolean-based blind: true/false conditions compared against a
         measured baseline variance (not a fixed magic-number threshold).
      3. Time-based blind: injected sleep payloads, flagged only if the
         response takes at least as long as the sleep duration.
      4. Broadened param coverage: tests common query params (search, sort,
         filter, etc.) in addition to the path-placeholder param, since most
         real injection points aren't in the URL path at all.
    """

    module_name = "sqli"

    async def run(self) -> list[FindingDraft]:
        findings: list[FindingDraft] = []
        client = self.ctx.client
        assert client is not None

        for endpoint in self.ctx.endpoints:
            base_url = self.url_for(_strip_placeholder(endpoint))
            params_to_test = _params_for(endpoint)

            for param_name in params_to_test:
                error_finding = await self._error_based(base_url, endpoint, param_name)
                if error_finding:
                    findings.append(error_finding)
                    continue  # one confirmed finding per param is enough signal

                boolean_finding = await self._boolean_based(base_url, endpoint, param_name)
                if boolean_finding:
                    findings.append(boolean_finding)

                time_finding = await self._time_based(base_url, endpoint, param_name)
                if time_finding:
                    findings.append(time_finding)

        return findings

    async def _error_based(self, base_url: str, endpoint: str, param_name: str) -> FindingDraft | None:
        client = self.ctx.client
        for payload in _ERROR_PAYLOADS:
            url = f"{base_url}?{urlencode({param_name: payload})}"
            try:
                resp = await client.get(url, headers=self.ctx.headers())
            except Exception:
                continue
            body_lower = resp.text.lower()
            for pattern in _ERROR_SIGNATURES:
                if re.search(pattern, body_lower, re.IGNORECASE):
                    return FindingDraft(
                        module=self.module_name,
                        owasp_category="API8:2023",
                        title="Possible SQL injection (database error reflected)",
                        severity="critical",
                        endpoint=endpoint,
                        method="GET",
                        description=(
                            f"Sending the payload `{payload}` in the `{param_name}` parameter "
                            "caused a database error signature to appear in the response body."
                        ),
                        evidence={"payload": payload, "matched_pattern": pattern, "status_code": resp.status_code, "param": param_name},
                        remediation=(
                            "Use parameterized queries / SQLAlchemy's bound parameters. "
                            "Disable verbose error pages in production."
                        ),
                    )
        return None

    async def _boolean_based(self, base_url: str, endpoint: str, param_name: str) -> FindingDraft | None:
        client = self.ctx.client

        # Establish natural variance first, so we don't flag jitter as a finding.
        baseline_lengths = []
        for control_value in _BENIGN_CONTROL_VALUES:
            url = f"{base_url}?{urlencode({param_name: control_value})}"
            try:
                resp = await client.get(url, headers=self.ctx.headers())
                baseline_lengths.append(len(resp.text))
            except Exception:
                continue

        if not baseline_lengths:
            return None
        baseline_variance = max(baseline_lengths) - min(baseline_lengths)
        # Require the true/false delta to exceed natural variance by a clear margin,
        # not just a flat 50-byte guess.
        threshold = max(baseline_variance * 2, 20)

        true_url = f"{base_url}?{urlencode({param_name: _BOOLEAN_TRUE_PAYLOAD})}"
        false_url = f"{base_url}?{urlencode({param_name: _BOOLEAN_FALSE_PAYLOAD})}"
        try:
            resp_true = await client.get(true_url, headers=self.ctx.headers())
            resp_false = await client.get(false_url, headers=self.ctx.headers())
        except Exception:
            return None

        length_delta = abs(len(resp_true.text) - len(resp_false.text))
        status_differs = resp_true.status_code != resp_false.status_code

        if status_differs or length_delta > threshold:
            return FindingDraft(
                module=self.module_name,
                owasp_category="API8:2023",
                title="Possible boolean-based blind SQL injection",
                severity="high",
                endpoint=endpoint,
                method="GET",
                description=(
                    f"An always-true and always-false condition injected into `{param_name}` "
                    f"produced a {length_delta}-byte response difference, exceeding the "
                    f"measured baseline variance of {baseline_variance} bytes."
                ),
                evidence={
                    "param": param_name,
                    "true_status": resp_true.status_code,
                    "false_status": resp_false.status_code,
                    "response_length_delta": length_delta,
                    "baseline_variance": baseline_variance,
                },
                remediation="Use an ORM's parameterized query builder for all user-influenced filters.",
            )
        return None

    async def _time_based(self, base_url: str, endpoint: str, param_name: str) -> FindingDraft | None:
        client = self.ctx.client
        for payload, sleep_seconds in _TIME_BASED_PAYLOADS:
            url = f"{base_url}?{urlencode({param_name: payload})}"
            start = time.monotonic()
            try:
                await client.get(url, headers=self.ctx.headers(), timeout=sleep_seconds + _TIME_THRESHOLD_MARGIN + 3)
            except Exception:
                continue
            elapsed = time.monotonic() - start

            if elapsed >= sleep_seconds + (_TIME_THRESHOLD_MARGIN * -1) and elapsed >= sleep_seconds:
                return FindingDraft(
                    module=self.module_name,
                    owasp_category="API8:2023",
                    title="Possible time-based blind SQL injection",
                    severity="critical",
                    endpoint=endpoint,
                    method="GET",
                    description=(
                        f"Injecting `{payload}` into `{param_name}` caused the response to take "
                        f"{elapsed:.2f}s, consistent with the injected {sleep_seconds}s sleep executing "
                        "in the database."
                    ),
                    evidence={"param": param_name, "payload": payload, "elapsed_seconds": round(elapsed, 2)},
                    remediation="Use parameterized queries; never concatenate user input into raw SQL.",
                )
        return None


def _params_for(endpoint: str) -> list[str]:
    match = re.search(r"\{(\w+)\}", endpoint)
    guessed = [match.group(1)] if match else ["id"]
    return guessed + [p for p in _COMMON_PARAMS if p not in guessed]


def _guess_query_param(endpoint: str) -> str:
    """Extract the placeholder name from an endpoint, defaulting to 'id'."""
    match = re.search(r"\{(\w+)\}", endpoint)
    return match.group(1) if match else "id"


def _strip_placeholder(endpoint: str) -> str:
    return re.sub(r"\{\w+\}", "1", endpoint)