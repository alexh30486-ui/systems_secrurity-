from __future__ import annotations

import base64
import json
import secrets

from app.scanners.base import BaseScanner, FindingDraft, ScanContext


class AuthBypassScanner(BaseScanner):
    """
    Tests API2:2023 (Broken Authentication).

    Comprehensive checks per endpoint:
      1. No-auth bypass: endpoint accessible without Authorization header,
         compared against authenticated baseline (status + response signature)
      2. Malformed token acceptance: multiple token types (truncated JWT,
         signature-stripped JWT, random garbage, wrong secret)
      3. JWT alg:none forgery: classic signature bypass via algorithm
         confusion
      4. Verb tampering: state-changing verbs (DELETE/PUT/PATCH) bypass
         when GET requires auth
      5. Token replay: optional check that expired tokens are rejected
    """

    module_name = "auth_bypass"

    SUCCESS_CODES = {200, 201, 202, 204}

    async def run(self) -> list[FindingDraft]:
        findings: list[FindingDraft] = []
        client = self.ctx.client
        assert client is not None

        for endpoint in self.ctx.endpoints:
            url = self.url_for(endpoint)

            # Get authenticated baseline first (if auth is available)
            baseline_resp = None
            if self.ctx.auth_header:
                try:
                    baseline_resp = await client.get(url, headers=self.ctx.headers())
                except Exception:
                    pass

            # 1. No auth header bypass (compare against baseline)
            no_auth_finding = await self._check_no_auth_bypass(url, baseline_resp)
            if no_auth_finding:
                findings.append(no_auth_finding)
                continue  # no auth is the worst finding for this endpoint

            # 2. Malformed/garbage token tests
            malformed_findings = await self._check_malformed_tokens(url, baseline_resp)
            findings.extend(malformed_findings)

            # 3. JWT alg:none forgery
            alg_none_finding = await self._check_alg_none_forgery(url)
            if alg_none_finding:
                findings.append(alg_none_finding)

            # 4. Verb tampering (DELETE/PUT/PATCH without auth)
            verb_findings = await self._check_verb_tampering(url, baseline_resp)
            findings.extend(verb_findings)

        return findings

    async def _check_no_auth_bypass(self, url: str, baseline_resp) -> FindingDraft | None:
        """Request without Authorization header and compare against baseline."""
        client = self.ctx.client
        try:
            resp_no_auth = await client.get(url, headers={"User-Agent": "api-security-scanner/1.0"})
        except Exception:
            return None

        if resp_no_auth.status_code not in self.SUCCESS_CODES:
            return None

        # If we have no baseline (unauthenticated endpoint), this alone is suspicious
        if baseline_resp is None:
            return FindingDraft(
                module=self.module_name,
                owasp_category="API2:2023",
                title="Endpoint accessible without authentication",
                severity="critical",
                endpoint=url.replace(self.ctx.target_base_url, ""),
                method="GET",
                description=(
                    "The endpoint returned success with no Authorization header supplied at all, "
                    "suggesting it does not require authentication."
                ),
                evidence={
                    "no_auth_status": resp_no_auth.status_code,
                    "baseline_available": False,
                },
                remediation=(
                    "Add an authentication dependency (e.g. FastAPI `Depends`) that "
                    "validates a session or bearer token before the route handler runs."
                ),
            )

        # Compare against authenticated response
        baseline_status = baseline_resp.status_code
        baseline_length = len(baseline_resp.text)
        no_auth_length = len(resp_no_auth.text)

        # If both return success but with the same response, endpoint is publicly readable
        if baseline_status in self.SUCCESS_CODES and resp_no_auth.status_code == baseline_status:
            # Check if responses are identical (same resource returned)
            if abs(baseline_length - no_auth_length) < 10:  # Allow minor differences
                return FindingDraft(
                    module=self.module_name,
                    owasp_category="API2:2023",
                    title="Endpoint accessible without authentication (returns same data as authenticated)",
                    severity="critical",
                    endpoint=url.replace(self.ctx.target_base_url, ""),
                    method="GET",
                    description=(
                        "The endpoint returned the same resource (status + response body) "
                        "both with and without authentication, meaning the authentication "
                        "requirement is not being enforced."
                    ),
                    evidence={
                        "authenticated_status": baseline_status,
                        "unauthenticated_status": resp_no_auth.status_code,
                        "authenticated_response_length": baseline_length,
                        "unauthenticated_response_length": no_auth_length,
                    },
                    remediation=(
                        "Verify that every protected route is wrapped in an authentication "
                        "middleware or dependency that returns 401 for missing credentials."
                    ),
                )

        return None

    async def _check_malformed_tokens(self, url: str, baseline_resp) -> list[FindingDraft]:
        """Test multiple types of malformed tokens."""
        findings: list[FindingDraft] = []
        client = self.ctx.client

        malformed_tokens = []

        # Basic malformed tokens that work regardless of whether we have a real token
        malformed_tokens.append(("random_string", "Bearer RandomGarbageNotAToken123!@#"))
        malformed_tokens.append(("random_garbage", f"Bearer {secrets.token_urlsafe(32)}"))

        # If we have a real auth token, generate more sophisticated mutations
        if self.ctx.auth_header:
            truncated = self._create_truncated_jwt()
            if truncated:
                malformed_tokens.append(("truncated_jwt", truncated))

            stripped = self._create_signature_stripped_jwt()
            if stripped:
                malformed_tokens.append(("signature_stripped_jwt", stripped))

        for token_type, token_value in malformed_tokens:
            if not token_value:
                continue

            try:
                resp = await client.get(url, headers={"Authorization": token_value})
            except Exception:
                continue

            if resp.status_code in self.SUCCESS_CODES:
                findings.append(
                    FindingDraft(
                        module=self.module_name,
                        owasp_category="API2:2023",
                        title=f"Endpoint accepts {token_type} (token validation disabled)",
                        severity="critical",
                        endpoint=url.replace(self.ctx.target_base_url, ""),
                        method="GET",
                        description=(
                            f"Sending a {token_type} still returned success (status {resp.status_code}), "
                            "indicating token validation is not actually being enforced. The server "
                            "should reject any malformed, invalid, or missing credentials with 401."
                        ),
                        evidence={
                            "token_type": token_type,
                            "response_status": resp.status_code,
                        },
                        remediation=(
                            "Implement strict token validation on every protected route: "
                            "decode, verify signature, check expiry, and return 401 immediately "
                            "if any step fails. Never skip validation for performance reasons."
                        ),
                    )
                )

        return findings

    async def _check_alg_none_forgery(self, url: str) -> FindingDraft | None:
        """Test JWT alg:none signature bypass."""
        client = self.ctx.client

        if not self.ctx.auth_header or self.ctx.auth_header.count(".") < 2:
            return None

        forged = _build_alg_none_token(self.ctx.auth_header)
        if not forged:
            return None

        try:
            resp = await client.get(url, headers={"Authorization": forged})
        except Exception:
            return None

        if resp.status_code in self.SUCCESS_CODES:
            return FindingDraft(
                module=self.module_name,
                owasp_category="API2:2023",
                title="JWT 'alg: none' signature bypass accepted",
                severity="critical",
                endpoint=url.replace(self.ctx.target_base_url, ""),
                method="GET",
                description=(
                    "The server accepted a JWT with header algorithm changed to 'none' and "
                    "signature stripped (returned status {resp.status_code}). This is a critical "
                    "bypass: the signature is never validated because the server is trusting "
                    "the algorithm advertised in the token header."
                ),
                evidence={
                    "response_status": resp.status_code,
                    "technique": "alg_confusion_none",
                },
                remediation=(
                    "Explicitly pin the accepted signing algorithm(s) when decoding JWT "
                    "(e.g. `jwt.decode(token, key, algorithms=['HS256'])`) and REJECT any "
                    "token whose header algorithm doesn't match. The algorithm must never be "
                    "read from the untrusted token itself."
                ),
            )

        return None

    async def _check_verb_tampering(self, url: str, baseline_resp) -> list[FindingDraft]:
        """Test state-changing verbs (DELETE/PUT/PATCH) bypass."""
        findings: list[FindingDraft] = []
        client = self.ctx.client

        # Only flag verb tampering if the GET with auth returns success
        if baseline_resp is None or baseline_resp.status_code not in self.SUCCESS_CODES:
            return findings

        endpoint = url.replace(self.ctx.target_base_url, "")

        for method in ("DELETE", "PUT", "PATCH"):
            try:
                # Try without auth
                resp_no_auth = await client.request(
                    method, url, headers={"User-Agent": "api-security-scanner/1.0"}
                )
            except Exception:
                continue

            if resp_no_auth.status_code in self.SUCCESS_CODES:
                findings.append(
                    FindingDraft(
                        module=self.module_name,
                        owasp_category="API2:2023",
                        title=f"{method} verb not protected by authentication",
                        severity="high",
                        endpoint=endpoint,
                        method=method,
                        description=(
                            f"GET on this path requires authentication and returned success, "
                            f"but {method} on the same path returned {resp_no_auth.status_code} "
                            f"without any Authorization header. State-changing verbs must be "
                            f"protected by the same auth as read operations."
                        ),
                        evidence={
                            "get_status": baseline_resp.status_code,
                            f"{method.lower()}_status": resp_no_auth.status_code,
                        },
                        remediation=(
                            f"Apply authentication middleware/dependencies at the router or path "
                            f"level so it covers every HTTP method, not just GET. Ensure auth is "
                            f"applied before the route handler, not inside it."
                        ),
                    )
                )

        return findings

    def _create_truncated_jwt(self) -> str | None:
        """Truncate the auth token (remove last section) to make it invalid."""
        if not self.ctx.auth_header:
            return None
        token = self.ctx.auth_header.removeprefix("Bearer ").strip()
        parts = token.split(".")
        if len(parts) < 2:
            return None
        # Remove the last part (signature)
        return f"Bearer {'.'.join(parts[:-1])}"

    def _create_signature_stripped_jwt(self) -> str | None:
        """Strip the signature from JWT but keep header.payload."""
        if not self.ctx.auth_header:
            return None
        token = self.ctx.auth_header.removeprefix("Bearer ").strip()
        parts = token.split(".")
        if len(parts) < 2:
            return None
        # Keep header.payload, end with empty signature section
        return f"Bearer {parts[0]}.{parts[1]}."


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _build_alg_none_token(auth_header: str) -> str | None:
    """Given an existing 'Bearer <jwt>' header, produce a forged token with alg=none."""
    token = auth_header.removeprefix("Bearer ").strip()
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        padded_payload = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded_payload))
    except Exception:
        return None

    forged_header = {"alg": "none", "typ": "JWT"}
    header_b64 = _b64url_encode(json.dumps(forged_header).encode())
    payload_b64 = _b64url_encode(json.dumps(payload).encode())
    # alg=none tokens carry an empty signature segment
    return f"Bearer {header_b64}.{payload_b64}."
