from __future__ import annotations

import asyncio
import time
import uuid

from app.scanners.base import BaseScanner, FindingDraft, ScanContext

SPOOFABLE_IP_HEADERS = ("X-Forwarded-For", "X-Real-IP", "X-Client-IP", "True-Client-IP")


class RateLimitScanner(BaseScanner):
    """
    Tests API4:2023 (Unrestricted Resource Consumption).

    Three checks, each producing distinct findings:
      1. Baseline burst -- does the endpoint ever throttle at all?
      2. Cosmetic limiting -- rate-limit headers present, but the
         remaining count never actually decreases across the burst.
      3. IP-spoofing bypass -- if (1) throttled successfully, retry with
         a randomized X-Forwarded-For/X-Real-IP per request and see if
         the limiter resets, which indicates it trusts client-supplied
         IP headers instead of the real connection source.
    """

    module_name = "rate_limit"

    BURST_SIZE = 30
    NUM_BURSTS = 2

    def __init__(self, ctx: ScanContext):
        super().__init__(ctx)

    async def run(self) -> list[FindingDraft]:
        findings: list[FindingDraft] = []
        client = self.ctx.client
        assert client is not None

        for endpoint in self.ctx.endpoints:
            url = self.url_for(endpoint)
            statuses, headers_seen, elapsed = await self._burst(url)

            if not statuses:
                continue

            throttled_count = sum(1 for s in statuses if s == 429)
            baseline_throttle_rate = throttled_count / len(statuses) if statuses else 0
            rate_limit_headers_present = self._has_rate_limit_headers(headers_seen)

            if throttled_count == 0:
                findings.append(self._no_throttle_finding(endpoint, statuses, elapsed, rate_limit_headers_present))
                continue  # can't test cosmetic/bypass if it never throttled

            cosmetic = self._check_cosmetic_limiting(headers_seen)
            if cosmetic:
                findings.append(self._cosmetic_finding(endpoint, cosmetic))

            bypass = await self._check_ip_spoof_bypass(url, baseline_throttle_rate)
            if bypass:
                findings.append(self._bypass_finding(endpoint, bypass))

        return findings

    async def _burst(self, url: str) -> tuple[list[int], list[dict], float]:
        client = self.ctx.client
        statuses: list[int] = []
        headers_seen: list[dict] = []
        start = time.monotonic()

        for _ in range(self.NUM_BURSTS):
            tasks = [client.get(url, headers=self.ctx.headers()) for _ in range(self.BURST_SIZE)]
            responses = await asyncio.gather(*tasks, return_exceptions=True)
            for resp in responses:
                if isinstance(resp, Exception):
                    continue
                statuses.append(resp.status_code)
                headers_seen.append(dict(resp.headers))

        return statuses, headers_seen, time.monotonic() - start

    def _has_rate_limit_headers(self, headers_seen: list[dict]) -> bool:
        return any(
            any(h.lower().startswith("x-ratelimit") or h.lower() == "retry-after" for h in headers)
            for headers in headers_seen
        )

    def _check_cosmetic_limiting(self, headers_seen: list[dict]) -> dict | None:
        """
        Extracts X-RateLimit-Remaining across the burst, in request order.
        If the header is present but the value never decreases (or is
        static/garbage), the limiter is cosmetic -- it advertises a limit
        it doesn't enforce.
        """
        remaining_values: list[int] = []
        for headers in headers_seen:
            for key, value in headers.items():
                if key.lower() == "x-ratelimit-remaining":
                    try:
                        remaining_values.append(int(value))
                    except ValueError:
                        pass
                    break

        if len(remaining_values) < 2:
            return None

        ever_decreased = any(
            remaining_values[i + 1] < remaining_values[i]
            for i in range(len(remaining_values) - 1)
        )

        if not ever_decreased:
            return {
                "remaining_values_sample": remaining_values[:10],
                "total_observed": len(remaining_values),
            }
        return None

    async def _check_ip_spoof_bypass(self, url: str, baseline_throttle_rate: float) -> dict | None:
        """
        Re-bursts with a distinct, randomized spoofed IP header on every
        request. If this burst does NOT get throttled (or throttles far
        less than the baseline did), the limiter is likely keying off a
        client-supplied header instead of the real connection IP.
        """
        client = self.ctx.client
        statuses: list[int] = []

        for _ in range(self.BURST_SIZE):
            fake_ip = f"10.{uuid.uuid4().int % 255}.{uuid.uuid4().int % 255}.{uuid.uuid4().int % 255}"
            spoof_headers = {**self.ctx.headers()}
            for header_name in SPOOFABLE_IP_HEADERS:
                spoof_headers[header_name] = fake_ip

            try:
                resp = await client.get(url, headers=spoof_headers)
                statuses.append(resp.status_code)
            except Exception:
                continue

        if not statuses:
            return None

        throttled = sum(1 for s in statuses if s == 429)
        spoof_throttle_rate = throttled / len(statuses)
        
        # Only flag as a bypass if the spoofed requests are throttled significantly less
        # than the baseline. A threshold of 0.3 means if baseline throttles 90% but spoofed
        # only throttles 60%, that's a 30% improvement and worth flagging.
        BYPASS_THRESHOLD = 0.3
        if baseline_throttle_rate - spoof_throttle_rate > BYPASS_THRESHOLD:
            bypass_rate = 1 - spoof_throttle_rate
            return {
                "requests_sent": len(statuses),
                "throttled": throttled,
                "bypass_rate": round(bypass_rate, 2),
                "baseline_throttle_rate": round(baseline_throttle_rate, 2),
                "spoof_throttle_rate": round(spoof_throttle_rate, 2),
                "headers_tried": list(SPOOFABLE_IP_HEADERS),
            }
        return None

    def _no_throttle_finding(self, endpoint, statuses, elapsed, headers_present) -> FindingDraft:
        return FindingDraft(
            module=self.module_name,
            owasp_category="API4:2023",
            title="No rate limiting detected on endpoint",
            severity="high" if not headers_present else "medium",
            endpoint=endpoint,
            method="GET",
            description=(
                f"Sent {len(statuses)} requests across {self.NUM_BURSTS} bursts of "
                f"{self.BURST_SIZE} concurrent requests in {elapsed:.2f}s and never "
                "received a 429 Too Many Requests response."
            ),
            evidence={
                "total_requests": len(statuses),
                "status_code_counts": _count_statuses(statuses),
                "rate_limit_headers_present": headers_present,
                "elapsed_seconds": round(elapsed, 3),
            },
            remediation=(
                "Implement a rate limiter (token bucket or sliding window) keyed by "
                "client IP and/or authenticated user/API key. Return 429 with a "
                "Retry-After header once exceeded."
            ),
        )

    def _cosmetic_finding(self, endpoint, evidence: dict) -> FindingDraft:
        return FindingDraft(
            module=self.module_name,
            owasp_category="API4:2023",
            title="Rate-limit headers present but limit is not actually enforced (cosmetic)",
            severity="high",
            endpoint=endpoint,
            method="GET",
            description=(
                "X-RateLimit-Remaining is present in responses but never decreases "
                "across a burst of concurrent requests. This suggests the header is "
                "hardcoded or computed incorrectly rather than reflecting real state, "
                "giving a false sense of protection."
            ),
            evidence=evidence,
            remediation=(
                "Verify the rate limiter backend actually persists and decrements "
                "request counts per client (e.g. Redis-backed sliding window), and "
                "that the exposed header reflects the real remaining count."
            ),
        )

    def _bypass_finding(self, endpoint, evidence: dict) -> FindingDraft:
        return FindingDraft(
            module=self.module_name,
            owasp_category="API4:2023",
            title="Rate limit bypassable via spoofed client-IP headers",
            severity="critical",
            endpoint=endpoint,
            method="GET",
            description=(
                f"After the baseline burst was throttled, {evidence['bypass_rate']*100:.0f}% "
                f"of {evidence['requests_sent']} requests sent with randomized "
                f"{', '.join(evidence['headers_tried'])} headers were NOT throttled. "
                "This indicates the rate limiter trusts a client-supplied header as the "
                "client's identity instead of the actual TCP connection source, making "
                "the limit trivially bypassable by rotating a header value."
            ),
            evidence=evidence,
            remediation=(
                "Never trust client-supplied IP headers (X-Forwarded-For, X-Real-IP, etc.) "
                "for rate-limiting unless the app sits behind a trusted proxy that strips "
                "and re-sets them itself. Key the limiter on the actual peer connection "
                "IP, or on the authenticated user/API key when available."
            ),
        )


def _count_statuses(statuses: list[int]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for s in statuses:
        key = str(s)
        counts[key] = counts.get(key, 0) + 1
    return counts