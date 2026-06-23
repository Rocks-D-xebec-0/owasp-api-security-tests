"""Quinta QHub API v3 - Messages: Contact security tests.
Section: Rate Limiting
"""
import pytest
from helpers import run


# ═══════════════════════════════════════════════════════════════════
# SECTION 11 – Rate Limiting (OWASP API4)
# ═══════════════════════════════════════════════════════════════════
class TestRateLimiting:

    @pytest.mark.security
    def test_RL01_rate_limiting_enforced(self, client, collector):
        """25-request burst must trigger HTTP 429 or rate-limit headers."""
        got_429 = False
        for _ in range(25):
            r = client.get("/api/v3/contacts", params={"limit": 1})
            if r.status_code == 429:
                got_429 = True
                break

        last_r = client.get("/api/v3/contacts", params={"limit": 1})
        has_rl_header = any(
            h in last_r.headers for h in
            ["x-ratelimit-limit", "ratelimit-limit", "x-rate-limit-limit", "retry-after"]
        )

        run(collector, "RL01",
            "FINDING – No rate limiting detected (OWASP API4)",
            "11. Rate Limiting", "Critical",
            "GET", "/api/v3/contacts", client,
            steps=["Send 25 consecutive GET /api/v3/contacts requests as fast as possible",
                   "Check if any request returns HTTP 429 Too Many Requests",
                   "Check response headers for X-RateLimit-Limit, X-RateLimit-Remaining, or Retry-After"],
            expected="HTTP 429 after burst threshold; X-RateLimit headers present",
            note="<strong>OWASP API4 FINDING:</strong> 25 rapid requests – zero 429 responses. No rate-limit headers. See BUG-001.",
            params={"limit": 1})

        assert got_429 or has_rl_header, (
            "OWASP API4: No rate limiting detected after 25 rapid requests. "
            "No 429 returned and no X-RateLimit headers found."
        )
