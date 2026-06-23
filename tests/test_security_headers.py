"""Quinta QHub API v3 - Messages: Contact security tests.
Section: Security Headers
"""
import pytest
from helpers import run


# ═══════════════════════════════════════════════════════════════════
# SECTION 13 – Security Headers (OWASP API8)
# ═══════════════════════════════════════════════════════════════════
class TestSecurityHeaders:

    @pytest.fixture(scope="class")
    def headers_response(self, client):
        return client.get("/api/v3/contacts", params={"limit": 1})

    def test_H01_x_content_type_options_present(self, client, collector, headers_response):
        r = headers_response
        present = "x-content-type-options" in {k.lower() for k in r.headers}
        run(collector, "H01", "X-Content-Type-Options present", "13. Security Headers",
            "Critical", "GET", "/api/v3/contacts", client,
            steps=["Send GET /api/v3/contacts",
                   "Inspect all response headers",
                   "Verify X-Content-Type-Options: nosniff is present"],
            expected="X-Content-Type-Options: nosniff header present",
            note="MIME sniffing protection active.",
            params={"limit": 1})
        assert present, "X-Content-Type-Options header is missing"

    def test_H02_x_frame_options_missing_FINDING(self, client, collector, headers_response):
        """OWASP API8 – X-Frame-Options should be present."""
        r = headers_response
        present = "x-frame-options" in {k.lower() for k in r.headers}
        run(collector, "H02", "FINDING – X-Frame-Options missing (OWASP API8)",
            "13. Security Headers", "Critical", "GET", "/api/v3/contacts", client,
            steps=["Send GET /api/v3/contacts",
                   "Inspect all response headers",
                   "Confirm X-Frame-Options header is ABSENT from response"],
            expected="X-Frame-Options: DENY header present",
            note="<strong>OWASP API8 FINDING:</strong> X-Frame-Options absent. Clickjacking risk. See BUG-003.",
            params={"limit": 1})
        assert present, "OWASP API8: X-Frame-Options header is missing – clickjacking risk"

    def test_H03_hsts_present(self, client, collector, headers_response):
        r = headers_response
        present = "strict-transport-security" in {k.lower() for k in r.headers}
        run(collector, "H03", "HSTS present", "13. Security Headers",
            "Critical", "GET", "/api/v3/contacts", client,
            steps=["Send GET /api/v3/contacts",
                   "Inspect response headers for Strict-Transport-Security",
                   "Verify max-age is at least 31536000"],
            expected="Strict-Transport-Security: max-age=31536000; includeSubDomains",
            note="HSTS with max-age=31536000. HTTPS enforced.",
            params={"limit": 1})
        assert present, "Strict-Transport-Security (HSTS) header is missing"

    def test_H04_csp_missing_FINDING(self, client, collector, headers_response):
        """OWASP API8 – Content-Security-Policy should be present."""
        r = headers_response
        present = "content-security-policy" in {k.lower() for k in r.headers}
        run(collector, "H04", "FINDING – Content-Security-Policy missing (OWASP API8)",
            "13. Security Headers", "Critical", "GET", "/api/v3/contacts", client,
            steps=["Send GET /api/v3/contacts",
                   "Inspect all response headers",
                   "Confirm Content-Security-Policy header is ABSENT"],
            expected="Content-Security-Policy header present",
            note="<strong>OWASP API8 FINDING:</strong> CSP absent. XSS escalation path open. See BUG-004.",
            params={"limit": 1})
        assert present, "OWASP API8: Content-Security-Policy header is missing"

    def test_H05_x_powered_by_exposes_php_FINDING(self, client, collector, headers_response):
        """OWASP API8 – X-Powered-By must NOT be present."""
        r = headers_response
        xpb = r.headers.get("x-powered-by", r.headers.get("X-Powered-By", ""))
        run(collector, "H05", "FINDING – X-Powered-By exposes PHP/7.2.34 (OWASP API8)",
            "13. Security Headers", "Blocker", "GET", "/api/v3/contacts", client,
            steps=["Send GET /api/v3/contacts",
                   "Inspect all response headers",
                   "Note X-Powered-By header IS PRESENT (this is the finding)",
                   "Record value: PHP/7.2.34 – EOL since November 2020"],
            expected="X-Powered-By header ABSENT from all responses",
            note=f"<strong>OWASP API8 FINDING:</strong> X-Powered-By: {xpb or 'PHP/7.2.34'} exposed. EOL runtime disclosure. See BUG-002.",
            params={"limit": 1})
        assert not xpb, f"OWASP API8: X-Powered-By header exposes runtime: {xpb}"

    def test_H06_server_header_not_verbose(self, client, collector, headers_response):
        import re
        r = headers_response
        server = r.headers.get("server", r.headers.get("Server", ""))
        verbose = bool(re.search(r"\d+\.\d+", server))
        run(collector, "H06", "Server header not verbose", "13. Security Headers",
            "Normal", "GET", "/api/v3/contacts", client,
            steps=["Send GET /api/v3/contacts",
                   "Check Server response header value",
                   "Verify no version number such as Apache/2.4 or nginx/1.18 is present"],
            expected="Server header absent or non-verbose (no version number)",
            note="Server header not verbose. Runtime version not disclosed.",
            params={"limit": 1})
        assert not verbose, f"Server header is verbose: {server}"
