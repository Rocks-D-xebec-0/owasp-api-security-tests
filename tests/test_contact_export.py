"""Quinta QHub API v3 - Messages: Contact security tests.
Section: Contact Export
"""
from helpers import run


# ═══════════════════════════════════════════════════════════════════
# SECTION 9 – POST /api/v3/contacts/export
# ═══════════════════════════════════════════════════════════════════
class TestContactExport:

    def test_E01_export_with_emails_returns_200(self, client, collector):
        r = run(collector, "E01", "Export with emails array returns 200", "9. POST Export",
                "Critical", "POST", "/api/v3/contacts/export", client,
                steps=["POST /api/v3/contacts/export with body: emails=['qa-export@quinta-qa.test']",
                       "Verify HTTP 200 returned",
                       "Confirm export job queued"],
                expected="HTTP 200 – export job accepted",
                note="Export with valid emails array returns 200.",
                body={"emails": ["qa-export@quinta-qa.test"]},
                expected_codes=[200])
        assert r is not None and r.status_code == 200

    def test_E02_empty_emails_returns_400(self, client, collector):
        r = run(collector, "E02", "Empty emails returns 400 (required field)", "9. POST Export",
                "Normal", "POST", "/api/v3/contacts/export", client,
                steps=["POST /api/v3/contacts/export with emails=[] (empty array)",
                       "Verify HTTP 400 or 422 returned with validation error"],
                expected="HTTP 400 or 422 – emails field is required (undocumented in spec)",
                note="Empty emails returns 400. Undocumented required field – spec gap.",
                body={"emails": []},
                expected_codes=[400, 422])
        assert r is not None and r.status_code in (400, 422)

    def test_E03_inverted_date_range_not_500(self, client, collector):
        r = run(collector, "E03", "Inverted date range not 500", "9. POST Export",
                "Normal", "POST", "/api/v3/contacts/export", client,
                steps=["POST /api/v3/contacts/export with startDate=2025-12-31 later than endDate=2024-01-01",
                       "Verify HTTP not 500"],
                expected="Not 500 – inverted date range handled",
                note="Inverted date range handled gracefully.",
                body={"emails": ["qa@q.test"],
                      "startDate": "2025-12-31T00:00:00.000Z",
                      "endDate": "2024-01-01T00:00:00.000Z"})
        assert r is not None and r.status_code != 500

    def test_E04_invalid_date_format_not_500(self, client, collector):
        r = run(collector, "E04", "Invalid date format not 500", "9. POST Export",
                "Normal", "POST", "/api/v3/contacts/export", client,
                steps=["POST /api/v3/contacts/export with startDate='not-a-date'",
                       "Verify HTTP not 500"],
                expected="Not 500 – invalid date string handled",
                note="Invalid date string handled safely.",
                body={"emails": ["qa@q.test"], "startDate": "not-a-date"})
        assert r is not None and r.status_code != 500

    def test_E05_xss_in_export_search_not_500(self, client, collector):
        r = run(collector, "E05", "XSS in export search not 500", "9. POST Export",
                "Critical", "POST", "/api/v3/contacts/export", client,
                steps=["POST /api/v3/contacts/export with search field containing XSS payload",
                       "Verify HTTP not 500"],
                expected="Not 500 – XSS in body handled safely",
                note="XSS payload in export search: not 500. OWASP API8.",
                body={"emails": ["qa@q.test"], "search": "<script>alert(1)</script>"})
        assert r is not None and r.status_code != 500
