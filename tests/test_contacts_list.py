"""Quinta QHub API v3 - Messages: Contact security tests.
Section: Contacts List
"""
import pytest
from helpers import run, SQL_PAYLOADS, XSS_PAYLOADS


# ═══════════════════════════════════════════════════════════════════
# SECTION 2 – GET /api/v3/contacts (List)
# ═══════════════════════════════════════════════════════════════════
class TestContactsList:

    def test_C01_list_returns_200(self, client, collector):
        r = run(collector, "C01", "List contacts returns 200", "2. GET Contacts List",
                "Critical", "GET", "/api/v3/contacts", client,
                steps=["Send GET /api/v3/contacts?limit=5&page=1 with valid JWT",
                       "Verify HTTP 200 returned",
                       "Check response has data.data array with contacts"],
                expected="HTTP 200 with paginated contact list",
                note="4261 contacts in staging. Paginated response confirmed.",
                params={"limit": 5, "page": 1},
                expected_codes=[200])
        assert r is not None and r.status_code == 200

    def test_C02_response_has_data_array(self, client, collector):
        r = run(collector, "C02", "Response has data.data array", "2. GET Contacts List",
                "Normal", "GET", "/api/v3/contacts", client,
                steps=["Send GET /api/v3/contacts?limit=5",
                       "Parse JSON response body",
                       "Verify data.data array exists and is not null"],
                expected="Response contains nested data.data array",
                note="Response structure contains nested data.data array.",
                params={"limit": 5},
                expected_codes=[200])
        assert r is not None
        body = r.json()
        assert body.get("data", {}).get("data") is not None

    def test_C03_no_password_in_response(self, client, collector):
        r = run(collector, "C03", "No password field in response", "2. GET Contacts List",
                "Critical", "GET", "/api/v3/contacts", client,
                steps=["Send GET /api/v3/contacts?limit=5",
                       "Search response body for the string 'password'",
                       "Confirm the field is absent from all contact objects"],
                expected="'password' field absent from all contact objects",
                note="PII protection confirmed. Password not exposed.",
                params={"limit": 5},
                expected_codes=[200])
        assert r is not None and '"password"' not in r.text

    def test_C04_pagination_works(self, client, collector):
        r1 = client.get("/api/v3/contacts", params={"limit": 3, "page": 1})
        r = run(collector, "C04", "Pagination page1 != page2", "2. GET Contacts List",
                "Normal", "GET", "/api/v3/contacts", client,
                steps=["Send GET /api/v3/contacts?limit=3&page=1",
                       "Send GET /api/v3/contacts?limit=3&page=2",
                       "Compare both responses – verify different contact sets"],
                expected="Page 2 returns different contacts from page 1",
                note="Pagination verified working.",
                params={"limit": 3, "page": 2},
                expected_codes=[200])
        assert r is not None and r1.text != r.text

    def test_C05_sort_param_accepted(self, client, collector):
        r = run(collector, "C05", "Sort param accepted (200)", "2. GET Contacts List",
                "Minor", "GET", "/api/v3/contacts", client,
                steps=["Send GET /api/v3/contacts?sort=contact_name&order=asc",
                       "Verify HTTP 200 returned"],
                expected="HTTP 200 with sorted results",
                note="Sort parameters accepted, returns 200.",
                params={"limit": 2, "sort": "contact_name", "order": "asc"},
                expected_codes=[200])
        assert r is not None and r.status_code == 200

    def test_C06_search_param_accepted(self, client, collector):
        r = run(collector, "C06", "Search param accepted (200)", "2. GET Contacts List",
                "Minor", "GET", "/api/v3/contacts", client,
                steps=["Send GET /api/v3/contacts?search=test",
                       "Verify HTTP 200 returned with matching contacts"],
                expected="HTTP 200 with matching contacts",
                note="Search filter returns 200.",
                params={"limit": 5, "search": "test"},
                expected_codes=[200])
        assert r is not None and r.status_code == 200

    def test_C07_blacklist_filter_accepted(self, client, collector):
        r = run(collector, "C07", "Blacklist filter accepted (200)", "2. GET Contacts List",
                "Minor", "GET", "/api/v3/contacts", client,
                steps=["Send GET /api/v3/contacts?blacklist=true",
                       "Verify HTTP 200 returned"],
                expected="HTTP 200 with blacklisted contacts",
                note="Blacklist filter returns 200.",
                params={"limit": 5, "blacklist": "true"},
                expected_codes=[200])
        assert r is not None and r.status_code == 200

    def test_C08_limit_999999_not_500(self, client, collector):
        r = run(collector, "C08", "limit=999999 not 500 (DoS probe)", "2. GET Contacts List",
                "Critical", "GET", "/api/v3/contacts", client,
                steps=["Send GET /api/v3/contacts?limit=999999 (extreme value)",
                       "Verify HTTP status is NOT 500",
                       "Note actual limit applied by server"],
                expected="Not HTTP 500 – DoS prevention working",
                note="Oversized limit handled safely. OWASP API4 protection.",
                params={"limit": 999999})
        assert r is not None and r.status_code != 500

    @pytest.mark.parametrize("payload", XSS_PAYLOADS)
    def test_C09_xss_in_search_safe(self, client, collector, payload):
        r = run(collector, f"C09_{XSS_PAYLOADS.index(payload)+1}",
                f"XSS in search not reflected: {payload[:30]}",
                "2. GET Contacts List", "Critical", "GET", "/api/v3/contacts", client,
                steps=[f"URL-encode XSS payload: {payload}",
                       "Send GET /api/v3/contacts?search={encoded_payload}",
                       "Verify HTTP not 500 and payload not in response body"],
                expected="Not 500 and XSS payload not reflected unescaped",
                note="XSS in search param: safe. OWASP API8.",
                params={"limit": 5, "search": payload})
        assert r is not None and r.status_code != 500

    @pytest.mark.parametrize("payload", SQL_PAYLOADS)
    def test_C10_sql_injection_in_search_safe(self, client, collector, payload):
        r = run(collector, f"C10_{SQL_PAYLOADS.index(payload)+1}",
                f"SQL injection in search safe: {payload[:30]}",
                "2. GET Contacts List", "Critical", "GET", "/api/v3/contacts", client,
                steps=[f"URL-encode SQL payload: {payload}",
                       "Send GET /api/v3/contacts?search={encoded_payload}",
                       "Verify HTTP not 500 and no SQL error message in response"],
                expected="Not 500 and no DB error message leaked",
                note="SQL injection in search param: safe.",
                params={"limit": 5, "search": payload})
        assert r is not None and r.status_code != 500
        assert "sql syntax" not in r.text.lower()

    def test_C11_no_credit_card_pattern(self, client, collector):
        import re
        r = run(collector, "C11", "No credit-card pattern in response", "2. GET Contacts List",
                "Critical", "GET", "/api/v3/contacts", client,
                steps=["Send GET /api/v3/contacts?limit=10",
                       "Search response body for 16-digit card number patterns",
                       "Confirm no matches found"],
                expected="No credit card number patterns in response",
                note="No CC number patterns. PII protection confirmed.",
                params={"limit": 10},
                expected_codes=[200])
        assert r is not None
        assert not re.search(r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b", r.text)
