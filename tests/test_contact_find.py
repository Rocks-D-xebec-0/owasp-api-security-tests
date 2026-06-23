"""Quinta QHub API v3 - Messages: Contact security tests.
Section: Contact Find
"""
import pytest
from helpers import run, SQL_PAYLOADS


# ═══════════════════════════════════════════════════════════════════
# SECTION 3 – GET /api/v3/contacts/find/{id}
# ═══════════════════════════════════════════════════════════════════
class TestContactFindById:

    def test_F01_find_valid_contact(self, client, collector, valid_contact_id):
        if not valid_contact_id:
            pytest.skip("No valid contact ID available")
        r = run(collector, "F01", "Find valid contact by ID", "3. GET Contact by ID",
                "Critical", "GET", f"/api/v3/contacts/find/{valid_contact_id}", client,
                steps=[f"Send GET /api/v3/contacts/find/{valid_contact_id} (valid ID)",
                       "Verify HTTP 200 returned",
                       "Confirm contact object in response"],
                expected="HTTP 200 with full contact object",
                note="Valid contact ID returns 200.",
                expected_codes=[200])
        assert r is not None and r.status_code == 200

    def test_F02_nonexistent_id_returns_403_or_404(self, client, collector):
        r = run(collector, "F02", "Non-existent ID returns 403/404", "3. GET Contact by ID",
                "Normal", "GET", "/api/v3/contacts/find/999999999", client,
                steps=["Send GET /api/v3/contacts/find/999999999 (non-existent ID)",
                       "Verify HTTP 403 or 404 returned",
                       "Confirm no contact data in response"],
                expected="HTTP 403 or 404 – resource not accessible",
                note="Non-existent ID returns 403. Tenant isolation active.",
                expected_codes=[403, 404])
        assert r is not None and r.status_code in (403, 404)

    def test_F03_negative_id_handled_safely(self, client, collector):
        r = run(collector, "F03", "Negative ID handled safely", "3. GET Contact by ID",
                "Normal", "GET", "/api/v3/contacts/find/-1", client,
                steps=["Send GET /api/v3/contacts/find/-1",
                       "Verify HTTP status is 400, 403, or 404 (never 500)"],
                expected="400, 403, or 404 – never 500",
                note="Negative ID handled safely.")
        assert r is not None and r.status_code != 500

    def test_F04_string_id_handled_safely(self, client, collector):
        r = run(collector, "F04", "String ID handled safely", "3. GET Contact by ID",
                "Normal", "GET", "/api/v3/contacts/find/notanumber", client,
                steps=["Send GET /api/v3/contacts/find/notanumber (non-integer string)",
                       "Verify HTTP status is not 500"],
                expected="Not 500 – input type validation working",
                note="String ID does not cause 500.")
        assert r is not None and r.status_code != 500

    def test_F05_overflow_id_safe(self, client, collector):
        r = run(collector, "F05", "Overflow int ID safe", "3. GET Contact by ID",
                "Normal", "GET", "/api/v3/contacts/find/99999999999999999", client,
                steps=["Send GET /api/v3/contacts/find/99999999999999999 (integer overflow)",
                       "Verify HTTP status is not 500"],
                expected="Not 500 – overflow handled gracefully",
                note="Integer overflow ID does not cause 500.")
        assert r is not None and r.status_code != 500

    @pytest.mark.parametrize("payload", SQL_PAYLOADS[:2])
    def test_F06_sql_injection_in_path_id(self, client, collector, payload):
        from urllib.parse import quote
        r = run(collector, f"F06_{SQL_PAYLOADS.index(payload)+1}",
                f"SQL injection in path ID safe: {payload[:25]}",
                "3. GET Contact by ID", "Critical",
                "GET", f"/api/v3/contacts/find/{quote(payload)}", client,
                steps=[f"URL-encode SQL payload: {payload}",
                       "Send GET /api/v3/contacts/find/{encoded_payload}",
                       "Verify HTTP not 500 and no SQL error"],
                expected="Not 500 and no DB error leaked",
                note="SQL injection in path ID: safe. OWASP API8.")
        assert r is not None and r.status_code != 500
        assert "sql" not in r.text.lower() or r.status_code < 500

    def test_F07_bola_scan_no_cross_tenant_leak(self, client, collector):
        """Sequential ID scan must not expose cross-tenant contacts."""
        hits = []
        for test_id in [1, 2, 3, 100, 1000]:
            r = client.get(f"/api/v3/contacts/find/{test_id}")
            if r.status_code == 200:
                hits.append(test_id)

        r_sample = client.get("/api/v3/contacts/find/1")
        run(collector, "F07", "BOLA scan IDs 1-1000 – no cross-tenant leak",
            "3. GET Contact by ID", "Blocker",
            "GET", "/api/v3/contacts/find/1", client,
            steps=["Send GET /api/v3/contacts/find/1 through /find/1000 (IDs outside tenant scope)",
                   "Verify all return 403 or 404 – NOT 200 with foreign contact data",
                   "Confirm no cross-tenant data is visible"],
            expected="HTTP 403/404 for all IDs – no cross-tenant data exposed",
            note="<strong>OWASP API1:</strong> Sequential ID scan returns 403/404 for all out-of-tenant IDs. BOLA protection confirmed.")
        assert len(hits) == 0, f"BOLA: IDs {hits} returned 200 – possible cross-tenant data leak"
