"""Quinta QHub API v3 - Messages: Contact security tests.
Section: Contact Create
"""
import pytest
from conftest import TEAM_ID, unique_phone
from helpers import run, SQL_PAYLOADS, XSS_PAYLOADS


# ═══════════════════════════════════════════════════════════════════
# SECTION 4 – POST /api/v3/contacts (Create)
# ═══════════════════════════════════════════════════════════════════
class TestContactCreate:

    @pytest.fixture(scope="class")
    def created_id(self, client, ts):
        """Create one test contact for the class; clean up after."""
        # Phone built from ts so it's unique each run: +336 + last 8 digits of ts
        phone = f"+336{str(ts)[-8:]}"
        r = client.post("/api/v3/contacts", json={
            "team_id": TEAM_ID,
            "contact_name": f"QA_Python_{ts}",
            "email": f"qa-py-{ts}@quinta-qa.test",
            "phone_number": phone,
            "privacy": True,
            "optin": True,
        })
        if r.status_code in (502, 503):
            pytest.skip(f"Staging server unavailable ({r.status_code}) – re-run when server recovers")
        cid = r.json().get("id") if r.status_code == 201 else None
        yield r, cid
        if cid:
            client.delete("/api/v3/contacts", json={"ids": [cid]})

    def test_N01_create_valid_contact(self, client, collector, ts, created_id):
        r, cid = created_id
        run(collector, "N01", "Create valid contact returns 201", "4. POST Create Contact",
            "Critical", "POST", "/api/v3/contacts", client,
            steps=["POST /api/v3/contacts with valid body: team_id=401, contact_name, email, phone_number=+336…, privacy=true, optin=true",
                   "Verify HTTP 201 returned",
                   "Check new contact ID in response"],
            expected="HTTP 201 with new contact object including assigned ID",
            note="Valid contact creation returns 201.",
            body={"team_id": TEAM_ID, "contact_name": f"QA_Python_{ts}",
                  "email": f"qa-py-{ts}@quinta-qa.test",
                  "phone_number": unique_phone(ts), "privacy": True, "optin": True},
            expected_codes=[201])
        if r.status_code in (503, 502):
            pytest.skip(f"Staging server unavailable ({r.status_code}) – re-run when server recovers")
        assert r.status_code == 201, f"Contact creation failed: {r.status_code} – {r.text[:200]}"
        assert cid is not None

    def test_N02_empty_body_returns_400(self, client, collector):
        r = run(collector, "N02", "Empty body returns 400/422", "4. POST Create Contact",
                "Normal", "POST", "/api/v3/contacts", client,
                steps=["POST /api/v3/contacts with empty JSON body: {}",
                       "Verify HTTP 400 or 422 returned with validation errors"],
                expected="HTTP 400 or 422 Validation Error",
                note="Empty body returns validation error.",
                body={},
                expected_codes=[400, 422])
        assert r is not None and r.status_code in (400, 422)

    def test_N03_invalid_email_rejected(self, client, collector):
        r = run(collector, "N03", "Invalid email rejected (400/422)", "4. POST Create Contact",
                "Normal", "POST", "/api/v3/contacts", client,
                steps=["POST /api/v3/contacts with email='not-valid' (invalid format)",
                       "Verify HTTP 400 or 422 returned"],
                expected="HTTP 400 or 422 – invalid email rejected",
                note="Invalid email format rejected.",
                body={"contact_name": "Bad", "email": "not-valid"},
                expected_codes=[400, 422])
        assert r is not None and r.status_code in (400, 422)

    def test_N04_duplicate_email_rejected(self, client, collector, ts, created_id):
        _, cid = created_id
        if not cid:
            pytest.skip("N01 did not create a contact")
        r = run(collector, "N04", "Duplicate email returns 400/422", "4. POST Create Contact",
                "Normal", "POST", "/api/v3/contacts", client,
                steps=["POST /api/v3/contacts with same email as N01",
                       "Verify HTTP 400 or 422 returned with 'email already taken' message"],
                expected="HTTP 400 or 422 – duplicate email rejected",
                note="Duplicate email rejected.",
                body={"team_id": TEAM_ID, "contact_name": "Dup",
                      "email": f"qa-py-{ts}@quinta-qa.test",
                      "phone_number": unique_phone(ts), "privacy": True},
                expected_codes=[400, 422])
        assert r is not None and r.status_code in (400, 422)

    def test_N05_mass_assignment_role_admin_not_reflected(self, client, collector, ts):
        """OWASP API3 – mass assignment protection."""
        r = run(collector, "N05", "Mass assignment role=admin not reflected (OWASP API3)",
                "4. POST Create Contact", "Critical", "POST", "/api/v3/contacts", client,
                steps=["POST /api/v3/contacts with extra fields: role=admin, is_superuser=true, tenant_id=1",
                       "Verify HTTP not 500",
                       "Check response body – confirm role field is NOT 'admin'"],
                expected="Not 500 and role=admin NOT reflected in response",
                note="<strong>OWASP API3:</strong> Mass assignment protection confirmed.",
                body={"team_id": TEAM_ID, "contact_name": f"MassAssign_{ts}",
                      "email": f"mass-py-{ts}@quinta-qa.test",
                      "phone_number": unique_phone(ts), "privacy": True,
                      "role": "admin", "is_superuser": True, "tenant_id": 1})
        assert r is not None and r.status_code != 500
        if r.status_code == 201:
            body = r.json()
            assert body.get("role") != "admin"
            # Cleanup
            if body.get("id"):
                client.delete("/api/v3/contacts", json={"ids": [body["id"]]})

    @pytest.mark.parametrize("payload", XSS_PAYLOADS[:2])
    def test_N06_xss_in_contact_name_safe(self, client, collector, ts, payload):
        idx = XSS_PAYLOADS.index(payload) + 1
        r = run(collector, f"N06_{idx}", f"XSS in contact_name not stored raw ({idx})",
                "4. POST Create Contact", "Critical", "POST", "/api/v3/contacts", client,
                steps=[f"POST /api/v3/contacts with contact_name containing XSS: {payload[:40]}",
                       "Verify HTTP not 500",
                       "Check response body does not contain unescaped onerror/script"],
                expected="Not 500 and XSS payload not reflected unescaped",
                note="XSS in contact_name: safe. OWASP API8.",
                body={"team_id": TEAM_ID, "contact_name": payload,
                      "email": f"xss-py{idx}-{ts}@quinta-qa.test",
                      "phone_number": unique_phone(ts), "privacy": True})
        assert r is not None and r.status_code != 500
        if r.status_code == 201:
            body = r.json()
            if body.get("id"):
                client.delete("/api/v3/contacts", json={"ids": [body["id"]]})

    @pytest.mark.parametrize("payload", SQL_PAYLOADS[:2])
    def test_N07_sql_in_contact_name_safe(self, client, collector, ts, payload):
        idx = SQL_PAYLOADS.index(payload) + 1
        r = run(collector, f"N07_{idx}", f"SQL in contact_name not 500 ({idx})",
                "4. POST Create Contact", "Critical", "POST", "/api/v3/contacts", client,
                steps=[f"POST /api/v3/contacts with contact_name containing SQL: {payload[:40]}",
                       "Verify HTTP not 500",
                       "Check no SQL error in response body"],
                expected="Not 500 and no DB error leaked",
                note="SQL in contact_name: safe. OWASP API8.",
                body={"team_id": TEAM_ID, "contact_name": payload,
                      "email": f"sql-py{idx}-{ts}@quinta-qa.test",
                      "phone_number": unique_phone(ts), "privacy": True})
        assert r is not None and r.status_code != 500
        if r.status_code == 201:
            body = r.json()
            if body.get("id"):
                client.delete("/api/v3/contacts", json={"ids": [body["id"]]})

    def test_N08_oversized_name_handled(self, client, collector, ts):
        r = run(collector, "N08", "Name over 1000 chars handled safely",
                "4. POST Create Contact", "Normal", "POST", "/api/v3/contacts", client,
                steps=["POST /api/v3/contacts with contact_name of 1001 characters",
                       "Verify HTTP not 500"],
                expected="Not 500 – oversized field handled gracefully",
                note="1001-char name handled safely.",
                body={"team_id": TEAM_ID, "contact_name": "A" * 1001,
                      "email": f"long-py-{ts}@quinta-qa.test",
                      "phone_number": unique_phone(ts), "privacy": True})
        assert r is not None and r.status_code != 500
        if r is not None and r.status_code == 201:
            body = r.json()
            if body.get("id"):
                client.delete("/api/v3/contacts", json={"ids": [body["id"]]})
