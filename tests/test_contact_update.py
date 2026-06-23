"""Quinta QHub API v3 - Messages: Contact security tests.
Section: Contact Update
"""
import pytest
from conftest import TEAM_ID, unique_phone
from helpers import run


# ═══════════════════════════════════════════════════════════════════
# SECTION 5 – PUT /api/v3/contacts/update/{id}
# ═══════════════════════════════════════════════════════════════════
class TestContactUpdate:

    @pytest.fixture(scope="class")
    def update_contact_id(self, client, ts):
        r = client.post("/api/v3/contacts", json={
            "team_id": TEAM_ID, "contact_name": f"QA_Update_{ts}",
            "email": f"qa-upd-{ts}@quinta-qa.test",
            "phone_number": unique_phone(ts), "privacy": True,
        })
        cid = r.json().get("id") if r.status_code == 201 else None
        yield cid
        if cid:
            client.delete("/api/v3/contacts", json={"ids": [cid]})

    def test_U01_update_own_contact(self, client, collector, ts, update_contact_id):
        if not update_contact_id:
            pytest.skip("Could not create update test contact")
        r = run(collector, "U01", "Update own contact returns 200", "5. PUT Update Contact",
                "Critical", "PUT", f"/api/v3/contacts/update/{update_contact_id}", client,
                steps=[f"PUT /api/v3/contacts/update/{update_contact_id} with valid body",
                       "Verify HTTP 200 returned"],
                expected="HTTP 200 – contact updated successfully",
                note="Valid update to own contact returns 200.",
                body={"contact_name": "QA_Updated", "email": "qa-upd@quinta-qa.test",
                      "phone_number": unique_phone(ts)},
                expected_codes=[200])
        assert r is not None and r.status_code == 200

    def test_U02_invalid_email_in_update_rejected(self, client, collector, update_contact_id):
        if not update_contact_id:
            pytest.skip("No update contact available")
        r = run(collector, "U02", "Invalid email in update rejected", "5. PUT Update Contact",
                "Normal", "PUT", f"/api/v3/contacts/update/{update_contact_id}", client,
                steps=[f"PUT /api/v3/contacts/update/{update_contact_id} with email=bademail",
                       "Verify HTTP 400 or 422 returned"],
                expected="HTTP 400 or 422 – invalid email rejected",
                note="Invalid email in PUT body returns 400 or 422.",
                body={"email": "bademail"},
                expected_codes=[400, 422])
        assert r is not None and r.status_code in (400, 422)

    def test_U03_empty_update_body_not_500(self, client, collector, update_contact_id):
        if not update_contact_id:
            pytest.skip("No update contact available")
        r = run(collector, "U03", "Empty update body not 500", "5. PUT Update Contact",
                "Normal", "PUT", f"/api/v3/contacts/update/{update_contact_id}", client,
                steps=[f"PUT /api/v3/contacts/update/{update_contact_id} with empty body",
                       "Verify HTTP not 500"],
                expected="Not 500 – empty body handled gracefully",
                note="Empty update body handled gracefully.",
                body={})
        assert r is not None and r.status_code != 500

    def test_U04_bola_update_nonexistent_contact(self, client, collector):
        """OWASP API1 – cannot update contacts outside tenant scope."""
        r = run(collector, "U04", "BOLA – update non-existent contact (OWASP API1)",
                "5. PUT Update Contact", "Blocker",
                "PUT", "/api/v3/contacts/update/999999999", client,
                steps=["PUT /api/v3/contacts/update/999999999 (non-existent or non-owned ID)",
                       "Verify HTTP 400, 403, or 404 returned – NOT 200"],
                expected="HTTP 400, 403, or 404 – unauthorized update blocked",
                note="<strong>OWASP API1:</strong> Update on non-owned contact blocked.",
                body={"contact_name": "BOLA_ATTACK", "email": "bola@q.test",
                      "phone_number": "+33600000000"},
                expected_codes=[400, 403, 404])
        assert r is not None and r.status_code in (400, 403, 404)
