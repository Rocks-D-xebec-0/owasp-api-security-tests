"""Quinta QHub API v3 - Messages: Contact security tests.
Section: Contact Delete
"""
from helpers import run


# ═══════════════════════════════════════════════════════════════════
# SECTION 12 – DELETE /api/v3/contacts
# ═══════════════════════════════════════════════════════════════════
class TestContactDelete:

    def test_D01_delete_nonexistent_ids(self, client, collector):
        r = run(collector, "D01", "Delete non-existent IDs", "12. DELETE Contacts",
                "Normal", "DELETE", "/api/v3/contacts", client,
                steps=["DELETE /api/v3/contacts with ids=[999999991] (non-existent ID)",
                       "Verify HTTP 200 or 422 returned"],
                expected="HTTP 200 or 422",
                note="Non-existent IDs in delete handled.",
                body={"ids": [999999991]},
                expected_codes=[200, 422])
        assert r is not None and r.status_code in (200, 422)

    def test_D02_delete_empty_array_not_500(self, client, collector):
        r = run(collector, "D02", "Delete empty array not 500", "12. DELETE Contacts",
                "Normal", "DELETE", "/api/v3/contacts", client,
                steps=["DELETE /api/v3/contacts with ids=[] (empty array)",
                       "Verify HTTP not 500"],
                expected="Not 500 – empty array handled",
                note="Empty ids array in delete: not 500.",
                body={"ids": []})
        assert r is not None and r.status_code != 500
