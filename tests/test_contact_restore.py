"""Quinta QHub API v3 - Messages: Contact security tests.
Section: Contact Restore
"""
from helpers import run


# ═══════════════════════════════════════════════════════════════════
# SECTION 8 – POST /api/v3/contacts/restore
# ═══════════════════════════════════════════════════════════════════
class TestContactRestore:

    def test_R01_restore_nonexistent_ids(self, client, collector):
        r = run(collector, "R01", "Restore non-existent IDs", "8. POST Restore",
                "Normal", "POST", "/api/v3/contacts/restore", client,
                steps=["POST /api/v3/contacts/restore with ids=[999999991]",
                       "Verify HTTP 200 or 422 returned"],
                expected="HTTP 200 or 422",
                note="Non-existent IDs in restore handled.",
                body={"ids": [999999991]},
                expected_codes=[200, 422])
        assert r is not None and r.status_code in (200, 422)

    def test_R02_restore_empty_array_not_500(self, client, collector):
        r = run(collector, "R02", "Restore empty array not 500", "8. POST Restore",
                "Normal", "POST", "/api/v3/contacts/restore", client,
                steps=["POST /api/v3/contacts/restore with ids=[] (empty array)",
                       "Verify HTTP not 500"],
                expected="Not 500",
                note="Empty ids array in restore: not 500.",
                body={"ids": []})
        assert r is not None and r.status_code != 500
