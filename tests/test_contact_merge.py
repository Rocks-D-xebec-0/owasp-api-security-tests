"""Quinta QHub API v3 - Messages: Contact security tests.
Section: Contact Merge
"""
from helpers import run


# ═══════════════════════════════════════════════════════════════════
# SECTION 10 – POST /api/v3/q-hub/contacts/merge
# ═══════════════════════════════════════════════════════════════════
class TestContactMerge:

    def test_M01_merge_empty_body_returns_400(self, client, collector):
        r = run(collector, "M01", "Merge empty body returns 400/422", "10. POST Merge",
                "Normal", "POST", "/api/v3/q-hub/contacts/merge", client,
                steps=["POST /api/v3/q-hub/contacts/merge with empty body {}",
                       "Verify HTTP 400 or 422 returned"],
                expected="HTTP 400 or 422 – required fields validated",
                note="Empty body returns 400 or 422.",
                body={},
                expected_codes=[400, 422])
        assert r is not None and r.status_code in (400, 422)

    def test_M02_merge_nonexistent_ids_not_500(self, client, collector):
        r = run(collector, "M02", "Merge non-existent IDs not 500", "10. POST Merge",
                "Normal", "POST", "/api/v3/q-hub/contacts/merge", client,
                steps=["POST /api/v3/q-hub/contacts/merge with non-existent contactIds: [999999991, 999999992]",
                       "Verify HTTP not 500"],
                expected="Not 500 – non-existent IDs handled",
                note="Non-existent contact IDs in merge: not 500.",
                body={"contact": {"selected_name": "Ghost", "selected_email": "g@q.im",
                                  "selected_phone": "+0", "selected_id": "0"},
                      "contactIds": [999999991, 999999992]})
        assert r is not None and r.status_code != 500

    def test_M03_merge_duplicate_ids_not_500(self, client, collector):
        r = run(collector, "M03", "Merge duplicate IDs not 500", "10. POST Merge",
                "Normal", "POST", "/api/v3/q-hub/contacts/merge", client,
                steps=["POST /api/v3/q-hub/contacts/merge with same ID twice in contactIds",
                       "Verify HTTP not 500"],
                expected="Not 500 – duplicate IDs in array handled",
                note="Duplicate IDs in merge: not 500.",
                body={"contact": {"selected_name": "Dup", "selected_email": "d@q.im",
                                  "selected_phone": "+0", "selected_id": "1"},
                      "contactIds": [999999991, 999999991]})
        assert r is not None and r.status_code != 500
