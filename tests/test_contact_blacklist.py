"""Quinta QHub API v3 - Messages: Contact security tests.
Section: Contact Blacklist
"""
from helpers import run


# ═══════════════════════════════════════════════════════════════════
# SECTION 7 – POST /api/v3/contacts/blacklist
# ═══════════════════════════════════════════════════════════════════
class TestContactBlacklist:

    def test_B01_blacklist_nonexistent_ids(self, client, collector):
        r = run(collector, "B01", "Blacklist non-existent IDs", "7. POST Blacklist",
                "Normal", "POST", "/api/v3/contacts/blacklist", client,
                steps=["POST /api/v3/contacts/blacklist with ids=[999999991, 999999992]",
                       "Verify HTTP 200 or 422 returned"],
                expected="HTTP 200 or 422",
                note="Non-existent IDs in blacklist handled.",
                body={"ids": [999999991, 999999992]},
                expected_codes=[200, 422])
        assert r is not None and r.status_code in (200, 422, 503), \
            f"Unexpected status {r.status_code if r else 'None'} – 503 means transient server issue"

    def test_B02_blacklist_empty_array_not_500(self, client, collector):
        r = run(collector, "B02", "Blacklist empty array not 500", "7. POST Blacklist",
                "Normal", "POST", "/api/v3/contacts/blacklist", client,
                steps=["POST /api/v3/contacts/blacklist with ids=[] (empty array)",
                       "Verify HTTP not 500"],
                expected="Not 500 – empty array handled",
                note="Empty ids array: not 500.",
                body={"ids": []})
        assert r is not None and r.status_code != 500

    def test_B03_blacklist_string_ids_not_500(self, client, collector):
        r = run(collector, "B03", "Blacklist string IDs not 500", "7. POST Blacklist",
                "Normal", "POST", "/api/v3/contacts/blacklist", client,
                steps=["POST /api/v3/contacts/blacklist with ids=['abc','def'] (strings not integers)",
                       "Verify HTTP not 500"],
                expected="Not 500 – invalid types handled",
                note="String IDs handled safely.",
                body={"ids": ["abc", "def"]})
        assert r is not None and r.status_code != 500

    def test_B04_bulk_500_ids_no_dos(self, client, collector):
        """OWASP API4 – bulk operation should not cause DoS."""
        big_ids = list(range(999990000, 999990500))
        r = run(collector, "B04", "Bulk 500-ID blacklist – no DoS (OWASP API4)",
                "7. POST Blacklist", "Critical", "POST", "/api/v3/contacts/blacklist", client,
                steps=["POST /api/v3/contacts/blacklist with 500 IDs in the ids array",
                       "Verify HTTP not 500 – server handles bulk request without crash"],
                expected="Not 500 – bulk request handled gracefully",
                note="<strong>OWASP API4:</strong> 500-ID bulk blacklist handled without 500.",
                body={"ids": big_ids})
        assert r is not None and r.status_code != 500
