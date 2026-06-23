"""Quinta QHub API v3 - Messages: Contact security tests.
Section: Contact Tags
"""
import pytest
from helpers import run


# ═══════════════════════════════════════════════════════════════════
# SECTION 6 – GET /api/v3/contacts/tags/{id}
# ═══════════════════════════════════════════════════════════════════
class TestContactTags:

    def test_T01_get_tags_for_valid_contact(self, client, collector, valid_contact_id):
        if not valid_contact_id:
            pytest.skip("No valid contact ID")
        r = run(collector, "T01", "Get tags for valid contact", "6. GET Contact Tags",
                "Normal", "GET", f"/api/v3/contacts/tags/{valid_contact_id}", client,
                steps=[f"Send GET /api/v3/contacts/tags/{valid_contact_id}",
                       "Verify HTTP 200 or 404 (no tags assigned) returned"],
                expected="HTTP 200 or 404",
                note="GET tags for valid contact: 200 or 404.")
        assert r is not None and r.status_code in (200, 404)

    def test_T02_tags_nonexistent_contact_not_500(self, client, collector):
        r = run(collector, "T02", "Tags for non-existent contact not 500", "6. GET Contact Tags",
                "Normal", "GET", "/api/v3/contacts/tags/999999999", client,
                steps=["Send GET /api/v3/contacts/tags/999999999",
                       "Verify HTTP not 500"],
                expected="Not 500",
                note="Non-existent contact in tags: not 500.")
        assert r is not None and r.status_code != 500

    def test_T03_tags_id_zero_safe(self, client, collector):
        r = run(collector, "T03", "Tags for ID=0 handled safely", "6. GET Contact Tags",
                "Normal", "GET", "/api/v3/contacts/tags/0", client,
                steps=["Send GET /api/v3/contacts/tags/0 (edge case zero ID)",
                       "Verify HTTP not 500"],
                expected="Not 500 – edge case handled",
                note="ID=0 edge case handled safely.")
        assert r is not None and r.status_code != 500
