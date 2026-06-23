"""Shared test helpers.

`run()` executes one API call, captures a screenshot, and records the
result in the collector. SQL_PAYLOADS / XSS_PAYLOADS are the attack
strings reused across sections.
"""
import time
import json

from conftest import BASE_URL, evidence_html, take_screenshot


# ── Shared payloads ───────────────────────────────────────────────
SQL_PAYLOADS = [
    "' OR '1'='1",
    "'; DROP TABLE contacts--",
    "' UNION SELECT 1,2,3--",
    "1 AND SLEEP(5)--",
]
XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    '"><svg onload=alert(1)>',
    "{{7*7}}",
]


# ── Helper: run one API call, capture screenshot, add to collector ─
def run(collector, test_id, name, suite, severity,
        method, path, client, steps, expected, note,
        body=None, params=None, extra_headers=None,
        expected_codes=None):
    """
    Execute request, take screenshot, register result in collector.
    Returns the httpx.Response.
    """
    url = f"{BASE_URL}{path}"
    hdrs = {}
    if extra_headers:
        hdrs.update(extra_headers)

    t0 = time.monotonic()
    try:
        r = client.request(method, path, json=body, params=params, headers=hdrs)
    except Exception as e:
        r = None
        dur = int((time.monotonic() - t0) * 1000)
        collector.add(
            test_id, name, suite, severity, False,
            method, url, json.dumps(body) if body else "",
            0, str(e), {}, dur,
            steps, expected,
            f"Connection error: {e}", note, "", str(e),
        )
        return None

    dur = int((time.monotonic() - t0) * 1000)
    resp_body = r.text
    passed = r.status_code in (expected_codes or []) if expected_codes else True
    fail_msg = "" if passed else f"Expected {expected_codes}, got {r.status_code}"
    actual = f"HTTP {r.status_code} – {resp_body[:200]}"

    note_full = note
    if not passed:
        note_full = f"<strong style='color:#dc2626'>FAIL: {fail_msg}</strong><br>{note}"

    html = evidence_html(
        test_id, name, passed, method, url,
        json.dumps(body, indent=2) if body else "",
        r.status_code, resp_body,
        dict(r.headers), dur, note_full,
    )
    b64 = take_screenshot(test_id, html)

    collector.add(
        test_id, name, suite, severity, passed,
        method, url, json.dumps(body) if body else "",
        r.status_code, resp_body, dict(r.headers), dur,
        steps, expected, actual, note, b64, fail_msg,
    )
    return r
