"""
Shared fixtures and helpers for Quinta Messages: Contact API tests.
"""
pytest_plugins = ["conftest_plugin"]

import itertools as _itertools
_phone_counter = _itertools.count()

def unique_phone(ts: int) -> str:
    """Generate a unique valid international phone number per test call."""
    n = next(_phone_counter)
    digits = (ts * 100 + n) % 100000000
    return f"+336{digits:08d}"
import time
import subprocess
import tempfile
import os
import base64
from pathlib import Path
from html import escape

import httpx
import pytest

# ── Config ────────────────────────────────────────────────────────
BASE_URL = "https://app-staging.quinta.im"
TEAM_ID  = 401
TOKEN    = ""   # Set via conftest or env; overridden by run_tests.py

CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
SCREENSHOTS_DIR = Path(__file__).parent.parent / "reports" / "screenshots"
SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)


def get_token() -> str:
    """Read token from env or the token file."""
    return os.environ.get("QUINTA_TOKEN", TOKEN)


# ── HTTP client fixture ───────────────────────────────────────────
@pytest.fixture(scope="session")
def client():
    """Authenticated httpx client, shared across the session."""
    tok = get_token()
    headers = {
        "Authorization": f"Bearer {tok}",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    with httpx.Client(base_url=BASE_URL, headers=headers, timeout=20, follow_redirects=False) as c:
        yield c


@pytest.fixture(scope="session")
def anon_client():
    """Unauthenticated client."""
    with httpx.Client(base_url=BASE_URL, timeout=20, follow_redirects=False) as c:
        yield c


@pytest.fixture(scope="session")
def bad_client():
    """Client with invalid JWT."""
    headers = {"Authorization": "Bearer INVALID.TOKEN.XYZ", "Accept": "application/json"}
    with httpx.Client(base_url=BASE_URL, headers=headers, timeout=20, follow_redirects=False) as c:
        yield c


# ── Valid contact ID (resolved once per session) ──────────────────
@pytest.fixture(scope="session")
def valid_contact_id(client):
    r = client.get("/api/v3/contacts", params={"limit": 1, "page": 1})
    if r.status_code == 200:
        data = r.json().get("data", {}).get("data", [])
        if data:
            return data[0]["id"]
    return None


# ── Timestamp suffix for unique test data ─────────────────────────
@pytest.fixture(scope="session")
def ts():
    return int(time.time())


# ── Screenshot helper ─────────────────────────────────────────────
def take_screenshot(test_id: str, html: str) -> str:
    """
    Render html with Chrome headless and return base64-encoded PNG.
    Falls back to empty string on failure.
    """
    try:
        with tempfile.NamedTemporaryFile(suffix=".html", mode="w", delete=False,
                                         encoding="utf-8") as f:
            f.write(html)
            html_path = f.name

        png_path = str(SCREENSHOTS_DIR / f"{test_id}.png")
        file_url = "file:///" + html_path.replace("\\", "/")
        subprocess.run(
            [CHROME, "--headless=new", "--disable-gpu", "--no-sandbox",
             "--window-size=1300,1500", f"--screenshot={png_path}", file_url],
            capture_output=True, timeout=15
        )
        time.sleep(1.2)
        if os.path.exists(png_path):
            with open(png_path, "rb") as f:
                return base64.b64encode(f.read()).decode()
    except Exception:
        pass
    return ""


# ── Evidence HTML builder ─────────────────────────────────────────
def evidence_html(test_id: str, title: str, passed: bool,
                  method: str, url: str, req_body: str,
                  status_code: int, resp_body: str,
                  headers: dict, duration_ms: int, note: str = "") -> str:
    col    = "#16a34a" if passed else "#dc2626"
    bg     = "#dcfce7" if passed else "#fee2e2"
    badge  = "PASS"   if passed else "FAIL"
    trunc  = lambda s, n: s[:n] + "..." if len(s) > n else s
    hdr_rows = ""
    for k, v in headers.items():
        hbg = "#fca5a5" if "X-Powered-By" in k else ("#bbf7d0" if "Strict" in k or "X-Content" in k else "transparent")
        hdr_rows += f"<tr style='background:{hbg}'><td style='font-family:monospace;font-size:11px;font-weight:600;white-space:nowrap;padding:4px 8px'>{escape(k)}</td><td style='font-family:monospace;font-size:11px;padding:4px 8px'>{escape(v)}</td></tr>"

    req_section = f"<pre>{escape(trunc(req_body, 400))}</pre>" if req_body else ""
    note_section = f"<div class='note'>{note}</div>" if note else ""

    css = ("*{box-sizing:border-box;margin:0;padding:0}body{font-family:Segoe UI,system-ui,sans-serif;background:#f8fafc;font-size:13px}"
           f".top{{background:#0f172a;color:#fff;padding:14px 22px;display:flex;align-items:center;gap:12px}}"
           f".top h1{{font-size:13px;font-weight:600;flex:1}}.bdg{{padding:3px 12px;border-radius:3px;font-size:11px;font-weight:800;background:{bg};color:{col}}}"
           ".w{max-width:960px;margin:14px auto;padding:0 14px}.row{display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap}"
           ".box{background:#fff;border:1px solid #e2e8f0;border-radius:5px;padding:8px 14px}"
           ".bl{font-size:9px;text-transform:uppercase;letter-spacing:.12em;color:#94a3b8;margin-bottom:2px}"
           f".bv{{font-size:18px;font-weight:700;font-family:monospace;color:{col}}}.bvn{{font-size:12px;color:#0f172a}}"
           ".card{background:#fff;border:1px solid #e2e8f0;border-radius:5px;margin-bottom:10px;overflow:hidden}"
           ".ct{background:#f1f5f9;border-bottom:1px solid #e2e8f0;padding:7px 14px;font-size:10px;font-weight:700;letter-spacing:.1em;text-transform:uppercase;color:#64748b}"
           ".cb{padding:12px}pre{background:#0f172a;color:#93c5fd;padding:11px;border-radius:4px;font-size:11px;white-space:pre-wrap;word-break:break-all;line-height:1.6;margin-top:8px;font-family:monospace}"
           ".mth{display:inline-block;padding:2px 8px;border-radius:3px;font-weight:800;font-size:11px;background:#dbeafe;color:#1d4ed8;margin-right:8px}"
           "table{width:100%;border-collapse:collapse}td{border-bottom:1px solid #f1f5f9;vertical-align:top}"
           ".note{background:#fffbeb;border-left:4px solid #f59e0b;padding:12px 14px;font-size:13px;color:#78350f;line-height:1.6;margin-top:10px;border-radius:0 5px 5px 0}")

    return f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"><style>{css}</style></head><body>
<div class="top">
  <div style="font-size:9px;letter-spacing:.2em;text-transform:uppercase;color:#94a3b8;margin-bottom:3px">Quinta QHub API v3 – Staging – Messages: Contact</div>
  <h1>{test_id} – {escape(title)}</h1>
  <span class="bdg">{badge}</span>
</div>
<div class="w">
  <div class="row">
    <div class="box"><div class="bl">HTTP Status</div><div class="bv">{status_code}</div></div>
    <div class="box"><div class="bl">Result</div><div class="bv">{badge}</div></div>
    <div class="box"><div class="bl">Duration</div><div class="bvn">{duration_ms} ms</div></div>
    <div class="box"><div class="bl">Environment</div><div class="bvn">Staging / Team 401</div></div>
  </div>
  <div class="card"><div class="ct">Request</div><div class="cb">
    <span class="mth">{method}</span><span style="font-family:monospace;font-size:12px">{escape(url)}</span>
    {req_section}
  </div></div>
  <div class="card"><div class="ct">Response – HTTP {status_code}</div><div class="cb">
    <pre>{escape(trunc(resp_body, 1000))}</pre>
  </div></div>
  <div class="card"><div class="ct">Response Headers</div><div class="cb">
    <table>{hdr_rows}</table>
  </div></div>
  {note_section}
</div></body></html>"""


# ── Result collector (session-scoped) ─────────────────────────────
class ResultCollector:
    def __init__(self):
        self.results = []

    def add(self, test_id, name, suite, severity, passed,
            method, url, req_body, status_code, resp_body,
            headers, duration_ms, steps, expected, actual,
            note, b64_screenshot, fail_msg=""):
        self.results.append({
            "id": test_id, "name": name, "suite": suite,
            "severity": severity, "passed": passed,
            "method": method, "url": url, "req_body": req_body,
            "status_code": status_code, "resp_body": resp_body[:500],
            "headers": dict(headers), "duration_ms": duration_ms,
            "steps": steps, "expected": expected, "actual": actual,
            "note": note, "b64": b64_screenshot, "fail_msg": fail_msg,
        })

    @property
    def passed(self):
        return [r for r in self.results if r["passed"]]

    @property
    def failed(self):
        return [r for r in self.results if not r["passed"]]


import json as _json
import atexit as _atexit

_CACHE = Path(__file__).parent.parent / "reports" / ".results_cache.json"

@pytest.fixture(scope="session")
def collector():
    c = ResultCollector()

    def _save():
        try:
            data = _json.dumps(c.results, ensure_ascii=True, indent=2)
            with open(str(_CACHE), "w", encoding="utf-8") as f:
                f.write(data)
            print(f"\n[collector] Saved {len(c.results)} results to {_CACHE.name}")
        except Exception as e:
            print(f"\n[collector] Save failed: {e}")

    _atexit.register(_save)
    return c
