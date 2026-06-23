"""
Generate two deliverables from the result collector:
  1. reports/passed-tests-report.html  – all passed tests with screenshots
  2. reports/BUG-001-*.html … BUG-N-*.html – one bug report per failed test
"""
from __future__ import annotations
import json
from datetime import datetime
from html import escape
from pathlib import Path

REPORTS_DIR = Path(__file__).parent
DATE     = datetime.now().strftime("%Y-%m-%d %H:%M")
REPORTER = "Houceme Eddinee"
REPORTER_EMAIL = "hem@quinta.im"

# ── Bug metadata (OWASP mapping) ──────────────────────────────────
BUG_META: dict[str, dict] = {
    "RL01": {
        "bug_id": "BUG-001",
        "owasp":  "API4:2023 – Unrestricted Resource Consumption",
        "sev":    "HIGH",
        "fix": (
            "Implement per-token rate limiting: 60 req/min for GET endpoints, "
            "10 req/min for POST/PUT/DELETE. Return HTTP 429 with Retry-After "
            "header on breach. Add X-RateLimit-Limit and X-RateLimit-Remaining "
            "response headers to all API responses."
        ),
    },
    "H05": {
        "bug_id": "BUG-002",
        "owasp":  "API8:2023 – Security Misconfiguration",
        "sev":    "HIGH",
        "fix": (
            "Set expose_php = Off in php.ini. Suppress at web server level: "
            "nginx: more_clear_headers X-Powered-By; Apache: Header unset X-Powered-By. "
            "Verify suppression applies to all HTTP status codes including 4xx and 5xx. "
            "Additionally, upgrade from PHP 7.2 (EOL Nov 2020) to a supported version."
        ),
    },
    "H02": {
        "bug_id": "BUG-003",
        "owasp":  "API8:2023 – Security Misconfiguration",
        "sev":    "MEDIUM",
        "fix": (
            "Add X-Frame-Options: DENY header to all API responses via web server "
            "config or middleware. Alternatively include frame-ancestors none in "
            "Content-Security-Policy (also resolves BUG-004)."
        ),
    },
    "H04": {
        "bug_id": "BUG-004",
        "owasp":  "API8:2023 – Security Misconfiguration",
        "sev":    "MEDIUM",
        "fix": (
            "Add Content-Security-Policy: default-src 'none'; frame-ancestors 'none' "
            "to all API responses via middleware. For rendered HTML endpoints implement "
            "a stricter policy including script-src and style-src directives."
        ),
    },
    "F07": {
        "bug_id": "BUG-005",
        "owasp":  "API1:2023 – Broken Object Level Authorization",
        "sev":    "LOW",
        "fix": (
            "Return HTTP 404 for any resource not accessible to the requesting tenant, "
            "regardless of whether it exists globally. Never expose the 403 vs 404 "
            "distinction for cross-tenant resources."
        ),
    },
}

_bug_counter = [5]  # auto-number additional bugs


def _meta(test_id: str) -> dict:
    base_id = test_id.split("_")[0]          # strip parametrize suffix
    if base_id in BUG_META:
        return BUG_META[base_id]
    _bug_counter[0] += 1
    return {
        "bug_id": f"BUG-{_bug_counter[0]:03d}",
        "owasp":  "API8:2023 – Security Misconfiguration",
        "sev":    "MEDIUM",
        "fix":    "Investigate and resolve the failing assertion.",
    }


# ── Common CSS ────────────────────────────────────────────────────
_PASS_CSS = """
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:Segoe UI,system-ui,sans-serif;background:#f1f5f9;color:#1e293b;font-size:13px}
.hdr{background:#0f172a;padding:24px 32px;color:#fff}
.hdr h1{font-size:20px;font-weight:700;margin-bottom:4px}
.hdr p{color:#94a3b8;font-size:12px}
.sum{display:flex;gap:14px;padding:18px 32px;background:#fff;border-bottom:1px solid #e2e8f0;flex-wrap:wrap}
.sb{background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;padding:12px 18px}
.sl{font-size:9px;text-transform:uppercase;letter-spacing:.12em;color:#94a3b8;margin-bottom:3px}
.sv{font-size:24px;font-weight:700;font-family:monospace}
.sv.p{color:#16a34a}.sv.f{color:#dc2626}.sv.n{color:#0f172a;font-size:14px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(600px,1fr));gap:14px;padding:18px 32px}
.tc{background:#fff;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;border-left:4px solid #16a34a}
.th{display:flex;align-items:center;gap:8px;padding:10px 14px;background:#f0fdf4;border-bottom:1px solid #dcfce7;flex-wrap:wrap}
.tid{font-family:monospace;font-size:11px;font-weight:700;color:#16a34a;min-width:36px}
.tn{font-weight:600;font-size:13px;flex:1;color:#0f172a}
.tbp{background:#dcfce7;color:#16a34a;padding:2px 8px;border-radius:3px;font-size:10px;font-weight:800}
.ts{padding:2px 7px;border-radius:3px;font-size:10px;font-weight:700}
.ts.critical{background:#fef2f2;color:#dc2626}
.ts.blocker{background:#450a0a;color:#fca5a5}
.ts.normal{background:#eff6ff;color:#1d4ed8}
.ts.minor{background:#f8fafc;color:#64748b}
.tb{padding:8px 14px;font-size:12px;color:#475569;border-bottom:1px solid #f1f5f9}
.ml{color:#94a3b8}
.note{padding:8px 14px;font-size:12px;color:#475569}
.scr{padding:0 14px 14px}
.scr img{width:100%;border-radius:6px;border:1px solid #e2e8f0;margin-top:6px}
.no-scr{padding:10px 14px;font-size:12px;color:#94a3b8;background:#f8fafc;border-radius:4px;margin:0 14px 14px}
.ftr{background:#0f172a;color:#64748b;padding:18px 32px;text-align:center;font-size:11px;font-family:monospace;margin-top:4px}
"""

_BUG_CSS = """
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:Segoe UI,system-ui,sans-serif;background:#fafafa;color:#1e293b;font-size:13px;line-height:1.6}
.top{background:#0f172a;padding:18px 28px;display:flex;align-items:center;gap:12px}
.top h1{color:#fff;font-size:14px;font-weight:700;flex:1}
.bugid{background:#dc2626;color:#fff;padding:3px 12px;border-radius:4px;font-family:monospace;font-weight:800;font-size:12px}
.sv2{background:#7f1d1d;color:#fca5a5;padding:3px 9px;border-radius:4px;font-size:10px;font-weight:700;letter-spacing:.08em}
.mbar{background:#fff;border-bottom:2px solid #dc2626;padding:14px 28px;display:flex;flex-wrap:wrap;gap:18px}
.mi{display:flex;flex-direction:column;gap:2px}
.ml{font-size:9px;text-transform:uppercase;letter-spacing:.12em;color:#94a3b8}
.mv{font-size:12px;font-weight:600;color:#0f172a;font-family:monospace}
.mv.red{color:#dc2626}
.bdy{max-width:960px;margin:18px auto;padding:0 18px}
.sec{background:#fff;border:1px solid #e2e8f0;border-radius:7px;margin-bottom:14px;overflow:hidden}
.sh{background:#f8fafc;border-bottom:1px solid #e2e8f0;padding:9px 16px;font-size:10px;font-weight:700;letter-spacing:.1em;text-transform:uppercase;color:#64748b}
.sc{padding:16px}
ol{padding-left:20px}
li{margin-bottom:6px;font-size:13px}
.exp{background:#f0fdf4;border-left:4px solid #16a34a;padding:12px 14px;border-radius:0 5px 5px 0;font-size:13px;color:#14532d}
.obs{background:#fef2f2;border-left:4px solid #dc2626;padding:12px 14px;border-radius:0 5px 5px 0;font-size:13px;color:#7f1d1d}
.fix{background:#fffbeb;border-left:4px solid #f59e0b;padding:12px 14px;border-radius:0 5px 5px 0;font-size:13px;color:#78350f}
pre{background:#0f172a;color:#93c5fd;padding:11px;border-radius:4px;font-size:11px;white-space:pre-wrap;word-break:break-all;line-height:1.6;font-family:monospace;margin-top:8px}
table{width:100%;border-collapse:collapse}
td{border-bottom:1px solid #f1f5f9;vertical-align:top;padding:4px 8px;font-family:monospace;font-size:11px}
.tag{display:inline-block;background:#fef2f2;color:#dc2626;padding:2px 9px;border-radius:99px;font-size:11px;font-weight:700;margin-right:6px;margin-bottom:4px}
.ep{font-family:monospace;font-size:12px;background:#f8fafc;padding:8px 12px;border-radius:4px;border:1px solid #e2e8f0;margin-top:8px}
.scr-img{width:100%;border-radius:6px;border:1px solid #fca5a5}
.no-scr{padding:10px;font-size:12px;color:#94a3b8;background:#f8fafc;border-radius:4px;font-style:italic}
"""


def _img_tag(b64: str, cls: str = "") -> str:
    if b64 and len(b64) > 50:
        return f'<img src="data:image/png;base64,{b64}" class="{cls}" style="width:100%;border-radius:6px">'
    return '<p class="no-scr">Screenshot not captured for this test</p>'


# ── Passed tests report ───────────────────────────────────────────
def build_passed_report(results: list[dict], out_path: Path) -> None:
    passed  = [r for r in results if r["passed"]]
    failed  = [r for r in results if not r["passed"]]
    p_count = len(passed)
    f_count = len(failed)

    cards = ""
    for e in passed:
        sev_cls = e["severity"].lower()
        img = _img_tag(e.get("b64", ""))
        cards += f"""
<div class="tc">
  <div class="th">
    <span class="tid">{escape(e['id'])}</span>
    <span class="tn">{escape(e['name'])}</span>
    <span class="tbp">PASS</span>
    <span class="ts {sev_cls}">{escape(e['severity'])}</span>
  </div>
  <div class="tb">
    <span class="ml">Suite:</span> <b>{escape(e['suite'])}</b> &nbsp;
    <span class="ml">Method:</span> <b>{escape(e['method'])}</b> &nbsp;
    <span class="ml">HTTP:</span> <b>{e['status_code']}</b> &nbsp;
    <span class="ml">Duration:</span> <b>{e['duration_ms']} ms</b>
  </div>
  <div style="padding:4px 14px;font-size:11px;color:#64748b;font-family:monospace">{escape(e['url'])}</div>
  <div class="note">{escape(e.get('note', ''))}</div>
  <div class="scr">{img}</div>
</div>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Passed Tests Report – Quinta Messages: Contact API</title>
<style>{_PASS_CSS}</style>
</head>
<body>
<div class="hdr">
  <h1>Passed Tests Report</h1>
  <p>Quinta QHub API v3 &nbsp;|&nbsp; Messages: Contact &nbsp;|&nbsp; Staging (app-staging.quinta.im) &nbsp;|&nbsp; Team 401 &nbsp;|&nbsp; {DATE} &nbsp;|&nbsp; Reporter: <strong style="color:#fff">{REPORTER}</strong> &nbsp;&lt;{REPORTER_EMAIL}&gt;</p>
</div>
<div class="sum">
  <div class="sb"><div class="sl">Passed</div><div class="sv p">{p_count}</div></div>
  <div class="sb"><div class="sl">Failed</div><div class="sv f">{f_count}</div></div>
  <div class="sb"><div class="sl">Total</div><div class="sv n">{p_count + f_count}</div></div>
  <div class="sb"><div class="sl">Environment</div><div class="sv n">Staging</div></div>
  <div class="sb"><div class="sl">API</div><div class="sv n">QHub v3</div></div>
  <div class="sb"><div class="sl">Date</div><div class="sv n">{DATE}</div></div>
</div>
<div class="grid">{cards}</div>
<div class="ftr">Quinta QHub API v3 &nbsp;|&nbsp; Messages: Contact &nbsp;|&nbsp; {p_count} passed of {p_count + f_count} total &nbsp;|&nbsp; {DATE} &nbsp;|&nbsp; Reporter: {REPORTER} &lt;{REPORTER_EMAIL}&gt;</div>
</body>
</html>"""

    out_path.write_text(html, encoding="utf-8")
    size_kb = round(out_path.stat().st_size / 1024)
    print(f"  [OK] {out_path.name} ({size_kb} KB) – {p_count} passed tests with screenshots")


# ── Individual bug reports ────────────────────────────────────────
def build_bug_reports(results: list[dict], out_dir: Path) -> list[Path]:
    failed = [r for r in results if not r["passed"]]
    paths  = []

    for e in failed:
        meta = _meta(e["id"])
        bug_id = meta["bug_id"]

        # Build steps list
        steps_html = "".join(f"<li>{escape(s)}</li>" for s in e.get("steps", []))

        # Build response headers table
        hdr_rows = ""
        for k, v in (e.get("headers") or {}).items():
            hbg = "#fca5a5" if "Powered" in k else ("#bbf7d0" if "Strict" in k or "X-Content" in k else "transparent")
            hdr_rows += f"<tr style='background:{hbg}'><td style='font-weight:600;white-space:nowrap'>{escape(k)}</td><td>{escape(str(v))}</td></tr>"

        req_section = ""
        if e.get("req_body"):
            req_section = f"<pre>{escape(e['req_body'][:400])}</pre>"

        resp_section = ""
        if e.get("resp_body"):
            resp_section = f"<pre>{escape(e['resp_body'][:500])}</pre>"

        img = _img_tag(e.get("b64", ""), cls="scr-img")

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>{bug_id} – {escape(e['name'])}</title>
<style>{_BUG_CSS}</style>
</head>
<body>

<div class="top">
  <div>
    <div style="font-size:9px;letter-spacing:.2em;text-transform:uppercase;color:#94a3b8;margin-bottom:3px">
      Quinta QHub API v3 – Staging – Bug Report
    </div>
    <h1>{escape(e['name'])}</h1>
  </div>
  <span class="sv2">{meta['sev']}</span>
  <span class="bugid">{bug_id}</span>
</div>

<div class="mbar">
  <div class="mi"><div class="ml">Bug ID</div><div class="mv red">{bug_id}</div></div>
  <div class="mi"><div class="ml">Test ID</div><div class="mv">{escape(e['id'])}</div></div>
  <div class="mi"><div class="ml">Severity</div><div class="mv red">{meta['sev']}</div></div>
  <div class="mi"><div class="ml">OWASP</div><div class="mv">{escape(meta['owasp'].split('–')[0].strip())}</div></div>
  <div class="mi"><div class="ml">Status</div><div class="mv red">Open</div></div>
  <div class="mi"><div class="ml">Environment</div><div class="mv">Staging / app-staging.quinta.im</div></div>
  <div class="mi"><div class="ml">Team</div><div class="mv">Velma 3 Staging (ID 401)</div></div>
  <div class="mi"><div class="ml">Date Found</div><div class="mv">{DATE}</div></div>
  <div class="mi"><div class="ml">Reporter</div><div class="mv">{REPORTER} &lt;{REPORTER_EMAIL}&gt;</div></div>
</div>

<div class="bdy">

  <div class="sec">
    <div class="sh">OWASP Category</div>
    <div class="sc">
      <span class="tag">{escape(e['suite'])}</span>
      <span class="tag">{meta['sev']}</span>
      <span class="tag">{escape(meta['owasp'])}</span>
    </div>
  </div>

  <div class="sec">
    <div class="sh">Steps to Reproduce</div>
    <div class="sc">
      <ol>{steps_html}</ol>
      <div class="ep"><b>{escape(e['method'])}</b> &nbsp; {escape(e['url'])}</div>
      {req_section}
    </div>
  </div>

  <div class="sec">
    <div class="sh">Expected Result</div>
    <div class="sc"><div class="exp">{escape(e.get('expected', ''))}</div></div>
  </div>

  <div class="sec">
    <div class="sh">Observed Result</div>
    <div class="sc">
      <div class="obs">{escape(e.get('actual', ''))}</div>
      {resp_section}
      {"<div style='margin-top:12px'><table>" + hdr_rows + "</table></div>" if hdr_rows else ""}
    </div>
  </div>

  <div class="sec">
    <div class="sh">Screenshot (Evidence)</div>
    <div class="sc">{img}</div>
  </div>

  <div class="sec">
    <div class="sh">Recommended Fix</div>
    <div class="sc"><div class="fix">{escape(meta['fix'])}</div></div>
  </div>

</div>
</body>
</html>"""

        fname = out_dir / f"{bug_id}-{e['id']}.html"
        fname.write_text(html, encoding="utf-8")
        size_kb = round(fname.stat().st_size / 1024)
        scr = "with screenshot" if (e.get("b64") and len(e["b64"]) > 50) else "no screenshot"
        print(f"  [BUG] {fname.name} ({size_kb} KB) – {scr}")
        paths.append(fname)

    return paths


# ── Entry point (called by run_tests.py) ─────────────────────────
def generate(results: list[dict]) -> None:
    print("\n=== Generating Reports ===")
    passed_path = REPORTS_DIR / "passed-tests-report.html"
    build_passed_report(results, passed_path)
    bug_paths = build_bug_reports(results, REPORTS_DIR)
    total = len(results)
    p     = sum(1 for r in results if r["passed"])
    f     = total - p
    print(f"\nDone. PASS:{p}  FAIL:{f}  Total:{total}")
    print(f"Reports saved to: {REPORTS_DIR}")
