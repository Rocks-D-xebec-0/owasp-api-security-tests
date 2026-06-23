# BUG-004 (Test ID: H04) — Content-Security-Policy missing

| Field | Value |
|---|---|
| Bug ID | BUG-004 |
| Test ID | H04 |
| Severity | **MEDIUM** |
| OWASP | API8:2023 — Security Misconfiguration |
| Status | Open |
| Environment | Staging / app-staging.quinta.im |

---

## What the bug is

When you request the API (`GET /api/v3/contacts`), the response is **missing the `Content-Security-Policy` header** (usually shortened to **CSP**). It should be there, but it isn't.

## What CSP does

A `Content-Security-Policy` header is like a **strict guest list for a browser**. It tells the browser:

> "Only run scripts, load images, styles, fonts, etc. from *these* approved sources — and refuse everything else."

Without it, the browser has **no guest list** and will run/load whatever it's told to — including anything an attacker manages to sneak in.

## Why it matters — it's an XSS amplifier (Severity: MEDIUM)

The report's exact phrase is: *"Header absent — XSS escalation path open."*

- **XSS** (Cross-Site Scripting) is when an attacker gets their own malicious JavaScript to run inside your page.
- CSP is the **safety net** that catches XSS: even if a bug somewhere lets a script slip in, a good CSP says "that script isn't on my approved list — block it."
- With **no CSP**, that safety net is gone. So if *any* XSS hole exists anywhere, there's nothing to stop it from running, stealing data, or hijacking the session.

So CSP being missing isn't itself "the attack" — it removes the **second line of defense** that would limit the damage of other attacks. That's why it's MEDIUM (defense-in-depth gap) rather than HIGH.

This maps to **OWASP API8:2023 — Security Misconfiguration**.

## How it was found

| Step | Action |
|---|---|
| 1 | Send `GET /api/v3/contacts` |
| 2 | Check for the `Content-Security-Policy` header |
| 3 | Confirm it's absent |

- **Expected:** a `Content-Security-Policy` header should be present.
- **Observed:** header absent → XSS escalation path open.

## Recommended fix

For these API (JSON) responses, add a very strict policy via middleware:

```
Content-Security-Policy: default-src 'none'; frame-ancestors 'none'
```

- `default-src 'none'` → "by default, allow loading **nothing**." Perfect for a pure API that returns data, not web pages.
- `frame-ancestors 'none'` → "don't let this be embedded in a frame." **This bonus also fixes BUG-003** (the clickjacking / X-Frame-Options issue) at the same time!

For any endpoints that return actual **HTML pages**, use a stricter, tailored policy that also specifies `script-src` and `style-src` (which exact script/style sources are allowed).

---

## How the three header bugs relate

| Bug | Header | Problem | Risk |
|---|---|---|---|
| BUG-002 (HIGH) | `X-Powered-By` | Present (leaks PHP version) | Info disclosure + EOL software |
| BUG-003 (MED) | `X-Frame-Options` | Missing | Clickjacking |
| BUG-004 (MED) | `Content-Security-Policy` | Missing | No XSS safety net |

> Note: **fixing BUG-004 with `frame-ancestors 'none'` also closes BUG-003** — one CSP header handles both.
