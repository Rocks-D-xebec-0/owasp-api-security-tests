# BUG-002 (Test ID: H05) — X-Powered-By exposes PHP/7.2.34

| Field | Value |
|---|---|
| Bug ID | BUG-002 |
| Test ID | H05 |
| Severity | **HIGH** |
| OWASP | API8:2023 — Security Misconfiguration |
| Status | Open |
| Environment | Staging / app-staging.quinta.im |

---

## What the bug is

When you make a request to the API (`GET /api/v3/contacts`), the server sends back an HTTP response header that looks like this:

```
X-Powered-By: PHP/7.2.34
```

This header is **leaking information about the technology behind the server** — specifically, that it runs **PHP version 7.2.34**.

## Why it's a problem (Severity: HIGH)

Two separate issues stack here:

1. **Information disclosure** — Telling the world exactly what software and version you run is a gift to attackers. They no longer have to guess; they can look up known exploits (CVEs) for that exact version and target them directly. The server should reveal as little about its internals as possible.

2. **The version itself is dangerously old** — PHP 7.2 reached **End of Life in November 2020**. That means it stopped receiving security patches over 5 years ago. Any vulnerability discovered in PHP 7.2 since then will *never* be fixed. So the header is advertising "I'm running unpatched, unsupported software."

This maps to **OWASP API8:2023 — Security Misconfiguration**, the OWASP API Security Top 10 category covering exactly this kind of leaky/outdated configuration.

## How it was found

| Step | Action |
|---|---|
| 1 | Send `GET /api/v3/contacts` |
| 2 | Look at the response headers |
| 3 | Found `X-Powered-By: PHP/7.2.34` |

- **Expected:** the `X-Powered-By` header should be **absent** entirely.
- **Observed:** the header is present and exposes the PHP version.

## Recommended fix

Two parts — hide the header *and* upgrade the software:

1. **Stop sending the header:**
   - In `php.ini`: set `expose_php = Off`
   - At the web server level as a backstop:
     - nginx: `more_clear_headers X-Powered-By;`
     - Apache: `Header unset X-Powered-By`
   - **Important:** verify the header is suppressed on *all* responses — including error pages (4xx and 5xx), which are easy to forget.

2. **Upgrade PHP** from the EOL 7.2 to a currently supported version (so you actually get security patches again).

---

**In short:** the API is broadcasting that it runs an old, unsupported version of PHP, which both hands attackers a roadmap and signals that the server is missing 5+ years of security fixes. The fix is to suppress the header and upgrade PHP.
