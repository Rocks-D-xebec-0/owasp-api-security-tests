# Quinta QHub API — Security Test Suite

API security tests for the **Messages: Contact** endpoints, based on the [QHub Swagger](https://app.quinta.im/api/v3/swagger/qhub).

---

## Overview

| | |
|---|---|
| **Target** | `https://app-staging.quinta.im/api/v3` |
| **Scope** | Messages: Contact — 11 endpoints |
| **Framework** | Python 3.14 · pytest · httpx |
| **Standard** | OWASP API Security Top 10 (2023) |
| **Reporter** | Houceme Eddinee — hem@quinta.im |

---

## Quick Start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Get a JWT token

Log in at `https://console-staging.quinta.im`, then open DevTools → Application → Cookies → copy the `auth-token` value.

> Tokens expire in ~67 minutes. The full suite runs in ~5 minutes.

### 3. Run the tests

```bash
# Full suite
set QUINTA_TOKEN=eyJ...
python -m pytest tests/ -v

# Single section
python -m pytest tests/ -k "TestAuthentication" -v
python -m pytest tests/ -k "TestSecurityHeaders" -v
python -m pytest tests/ -k "TestContactCreate" -v
```

### 4. Generate reports

```bash
python build_reports_from_screenshots.py
```

Reports are saved to `reports/`.

---

## Test Coverage

| Section | Tests | Description |
|---|---|---|
| 1. Authentication | 6 | JWT validation, alg=none attack, token echo |
| 2. GET Contacts List | 11 | Pagination, filters, XSS, SQL injection, PII |
| 3. GET Contact by ID | 8 | BOLA, path injection, type confusion |
| 4. POST Create Contact | 8 | Validation, mass assignment, XSS, SQL |
| 5. PUT Update Contact | 4 | BOLA, validation, empty body |
| 6. GET Contact Tags | 3 | Edge cases, non-existent IDs |
| 7. POST Blacklist | 4 | Bulk operations, invalid types, DoS probe |
| 8. POST Restore | 2 | Edge cases |
| 9. POST Export | 5 | Date ranges, XSS, required fields |
| 10. POST Merge | 3 | Edge cases, duplicate IDs |
| 11. Rate Limiting | 1 | 25-request burst — OWASP API4 |
| 12. DELETE Contacts | 2 | Edge cases |
| 13. Security Headers | 6 | HSTS, CSP, X-Frame-Options, X-Powered-By |
| **Total** | **71** | |

---

## Findings

| Bug | Severity | OWASP | Description |
|---|---|---|---|
| BUG-001 | HIGH | API4 | No rate limiting — no 429 after 25 rapid requests |
| BUG-002 | HIGH | API8 | `X-Powered-By: PHP/7.2.34` — EOL runtime exposed |
| BUG-003 | MEDIUM | API8 | `X-Frame-Options` header missing |
| BUG-004 | MEDIUM | API8 | `Content-Security-Policy` header missing |

---

## Reports

All reports are in `reports/`:

```
reports/
├── passed-tests-report.html   # All passed tests with screenshots
├── BUG-001-RL01.html          # No rate limiting
├── BUG-002-H05.html           # PHP version exposed
├── BUG-003-H02.html           # X-Frame-Options missing
├── BUG-004-H04.html           # CSP missing
└── screenshots/               # PNG evidence — one per test
```

Open any `.html` file in a browser — reports are fully self-contained.

---

## Project Structure

```
security-tests/
├── tests/                          # The test suite — one file per section
│   ├── conftest.py                 # Fixtures, HTTP client, screenshot helper
│   ├── conftest_plugin.py          # Auto-saves results after run
│   ├── helpers.py                  # run() request wrapper + attack payloads
│   ├── test_authentication.py      # 1. Auth & token security
│   ├── test_contacts_list.py       # 2. GET contacts list
│   ├── test_contact_find.py        # 3. GET contact by ID (BOLA)
│   ├── test_contact_create.py      # 4. POST create
│   ├── test_contact_update.py      # 5. PUT update
│   ├── test_contact_tags.py        # 6. GET tags
│   ├── test_contact_blacklist.py   # 7. POST blacklist
│   ├── test_contact_restore.py     # 8. POST restore
│   ├── test_contact_export.py      # 9. POST export
│   ├── test_contact_merge.py       # 10. POST merge
│   ├── test_rate_limiting.py       # 11. Rate limiting
│   ├── test_contact_delete.py      # 12. DELETE
│   └── test_security_headers.py    # 13. Security headers
├── reports/                        # Generated output (open the .html files)
│   ├── generate.py                 # Report generator
│   ├── *.html                      # Passed-tests report + one per bug
│   └── screenshots/                # PNG evidence — one per test
├── docs/                           # Reference material
│   ├── qhub-openapi-spec.json      # OpenAPI/Swagger spec for the API
│   └── bug-explanations/           # Plain-English write-up per finding
├── build_reports_from_screenshots.py
├── requirements.txt
├── pytest.ini
├── .gitignore
└── run_tests.py
```

---

## Notes

- Tests create and clean up their own data in staging (contacts are deleted after each test class).
- Phone numbers are generated dynamically from the session timestamp to avoid uniqueness conflicts across runs.
- The 4 security-finding tests are **expected to fail** — they assert on missing security controls.
