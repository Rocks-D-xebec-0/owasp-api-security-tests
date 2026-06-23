# BUG-003 (Test ID: H02) — X-Frame-Options missing (Clickjacking)

| Field | Value |
|---|---|
| Bug ID | BUG-003 |
| Test ID | H02 |
| Severity | **MEDIUM** |
| OWASP | API8:2023 — Security Misconfiguration |
| Status | Open |
| Environment | Staging / app-staging.quinta.im |

---

## Technical explanation

### What the bug is

When you request the API (`GET /api/v3/contacts`), the server's response is **missing the `X-Frame-Options` header**. That header is supposed to be there but isn't.

### What `X-Frame-Options` does

This header tells browsers whether your page/response is allowed to be loaded *inside a frame* (an `<iframe>`) on another website.

- `X-Frame-Options: DENY` → "Never allow this to be embedded in a frame anywhere."
- When the header is **absent**, a browser will happily let an attacker embed your site inside their own malicious page.

### Why it matters — clickjacking (Severity: MEDIUM)

Because the header is missing, the app is vulnerable to **clickjacking**:

1. An attacker builds a malicious page and loads your real site invisibly on top of it in a transparent iframe.
2. They overlay their own fake buttons/content underneath.
3. The victim *thinks* they're clicking the attacker's harmless buttons, but they're actually clicking the real (invisible) controls on your site — e.g. confirming an action, deleting data, or approving something.

This maps to **OWASP API8:2023 — Security Misconfiguration**.

### How it was found

| Step | Action |
|---|---|
| 1 | Send `GET /api/v3/contacts` |
| 2 | Check for the `X-Frame-Options` header |
| 3 | Confirm it's absent |

- **Expected:** `X-Frame-Options: DENY` should be present.
- **Observed:** Header absent → clickjacking risk.

### Recommended fix

Add the header to **all** API responses, via web server config or middleware:

```
X-Frame-Options: DENY
```

Alternatively (the more modern approach), add `frame-ancestors 'none'` to a **Content-Security-Policy** header — which would also fix **BUG-004** (the missing CSP finding) at the same time.

---

## Beginner-friendly explanation (with an example)

### The one-sentence version

The website forgot to tell browsers "don't let other people put my page inside their page" — and that lets a scammer trick you into clicking things you didn't mean to click.

### A real-world analogy

Imagine you're signing what you *think* is a birthday card. But the scammer has placed a **see-through sheet** over it. Underneath, hidden from your eyes, is actually a check that pays them $1,000.

You sign the "birthday card" → you really signed the check. You did the action, but you never saw what you were really doing.

That trick, done on websites, is called **clickjacking** — "jacking" your clicks.

### How it actually happens online

A web page can put **another website inside itself** using something called an *iframe* (a little window showing another site).

1. You run the real app — let's say it has a **"Delete my account"** button.
2. A scammer makes a fake page: **"Click here to win a free iPhone!"**
3. On that fake page, they secretly load *your real app* in an invisible (transparent) layer, positioned so the **"Delete my account"** button sits exactly on top of the **"Win iPhone"** button.
4. You click "Win iPhone" ... but your click actually lands on the invisible **"Delete my account"** button underneath.
5. Your account is gone. You never saw it coming.

### A tiny concrete example

The scammer's evil page is basically this:

```html
<h1>Click to win a free iPhone!</h1>

<!-- The REAL app, loaded invisibly on top of the button -->
<iframe src="https://app-staging.quinta.im/..."
        style="opacity: 0; position: absolute;"></iframe>
```

- `opacity: 0` = completely invisible
- It's positioned right over the bait button
- Your click goes *through* to the real app

**The whole reason this works** is the real app never said "don't allow this."

### The fix — one line

The app just needs to send this with its responses:

```
X-Frame-Options: DENY
```

In plain words:

> "Browser: **never** let my page be loaded inside another page's frame. If a scammer tries, refuse."

With that line in place, the invisible iframe in the scammer's page simply **won't load** — the trap can't be built. Attack stopped.

### Why it's only "MEDIUM" and not "HIGH"

The hole is real, but the scammer has to do extra work: build a convincing fake page **and** lure you to it **and** get you to click in the right spot. It's not automatic — it needs a victim to fall for the bait. That's why it's rated **MEDIUM** rather than HIGH.
