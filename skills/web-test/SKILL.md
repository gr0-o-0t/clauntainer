---
name: web-test
description: OWASP Top 10 web application testing: per-class playbooks (SQLi, XSS, IDOR, authn, SSRF, race conditions), PoC scripts, WAF bypass reference. Use when testing a web app's endpoints, forms, or API for vulnerabilities.
argument-hint: "<engagement-dir>"
---

# Web test

Input: `recon/web.md` (endpoints + tech) in the engagement dir. Credentials for
authenticated tests go in `<dir>/creds/` (one file per account: the cookie
header or token — real values, never committed; `creds/` is gitignored by
convention).

## Order (by hit-rate; skip a class if the app has no surface for it)

1. **authn** — `references/authn.md` — sessions, tokens, password reset, lockouts.
2. **idor** — `references/idor.md` — needs two accounts; with only one, test
   unauth→auth and record the limitation.
3. **sqli** — `references/sqli.md` — via `scripts/sqlmap-wrap.sh` (read-only default).
4. **ssrf** — `references/ssrf.md` — URL-taking params, webhooks, import endpoints.
5. **xss** — `references/xss.md` — reflected first (fast), then stored, then DOM sinks.
6. **race** — `references/race.md` — `scripts/race.py` on state-mutating endpoints.

Directory/parameter discovery before classes 1–3:
`scripts/ffuf-dirs.sh -u <url>/FUZZ` (add `-e php,jsp,asp` for extension fuzzing).

## Rules

- Non-destructive by default: GETs and idempotent POSTs with test values only.
  Anything that mutates shared state (DELETE, purchase, send, delete-account)
  needs the user's OK first — state it in the ledger.
- Every working test is saved as a re-runnable PoC in `poc/`
  (`poc/<class>-<n>.py|.sh`), and the expected result is written in the ledger
  BEFORE the test runs.
- A 200 is not a hit. IDOR: the data must differ. SQLi: the boolean/timing
  difference must be deterministic (3/3). XSS: the payload must execute, not
  merely reflect.
