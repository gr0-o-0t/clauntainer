# DO-NOT-REPORT (without more work)

These show up in every scan and are noise or informationals, not findings:

- Missing security headers (HSTS, X-Frame-Options, CSP, …) — informational at most.
- Version banner / `X-Powered-By` disclosure — only if that version has a
  reachable, known CVE.
- CORS `*` without `credentials: true` — no cross-origin read of authenticated data.
- Self-XSS (payload in a value the same user entered) — needs a cross-user or
  privileged context to matter.
- Open redirect alone — needs a chain (auth header leak, OAuth code, admin panel).
- 404 vs 403 inconsistency — informational.
- No rate limiting — only report if you demonstrated account lockout or
  practical brute force.
- TLS config below ideal (1.2 vs 1.3, cipher prefs) — informational.
- Template hits on a login page you can't authenticate to — verify auth state first.
- "Default credentials" on an admin panel unreachable from scope — prove
  reachability.

Before triaging a row of `scan/hits.md` as a false positive, write the reason in
FINDINGS.md (DEAD + why). A ruled-out hit that gets re-triaged later is the most
common loop failure in a long engagement.
