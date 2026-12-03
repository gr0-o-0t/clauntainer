# Static-analysis noise — what to ignore, what to chase

Semgrep `--config auto` pulls registry rules. Most are style/lint. The leads
table (raw/semgrep-leads.md) already drops known-noise rules; this file lists
what to chase and the judgment calls.

## Chase (high signal, low volume)

- **Injection / deserialization sinks**: `python-pickle-loads`,
  `python-yaml-load`, `js-eval`, `js-json-eval`, `python-sql-injection`,
  any rule in the `security-audit` / `p` category with CWE-89/502/94/918.
- **Crypto**: `python-md5-hash`, `python-sha1-hash`, weak-MAC rules,
  `openssl-no-verify`, `python-ssl-insecure`.
- **Path traversal / command injection**: any rule whose pattern is
  `os.system`/`subprocess`/`exec`/`shell=True` on a variable path.
- **AuthZ gaps**: semgrep rules that flag missing `@login_required` /
  `has_role` — treat as leads, not findings (need the source trace).

## Noise (drop unless the sink is attacker-reachable)

- **Logging / secret-in-log** rules — usually a leak of a *value*, not a vuln.
  Keep if the logged value is a token/session id.
- **Hardcoded strings** (H1005/H1006/H1008/H1009/H1010/H1011/H1012, etc.) —
  gitleaks is the secrets lane; don't double-count.
- **`python-use-of-exec`** in test files, fixtures, or `if __name__ == "__main__"`.
- **`js-immediate-javascript-evaluation`** in build scripts / webpack configs.
- **`python-subprocess-without-shell-equals-false`** — only a lead if the arg
  is attacker-controlled.
- **Type-hint / mypy / pylint-style rules** that leaked into the registry —
  ignore anything with no CWE in `extra.metadata.cwe`.

## Judgment calls (record the reasoning in the ledger)

- **`eval` on user data** → chase. **`eval` on a constant / internal config** →
  likely FP, but note it (config files can be attacker-controlled in some
  deployment shapes).
- **`pickle.loads` on a file** → chase only if the file can be written by an
  unauthenticated user or comes from an HTTP body.
- **`sql.execute(f"...")`** → chase. **`sql.execute(..., params)`** → FP.
- **`hashlib.md5`** → chase if used for *auth/integrity*; FP if used for
  *dedup/caching*.

## Local rules (when the registry misses the repo's own patterns)

Write a YAML rule under `raw/semgrep-rules/` and pass it via
`--config raw/semgrep-rules/`. Examples that pay:

- "file from request → `open()`" (path traversal in any framework)
- "user id from query → used in cache key / file path without sanitization"
- "regex built from user input" (ReDoS)

Keep local rules ≤ 5 per repo; more than that means the repo is special and
worth a focused read, not more rules.

**Pattern gotcha (verified):** argument position matters —
`subprocess.run($C, shell=True)` does NOT match
`subprocess.run(x, shell=True, capture_output=True)` (shell=True isn't the
last arg). Use trailing wildcards: `subprocess.run(..., shell=True, ...)`.
Test every local rule against a synthetic file before trusting zero hits.
