# Calibration — the unit test of the audit pipeline

A pipeline that can't reproduce a known CVE can't be trusted to call a bug
"new". Run this BEFORE reporting a clean bill of health, and whenever the
build setup changes.

## Target: 2–3 CVEs, green both ways

Per CVE: pre-fix build **must trigger** the PoC (`POC-TRIGGERED`, exit 0);
post-fix build **must be clean** (exit 1). Record each with
`calibrate.sh <audit> record <CVE> --pre TRIGGERED --post CLEAN --poc poc/...`.

## Finding the CVEs (GitHub API, all verified working)

1. `GET /repos/{o}/{r}/security-advisories?per_page=100` — public advisories.
   Schema: top-level `ghsa_id, cve_id, summary, severity, state, html_url`,
   and **`vulnerabilities[]`** per package with
   `vulnerable_version_range` + `patched_versions` + `vulnerable_functions[]`
   (the ranges are nested, NOT top-level).
2. `GET /search/commits?q=repo:{o}/{r}+CVE` — weak signal (hits include
   dependency bumps); triage, don't trust blindly.
3. SECURITY.md / CHANGELOG via raw.githubusercontent.com.
4. Global: `GET /advisories?ecosystem={npm|pip|Go|...}&affects={package}` —
   flatter schema (top-level ranges + `source_code_location`).

**C/C++ caveat:** many C projects publish advisories outside GitHub (curl,
openssl) — the repo endpoint returns 0. Use OSV instead:
`curl -sS -X POST https://api.osv.dev/v1/query -d '{"package":{"name":"<pkg>","ecosystem":"<eco>"}}'`
or the project's own site / CHANGELOG.

Prefer CVEs whose advisory **names the function** and gives a fix commit or an
oss-fuzz test case (→ ready-made seed).

## Getting pre/post sources

codeload works by tag AND by commit SHA (both verified 200):
```bash
curl -sSLo src.tgz https://codeload.github.com/$O/$R/tar.gz/$TAG    # or /$SHA
```
Use a SHA for exact pre-fix state when the range doesn't map to a clean tag
(`patched~1` is not always the vulnerable commit).

## The worked shape (express / CVE-2024-43796)

- advisory: range `<4.20.0`, fixed 4.20.0, locus `response.redirect()`, CWE-79
- pre: tag 4.19.2 → PoC asserts the 302 redirect body contains
  `<a href="javascript:` → **TRIGGERED**
- post: 4.20.0 → anchor gone → **CLEAN**
- (XSS vector: unescaped `javascript:` URL in the generated redirect page.)

## Rules of thumb

- A pre-fix that doesn't trigger = wrong PoC or wrong range → mark that sample
  DEAD and pick another CVE. **Don't debug the pipeline on a bad sample.**
- The PoC must be the per-language convention (exploit skill): one command,
  `POC-TRIGGERED` marker, exit 0 on bug / 1 clean, recorded build command.
- Steal from BountyBench's invariants: post-fix, the project's own tests should
  still pass — a "fix" that breaks the test suite isn't a valid calibration.
- Rate hygiene: the GitHub API quota (60/h core, 10/min search) is PER EGRESS
  IP — batch the advisory fetches, cache the raw JSON (calibrate.sh does).
