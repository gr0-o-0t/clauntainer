---
name: audit
description: Audit an open-source repo for NEW security vulnerabilities — static analysis, dependency CVEs, secrets, sanitizer build, novelty check, and CVE calibration. Run when given a GitHub URL or local path and asked to "audit this repo", "find vulnerabilities in this codebase", "security review this project", or before a fuzz campaign. Produces the audits/<org>__<repo>/ workspace and CANDIDATES.md leads; confirmed findings go through the verify skill.
---

# Audit — finding candidates in OSS code

Static + supply-chain discovery. This skill produces **leads** (CANDIDATES.md),
not findings. A lead becomes a finding only via the verify skill (re-runnable
PoC + evidence), after the novelty check.

## Setup (once per repo)

1. `scripts/repo-setup.sh <github-url-or-path> [--branch ref]`
   → `audits/<org>__<repo>/src` (partial clone), `REPO.md`, `.audit.json`,
   `CANDIDATES.md`, OSS-Fuzz membership check. **Read REPO.md afterward.**
2. Identify input surfaces (parsers, deserializers, protocol handlers) — write
   them into REPO.md's "Input surfaces" section (ranked; the fuzz skill uses it).
   Start from the code graph: `~/.claude/skills/fuzz/scripts/targets.py audits/<repo>` ranks
   sink-reaching and byte-consuming functions with their entry paths; use the
   codebase-memory MCP tools (`trace_path`, `mode: data_flow`, `query_graph`) to
   follow input from an entry to a sink instead of grepping file by file.
   Specialist targets (smart contracts, bridges, …): run
   `~/.claude/skills/domains/scripts/tree.py`. If a root matches, the domains
   skill's playbooks replace the build/fuzz steps that don't fit.
3. `scripts/build.sh audits/<repo>` — sanitizer build; on failure, fix the build
   and re-run with `--cmd`. The working command is recorded in REPO.md — that
   line is the contract for fuzz/exploit.

## Lab (when findings need a live instance)

- Write `lab/` once, per the exploit skill's `references/lab-exploits.md`:
  `lab/up.sh [fix.diff...]` builds a fresh instance with no prior state (with
  diffs: a patched build), `lab/down.sh`, `lab/helpers.sh`, `lab/lib.sh`.
  Every PoC, verifier and report check runs against a fresh `lab/up.sh`. List
  every setting that differs from the app's defaults, with the reason (it goes
  in the report).
- Helpers that exist only for lab convenience (nonce minters, auth shortcuts,
  fixture endpoints) go in `lab-helpers.txt`, one per line. They may be used for
  fixtures, never in an attack phase. **Never put them in a lane prompt as "how
  to get a nonce/token"**: tell lanes how each role really obtains it (the page
  or endpoint that prints it), or tell them to find out.
- State per role what it can already do legitimately (`ROLES.md`: one line per
  role: what it may read, write, upload, fetch). Lanes and verifiers judge
  "attacker gain" against this file.

## Discovery lanes (run each; subagent fan-out OK — one lane per subagent, ≤10 background operations in total)

| lane | command | raw output |
|---|---|---|
| semgrep | `scripts/semgrep-run.sh audits/<repo>` | raw/semgrep.json + semgrep-leads.md |
| linters | per-language picks — see `references/build-matrix.md` | raw/linters/*.txt |
| deps | `scripts/deps-audit.sh audits/<repo>` | raw/deps/*.json (known CVEs in deps) |
| secrets | `scripts/scan-secrets.sh audits/<repo>` | raw/gitleaks.json (leaked keys = instant leads) |
| codeql *(heavy, first use ~1 GB)* | `scripts/codeql.sh audits/<repo> db <lang> [build-cmd]` then `analyze` | raw/codeql.sarif + codeql-leads.md |

Rules: never `cat` raw/ — jq/grep it. Each lane's real leads get appended to
CANDIDATES.md:
`| C-01 | semgrep:python-pickle-loads | src/load.py:12 | deserialization | LEAD | untrusted data reaches pickle.loads |`

Use codeql only when the user asks or the repo is parser/crypto/deserialization
shape (taint pays there); semgrep + linters + deps is the default pass.

Manual lanes (authz/logic review by subagents) start from **assets, not
patterns**: for each role in ROLES.md, list what it must never reach (others'
drafts/private data, internal network, file writes, higher capabilities) and
trace backwards to the code paths that could hand it over. A missing nonce or
capability check is only a lead if it gives a role something ROLES.md says it
cannot have. Depth on 2–3 paths beats a shallow pass over every handler.

Lane prompts are saved to `lanes/<lane>.prompt.md` before launch, and each lane
appends its progress (files covered, leads found, dead ends) to
`lanes/<lane>.md` as it goes, so a stopped lane can be resumed (checkpoint skill).

## Candidate review (one at a time, ledger-first)

For each LEAD: Read the code at file:line, trace the **source** (is the input
really attacker-controlled?), write the verdict in the ledger. FP → mark FP with
the reason (stays in the ledger, never re-tested). Real →
1. **Gain check**: write one line in the ledger: "before: <role> cannot <X>;
   after: <role> can <X>", checked against ROLES.md. No gain → NOT_A_VULN.
2. `scripts/novelty.sh audits/<repo> C-01 --query "<function> <class>" --line <file>:<N> [--package "pkg@ver"]`
   — saves raw API responses and the line's age. "No advisory match" is not
   "new": answer the checklist at the end of the verdict file.
3. PoC per the exploit skill's per-language conventions → `poc/C-01/poc.*`
   (the verifier writes `poc/C-01/exploit.sh`), with an
   `# --- ATTACK ---` marker; `verify/scripts/evidence.py check-poc` must pass.
4. verify skill, by a **fresh subagent** (never the lane that found it):
   verdict block in `verify/verdicts.md`, then `evidence.py attach` + FINDINGS.md
   row. The finder writes LEAD, only the verifier writes CONFIRMED.

## Chaining (after candidate review, before the report)

Combine what you have for more impact: confirmed findings (low ones too),
reachable dependency CVEs, and the project's advisories still open in the
tested build (`scripts/open-advisories.py audits/<repo> --version <v>`). Match
each primitive's "gives" to another's "needs"; a chain whose end state beats
every link alone becomes a `CH-xx` lead in CANDIDATES.md and goes through PoC
and verify like any lead. Method and scoring rules: `references/chaining.md`.
Skip only when there are fewer than two primitives, and say so in CANDIDATES.md.

## Calibration (before trusting a clean bill of health)

`scripts/calibrate.sh audits/<repo> list` → pick 2–3 CVEs → `plan <CVE>` →
build pre/post, run the PoC → `record <CVE> --pre TRIGGERED --post CLEAN`.
Acceptance: green both ways (see `references/calibration.md`). A clean audit
with no calibration is an opinion, not a result. Calibration PoCs follow the
same PoC rules (no lab shortcuts in the attack phase); a CVE reproduced only by
editing the DB proves the lab, not the lanes. Calibration shows the lab can
reproduce known bugs — not that the lanes would have found them.

## Stop / park rules

- semgrep + linters + deps + secrets: ~10–20 min total. codeql: only on
  justification.
- 3 lanes with 0 plausible leads → record that in CANDIDATES.md, move to the
  fuzz skill, then report what was ruled out (ruling out is half the job).
