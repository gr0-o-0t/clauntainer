---
name: fuzz
description: Fuzz an open-source repo's input surfaces to find new memory and logic bugs. Run after the audit skill has set up and built audits/<org>__<repo>, when asked to "fuzz this repo", "fuzz the parser", "find crashes", or when static findings need dynamic confirmation. One campaign per input surface; deterministic triage; crashes become LEADs in CANDIDATES.md.
---

# Fuzz — dynamic discovery

Static findings are hypotheses; a crash is evidence. This skill turns input
surfaces (parsers, deserializers, protocol handlers) into time-boxed fuzz
campaigns and triages crashes deterministically.

## Flow

1. **Targets** — `scripts/targets.py audits/<repo>` indexes the code graph
   (codebase-memory-mcp) and writes `fuzz/TARGETS.md`: functions that reach a
   sink (mem/alloc/unsafe/decompress/exec/deserialize) or take raw bytes, each
   with its nearest public entry and the harnesses that statically reach it.
   `--coverage <go tool cover -func | libFuzzer -print_coverage=1 output>` marks
   what a round reached — a never-reached target needs a deep harness first, but
   a covered one is not done: the imgmeta bugs sat in 86–90 %-covered functions.
   Check OSS-Fuzz membership too
   (`grep -rl "github.com/<org>/<repo>" ~/.cache/oss-fuzz/projects/*/project.yaml`);
   if present, reuse their harnesses + public corpus for the entry-level campaign.
   **Harness deep, not only at the entry.** Whole-file harnesses rarely build the
   nested structure (chunk type + keyword + zlib stream) a deep parser needs; a
   harness that calls the target function directly hits its bugs in seconds.
   A crash there is a LEAD until replayed through `entry` with a whole input.
2. **Campaign** per surface:
   ```bash
   scripts/campaign.sh audits/<repo> <surface> --engine libfuzzer --lang c \
     --harness "./harness corpus/" --replay "./harness {seed}" [--target <fn>]
   ```
   `--target` (a TARGETS.md row) seeds `dict.txt` with the function's literals and,
   for libFuzzer, adds `-focus_function` so a whole-input harness is steered to it.
   Put the harness source in `fuzz/<surface>/harness/`
   (boilerplate per language: `references/harnesses.md`), build it, smoke-test
   on the harvested seeds (>10k exec/s, clean on valid input).
3. **Run**: `scripts/fuzz-run.sh audits/<repo> <surface> [--minutes 30]`
   — time-boxed, plateau early-stop (300 s no new coverage), stats written
   back to `meta.json`. Exit 77 = crash found.
4. **Triage**: `scripts/triage.py audits/<repo> <surface>`
   — replays each artifact 3×, dedups by (class, frame0, frame1), keeps the
   smallest repro, saves `{seed, report.txt, bt.txt}` per unique crash,
   appends LEAD rows to `CANDIDATES.md`.
5. **Per unique crash**: confirm reachability (`trace_path` inbound /
   `mode: data_flow` on the crashing function — the codebase-memory MCP tools —
   then a whole-input repro through the entry), novelty check (`/audit` skill `novelty.sh` — check oss-fuzz issues
   first), then PoC → `/verify` → `FINDINGS.md`. Report anatomy + severity
   priors: `references/asan.md`.
6. **Experimental — only if the `ephyra` skill is listed** (`EXPERIMENTAL=1`):
   for Rust targets, or any surface whose bugs are wrong answers rather than
   crashes (round trip, differential, invariants), run the ephyra skill on the
   same surface next to the campaign, and when a campaign plateaus with no crashes.

## Rules

- One surface per campaign; ≤ 2–4 campaigns concurrent; 30 min budget each.
- A second round (fresh seed sequence / merged OSS-Fuzz corpus) only after ≥1
  crash or big coverage growth — `meta.json` has the numbers, don't guess.
- Never `cat` fuzzer logs; the pulse line and `fuzzer_stats` are the interface
  (and they're in `meta.json` after each run).
- Validate the oracle before trusting a "crash" from a logic/differential
  harness: it must fire on a known-bad input, stay quiet on known-good ones, and
  the harness must run with zero PHP/Python/JS warnings or notices (a warning in
  the checker means its verdicts are unreliable). Record both checks in
  `meta.json` (`oracle_validated`). A flagged input is re-checked with an
  independent parser (spec-conformant tokenizer, not the checker's own regex).
- Crash artifacts are untrusted input: the fuzzer may have found a crash that is
  a test-harness bug (assertion in the harness, not the target). Triage rows
  start as LEAD, not CONFIRMED.
- Engine flags, early-stop mechanics, seeds, dictionaries, corpus URLs:
  `references/campaigns.md`. Sanitizer semantics + report parsing:
  `references/asan.md`.
