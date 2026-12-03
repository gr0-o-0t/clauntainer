---
name: ephyra
description: EXPERIMENTAL. Property-based testing with ephyra (Rust), the logic-bug companion to the fuzz skill. Run alongside or after a fuzz campaign when the target is Rust, or has an API, CLI or connection a small Rust crate can drive, and the bugs worth finding are wrong answers rather than crashes, e.g. "property-test this parser", "check round trips", "differential test against the reference", or when fuzzing plateaus with no crashes. Failures become LEADs in CANDIDATES.md.
---

# Ephyra — property-based testing (experimental)

Fuzzing finds inputs that crash. [ephyra](https://github.com/datadog-labs/ephyra)
finds inputs that give the **wrong answer**: you state a property, it writes a
valid-by-construction generator, measures coverage, and rewrites the generator
toward unreached code. Use it on the same surfaces as the fuzz skill, after or
in parallel with a campaign; it counts toward the background-job limit.

## Setup (once per surface)

```bash
need cargo && rustup default stable          # first time only
cargo install ephyra-cli                     # the `ephyra` command
ephyra guide | head -200                     # generator-writing reference
```

The test crate lives in the workspace, never in `src/` (don't touch the
target's manifests or lock files):
`audits/<repo>/fuzz/<surface>/ephyra/` — a standalone crate with
`ephyra = "0.0.1"` in `[dev-dependencies]`, the target as a `path = "../../../src/..."`
dependency (Rust) or driven through FFI, its CLI or a connection (anything
else), and `debug-assertions = true`, `overflow-checks = true` in
`[profile.release]` too. Full API: the upstream `API.md` and
`crates/ephyra/README.md` (`gh api repos/datadog-labs/ephyra/contents/API.md --jq .content | base64 -d`).

## Flow

1. **Properties first.** For the 3–5 riskiest functions from `fuzz/TARGETS.md`,
   write in `fuzz/<surface>/ephyra/PROPERTIES.md` the property and the sentence
   (doc, spec, type, existing test) it comes from. Oracles, cheapest first:
   crash/hang on valid input → round trip (`parse(print(x)) == x`) → reference
   model / differential (older version, other implementation, the C original)
   → invariant after every op → metamorphic.
2. **Generators valid by construction**, seeded from the project's own tests
   and fixtures, and from the fuzz corpus (`fuzz/<surface>/corpus/`). Stateful
   targets: generate operation sequences. Mark them `#[ephyra::generator]`
   with a predicate and give structured values a shrinker; `ephyra check`
   must pass before you trust a run.
3. **Run** — quick, then long in the background with several seeds:
   ```bash
   cd audits/<repo>/fuzz/<surface>/ephyra
   EPHYRA_BUDGET_MS=60000 ephyra test --features coverage           # smoke
   EPHYRA_SEED=<n> EPHYRA_BUDGET_MS=1800000 EPHYRA_FAILURES=10 \
     EPHYRA_COVERAGE_FILTER=<crate under test> ephyra test --features coverage
   ```
   Artifacts go to `.ephyra/` (reports, `coverage/<property>.html`,
   `regressions/`). Read reports with `head`/`grep`, never whole.
4. **Failure** → replay with the report's `reproduce:` line
   (`EPHYRA_REPLAY=<seed>:<iteration>`), put the shrunk input in a plain
   failing test, then triage: real bug (quote the violated sentence) / test
   bug (fix the oracle, rerun) / intended (exclude narrowly, with a comment) /
   environment. An oracle failing on >1 % of inputs is usually the oracle's
   fault. Real bugs get a ledger row:
   `| P-<h8> | ephyra:<surface> | <file:line> | <property> | LEAD | repro: fuzz/<surface>/ephyra/tests/<name>.rs |`
   then the fuzz skill's step 5 (reachability, novelty, PoC → `/verify`).
5. **Clean run** is a reason to change the test, not to stop: fill one
   generator gap from the coverage report, or add a new oracle on the same
   code (new oracles find more than longer runs). Two flat rounds → next surface.

## Rules

- Experimental: say in the report which leads came from ephyra.
- Never weaken a property or edit the target to get a pass.
- Record each run in `fuzz/<surface>/meta.json` under `"ephyra"`:
  properties, cases run, failures, coverage.
