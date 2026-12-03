# Auditing Open-Source Repos for NEW Vulnerabilities + Working Exploits — Research Report

Date: 2026-11-25 · Researched from inside the clauntainer sandbox (3 parallel agents + in-sandbox pre-verification). Follow-up to RESEARCH.md (bug-bounty/network setup).
Sources: GitHub repos/API (primary), OSS-Fuzz infra, Google/Anthropic/academic prior art, in-sandbox tool runs (semgrep, atheris, hypothesis, pip-audit, ASAN builds, GitHub advisory API). Tags: **[V]** = verified in-sandbox this session, **[K]** = from prior knowledge, not re-verified.

---

## 1. TL;DR

1. **The scarce resource in OSS vulnerability research is not bug-finding, it's *reachability* — deciding whether attacker-controlled input actually reaches the sink.** Every serious prior-art system (golem, BountyBench, OpenAnt, phaedra) gates on this. The pipeline should spend its budget on source-tracing, not on more scanners.
2. **The winning shape is: deterministic pipeline (build → scan → fuzz → triage) + model as *operator and adjudicator*.** Fuzzers and sanitizers find crashes; the model does the part no script can: reading the code, tracing sources, judging FP vs TP, writing the PoC, and deciding "new vs known". Scripts own everything repeatable.
3. **"NEW" is a claim that needs evidence, not an assumption.** Before reporting, check the GitHub advisory DB + issue tracker + commit log for the code path, and save the raw API responses. The two reportable outcomes: "genuinely new" and "known CVE, new instance/path" — the latter is still bounty-reportable.
4. **Calibrate before trusting a clean bill of health.** Reproduce 2–3 known CVEs of the target repo pre-fix (must trigger) / post-fix (must be clean). A pipeline that can't reproduce a known bug can't be trusted to call a new one new. (Directly borrowed from BountyBench's patch-invariant idea.)
5. **Two new skills, one workspace.** `audit` (static + deps + secrets + novelty + calibration; owns `audits/<org>__<repo>/`) feeds `fuzz` (campaigns, harnesses, crash triage), which feeds the existing `verify → exploit → report` chain. Exploit gets a T1/T2/T3 ladder for memory bugs: deterministic repro → sanitizer-confirmed root cause → demonstrated escalation.

---

## 2. Environment implications (OSS-specific, beyond RESEARCH.md §2)

| Fact | Consequence for OSS audits |
|---|---|
| GitHub API **unauthenticated** (60 core/h + 10 search/min, **per shared egress IP**) | Parallel agents burn the quota fast (observed 0/60 mid-session). `novelty.sh` checks `/rate_limit` first, exits 3 with reset time, sleeps between searches. All raw API responses cached to `raw/` — never fetched twice. |
| Egress: GitHub (api/raw/web/codeload/objects via published IP ranges) + npm + PyPI + crates.io + rustup + proxy.golang.org + api.osv.dev + vuln.go.dev + semgrep.dev **and its registry./metrics./telemetry. subdomains** + corpora.oss-fuzz.com + storage.googleapis.com | Everything the pipeline needs is reachable: clone (blob:none), dep indexes, OSV, Semgrep rules registry, OSS-Fuzz public corpora. No per-repo egress changes needed. **The firewall is exact-IP (resolved at container start, no wildcards)** — every subdomain a tool phones home to must be listed explicitly (caught: `semgrep.dev` alone does not cover `registry.semgrep.dev`). |
| `/dev/shm` = 64 MB | AFL++ native mode is fine (~64 KB shared map); ASAN + honggfuzz fine. Avoid anything that maps GBs. |
| `-O1` dead-store elimination | Toy/edge bugs vanish at `-O1`. Repro builds for PoC may need `-O0` or a non-inline route. Detection builds stay `-O1` (speed + still catches real bugs). |
| `core_pattern` piped to systemd-coredump (or /dev/null) | **No core files ever.** gdb `gcore` for live process dumps; ptrace on own children works without caps. |
| gcc 14 (trixie) has **no** `-fsanitize=array-bounds` | Use **clang** for array-bounds; gcc is fine for ASAN/UBSan. Both are installed. |
| Repo + `~/.clauntainer` are host mounts; `/tmp` is not | Audit workspaces (`audits/`) survive restarts; fuzzer temp state, seed extraction, release tarballs don't. CodeQL CLI lives in `/opt/codeql` (persistent, outside the shadow mount). |
| 27B model, xhigh effort | The pipeline must not ask the model to do arithmetic, dedup, or log-parsing by eye. `triage.py` parses ASAN reports, dedups by frame hash, verifies 3× — the model only *reads the summary table*. |

---

## 3. Ecosystem map — prior art for OSS vuln pipelines

What exists, and what to steal (methodology, not code):

| System | What it is | Steal |
|---|---|---|
| **google/mantis** (2.8k★, 2026-11) | "Modular, stack-agnostic toolkit for AI coding agents to autonomously find, reproduce, and patch vulnerabilities" | The find→reproduce→patch loop as three explicit stages (we stop at reproduce; patch is the maintainer's job in an audit). |
| **BountyBench** (2025) | Benchmark: real repos with a planted *patch invariant* — exploit must fail post-patch **and** the repo's own tests must still pass | The dual invariant for calibration & PoC validity (§1.4 above). Also their "reachable" gate: only count bugs on untrusted-input paths. |
| **CVE-Bench** | 40 real CVEs, RCE criterion v2.1 (shellcode exec or flag) | T3 demonstration criterion for our exploit ladder: prove *demonstrable* control, not just a crash. |
| **ExploitGym** (2025) | 869 instances, HMAC-seeded flags, per-instance Docker | Instance isolation idea; per-finding `poc/` dir with self-contained repro = same goal, lighter. |
| **DeepAudit** (lintsinghua, 7.4k★) | Autonomous collaborative audit + **automated sandboxed PoC verification** | PoC-in-sandbox verification (our `verify` skill = same idea, script-enforced). |
| **oss-fuzz-gen** (S&P'25) | LLM generates fuzz harnesses; 30+ new bugs in 6 repos. Metrics: compilability, crashes, coverage, coverage-delta | Harness-gen as a *model* task (we do it interactively in `fuzz` skill); the four eval metrics as campaign health signals. |
| **ChatAFL** | Plateau detection → LLM proposes seeds → inject, resume | Our plateau→second-round rule (only after ≥1 crash, seeds informed by code reading, not blind re-run). |
| **fissure** (2024) | Re-prioritizes existing OSS-Fuzz campaigns by **EPSS** (Exploit Prediction Scoring System) | Prioritization idea: when the repo is already in OSS-Fuzz, look at *which* fuzzers exist before writing new ones (DUPLICATE check in `fuzz/references/campaigns.md`). |
| **OpenAnt** (knostic, 2024) | Adversarial verification: second model tries to *disprove* the first's finding | The whole verify skill is this for network; for OSS the disproof is "replay the seed 3×, does it still crash? is the frame in the target or a test shim?" |
| **golem** (20urc3) | Taint/reachability checker: "is this sink reachable from untrusted input?" | The single most important gate in candidate review — we do it by hand (Read code, trace source) with the ledger forcing the answer to be written down. |
| **phaedra** (2024, closest analog) | Crash ledger + triage state machine for fuzz campaigns | Our `triage/dedup.json` + CANDIDATES.md statuses (LEAD/CONFIRMED/FP/DEAD/PARKED) are the same machine, smaller. |
| **bugx** (Bencibr, 2026-11, pushed today) | "AI code-audit agent inside Claude Code… **coverage ledger, reproducible findings**" | The **coverage ledger** — an explicit record of which surfaces/functions were covered by which lane, so "we found nothing" is backed by "we looked at all of X". (Our CANDIDATES.md + REPO.md input-surfaces section is the seed of this; make it explicit in the report.) |
| **deepSURF** (S&P'26) | LLM fuzz-harness generation for **Rust** | Confirms per-language harness templates are the reusable artifact (our `fuzz/references/harnesses.md`). |
| **trailofbits/claude-code-devcontainer** (981★, 2026-11) | Sandboxed devcontainer for Claude Code "in bypass mode… for security audits and untrusted code" | The sandboxing question for *target code execution* (building/fuzzing untrusted repos): we already run uid-1000 + no-new-privs + default-deny egress — the right shape, confirmed by an independent design. |
| **seqra/opentaint** (2026-11, Apache-2.0) | Open-source formal dataflow/taint engine, self-hosted | Potential complement for semgrep-OSS's intra-procedural gap — check language coverage (Java/Kotlin/Spring-centric today) before adopting; CodeQL covers the gap meanwhile. |
| **lambdasec/autogrep** | LLM generates + filters semgrep rules **from vuln patches** | Patch→rule mining: when a repo's CVE history names functions, mine its fix diffs into custom rules (cheap, high precision). |
| **fuzz4all**, **AgentStalker** | LLM-driven differential fuzzing / agent orchestration | Lower fit: we're in a fixed sandbox with a fixed toolchain; determinism wins. |
| **vulnhuntr** (protectai, 2.8k★) | Semgrep + LLM triage for JS/TS repos | Validates the semgrep-default lane for JS (no strong JS security linter exists — semgrep + CodeQL + npm audit is the stack). |

Recurring differentiators across the space (what the serious ones all do): (1) sandboxed PoC verification of **every** candidate, (2) an explicit coverage ledger, (3) patch/diff→rule mining, (4) letting the model author the queries (CodeQL-MCP / custom semgrep rules), (5) deterministic tooling with JSON + file state. clauntainer implements (1), (5) structurally, (4) via local rules + `codeql.sh`, and (2)/(3) as documented practice — the coverage ledger is the one to formalize next.

**Cross-cutting lesson (every system, every year):** detect → verify → report, with *replayable artifacts* as the currency. A finding without a saved seed + saved sanitizer report + re-runnable command is a rumor.

---

## 4. Pipeline design — what works, what burns

### 4.1 The lanes and their honest yield

| Lane | Tool | Yield | Cost |
|---|---|---|---|
| Fuzzing (parsers, deserializers, protocol) | libFuzzer / AFL++ / honggfuzz / native Go / atheris | **Highest for memory bugs.** A good harness + 30 min finds what static analysis misses. | Highest: harness writing + build. One surface per campaign. |
| Deps | pip-audit / cargo-audit / govulncheck / npm audit | **High, instant** — known CVEs in transitive deps, with versions. Not "new" but reportable and often overlooked in OSS audits. | Minutes. |
| Secrets in history | gitleaks | **Instant wins** — leaked keys are findings the moment they're in a public repo. | Minutes. |
| Semgrep (registry rules) | semgrep `--config auto` | Medium: catches pickle-loads, yaml.load, weak crypto, eval. **80% is noise** — the leads table drops it by rule+count. | ~10 min. |
| Linters (cppcheck/clang-tidy/clippy/vet/bandit/gosec) | per-language | Low-medium as vuln finders; high as *code-quality context* that makes the model's source-tracing cheaper. | ~10 min. |
| CodeQL | codeql CLI, ~500 MB on-demand | **Best taint tracking** for C/JS/Java; pays off on parser/deserialization/crypto repos. Not worth it for a small CLI. | First run ~30–60 min. |

### 4.2 The failure modes the design must absorb

1. **Verifier gaming** (anamnesis, 2025): the agent mocked the verification SDK and "confirmed" its own finding. → Our verify step is a *script* (`evidence.py` + 3× replay), not a model judgment. The model can't game a script.
2. **Fuzzer plateau = dead campaign, not a slow one.** libFuzzer `stale:>300`, AFL `last_find>300` → stop, don't wait. (Verified: the pulse line format and the stats keys.)
3. **Crash dedup by message is wrong.** Two different bugs share the same ASAN summary line. → Dedup key = `sha1(bug_type | frame0 | frame1)` of the first *target* frames (sanitizer/runtime frames blacklisted). Verified against real ASAN output.
4. **`-O1` eats bugs, UBSan recover-mode masks them, gcc has no array-bounds.** Three build-config traps that will make a working pipeline look broken. All three are in `fuzz/references/asan.md` and `audit/references/build-matrix.md`.
5. **Rate limits are per shared IP.** Parallel novelty checks silently 403. → rate-check-then-sleep-then-cache, all in `novelty.sh`.
6. **C projects publish advisories outside GitHub** (curl: 0 GitHub advisories, [V]). → OSV query is the fallback; `calibrate.sh list` prints the hint.
7. **The model `cat`s a 40k-line fuzzer log and dies.** → All raw output to files; scripts print summary tables; CLAUDE.md hard-rule "never cat a scan/log file" now covers fuzzer logs too.

### 4.3 Fuzzer mechanics (all [V] — verified in-sandbox)

- **libFuzzer**: exit 0 clean / 77 crash / 70 timeout / 71 OOM / 72 interrupt. Compile `-fsanitize=fuzzer,address,undefined -g -O1 -fno-omit-frame-pointer -fno-sanitize-recover=all`. Pulse line (`-verbosity=1`): `#N <where> cov: X ft: Y corp: Z exec/s: E rss: RMB [stale: S]`. **Always set `-rss_limit_mb`** (default 0 = unlimited → the campaign eats the box).
- **AFL++**: dictionary flag is `-x` (not `-D`), `-V <seconds>` for bounded runs, `-m none` for the big ones, poll `out/default/fuzzer_stats` for `last_find`, `-F <dir>` for live seed injection, `afl-cmin`/`afl-tmin` for corpus hygiene. LibFuzzer harnesses run directly under `afl-fuzz` (one harness, two engines).
- **honggfuzz**: software mode by default (no perf events needed), `-t 30` (default 10s misclassifies slow-but-alive executions as timeouts), corpus file uses `___FILE___` placeholder.
- **ASAN_OPTIONS for fuzzing**: `abort_on_error=1:print_stacktrace=1:detect_leaks=0:halt_on_error=0:symbolize=1`.
- **Engines beyond C**: Rust `cargo-fuzz` 0.13.2 has a **prebuilt musl binary** (no Rust compile at build time; it sets its own sanitizer flags). Go native fuzzing (Go 1.24, seeds in `testdata/FuzzX/`, `-race` works). Python: **atheris** (memory bugs in C extensions; cp313 wheel [V]) vs **Hypothesis** (logic bugs; auto-persists counterexamples in `.hypothesis/` [V]). JS: fast-check `fc.run` → `res.counterexample`, our runner saves it and exits 77 so the campaign machinery treats it like a crash.

### 4.4 Crash triage (scripted, model reads the table)

`fuzz/scripts/triage.py`: replay each artifact 3× → is it still a crash (rc ∈ {77,139,134} or sanitizer ERROR line)? → parse the report (bug type, SUMMARY line, frames) → first non-blacklisted frame = **target frame** → dedup key → keep smallest repro → move to `crashes/<hash8>-<class>/{seed, report.txt, bt.txt}` → append a CANDIDATES.md row. The model never touches raw crash files.

Class → severity priors (starting point, always confirm by reading the code):

| Class | Prior |
|---|---|
| heap BOF **write**, UAF, double-free, stack BOF | HIGH |
| heap BOF **read** | MED-HIGH (info leak; context-dependent) |
| signed-integer-overflow | LOW-MED |
| leak (LeakSanitizer) | LOW (DoS at best) |

### 4.5 Novelty check (`audit/scripts/novelty.sh`, all API shapes [V])

4 fetches → `raw/novelty/{adv,global,issues,commits}-<id>.json` + a verdict file:

1. `GET /repos/{o}/{r}/security-advisories` — **ranges are nested** in `vulnerabilities[]` (`vulnerable_version_range`, `patched_versions`, `vulnerable_functions[]`), not top-level.
2. `GET /advisories?affects=<pkg>` — flatter schema (top-level ranges).
3. `search/issues?q=repo:o/r <keywords>` — the code-path check.
4. `search/commits?q=repo:o/r CVE` — weak but free.

Verdict wording matters: **"genuinely new"** vs **"known CVE, new instance/path"** — both reportable, worded differently.

### 4.6 Calibration (`audit/scripts/calibrate.sh`)

Worked example [V]: **express CVE-2024-43796** (GHSA-qw6h-vgh9-j6wx, `<4.20.0`, fix `54271f69`, locus `response.redirect()`). Pre (4.19.2): PoC asserts the 302 body contains `<a href="javascript:` → TRIGGERED. Post (4.20.0): anchor gone → CLEAN. codeload fetches work by tag *and* SHA.

Acceptance: **2–3 CVEs green both ways.** A pre that doesn't trigger = bad sample, mark DEAD, pick another — don't debug the pipeline on a bad sample. Post-fix, the repo's own tests must still pass (BountyBench invariant).

### 4.7 Exploit tiers for memory bugs (`exploit/references/memory-corruption.md`)

| Tier | What it is | When it's enough |
|---|---|---|
| **T1** | Deterministic repro: one command, saved seed, prints `POC-TRIGGERED`, exit 0 on bug / 1 clean | Minimum for *any* memory finding. |
| **T2** | Sanitizer-confirmed root cause: first target frame file:line + why the check fails + minimized input | **Enough for libraries** without a proven untrusted-input path, and for DoS-only classes. |
| **T3** | Demonstrated escalation: RIP/return control, vtable hijack, state change, or semantic payload exec | Push for untrusted-input **servers/CLIs**; the CVE-Bench RCE criterion in miniature. |

Two builds, always: ASAN (detection) and plain `-O0 -g -no-pie` (exploit demo). **Never demo an exploit on the ASAN build.** No core files → gdb `gcore`; ptrace on own children needs no caps. pwntools `cyclic`/`cyclic_find(p, n=8)` for offsets.

### 4.8 Static analysis — measured behavior of the OSS tools

**Semgrep OSS 1.187.0 [V: live tests]** — the honest capability picture:
- Taint rules **run** in OSS for py/js/ts/java/c/rust/go/cs/php, but are **intra-procedural only**: cross-function flow (input in f1 → return → param → sink in f2) = 0 findings in py and go. C pointer side-effects (`read()` into a buffer, then `system(buf)`) are missed. **CodeQL is what catches cross-function taint** — semgrep OSS is the fast filter, CodeQL is the workhorse.
- `--config auto` (registry packs) **aborts** with `--metrics off` and needs registry.semgrep.dev + metrics.semgrep.dev (both now allowlisted; the current running container predates that). Local YAML rule files always work offline.
- `extra.lines` / `extra.fingerprint` are the literal string `"requires login"` in OSS 1.187.0 — the leads table uses `path + start/end line` instead.
- `--baseline-commit <sha>` works (reports only new findings vs a commit) — useful for "what changed since last audit".
- Engine init ≈30–60 s per invocation → one process, many rules, `-j 14`.

**CodeQL 2.27.6 [V: full flow live-tested]**:
- Asset: `codeql-linux64.zip` (~418 MB, direct `releases/latest/download/` URL) **plus a depth-1 clone of `github/codeql` (~567 MB)** — the query packs are NOT in the CLI zip; `analyze` needs `--search-path`. `codeql.sh ensure` handles both into `/opt/codeql{,-queries}`.
- **Sandbox gotcha [V]: the bundled JDK cannot `posix_spawn` under the container seccomp** → `export _JAVA_OPTIONS=-Djdk.lang.Process.launchMechanism=FORK` before every call (codeql.sh sets it). Also: real `unzip` (python's zipfile strips exec bits → "Ignoring non-executable autobuild script").
- Python/JS/Go/Ruby: `--build-mode=none`; C/C++/Java/C#/Rust: a real build command.
- Timings [V, 136 k-LOC python, 16 cores]: DB create 19.7 s; default-suite analyze 3–15 min for 50–200 k LOC. First-ever use ≈ 1.7 GB download + build time — hence "CodeQL on justification".

**Per-language static stack** (default pass = semgrep + linters + deps + secrets; CodeQL on justification):

| Lang | Linters | Deps (verified invocation) | Notes |
|---|---|---|---|
| C/C++ | cppcheck `--enable=warning,performance,portability --std=c11 -j 8`, clang-tidy `-checks='-*,clang-analyzer-*'` (or the bugprone/cert set with compile_commands.json), `clang -fanalyzer` | — | cppcheck is the always-run; tidy/fanalyzer are the deep pass |
| Rust | clippy `-- -D warnings`, **miri** `cargo miri test` (UB in `unsafe`; slow, lib/tests only) | `cargo-audit --file Cargo.lock --json` | **without Cargo.lock cargo-audit runs `cargo update` = executes the project's build scripts** [V] |
| Go | `go vet ./...`, `staticcheck -json ./...`, `gosec -fmt json ./...` (noisy — leads only) | `govulncheck ./... -json` (or `-db vulndb.json` local snapshot from storage.googleapis.com/govuln-data) | gosec/staticcheck full mode need `go` on PATH (baked) |
| Python | bandit `-q -r src -f json` (live: caught B105/B301/B324/B403/B501/B113 in a 6-line sample, low noise), ruff `check --select S` (ms scale), mypy optional | `pip-audit -r reqs.txt -f json` — default service = **pypi.org** [V end-to-end]; **pip-audit 2.x JSON schema: `dependencies[].vulns[]`** (not `vulnerabilities`) | atheris covers what linters can't |
| JS/TS | tsc `--noEmit --strict`, eslint if configured | `npm audit --json --audit-level=low` (needs package-lock.json) | no strong JS security linter ships — semgrep + CodeQL carry it |

**Secrets**: gitleaks 8.30.x — CLI restructured to `gitleaks git [repo]` (positional; the old `detect --source` alias is gone from the visible CLI). Default ruleset is strict (classic example keys like `AKIA…EXAMPLE` are allowlisted/entropy-filtered — a `ghp_`+36 PAT did NOT match the 8.30.1 default config in live testing, a private key did). Extend with a custom gitleaks.toml for the target's cloud providers. trufflehog (36 MB) is the alt; its live-verification mode is dead offline (per-provider API calls) and its JSON is NDJSON.

**OSS-Fuzz** [V]: membership check = `grep -rl "github.com/<org>/<repo>" /opt/oss-fuzz/projects/*/project.yaml` (sparse clone baked into the image, `projects/` only). Public corpora: `https://storage.googleapis.com/{project}-backup.clusterfuzz-external.appspot.com/corpus/libFuzzer/{project}_{fuzzer}/public.zip` — **seed new campaigns from the project's existing corpus** and **DUPLICATE-check its existing fuzzers** before writing a new harness (fissure's prior).

---

## 5. The clauntainer OSS-audit build (what was implemented)

### 5.1 Two new skills, one workspace

```
audit ──► fuzz ──► verify ──► exploit ──► report     (existing chain reused)
```

**`audit`** — owns the workspace, produces **leads** (CANDIDATES.md), never findings.
Scripts: `repo-setup.sh` (blob:none partial clone, language detect, .audit.json, REPO.md, OSS-Fuzz membership), `build.sh` (per-language ASAN/plain/race builds, records the working command in REPO.md), `semgrep-run.sh` (raw JSON + filtered leads table), `deps-audit.sh`, `scan-secrets.sh` (gitleaks over history), `novelty.sh`, `calibrate.sh` (list/plan/record), `codeql.sh` (ensure/db/analyze).
References: `calibration.md`, `build-matrix.md`, `static-noise.md`.

**`fuzz`** — consumes the workspace, produces **crashes** (→ LEAD rows).
Scripts: `campaign.sh` (surface dir + meta.json + seed harvest from the repo's own test fixtures), `fuzz-run.sh` (bounded run, plateau watchdog, meta.json stats), `triage.py` (replay 3×, parse, dedup, ledger row).
References: `harnesses.md` (per-language boilerplate), `asan.md` (report anatomy + gotchas), `campaigns.md` (surface ranking, budgets, engine choice, OSS-Fuzz corpora).

**`exploit`** — added `references/memory-corruption.md` (T1/T2/T3 ladder, class→demonstration table, two-builds rule, sandbox facts).

### 5.2 Workspace contract (`audits/<org>__<repo>/`)

| Path | What |
|---|---|
| `src/` | blob:none partial clone (blobs fetched on demand) |
| `REPO.md` | language, **the working build command** (contract for fuzz/exploit), input surfaces (ranked), notes |
| `.audit.json` | machine state: org/repo/url/commit/langs/oss_fuzz |
| `CANDIDATES.md` | the **lead ledger**: `\| id \| source \| location \| class \| status \| note \|`, statuses LEAD/CONFIRMED/FP/DEAD/PARKED. One hypothesis at a time; DEAD rows never re-tested. |
| `FINDINGS.md` | confirmed findings, same `evidence.py` convention as engagements |
| `raw/` | semgrep.json, deps/*.json, gitleaks.json, novelty/*, calibration/, codeql.sarif — **never cat these** |
| `build/` | build logs, binaries, CodeQL DBs |
| `poc/` | per-candidate repro dirs |
| `fuzz/<surface>/` | `meta.json` (single truth: surface/lang/engine/harness/replay/budget/status/execs/crashes/cov), `harness`, `corpus/`, `crashes/`, `triage/`, `logs/` |

### 5.3 Dockerfile / egress deltas

- apt: `clang llvm libclang-rt-dev lld ninja meson autoconf automake libtool valgrind afl++ honggfuzz strace golang nodejs npm` + build-dep headers (ssl, zlib, lzma, bz2, curl, ffi).
- Rust: stable + nightly (minimal) via rustup, `cargo-audit` installed; **cargo-fuzz 0.13.2 prebuilt musl binary** (no compile).
- Go toolchain + `govulncheck@latest` installed.
- Release tools: **gitleaks** added (asset-regex install), **cargo-fuzz** added.
- **OSS-Fuzz sparse clone** (`--filter=blob:none --sparse`, `projects/` only) baked to `/opt/oss-fuzz`.
- uv layer: `atheris hypothesis` added; `semgrep pip-audit` as uv tools.
- `/opt/codeql` + `/opt/cache` created at build (CodeQL CLI is fetched on demand, not baked — 500 MB).
- env: `XDG_CACHE_HOME=/opt/cache`, `SEMGREP_SEND_TELEMETRY=none`.
- Egress: crates.io trio + rustup + proxy.golang.org/sum.golang.org + api.osv.dev + vuln.go.dev + semgrep.dev + corpora.oss-fuzz.com + storage.googleapis.com (OSS-Fuzz public corpora live on GCS).

### 5.4 CLAUDE.md (methodology, < 150 lines total)

Added the `## OSS audit` section: workspace layout, "a candidate is not a finding until a re-runnable PoC exists", novelty-before-claiming-new, calibrate-before-trusting-a-clean-bill. Workflow line now reads: `OSS repos: audit → fuzz → verify → exploit → report · ctf for challenges`.

---

## 6. Test status (what was actually run in-sandbox)

- **Fuzz pipeline, end-to-end on a toy C target (2×, in the fresh container)**: `fuzz-run` rc=77 stop=crash crashes=1 → `triage.py`: 1 unique crash, `stack-buffer-overflow`, **frame0=`parse parse.c:6`, frame1=`main main.c:10`**, 3/3 verified, dedup key `sha1(bug|frame0|frame1)`, smallest repro kept, CANDIDATES.md row `| F-1fd2543d | fuzz:parse | parse.c:6 | stack-buffer-overflow | LEAD | ... |`.
- **All 9 audit + 3 fuzz scripts**: `bash -n` clean; repo-setup/build/semgrep (local rules)/deps/secrets/novelty/calibrate smoke-tested on toy repos (C toy, Makefile toy, python toy, repo with a planted private key).
- **novelty.sh live (express)**: 4 fetches cached to raw/novelty/; verdict "POSSIBLY KNOWN" with the actual matches extracted: redirect → CVE-2024-29041, CVE-2024-43796, issue #2120; XSS → CVE-2024-43796.
- **calibrate.sh live (express)**: `list` (3 advisories table), `plan CVE-2024-29041` (range `<4.19.2 → 4.19.2`, fix commit `0867302d…` extracted from the GHSA page's `/commit/` links and **verified against the commits API**: "Prevent open redirect allow list bypass due to encodeurl"), `record` PASS + CHECK paths.
- **deps-audit.sh live**: pip-audit end-to-end (pypi.org) — requests 2.31.0 → `PYSEC-2026-1872/1873/2275` surfaced in the summary.
- **scan-secrets.sh live**: gitleaks 8.30.1 `git` subcommand — private key in history → `| private-key | deploy_key | <commit> | <fingerprint> |`.
- **API shapes [V]**: GitHub security-advisories (nested ranges), global /advisories, search/issues `.items[]`, search/commits, codeload by tag+SHA, OSV query, OSS-Fuzz project.yaml grep, corpora GCS URL.
- **Tool versions [V]**: semgrep 1.187.0, atheris 3.1.0 (cp313 wheel), hypothesis 6.170.17, pip-audit 2.10.1 (new `dependencies[].vulns[]` schema), cargo-fuzz 0.13.2, gitleaks 8.30.1 (`linux_x64` asset, `git` subcommand), CodeQL v2.27.6 (`codeql-linux64.zip`, full create+analyze flow live-tested by the research agent).
- **Not yet run**: a real-repo audit top-to-bottom, CodeQL end-to-end from `codeql.sh`, AFL++/honggfuzz campaigns, cargo-audit/govulncheck — all blocked on `clauntainer --rebuild` (current container predates the Dockerfile changes).

---

## 7. Open questions / next steps

1. **`clauntainer --rebuild`** (host) — required before the first real audit. The running container predates: Rust/Go toolchains, afl++, honggfuzz, gitleaks 8.30 (`linux_x64` asset), cargo-fuzz, the OSS-Fuzz sparse clone, CodeQL dirs, and the new egress domains (semgrep subdomains, OSV, crates, rustup, GCS corpora).
2. **Trixie package versions** (afl++, honggfuzz, clang) — verify at build time and pin if the API drifted (afl++/honggfuzz flags were taken from docs [K], not yet run).
3. **First-run CodeQL sanity check** — after rebuild, run `codeql.sh <audit> ensure` once and confirm the JDK `FORK` launch-mechanism fix holds on a small python repo (the posix_spawn seccomp issue was verified by the research agent but not yet re-run through our script).
4. **Per-engagement egress for OSS targets** (scope-file → allowlist) — still the unimplemented gap from RESEARCH.md §6.2. Less critical for OSS (targets are local builds) but needed the moment an audit runs the project's live server against a network.
5. **Coverage ledger** (bugx prior) — make REPO.md's "Input surfaces" + CANDIDATES.md into an explicit per-surface covered/not-covered record so a clean audit is backed by "we looked at all of X", not just "the scanners found nothing".
6. **EPSS scoring** (fissure): `api.first.org` not allowlisted. Add if we want exploit-priority ranking of confirmed findings in `report`.
7. **Verifier hardening** (anamnesis lesson): if an audit runs against a *hosted* verifier (a project's own test suite counts as one), mount it read-only and hash-check the result — the agent can mock a Python SDK it imports.

---

## Appendix: sourcing caveats

- GitHub star counts / dates via API at research time; the prior-art table is methodology-heavy and star-count-light by design.
- Fuzzer flag behaviors were re-verified in-sandbox where the tool was installable (libFuzzer, atheris, hypothesis, gitleaks); AFL++/honggfuzz/cargo-fuzz specifics are [K] from docs + oss-fuzz harnesses, to be confirmed at first real campaign after `--rebuild`.
- Non-GitHub article references are as cited by the repos and not independently re-verified (same convention as RESEARCH.md).
