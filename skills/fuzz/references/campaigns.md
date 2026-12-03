# Campaign orchestration

## Surface selection (rank, then campaign)

1. file-format parsers (images, docs, audio, container formats)
2. deserializers (JSON/YAML/XML/binary/protobuf/pickle/marshal)
3. protocol handlers (packet/frame parsers, network codecs)
4. config / URL / option parsers
5. escape/encoding round-trips (quote → unquote, serialize → parse)

Skip: pure math, generated code, thin wrappers. One campaign per surface.

## Budgets and stopping

- Default **30 min per surface** (libFuzzer `-max_total_time=1800`,
  `afl-fuzz -V 1800`, `hfuzz --run_time 1800`).
- `fuzz-run.sh` enforces early stop at **300 s without new coverage**:
  libFuzzer `cov:` value of the newest status line, AFL++ `fuzzer_stats`
  `last_find` (epoch), honggfuzz corpus mtime.
- A **second round** (fresh `-rs_sequence`, OSS-Fuzz corpus merged in) only if
  round 1 found ≥1 crash or big coverage growth.
- Parallelism: ≤ 2–4 campaigns concurrent (pids-limit 4096, RAM unknown).
- Always cap memory: libFuzzer `-rss_limit_mb=2048` (default 0 = **no limit** —
  a leaky target can OOM the container). AFL++ `-m none` is fine; keep the
  default cap for leak-prone targets. honggfuzz `--rlimit_as`.
- Disk: cap `out/` ~2 GB per campaign; if exceeded, stop + cmin.

## Seeds and dictionaries

- Seeds: the repo's own test fixtures (`tests/`, `testdata/`, `samples/`,
  `fixtures/`, `examples/`) — `campaign.sh` harvests them (small files only).
  Add: one minimal *valid* input per format (magic bytes + header from the spec),
  the empty file, a near-max file.
- Dictionaries: tokens from README/docs/format specs — field names, magic strings,
  escape chars, type markers → `dict.txt`.
  - AFL++: `-x dict.txt` (**not** `-D` — that's deprecated deterministic mode)
  - honggfuzz: `-w dict.txt`
  - libFuzzer: `-dict=field1="v1",field2="v2"` (file or string)

## OSS-Fuzz membership (check FIRST — proven harnesses beat homemade)

```bash
grep -rl "github.com/<org>/<repo>" ~/.cache/oss-fuzz/projects/*/project.yaml
```

If present:
1. Read `projects/<proj>/project.yaml` (language, engines, fuzz target names)
   and `projects/<proj>/Dockerfile` + `build.sh` — the build commands are the
   recipe; run them locally with our clang (keep their sanitizer flags).
2. Download the public corpus (pre-validated deep seeds):

```
https://storage.googleapis.com/{project}-backup.clusterfuzz-external.appspot.com/corpus/libFuzzer/{project}_{fuzzer}/public.zip
```

   (equivalent to `infra/helper.py download_corpora --public`; unzip into corpus/)
3. Before claiming a new bug, check the project's issue tracker /
   bugs.chromium.org/p/oss-fuzz for the same crash signature — tag DUPLICATE if
   known.

## Engine choice

| target | default engine | notes |
|---|---|---|
| C/C++ | libFuzzer (primary) + AFL++ (parallel, same binary) | persistent mode auto-detected; `-F <dir>` live-injects new seeds without restart |
| C/C++, slow harness | honggfuzz | software-instrumented mode needs no perf access; set `-t 30` (default 10 s misclassifies slow valid inputs as hangs); input placeholder `___FILE___` |
| Rust | cargo-fuzz | sets sanitizer flags itself |
| Go | native `go test -fuzz` | corpus lives in testdata/ |
| Python (C ext / native) | atheris | libFuzzer under the hood |
| Python (pure logic) | Hypothesis | structured strategies |
| JS/TS | fast-check | counterexample = artifact |
| concurrency | TSAN build (C/C++), `-race` (Go) | separate short 5-min campaign per surface, not the default |

## meta.json fields (campaign truth)

```json
{surface, lang, engine, harness, replay, budget_s, status, started, stopped,
 stop_reason, execs, crashes, cov}
```

- `harness`: full command line (fuzz-run.sh runs it; libFuzzer flags appended
  automatically for libfuzzer/atheris engines).
- `replay`: one-input template with `{seed}` — e.g. `./harness {seed}`.
  triage.py uses it to verify crashes. Set it in campaign.sh `--replay` or edit
  meta.json after harness authoring.
- `stop_reason`: budget | plateau | crash | timeout.

## After a crash (hand-off)

`triage.py` has already: verified 3/3, deduped by (class, frame0, frame1),
minimized-kept, saved `{seed, report.txt, bt.txt}`, appended LEAD rows to
CANDIDATES.md. Then per unique crash:

1. Read `report.txt` with the `head`/`grep` discipline (it's small — the summary
   block is enough; full report stays in the file).
2. Confirm the first target frame is really reachable from untrusted input
   (read the function; trace callers).
3. Novelty check (audit skill `novelty.sh`) — oss-fuzz issues first, then advisories.
4. PoC (exploit skill per-language conventions) → verify skill → FINDINGS.md.
