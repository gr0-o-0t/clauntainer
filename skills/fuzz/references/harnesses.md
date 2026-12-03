# Fuzz harness boilerplate, per language

Pick by the target's language. Every harness must: (a) be a single function the
fuzzer feeds bytes/strings into, (b) not call exit(), (c) smoke-test clean on the
seeds before a campaign (>10k exec/s, no crash on valid input).

## C / C++ (libFuzzer + ASAN+UBSAN)

```c
// harness.c — stdin/byte mode, no args; most portable
#include <stdint.h>
extern int my_parse(const uint8_t *data, size_t size);   // the function under test
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    my_parse(data, size);
    return 0;
}
```

```bash
clang -fsanitize=fuzzer,address,undefined -g -O1 \
      -fno-omit-frame-pointer -fno-sanitize-recover=all \
      harness.c <target sources or -ltarget> -o harness
```

- **O1** = OSS-Fuzz standard (fast build, sanitizer-friendly). O2 can reorder and
  mask bugs; add `-fsanitize-coverage=8-bit-counts` only for long campaigns on big
  codebases (10–20% faster runtime, counters saturate at 255).
- **`-fno-sanitize-recover=all`**: UBSan errors trap (SIGTRAP) instead of
  print-and-continue — the first bug is the one that stops the fuzzer.
- Same binary runs under libFuzzer, `afl-fuzz` (persistent mode auto-detected), and
  honggfuzz (`-x` for an ASAN build).
- AFL-only variant (no libFuzzer runtime): `__AFL_INIT(); __AFL_LOOP(100000000);`
  in main, compile WITHOUT `-fsanitize=fuzzer`.

## Rust (cargo-fuzz / libFuzzer)

```bash
cargo +nightly fuzz init        # creates fuzz/ + fuzz_targets/fuzz_1.rs
```

```rust
// fuzz_targets/fuzz_1.rs
#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| { mycrate::parse(data); });
```

- **Do not hand-add sanitizer flags** — cargo-fuzz sets `-Zsanitizer=address` +
  coverage flags itself.
- Seeds: drop files into `fuzz/corpus/fuzz_1/`. Artifacts:
  `fuzz/artifacts/crashes/fuzz_1/`.
- Run: `cargo +nightly fuzz run fuzz_1 -- -max_total_time=1800`
- Minimize: `cargo +nightly fuzz tmin fuzz_1 fuzz/artifacts/crashes/fuzz_1/crash-...`
- Miri (UB check, 10–1000x slower): only to validate a minimized crash or screen a
  small seed set — not for campaigns.

## Go (native fuzzing, go ≥ 1.20)

```go
// parse_fuzz_test.go
func FuzzParse(f *testing.F) {
    for _, s := range []string{validSample1, validSample2} { f.Add([]byte(s)) }
    f.Fuzz(func(t *testing.T, data []byte) { Parse(data) })
}
```

- Seeds: files in `testdata/FuzzParse/` (one per seed).
- Run: `go test -run=NONE -fuzz=^FuzzParse$ -fuzztime=1800s ./pkg`
- Races: `go test -race -run=NONE -fuzz=^FuzzParse$ -fuzztime=300s ./pkg`
  (5–10x slower — short pass after a clean one).
- `go vet ./...` first (cheap logic bugs).

## Python — atheris (memory bugs: C extensions, native parsers)

```python
import sys, atheris
with atheris.instrument_imports():
    import target
def T(data):
    f = atheris.SetupOneInput(data, bytes)
    target.parse(f.read())          # any uncaught exception = crash
atheris.Setup(sys.argv, T); atheris.Fuzz()
```

- Run: `python3 harness.py corpus/ -max_total_time=1800` (libFuzzer flags pass
  through; artifacts under `artifacts/crashes/`).
- The target file doubles as the repro: `python3 harness.py seed.bin`.
- Fuzzing a native extension built with a different clang: rebuild atheris against
  the same compiler (`pip install --no-binary atheris atheris CLANG_BIN=...`).

## Python — Hypothesis (logic/algorithm bugs, no compiler)

```python
from hypothesis import given, strategies as st, settings
@given(st.binary(max_size=4096))
@settings(deadline=None, max_examples=5000)
def prop_parse(data):
    v = parse(data)          # assert the invariants parse must satisfy
    assert reparse(v) == v
```

- Failing examples **auto-persist** to `.hypothesis/` (one file per example) and
  replay next run; for explicit artifacts wrap the body in try/except and write the
  input to `failures/<hash>` on failure.
- Use structured strategies (tuples, dicts, recursive containers) for structured
  inputs — `st.binary()` alone finds edge cases, structured strategies find logic.

## JS / TS — fast-check

```js
// run_fuzz.js — the convention: save the counterexample, exit 77 on failure
const fc = require("fast-check"), fs = require("fs");
const { parse } = require("./target");
const r = fc.run({
  numRuns: 20000, endOnFailure: true,
  property: fc.property(fc.uint8Array(), b => { const v = parse(b); assertInvariants(v); }),
});
if (r.result === "Failure") {
  fs.mkdirSync("counterexamples", { recursive: true });
  fs.writeFileSync(`counterexamples/${Date.now()}.json`,
    JSON.stringify({ counterexample: r.counterexample }));
  process.exit(77);
}
```

- Run: `timeout 1800 node run_fuzz.js` (install fast-check in the repo:
  `npm i -D fast-check`).
- Real memory bugs in JS parsers need libFuzzer-via-emscripten (emsdk 1–2GB) —
  only for complex parsers; fast-check covers logic bugs.
