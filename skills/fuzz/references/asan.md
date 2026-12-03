# Sanitizer reports: anatomy, dedup, class mapping

Real report shapes (gcc-14/clang identical for these lines). `triage.py` already
parses these — this file is for reading reports it flags and for gdb triage.

## Anatomy (heap-buffer-overflow example)

```
==9888==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x502000000014 at pc 0x...
WRITE of size 1 at 0x502000000014 thread T0
    #0 0x... in main /path/hbo.c:5
    #1 0x... in __interceptor_write /usr/lib/...   ← interceptors are noise
0x502000000014 is located 0 bytes after 4-byte region [0x502000000010,0x502000000014)
  allocated by thread T0 here:
    #0 0x... in operator new
SUMMARY: AddressSanitizer: heap-buffer-overflow /path/hbo.c:5 in main
```

Key lines:
- `==pid==ERROR: (AddressSanitizer|LeakSanitizer): <type> ...` — bug class
- `SUMMARY: AddressSanitizer: <type> <file>:<line> in <func>` — location (dedup anchor)
- `#N 0x... in <func> <loc>` — frames. Frame #0 is often an interceptor for stack
  bugs: the first frame NOT in {sanitizer_common, asan_internal, __asan,
  _interceptor, __interceptor, libc_start_main, _start, clone} is the target frame.
- SEGV not caught as OOB: `AddressSanitizer:DEADLYSIGNAL` +
  `SEGV on unknown address 0x...` + `The signal is caused by a (READ|WRITE) memory access.`
- UBSan recover-mode line: `file:line:col: runtime error: signed integer overflow: ...`
  (with `-fno-sanitize-recover=all` it traps instead — that's the fuzzing config).

## Class → severity prior (pre-gdb triage)

| report says | class | prior |
|---|---|---|
| heap-buffer-overflow, WRITE | memcor, likely exploitable | HIGH |
| heap-buffer-overflow, READ | info leak / OOB read | MED-HIGH |
| heap-use-after-free | memcor | HIGH |
| attempting double-free | memcor | HIGH |
| stack-buffer-overflow / global-buffer-overflow | memcor | HIGH |
| SEGV on unknown address | needs gdb (could be anything) | triage |
| signed-integer-overflow (UBSan) | logic, exploitable only if it feeds an alloc/index | LOW-MED |
| index-out-of-bounds | needs `-fsanitize=array-bounds` (clang-only) | MED |
| LeakSanitizer | leak | LOW |
| null / shift / div-by-zero (UBSan) | mostly DoS | LOW-MED |

## ASAN_OPTIONS (what the scripts set, and why)

```
abort_on_error=1      die on first bug — no cascade artifacts in one run
print_stacktrace=1    include the JS/stack context
detect_leaks=0        LSan at exit is noise + slow during campaigns
halt_on_error=0       libFuzzer manages process exit
symbolize=1           human-readable frames (llvm-symbolizer must exist)
```

For exploitability analysis (not fuzzing): add `print_module_map=1`,
`strict_string_checks=0`, `detect_odr_violation=0`.

## gdb on a minimized crash

```bash
gdb -q -batch -ex 'set pagination off' \
  -ex run -ex bt -ex 'x/4i $pc' -ex quit \
  --args ./harness < crash.min        # stdin targets
```

Capture `bt` as evidence. Core files never appear here (core_pattern is piped) —
use `gcore` from an interactive session if needed (see exploit skill).

## Gotchas

- **-O1 dead-store elimination eats toy bugs**: a bare `buf[4]=1` in a dead store,
  or `free(p);free(p);` (double free is UB) can be optimized away in minimal
  repros. Route the bug through a non-inline function / `volatile`, or compile the
  repro at -O0. Real fuzz targets are fine (sanitizers intercept every access).
- **Leak noise**: run a dedicated leak pass only at the very end (corpus once, no
  `-max_total_time`, `detect_leaks=1`).
- **gcc lacks `-fsanitize=array-bounds`** — the index-out-of-bounds class needs
  clang. The image ships clang; prefer it for C/C++ campaigns.
- **Exit codes**: libFuzzer 0=clean, 77=crash, 70=timeout, 71=OOM, 72=interrupt.
  Plain binary: 139=SIGSEGV. A "crash" for triage = rc in {77,139,134} OR a
  sanitizer ERROR line in the output.
