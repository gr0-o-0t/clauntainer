# Build matrix — per-language build, linters, sanitizers

`build.sh` picks the defaults below; when the auto build fails, fix it, re-run
with `--cmd`, and record the working line in REPO.md (that line is the
contract for fuzz/exploit). **Two builds per repo**: ASAN (detection) and
plain `-O0 -g -no-pie` (exploit demos). Never demo an exploit on the ASAN
build.

## C / C++

- Build: CMake → `cmake -B build -DCMAKE_C_FLAGS='-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1'`
  or plain Makefile with `CFLAGS='-fsanitize=...'`.
- Fuzz entry: `-fsanitize=fuzzer` + a `LLVMFuzzerTestOneInput` harness
  (see fuzz skill's references/harnesses.md).
- Linters (raw/linters/*.txt):
  - `cppcheck --enable=all --inline-suppr --suppress=missingIncludeSystem -D__cplusplus --std=c11` (or c++17) — cheap, always run
  - `clang-tidy -checks='*,-*clang-diagnostic-*,bugprone-*,cert-*,hicpp-*,misc-*,performance-*' -p build/` — needs compile_commands.json (`-DCMAKE_EXPORT_COMPILE_COMMANDS=ON`)
  - `clang -fanalyzer -Wanalyzer-checker=security,unix,cplusplus,core` — free with the clang we ship
- Sanitizer flags: `-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all -g -O1`
  (UBSan recover-mode masks bugs — `-fno-sanitize-recover=all` is mandatory).
- Note: **gcc lacks `-fsanitize=array-bounds`** — use clang for that check.

## Rust

- Build: `cargo build` (deps); harness build: `cargo +nightly fuzz build`.
- Linters: `cargo clippy --all-targets -- -D warnings` (always run) and
  `cargo miri test` when the crate has raw pointers / `unsafe` (catches UB
  without sanitizer builds; slow — run on the crate's lib only).
- No ASAN needed for logic; cargo-fuzz sets its own sanitizer flags.

## Go

- Build: `go build ./...`; race build: `go build -race ./...`
- Linters: `go vet ./...` (always), `staticcheck ./...` if installable
  (`go install honnef.co/go/tools/cmd/staticcheck@latest`), `gosec ./...`
  (`go install github.com/securego/gosec/v2/cmd/gosec@latest`) — gosec is
  noisy; treat as leads, not findings.
- Native fuzzing: `go test -run=NONE -fuzz=^FuzzX$ -fuzztime=1800s`
  (see fuzz skill). `-race` supported.

## Python

- Build: `uv venv && uv pip install -e .` (or `-r requirements.txt`).
- Linters: `bandit -r src -f json` (security-focused, cheap),
  `ruff check` (if available), `mypy --strict` optional.
- Fuzzing: atheris (memory bugs via C extensions) or Hypothesis (logic) —
  see fuzz skill's references/harnesses.md.

## JavaScript / TypeScript

- Build: `npm ci` (or `pnpm i --frozen-lockfile`).
- Linters: `npx tsc --noEmit` (TS), `npx eslint . --format json` if a
  config exists. No strong security linter ships in the image — rely on
  semgrep + CodeQL JS suite + deps (`npm audit`).
- Fuzzing: fast-check property runner (see fuzz skill).

## Universal notes

- `-O1` dead-store elimination eats toy bugs — route repros through a
  non-inline function or `volatile`, or build the repro with `-O0`.
- `ASAN_OPTIONS` for fuzzing:
  `abort_on_error=1:print_stacktrace=1:detect_leaks=0:halt_on_error=0:symbolize=1`
- `/dev/shm` is 64 MB in this container — AFL native mode is fine (~64 KB
  map), but shared-memory-heavy builds may need `TMPDIR=/tmp`.
- `find -size` rounds up: use `-size -1048576c` for byte-exact limits.
