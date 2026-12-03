#!/usr/bin/env bash
# Build the audited repo with sanitizers; record the working command in REPO.md.
#
# usage: build.sh <audit-dir> [--mode asan|plain|race] [--cmd "command"]
#
# Without --cmd, a per-language default is chosen (see the table printed by --help
# detail below); when in doubt the agent should pass an explicit --cmd.
# The build runs with cwd=<audit>/src and a 30-min timeout.
#
#   mode   default (when --cmd omitted)
#   asan   c/c++: cmake -DCMAKE_C_FLAGS='-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1'
#          (Makefile repos: make CFLAGS='...' ; rust: cargo build + note to use cargo fuzz
#           for ASAN; go: go build -race; python/js: dependency install only)
#   plain  c/c++: -O0 -g -no-pie ; go: go build ; rust: cargo build
#   race   go: go build -race ; c/c++: TSAN flags (separate build, short campaigns)
#
# On success the exact command is appended to REPO.md under "## Build" as
# `### <mode>: <command>` — that line is the contract fuzz/exploit skills rely on.
set -euo pipefail

mode="asan"; cmd=""
pos=()
while (($#)); do
  case "$1" in
    --mode) mode="${2:?}"; shift 2 ;;
    --cmd) cmd="${2:?}"; shift 2 ;;
    -h|--help) tail -n +2 "$0" | grep '^#' | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "unknown flag: $1" >&2; exit 2 ;;
    *) pos+=("$1"); shift ;;
  esac
done
((${#pos[@]} == 1)) || { echo "usage: build.sh <audit-dir> [--mode asan|plain|race] [--cmd CMD]" >&2; exit 2; }
audit="$(cd "${pos[0]%/}" 2>/dev/null && pwd)" || { echo "no such dir: ${pos[0]}" >&2; exit 1; }
[[ -f "$audit/.audit.json" ]] || { echo "not an audit dir (no .audit.json): $audit" >&2; exit 1; }
case "$mode" in asan|plain|race) ;; *) echo "bad mode: $mode" >&2; exit 2 ;; esac

src="$audit/src"
mkdir -p "$audit/build"
log="$audit/build/$mode.log"

langs=$(jq -r .langs "$audit/.audit.json")
lang="${langs%%,*}"   # primary language: first detected (repo-setup orders rust, go, js, python, c)

# ── Default commands per language/mode ──
if [[ -z "$cmd" ]]; then
  case "$lang" in
    c)
      if [[ -f "$src/CMakeLists.txt" ]]; then
        case "$mode" in
          asan) flags="-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g -O1" ;;
          plain) flags="-O0 -g -no-pie" ;;
          race) flags="-fsanitize=thread -fno-omit-frame-pointer -g -O1" ;;
        esac
        bdir="../build/$mode-b"   # relative: the command runs in src/
        cmd="cmake -S . -B $bdir -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_C_FLAGS='$flags' -DCMAKE_CXX_FLAGS='$flags' && cmake --build $bdir -j16"
      elif [[ -f "$src/Makefile" ]]; then
        case "$mode" in
          asan) flags="-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g -O1" ;;
          plain) flags="-O0 -g -no-pie" ;;
          race) flags="-fsanitize=thread -fno-omit-frame-pointer -g -O1" ;;
        esac
        cmd="make CFLAGS='$flags' CXXFLAGS='$flags' -j16"
      else
        echo "c/c++ repo with no CMakeLists.txt/Makefile found — pass --cmd" >&2; exit 1
      fi ;;
    rust)
      case "$mode" in
        asan) cmd="cargo build -j16  # note: ASAN runs come from cargo fuzz (see fuzz skill)" ;;
        plain) cmd="cargo build -j16" ;;
        race) cmd="cargo build -j16  # note: Rust races are Miri's job, not a build flag" ;;
      esac ;;
    go)
      case "$mode" in
        asan|race) cmd="go build -race -v ./..." ;;
        plain) cmd="go build -v ./..." ;;
      esac ;;
    python)
      cmd="uv venv .venv -q && uv pip install -q -p .venv -r requirements.txt 2>/dev/null || true  # dep install only" ;;
    js)
      cmd="npm install --no-audit --no-fund --loglevel=error" ;;
    *)
      echo "no recognized language (langs=$langs) — pass --cmd" >&2; exit 1 ;;
  esac
fi

# toolchains come from the agent's nix profile, installed on first use
case "$lang" in
  c) need clang cmake make; export CC=clang CXX=clang++ ;;
  rust) need rustup; rustup toolchain list | grep -q . || rustup -q default stable ;;
  go) need go ;;
  js) need npm=nodejs ;;
esac

echo "[build] mode=$mode cmd: $cmd" >&2
if ( cd "$src" && timeout -k 20 1800 bash -c "$cmd" > "$log" 2>&1 ); then
  rc=0
else
  rc=$?
fi

if [[ $rc -eq 0 ]]; then
  # record the working command (replace any prior same-mode line)
  line="### $mode: \`(cd src && $cmd)\`"
  tmp=$(mktemp)
  if grep -q "^### $mode: " "$audit/REPO.md"; then
    awk -v m="$mode" -v rep="$line" '
      $0 ~ "^### " m ": " { print rep; skip=1; next }
      skip && /^### / { skip=0 }
      { print }' "$audit/REPO.md" > "$tmp"
  else
    if grep -q '^_filled by build.sh' "$audit/REPO.md"; then
      # replace the placeholder in place with the first recorded command
      awk -v line="$line" '{ if ($0 ~ /^_filled by build.sh/) print line; else print }' \
        "$audit/REPO.md" > "$tmp"
    else
      # no placeholder left: insert before the next "## " heading after ## Build
      b=$(grep -n '^## Build' "$audit/REPO.md" | head -1 | cut -d: -f1 || true)
      if [[ -n "${b:-}" ]]; then
        n=$(awk -v b="$b" 'NR>b && /^## /{print NR; exit}' "$audit/REPO.md")
        n=${n:-$(wc -l < "$audit/REPO.md")}
        { head -n $((n - 1)) "$audit/REPO.md"
          echo "$line"
          sed -n "${n},\$p" "$audit/REPO.md"
        } > "$tmp"
      else
        # REPO.md without a "## Build" heading (shouldn't happen): append at end
        cp "$audit/REPO.md" "$tmp"
        echo "$line" >> "$tmp"
      fi
    fi
  fi
  mv "$tmp" "$audit/REPO.md"
  echo "[build] OK — command recorded in REPO.md (log: $log)" >&2
  exit 0
fi

echo "[build] FAILED rc=$rc — last 15 lines of $log:" >&2
tail -15 "$log" >&2
echo "[build] fix the build, then re-run: build.sh $audit --mode $mode --cmd '<fixed command>'" >&2
exit $rc
