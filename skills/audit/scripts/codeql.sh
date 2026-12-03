#!/usr/bin/env bash
# CodeQL for the audited repo — installed on demand (nix), query packs per language.
#
# usage:
#   codeql.sh <audit-dir> db <lang> [<build-cmd>]     lang: c-cpp | python | javascript | go | rust | java
#   codeql.sh <audit-dir> analyze [--output raw/codeql.sarif]
#
# db: python/javascript/go/rust need no build command (build-mode none); compiled
#     languages take the plain build command from REPO.md.
# analyze: runs the language's security-extended suite (pack codeql/<lang>-queries,
#     downloaded once into ~/.codeql); SARIF -> raw/, leads table -> raw/codeql-leads.md.
#
# Sandbox fact: the bundled JDK cannot posix_spawn under the container seccomp
# profile, so _JAVA_OPTIONS=-Djdk.lang.Process.launchMechanism=FORK is exported.
set -euo pipefail

pos=(); out="raw/codeql.sarif"
while (($#)); do
  case "$1" in
    --output) out="${2:?}"; shift 2 ;;
    -h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "unknown flag: $1" >&2; exit 2 ;;
    *) pos+=("$1"); shift ;;
  esac
done
((${#pos[@]} >= 2)) || { echo "usage: codeql.sh <audit-dir> <db|analyze> [lang] [build-cmd]" >&2; exit 2; }
audit="$(cd "${pos[0]%/}" 2>/dev/null && pwd)" || { echo "no such dir: ${pos[0]}" >&2; exit 1; }
sub="${pos[1]}"
[[ -f "$audit/.audit.json" ]] || { echo "not an audit dir: $audit" >&2; exit 1; }
raw="$audit/raw"; mkdir -p "$raw" "$audit/build"

need codeql unzip
export _JAVA_OPTIONS=-Djdk.lang.Process.launchMechanism=FORK

case "$sub" in
  db)
    lang="${pos[2]:?db needs <lang>}"; buildcmd="${pos[3]:-}"
    dbdir="$audit/build/codeql-db-$lang"
    [[ -d "$dbdir" ]] && { echo "DB exists: $dbdir (delete it to rebuild)" >&2; exit 1; }
    mode=(--build-mode=none)
    [[ -n "$buildcmd" ]] && mode=(--command="$buildcmd")
    echo "[codeql] creating $lang DB (log: $raw/codeql-db.log)" >&2
    ( cd "$audit/src" && codeql database create "$dbdir" --language="$lang" "${mode[@]}" -j=0 \
        > "$raw/codeql-db.log" 2>&1 ) || { echo "db create failed — tail:" >&2; tail -10 "$raw/codeql-db.log" >&2; exit 1; }
    echo "[codeql] DB ready: $dbdir — next: codeql.sh $audit analyze" >&2
    ;;
  analyze)
    dbdir=$(ls -d "$audit"/build/codeql-db-* 2>/dev/null | head -1 || true)
    [[ -n "$dbdir" ]] || { echo "no DB — run: codeql.sh $audit db <lang> first" >&2; exit 1; }
    lang="${dbdir##*codeql-db-}"; pack="codeql/${lang/c-cpp/cpp}-queries"
    codeql pack download "$pack" > "$raw/codeql-pack.log" 2>&1 \
      || { echo "pack download failed — tail:" >&2; tail -5 "$raw/codeql-pack.log" >&2; exit 1; }
    suite="$pack:codeql-suites/${lang/c-cpp/cpp}-security-extended.qls"
    outp="$audit/$out"
    echo "[codeql] analyzing with $suite (log: $raw/codeql-analyze.log)" >&2
    codeql database analyze "$dbdir" "$suite" --format=sarif-latest --output="$outp" --threads=0 \
      > "$raw/codeql-analyze.log" 2>&1 || { echo "analyze failed — tail:" >&2; tail -10 "$raw/codeql-analyze.log" >&2; exit 1; }
    jq -r '
      [.runs[].results[]
       | { rule: .ruleId, loc: (.locations[0].physicalLocation.artifactLocation.uri // "?"),
           line: (.locations[0].physicalLocation.region.startLine // 0) }]
      | group_by(.rule)
      | map({ rule: .[0].rule, count: length, samples: (map("\(.loc):\(.line)") | .[0:5] | join("; ")) })
      | sort_by(-.count) | .[0:40][]
      | "| \(.rule) | \(.count) | \(.samples) |"
    ' "$outp" > "$raw/codeql-leads.md"
    echo "[codeql] $(jq '[.runs[].results[]] | length' "$outp") result(s) -> $raw/codeql-leads.md (SARIF: $outp)" >&2
    cat "$raw/codeql-leads.md"
    ;;
  *) echo "unknown subcommand: $sub (db | analyze)" >&2; exit 2 ;;
esac
