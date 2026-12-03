#!/usr/bin/env bash
# Supply-chain audit: known CVEs in the repo's declared dependencies.
#
# usage: deps-audit.sh <audit-dir>
#
# Runs the per-ecosystem checker that matches the detected languages:
#   python: pip-audit  (default service = pypi.org, already allowlisted; -s osv for api.osv.dev)
#   rust:   cargo-audit (advisory DB from GitHub, allowlisted)
#   go:     govulncheck (needs go.mod; queries vuln.go.dev)
#   js:     npm audit --json (registry.npmjs.org, allowlisted)
#
# Raw output (untrusted) -> raw/deps/<lang>.json ; prints one summary line per
# language. Dep CVEs are LEADS, not findings: the vuln is in the dependency,
# reachable only if the consuming code path passes untrusted data to it.
set -euo pipefail

pos=()
while (($#)); do
  case "$1" in
    -h|--help) tail -n +2 "$0" | grep '^#' | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "unknown flag: $1" >&2; exit 2 ;;
    *) pos+=("$1"); shift ;;
  esac
done
((${#pos[@]} == 1)) || { echo "usage: deps-audit.sh <audit-dir>" >&2; exit 2; }
audit="$(cd "${pos[0]%/}" 2>/dev/null && pwd)" || { echo "no such dir: ${pos[0]}" >&2; exit 1; }
[[ -f "$audit/.audit.json" ]] || { echo "not an audit dir: $audit" >&2; exit 1; }
src="$audit/src"; raw="$audit/raw/deps"; mkdir -p "$raw"
langs=$(jq -r .langs "$audit/.audit.json")
fails=0

run_lang() { # $1=lang $2=cmd
  local lang="$1" cmd="$2" out="$raw/$1.json" rc n
  echo "[deps] $lang: $cmd" >&2
  ( cd "$src" && timeout 600 bash -c "$cmd" > "$out" 2> "$raw/$1.err" ) || rc=$?
  rc=${rc:-0}
  # rc 0 = clean, 1 = findings (pip-audit/cargo-audit/govulncheck/npm all do this)
  if [[ $rc -le 1 ]]; then
    # pip-audit 2.x schema: dependencies[].vulns[]  (older: .vulnerabilities[])
    # other tools vary — count any object with a vuln-ish key, then name affected pkgs
    n=$(jq '[.. | objects | select(has("vulns") or has("vulnerabilities") or has("vulnerability") or has("id"))] | length' "$out" 2>/dev/null || true)
    echo "[deps] $lang: done rc=$rc (vuln objects in raw: ${n:-?}) -> $out" >&2
    jq -r '
      .dependencies[]?
      | select(((.vulns // .vulnerabilities // []) | length) > 0)
      | "  \(.name) \(.version): " + ([((.vulns // .vulnerabilities)[]) | (.id // .vulnerability_id // "?")] | unique | join(", "))
    ' "$out" 2>/dev/null | head -15 || true
  else
    echo "[deps] $lang: FAILED rc=$rc (see $raw/$1.err)" >&2
    fails=$((fails+1))
  fi
}

case "$langs" in
  *python*)
    reqs=$(ls "$src"/requirements*.txt 2>/dev/null | head -1 || true)
    if [[ -n "$reqs" ]]; then
      need pip-audit; run_lang python "pip-audit -r $(basename "$reqs") -f json"
    elif [[ -f "$src/pyproject.toml" ]]; then
      need pip-audit; run_lang python "pip-audit -f json --no-deps"
    else
      echo "[deps] python: no requirements file — skip" >&2
    fi ;;
esac

case "$langs" in
  *rust*)
    if [[ -f "$src/Cargo.toml" ]]; then
      # --file Cargo.lock: without it cargo-audit runs `cargo update --workspace`,
      # which EXECUTES the project's build scripts
      if [[ -f "$src/Cargo.lock" ]]; then
        need cargo-audit; run_lang rust "cargo-audit --file Cargo.lock --json"
      else
        echo "[deps] rust: no Cargo.lock (cargo-audit would run cargo update = execute build scripts) — skip" >&2
      fi
    fi ;;
esac

case "$langs" in
  *go*)
    if [[ -f "$src/go.mod" ]]; then
      need govulncheck go; run_lang go "govulncheck ./... -json"
    fi ;;
esac

case "$langs" in
  *js*)
    if [[ -f "$src/package.json" ]]; then
      need npm=nodejs; run_lang js "npm audit --json --audit-level=low"
    fi ;;
esac

echo "[deps] done ($fails language(s) failed) — raw in $raw/; add reachable ones as LEADs" >&2
exit $([[ $fails -gt 0 ]] && echo 1 || echo 0)
