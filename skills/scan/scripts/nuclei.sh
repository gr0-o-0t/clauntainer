#!/usr/bin/env bash
# nuclei wrapper: JSONL out, severity-sorted summary, uncontrolled flags rejected.
#   raw  -> <out>/scan/raw/nuclei.jsonl
#   hits -> <out>/scan/hits.md
#
# usage: nuclei.sh -l <targets.txt> [--preset tech|vuln|full] [--tags t1,t2]
#                [--severity high,medium] [--no-update] [--out DIR]
#   presets: tech = technologies+misconfiguration+exposures (fast)
#            vuln = vulnerability+cve+technologies (default)
#            full = no template filter
set -euo pipefail

list="" preset="vuln" tags="" severity="" update=1 out="."
while (($#)); do
  case "$1" in
    -l) list="${2:?}"; shift 2 ;;
    --preset) preset="${2:?}"; shift 2 ;;
    --tags) tags="${2:?}"; shift 2 ;;
    --severity) severity="${2:?}"; shift 2 ;;
    --no-update) update=0; shift ;;
    --out) out="${2:?}"; shift 2 ;;
    -h|--help) tail -n +2 "$0" | grep '^#' | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "flag not allowed here (use --tags to narrow): $1" >&2; exit 2 ;;
    *) echo "unexpected arg: $1" >&2; exit 2 ;;
  esac
done
[[ -n "$list" && -f "$list" ]] || { echo "need -l <targets.txt> (existing file)" >&2; exit 2; }
need nuclei

scan="$out/scan"; raw="$scan/raw"; mkdir -p "$raw"

case "$preset" in
  tech) tpl=(-t technologies -t misconfiguration -t exposures) ;;
  vuln) tpl=(-t vulnerability -t cve -t technologies) ;;
  full) tpl=() ;;
  *) echo "bad preset: $preset (tech|vuln|full)" >&2; exit 2 ;;
esac

if (( update )) && [[ ! -f "$raw/.templates-updated" ]]; then
  echo "[nuclei] updating templates (first run in this dir)" >&2
  nuclei -ut 2> "$raw/nuclei-update.err" || echo "[nuclei] template update failed — continuing with bundled" >&2
  touch "$raw/.templates-updated"
fi

args=(-oj -silent -timeout 10 -c 25 "${tpl[@]}")
[[ -n "$tags" ]] && args+=(-tags "$tags")
[[ -n "$severity" ]] && args+=(-severity "$severity")
args+=(-l "$list" -o "$raw/nuclei.jsonl")

echo "[nuclei] preset=$preset targets=$(wc -l < "$list") -> $raw/nuclei.jsonl" >&2
timeout 3600 nuclei "${args[@]}" 2> "$raw/nuclei.err" || \
  echo "[nuclei] exited $? (diagnostics: $raw/nuclei.err)" >&2

hits="$scan/hits.md"
{
  echo "# Nuclei hits — $(wc -l < "$raw/nuclei.jsonl" 2>/dev/null || echo 0) raw rows"
  echo
  echo 'Raw data: `scan/raw/nuclei.jsonl` (query with jq; never cat).'
  echo
  if [[ -s "$raw/nuclei.jsonl" ]]; then
    jq -r '[.info.severity // "info", .host, .name, .info.type // "", ((.matched-at // "") | .[0:120])] | @tsv' \
      "$raw/nuclei.jsonl" 2>/dev/null | \
    awk -F'\t' '{ r = ($1=="critical" ? 0 : $1=="high" ? 1 : $1=="medium" ? 2 : $1=="low" ? 3 : 4); print r "\t" $0 }' | \
    sort -n -k1,1 | cut -f2- | \
    awk -F'\t' 'BEGIN { print "| severity | host | template | type | matched (120ch) |"; print "|---|---|---|---|---|" }
      { printf "| %s | %s | %s | %s | %s |\n", $1, $2, $3, $4, $5 }'
  else
    echo '_No hits._'
  fi
} > "$hits"

echo "[nuclei] summary -> $hits" >&2
