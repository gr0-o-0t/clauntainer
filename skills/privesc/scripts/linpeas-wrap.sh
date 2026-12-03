#!/usr/bin/env bash
# linpeas runs on the TARGET, not in this sandbox. This wrapper stages it and
# triages the report you bring back.
#
# usage:
#   linpeas-wrap.sh fetch  [--out DIR]          -> <out>/privesc/linpeas.sh (upload it to the foothold)
#   linpeas-wrap.sh triage <report> [--out DIR] -> <out>/privesc/linpeas-hits.txt + top hits on stdout
#
# On the target:  sh linpeas.sh -q > /tmp/lp.txt 2>&1   (add -a for the full, slow set)
# Bring /tmp/lp.txt back, then triage it. linpeas marks likely privesc vectors
# (its "95%" class) in red-on-yellow; triage extracts exactly those lines,
# with ANSI codes stripped.
set -euo pipefail

sub="${1:-}"; shift || true
out="." report=""
while (($#)); do
  case "$1" in
    --out) out="${2:?}"; shift 2 ;;
    -*) echo "unknown flag: $1" >&2; exit 2 ;;
    *) report="$1"; shift ;;
  esac
done
dir="$out/privesc"; mkdir -p "$dir"

case "$sub" in
  fetch)
    curl -fsSL --max-time 60 -o "$dir/linpeas.sh" \
      https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh \
      || { echo "[linpeas] fetch failed (egress blocked?)" >&2; exit 3; }
    echo "[linpeas] $dir/linpeas.sh ($(wc -c < "$dir/linpeas.sh") bytes, sha256 $(sha256sum "$dir/linpeas.sh" | cut -c1-16)…)"
    echo "[linpeas] on target: sh linpeas.sh -q > /tmp/lp.txt 2>&1 ; bring lp.txt back; then: $0 triage lp.txt --out $out"
    ;;
  triage)
    [[ -f "$report" ]] || { echo "usage: linpeas-wrap.sh triage <report> [--out DIR]" >&2; exit 2; }
    hits="$dir/linpeas-hits.txt"
    # \e[1;31;103m = red on yellow = linpeas' "95% a PE vector"
    grep -aF $'\e[1;31;103m' "$report" | sed -E 's/\x1b\[[0-9;]*[mK]//g' | sort -u > "$hits" || true
    echo "[linpeas] $(wc -l < "$report") report lines, $(wc -l < "$hits") likely PE vector(s) -> $hits"
    head -40 "$hits"
    ;;
  *) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; [[ "$sub" == -h || "$sub" == --help ]] && exit 0 || exit 2 ;;
esac
