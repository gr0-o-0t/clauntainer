#!/usr/bin/env bash
# Fingerprint open web ports with httpx (status, title, tech stack, redirects).
#   input : <out>/recon/open.tsv (from nmap-preset) or explicit host:port args
#   output: <out>/recon/raw/web.jsonl , <out>/recon/web.json , <out>/recon/web.tsv , <out>/recon/web.md
#
# usage: webmap.sh [host:port ...] [--all] [--out DIR]
#   --all  scan every open port (default: only likely web ports)
set -euo pipefail

out="." all=0 targets=()
while (($#)); do
  case "$1" in
    --all) all=1; shift ;;
    --out) out="${2:?}"; shift 2 ;;
    -h|--help) tail -n +2 "$0" | grep '^#' | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "unknown flag: $1" >&2; exit 2 ;;
    *) targets+=("$1"); shift ;;
  esac
done
need httpx

raw="$out/recon/raw"; recon="$out/recon"; mkdir -p "$raw"
tlist="$raw/web-targets.txt"

if ((${#targets[@]})); then
  printf '%s\n' "${targets[@]}" > "$tlist"
elif [[ -s "$recon/open.tsv" ]]; then
  # open.tsv: host \t port/proto \t service \t version (one row per open port)
  awk -F'\t' '
    function webish(p,  a) { a = p + 0
      return a==80 || a==443 || a==81 || a==82 || a==88 || a==99 || a==4443 || a==9443 || \
             a==7070 || a==8181 || a==8843 || a==8888 || a==9000 || a==9090 || \
             a==3000 || a==5000 || a==5001 || a==7777 || (a>=8000 && a<=8100) || (a>=8443 && a<=8445) }
    { split($2, pp, "/"); if (pp[2] != "tcp") next
      if (all_flag == 1 || webish(pp[1]) || $3 ~ /http/) print $1 ":" pp[1] }
  ' all_flag="$all" "$recon/open.tsv" | sort -u > "$tlist"
else
  echo "no targets: pass host:port args, or run nmap-preset.sh first" >&2; exit 1
fi

if [[ ! -s "$tlist" ]]; then
  echo "[webmap] no web ports to scan" >&2
  echo "# Web fingerprint — _no web ports_" > "$recon/web.md"
  exit 0
fi

echo "[webmap] $(wc -l < "$tlist") targets -> $raw/web.jsonl" >&2
timeout 1800 httpx -l "$tlist" -json -title -tech-detect -status-code -content-length \
  -follow-redirects -timeout 8 -threads 25 -silent -o "$raw/web.jsonl" || \
  echo "[webmap] httpx exited $? (raw so far: $raw/web.jsonl)" >&2

python3 - "$raw/web.jsonl" "$recon/web.json" <<'PY'
import json, sys
src, dst = sys.argv[1], sys.argv[2]
rows = []
try:
    with open(src) as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
except FileNotFoundError:
    pass
with open(dst, "w") as f:
    json.dump(rows, f, indent=1)
print(f"[webmap] {len(rows)} live hosts -> {dst}", file=sys.stderr)
PY

jq -r '.[] | select(.url != null) |
  [ (.url // ""), (.status_code // ""), (.content_length // ""), (.title // ""), (.tech // [] | join(",")) ] | @tsv' \
  "$recon/web.json" > "$recon/web.tsv" 2>/dev/null || true

{
  echo "# Web fingerprint"
  echo
  echo 'Raw data: `recon/web.json` (query with jq; never cat).'
  echo
  echo '| url | status | bytes | title | tech |'
  echo '|---|---|---|---|---|'
  awk -F'\t' '{printf "| %s | %s | %s | %s | %s |\n", $1, $2, $3, $4, $5}' "$recon/web.tsv"
} > "$recon/web.md"
echo "[webmap] summary -> $recon/web.md ($(wc -l < "$recon/web.tsv") hosts)" >&2
