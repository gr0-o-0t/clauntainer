#!/usr/bin/env bash
# sqlmap wrapper: read-only by default, write flags banned, small log.
#   output: <out>/web-test/raw/sqlmap.log (raw); key lines printed to stderr
#
# usage: sqlmap-wrap.sh -u <url> [-p param[,param]] [-d 'a=b&c=d'] [--cookie '...']
#                [--level N] [--risk N] [--out DIR]
#   env SQLMAP_ALLOW_WRITE=1 to permit --os-shell/--file-read/--file-write (lab only)
set -euo pipefail

url="" params="" data="" cookie="" level=2 risk=1 out="."
banned=(--os-shell --file-read --file-write --file-dest --sqlfile)
while (($#)); do
  case "$1" in
    -u) url="${2:?}"; shift 2 ;;
    -p) params="${2:?}"; shift 2 ;;
    -d) data="${2:?}"; shift 2 ;;
    --cookie) cookie="${2:?}"; shift 2 ;;
    --level) level="${2:?}"; shift 2 ;;
    --risk) risk="${2:?}"; shift 2 ;;
    --out) out="${2:?}"; shift 2 ;;
    -h|--help) tail -n +2 "$0" | grep '^#' | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*)
      for b in "${banned[@]}"; do
        if [[ "$1" == "$b" ]]; then
          echo "$b is banned (lab default is read-only; SQLMAP_ALLOW_WRITE=1 to override)" >&2
          exit 2
        fi
      done
      echo "flag not allowed here: $1" >&2; exit 2 ;;
    *) echo "unexpected arg: $1" >&2; exit 2 ;;
  esac
done
[[ -n "$url" ]] || { echo "need -u <url>" >&2; exit 2; }
need sqlmap

raw="$out/web-test/raw"; mkdir -p "$raw"
log="$raw/sqlmap.log"
args=(-u "$url" --batch --level="$level" --risk="$risk" -v 1 --threads 4 --output-dir="$raw")
[[ -n "$params" ]] && args+=(-p "$params")
[[ -n "$data" ]] && args+=(-d "$data")
[[ -n "$cookie" ]] && args+=(--cookie "$cookie")

echo "[sqlmap] $url (level $level, risk $risk, read-only) -> $log" >&2
timeout 1800 sqlmap "${args[@]}" > "$log" 2>&1 || \
  echo "[sqlmap] exited $? (raw: $log)" >&2

echo "[sqlmap] key lines:" >&2
grep -E 'WEB DBMS|Database management system|available databases|Database:|Table:|Entries:|is vulnerable|back-end DBMS' "$log" | head -25 \
  || echo "  (none — likely not injectable with these settings)" >&2
