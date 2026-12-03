#!/usr/bin/env bash
# nmap preset for recon: connect scan, no ping, open ports only.
#   raw XML        -> <out>/recon/raw/nmap.xml   (nmap has no JSON output; query the TSV)
#   open-ports TSV -> <out>/recon/open.tsv       host \t port/proto \t service \t version
#   summary        -> <out>/recon/ports.md
#
# usage: nmap-preset.sh <target> [--top N] [--udp] [--services] [--out DIR]
#   <target>     IP, CIDR, or hostname (must be in scope.txt)
#   --top N      the N most common TCP ports (default 1000)
#   --udp        scan the same top-N UDP ports too (slow, unreliable without raw sockets)
#   --services   add -sV service version detection (slower; use on a short port list)
set -euo pipefail

target="" top=1000 udp=0 services=0 out="."
while (($#)); do
  case "$1" in
    --top) top="${2:?}"; shift 2 ;;
    --udp) udp=1; shift ;;
    --services) services=1; shift ;;
    --out) out="${2:?}"; shift 2 ;;
    -h|--help) sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "unknown flag: $1" >&2; exit 2 ;;
    *) target="$1"; shift ;;
  esac
done

[[ -n "$target" ]] || { echo "usage: nmap-preset.sh <target> [--top N] [--udp] [--services] [--out DIR]" >&2; exit 2; }
[[ "$target" =~ ^[A-Za-z0-9._:/-]+$ ]] || { echo "target looks unsafe: $target" >&2; exit 2; }
need nmap

raw="$out/recon/raw"; recon="$out/recon"; mkdir -p "$raw"
xml="$raw/nmap.xml"

args=(-sT -Pn -T4 --min-rate 500 --max-retries 2 --open --reason --top-ports "$top")
(( udp )) && args+=(-sU)
(( services )) && args+=(-sV)
args+=(-oX "$xml")

echo "[nmap-preset] $target top-$top$( ((udp)) && echo " +udp") -> $xml" >&2
timeout 1800 nmap "${args[@]}" "$target" > "$raw/nmap.out" 2> "$raw/nmap.err" \
  || echo "[nmap-preset] nmap exited $? (diagnostics: $raw/nmap.err)" >&2

python3 - "$xml" > "$recon/open.tsv" <<'PY'
import sys, xml.etree.ElementTree as ET
try:
    root = ET.parse(sys.argv[1]).getroot()
except (FileNotFoundError, ET.ParseError):
    sys.exit(0)
for h in root.iter("host"):
    addr = h.find("address").get("addr")
    names = [n.get("name") for n in h.iter("hostname")]
    host = names[0] if names else addr
    for p in h.iter("port"):
        if p.find("state").get("state") != "open":
            continue
        s = p.find("service")
        name = s.get("name", "?") if s is not None else "?"
        ver = " ".join(filter(None, (s.get(k) for k in ("product", "version")))) if s is not None else ""
        print(f"{host}\t{p.get('portid')}/{p.get('protocol')}\t{name}\t{ver}")
PY

{
  echo "# Open ports — $target"
  echo
  echo 'Raw: `recon/raw/nmap.xml` · table: `recon/open.tsv` (one row per open port).'
  echo
  if [[ -s "$recon/open.tsv" ]]; then
    echo '| host | port | service | version |'
    echo '|---|---|---|---|'
    awk -F'\t' '{printf "| %s | %s | %s | %s |\n", $1, $2, $3, $4}' "$recon/open.tsv"
  else
    echo '_No open ports found._'
  fi
} > "$recon/ports.md"

echo "[nmap-preset] $(wc -l < "$recon/open.tsv") open port(s) -> $recon/ports.md" >&2
