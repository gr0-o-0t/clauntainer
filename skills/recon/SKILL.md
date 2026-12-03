---
name: recon
description: Reconnaissance for an authorized target: port and service scan, web tech fingerprint, subdomain enumeration; raw output lands in the engagement dir, summaries in markdown. Use when asked to recon, enumerate, fingerprint, or port-scan a host or domain, or as phase 1 of any pentest.
argument-hint: "<target> [--web] [--subdomains]"
---

# Recon

All output goes to `engagements/<target>/`. If the dir does not exist, create it
and confirm scope with the user first (`scope.txt` — one IP/CIDR/domain per
line). No scope.txt → no scans.

## Steps

1. **Passive (if a domain):** `scripts/subenum.sh <domain> --out <dir>` →
   `recon/subdomains.txt` + live check via httpx.
2. **Ports:** `scripts/nmap-preset.sh <target> --out <dir>` → `recon/ports.md`
   (summary) + `recon/open.tsv` (host, port/proto, service, version — one row
   per open port). Follow up with `--top 100 --services` on interesting hosts.
3. **Web:** `scripts/webmap.sh --out <dir>` (reads `recon/open.tsv`) →
   `recon/web.md` with titles, status codes, tech stack.
4. **Record:** append what was found and what was tried to the engagement
   ledger `engagements/<target>/FINDINGS.md` (create it if missing). Note
   dead-ends as DEAD with the reason.

## Rules

- Raw tool output lives in `recon/raw/` — never `cat` it; the TSV/MD files are
  the interface.
- Connect scans only (`-sT`): the agent runs without `CAP_NET_RAW`. See
  `references/nmap-flags.md` for what is and isn't possible in this sandbox.
- Target unreachable for >5 min, or the scope is ambiguous: stop and ask.
