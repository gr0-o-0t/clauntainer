---
name: privesc
description: Local privilege escalation from a foothold shell: linpeas sweep plus top-hit-rate manual checks (sudo, capabilities, kernel, docker socket, services), ordered and recorded. Use after initial access on a captured shell, Linux or Windows.
argument-hint: "<engagement-dir>"
---

# Privesc

You have a shell. Goal: root (or SYSTEM) via the shortest, most reliable chain —
record each attempt in the ledger with its expected result.

## Steps

1. **Sweep** (linpeas runs on the target, not here):
   `scripts/linpeas-wrap.sh fetch --out <dir>` → upload `privesc/linpeas.sh`,
   run `sh linpeas.sh -q > /tmp/lp.txt 2>&1` on the foothold, bring the file
   back, then `scripts/linpeas-wrap.sh triage lp.txt --out <dir>`. The printed
   lines (linpeas' red-on-yellow "95%" vectors) are the shortlist; the full
   report stays in the file — grep it, never cat it.
2. **Work the shortlist in hit-rate order** — Linux: `references/linux-privesc.md`;
   Windows: `references/windows-privesc.md`. One attempt per check, record the result.
3. **Kernel**: note the exact version; check KEV/known LPEs for it. Pursue a
   kernel exploit only when everything above is DEAD and the version matches.
4. **Escalate or park**: on success, save the exact commands as
   `poc/privesc-<n>.sh` plus evidence (the `id` output before and after). If
   everything is DEAD, say so with the reasons — a clean "no path found" is a result.

## Rules

- Prefer boring: sudo misconfig > capabilities > writable service > kernel LPE.
  Kernel exploits are flaky and conspicuous — last resort, not first.
- Non-interactive shell (webshell): `python3 -c 'import pty; pty.spawn("/bin/bash")'`
  before anything clever.
- Preserve the original shell (tmux/screen or a second session) until the new
  one is confirmed stable — losing the foothold is the classic privesc failure.
