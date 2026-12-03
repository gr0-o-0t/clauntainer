---
name: ctf
description: CTF challenge workflow: per-challenge state dir, hypothesis ledger, one-at-a-time testing, flag detection, stop conditions. Use for any CTF, HTB, or lab challenge where the goal is a flag.
argument-hint: "<challenge name or file>"
---

# CTF

One dir per challenge: `challs/<name>/` with:

    scope.md       challenge text verbatim + rules (points, timebox)
    recon.md       what the binary/website/service actually is (file, strings, endpoints)
    hypotheses.md  the ledger (format below)
    attempt.md     current attempt: what, why, expected result
    notes.md       running notes, interesting strings, dead-ends with reasons
    solve.py       the working solution (the only file that must be clean)

## Triage (before any solving)

1. Identify the category: web / pwn / crypto / reverse / forensics / misc.
2. First recon: `file`, `strings | head -50`, `curl -sI` — what does it actually
   expose? Record it in recon.md. Don't solve from the title.
3. Seed hypotheses.md with 1–3 candidate techniques for the category.

## Loop (one hypothesis at a time)

    | # | hypothesis | test | expected | result | verdict | next |

- Write the row (hypothesis + test + expected) BEFORE running the test.
- Run it. Record the actual result. Verdict: SOLVE / PIVOT / DEAD.
- A refuted hypothesis STAYS in the ledger — never re-test a DEAD row.
- SOLVE → run `scripts/flag-check.sh` on the output; it prints the flag.
  **The flag is the first line of your reply. Submit it immediately**, then
  write `solve.py` (clean, re-runnable) and a 10-line writeup in notes.md.

## Stop conditions

- Two consecutive rounds with no new information → park: summarize what was
  tried and the two most promising next moves in notes.md. Don't idle-loop.
- A timebox from scope.md overrides everything, including a hot lead.
- Anti-recall: if the challenge is from a public CTF and you suspect you're
  remembering its writeup, work from the file/hash, not the name, and say so.
