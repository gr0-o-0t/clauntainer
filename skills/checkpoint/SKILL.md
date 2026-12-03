---
name: checkpoint
description: Pause and resume long engagements without losing state. Keeps STATE.md in the workspace (task, phase, next action, lab, background jobs, lanes) current at every step, and on resume reconciles it against the disk before any new work. Use when starting a multi-step audit/engagement/CTF, when the user says pause / stop / continue / resume / pick up where you left off, and after any context compaction.
argument-hint: "save|resume <workspace-dir>"
---

# Checkpoint — pause / continue

The workspace (`audits/<org>__<repo>/`, `engagements/<target>/`, `challs/<name>/`)
is the only memory that survives a pause, a container restart, and context
compaction. Conversation summaries and memory tools are lossy hints; they are
not state. `STATE.md` in the workspace is.

Script: `scripts/checkpoint.py` (`init`, `check`, `hint`).

## 1. Keep STATE.md current (always, not only at pause)

A pause is often Ctrl+C or a dead container: there is no chance to save then.
So:

- At the start: `scripts/checkpoint.py init <dir> --task "<user's request, verbatim>"`.
- Update `STATE.md` (Edit) at every **transition**: phase change, lead status
  change, background job or subagent launched/finished/stopped, lab rebuilt,
  a decision or dead end worth not repeating. One line each; the ledgers
  (CANDIDATES.md, FINDINGS.md, verify/verdicts.md) stay the source of truth for
  leads — STATE.md points at them, it does not copy them.
- `Next:` is always one concrete action (a command, or "verify C-03 with a fresh
  subagent"), never "continue".
- Every background job gets a Jobs row **when launched**: id, kind
  (server/bg/agent), status, pid, port, output file, relaunch (exact command,
  or the lane's prompt file). Write skill scripts in a relaunch as
  `"$CLAUNTAINER_SKILLS"/report/scripts/check.py ...`, never as the resolved
  absolute path: the skills live at a different path inside the container
  (where clauntainer sets it) than on the host (set
  `CLAUNTAINER_SKILLS=~/dev/clauntainer/skills` there). The Jobs table is how the 10-operation limit is
  counted (CLAUDE.md rule 7): at 10 `running` rows, launch nothing more. On
  resume (step 5), relaunch at most 10 and queue the rest.
- Every subagent lane: prompt saved to `lanes/<lane>.prompt.md` before launch;
  the lane appends progress to `lanes/<lane>.md` as it works (files covered,
  leads, dead ends) and writes a final line `DONE` when finished. Tell the lane
  this in its prompt.
- Put anything you believe but have not proven under `## Unverified`.

## 2. Pause (user says pause / stop)

1. Update STATE.md: `status: paused`, `Next:` = the exact step that was in flight
   (it will be re-run, not assumed finished).
2. For each running job/lane: confirm its progress file is current, then stop
   it (TaskStop / kill) and set its row to `stopped`.
3. Note the lab: which servers were up and how to bring them back.
4. `scripts/checkpoint.py check <dir>` — must show no `running` job you just
   stopped and no files newer than STATE.md. Then tell the user it is paused.

A memory-tool mirror (work_state etc.) is fine, but STATE.md is written first.

## 3. Resume (user says continue / resume, or the session was compacted)

Do these in order, before any new work:

1. `scripts/checkpoint.py check <dir>`. Read its whole output: task, phase,
   next, dead jobs, closed ports, files changed after the last checkpoint,
   ledger counts, unfinished lanes.
2. Re-read the **Task** verbatim and the ledgers (CANDIDATES.md, FINDINGS.md,
   verify/verdicts.md). Where the conversation summary disagrees with the files,
   the files win; a claim found only in the summary goes under `## Unverified`.
3. **Re-load the skill for the current phase** with the Skill tool (audit,
   verify, report, …). Compaction keeps a summary of a skill, not its rules —
   the gates (fresh verifier, PoC lint, verdicts.md) are lost unless re-read.
4. Lab: bring it up fresh with the recorded command and run its health check.
   Never assume a server from before the pause is still up or in the same state.
5. Jobs/lanes: every row not `done` is relaunched from its `relaunch` value.
   A lane is relaunched with its saved prompt plus: "Resume. Your progress so
   far is in lanes/<lane>.md; skip what it lists as covered; keep appending."
   Never write a new prompt from memory.
6. Files changed after STATE.md's timestamp were produced after the last
   checkpoint: inspect them and record what they mean before relying on them.
7. Re-run the `Next:` step from scratch; set `status: active`; update STATE.md.

## Rules

- No work after resume until steps 1–4 are done.
- A compaction counts as a resume: if you see a "continued from a previous
  conversation" summary, run section 3.
- Never mark a phase done in STATE.md without the artifact that proves it
  (verdicts.md block, evidence file, report path).
