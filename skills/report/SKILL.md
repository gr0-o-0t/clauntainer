---
name: report
description: Final engagement report: findings.json to findings/ (an index, one write-up folder per finding, report.json) (title, asset, weakness, CVSS, description, repro steps, impact, recommendation, attachments). Steps and fixes are re-run on a fresh lab by script before rendering; CVSS computed by script; Demonstrated/Inferred/Unproven tags. Use when the engagement is done and its findings need to be written up.
argument-hint: "<engagement-dir>"
---

# Report

Priorities, in this order: every claim backed by something that was run and
checked; then fewer tokens; then readability. Never skip a check to save tokens.

## Files

You write one file; scripts write the rest. Each output exists once.

    report/findings.json     you write it (the only hand-written file)
    report/checks.json       check.py writes it
    raw/<ID>-steps.txt       check.py: latest run of the manual steps
    raw/<ID>-exploit-output.txt   check.py: latest unpatched + patched exploit runs
    findings/                render.py builds it from scratch; never edit it
      README.md              the index: scope, summary, Reproducing the findings
                             (helpers, non-default settings), Ruled out, other
                             candidates, design notes
      report.json            the findings as data, with computed CVSS and check results
      lab/                   the lab, once
      <ID>-<slug>/README.md  the write-up; next to it the exploit, the fix and the
                             evidence at their workspace paths (poc/<ID>/..., raw/<ID>-...)
                             and raw/<ID>-verdict.md (verdict block + ledger rows)

Links in a write-up are relative to its folder; commands in it run from the
engagement root.

## Steps (from the engagement dir)

1. Write `report/findings.json`: schema and a full example in
   `references/findings-schema.md`, the bar for each part in
   `references/template.md`. Read both first.
2. `scripts/check.py steps report/findings.json`: runs every Demonstrated
   finding's manual steps on a fresh lab and compares the output with
   `expected` (dates, nonces and the step's `ignore` regexes masked).
3. Code audits: `scripts/check.py fix report/findings.json`: `git apply --check`,
   then the exploit on a fresh unpatched lab (must exit 0) and on a fresh lab
   with only that finding's diff (must exit 1), then `positive_control` (must
   exit 0). Attach `raw/<ID>-exploit-output.txt`. A fix that doesn't stop the
   exploit means the root cause is wrong or incomplete: go back to the
   analysis, not only the diff.
4. `scripts/render.py report/findings.json --title "<engagement>"`: checks the
   gates below, builds `findings/`, checks every link in it, and runs every
   shipped exploit on a fresh lab by the command its README prints. The work is
   done when this exits 0.

check.py prints one line per stage; read a raw log only when its check failed.
checks.json stores a fingerprint, so editing a step, exploit, diff, helper or
lab file after a pass makes render.py refuse until the check is re-run. The
lab's run-time output (`lab/run/`, `*.log`, `*.pid`) is not fingerprinted.

## What render.py refuses (no --draft)

- A missing required part, a missing attachment/fix_diff/exploit file, or
  internal jargon (lane, tier, nopriv, pass-1, GAIN, LEAD, verdict labels) in
  reader-facing text.
- A Demonstrated finding without: a TRUE_POSITIVE block in
  `verify/verdicts.md`; action + command + expected on every step;
  `root_cause.summary`; `exploit`; a current `check.py steps` PASS.
- In a code audit (`source` set), also: `fix_diff`, `root_cause.code`,
  `reproduce.up` and `reproduce.non_default_settings`, a current `check.py fix`
  PASS, and its output file in `attachments`.
- A hand-written `severity` that disagrees with the vector, or an `S:C` vector
  without `scope_change`.
- A verdict without BOUNDARY / INTENT / REACHABILITY, INTENT documented,
  REACHABILITY unreachable, or a legitimate equivalent with no DELTA.
- A wrong OWASP 2021 name; a related advisory without `calibration`, or a
  metric differing from it without a reason; a simulating exploit without
  `simulated_preconditions`, or those with AC:L and no `ac_justification`
  (findings-schema.md).
- A `chain` finding with an unknown member, no new member, no score gain over
  its members, AC:L with an AC:H member, or a member's simulated state dropped.
- After building: a broken relative link (file or `#anchor`); a shipped script
  in any folder that fails its syntax check or climbs from its own dir to
  `src/`; or a shipped exploit that does not end RESULT: VULNERABLE with exit 0.

It warns (does not refuse) when impact names an endpoint or file no step,
exploit or DEMONSTRATED_PATHS ran, unless the sentence says "could".

`--submission` also builds `submission/`: one self-contained folder per
Demonstrated finding (write-up with the lab section inlined, exploit, fix,
evidence, `lab/`), without ledger, ruled-out or verdict files, and with the
jargon gate run over it. Send vendors that, one folder per report.

`--draft` builds anyway under a DRAFT banner, writes no report.json and runs
no shipped exploits; a draft is never the final report.

## Rules

- Every finding must be CONFIRMED (verify skill). Inferred/Unproven rows may
  appear, tagged; the summary separates them from demonstrated findings.
  NOT_A_VULN verdicts go in `ruled_out`, not in findings.
- Severity, PR and description use the verifier's lowest role and attacker
  gain, not the finder's. Pass the vector; never write a score. Derive it from
  preconditions (auth level, network position), not the vulnerability category.
- No secrets: mask real cookies/tokens in commands, expected output and
  attachments (`eyJhbGciOi...MASKED...`).
- Long analysis goes in `audit_notes` (kept in report.json, not rendered).
