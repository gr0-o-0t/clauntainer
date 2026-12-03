---
name: scan
description: Nuclei vulnerability scanning for the engagement's targets: tech/vuln/full presets, JSONL output, severity-sorted hits, template auto-update. Use when asked to run a vuln scan, check for known CVEs, or after recon has produced the target list.
argument-hint: "-l <targets.txt> --preset tech|vuln|full [--tags t1,t2] [--severity high,medium]"
---

# Scan

Input: a target list (one URL or host:port per line). Build it from recon if it
doesn't exist: `awk -F'\t' '{print $1}' <engagement>/recon/web.tsv > scan/targets.txt`.

## Preset ladder (run in this order)

1. **tech** — `scripts/nuclei.sh -l scan/targets.txt --preset tech` — fast:
   technologies, misconfigurations, exposures. Always run first.
2. **vuln** — `--preset vuln` — vulnerability + CVE + technology templates.
3. **full** — `--preset full` — everything; only on a small target set or when
   1–2 found nothing.

Add `--severity high,medium` to cut noise on large targets; add `--tags ...` for
a focused pass — see `references/nuclei-tags.md`.

## Output

- raw: `scan/raw/nuclei.jsonl` (query with jq; never cat)
- hits: `scan/hits.md` — sorted severity → host; this table is the working set
- next: every row in `scan/hits.md` goes through the **verify** skill before it
  becomes a finding

## Rules

- Templates auto-update once per engagement dir (`nuclei -ut`, marker file in
  `scan/raw/`). Skip with `--no-update`.
- The wrapper rejects context-exploding flags; if a finding needs a deeper pass,
  narrow with `--tags` instead of re-running `full`.
- No hits is a result: record the empty scan in FINDINGS.md so it isn't
  re-run later.
