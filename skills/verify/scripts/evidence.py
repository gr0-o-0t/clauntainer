#!/usr/bin/env python3
"""Attach evidence files to a finding in the engagement ledger (FINDINGS.md).

usage:
  evidence.py attach <engagement-dir> <finding-id> <file>...
  evidence.py list <engagement-dir>
  evidence.py check-poc <engagement-dir> <poc-file>...

check-poc: the attack phase (lines after the first comment containing ATTACK)
must not use lab-only helpers (<dir>/lab-helpers.txt + defaults) or edit the
DB/filesystem directly; .sh files must also pass `bash -n` and
`shellcheck -x -S warning`, and every `source` must fail hard (`|| {...; exit 2; }`
or an earlier `set -e`). Exit 1 on any violation, with file:line.

- appends a markdown table (path, bytes, sha256) to <dir>/FINDINGS.md
- refuses paths outside the engagement dir (keeps the ledger portable)
- idempotent per (finding-id, file): re-attaching the same file is a no-op
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys

DEFAULT_HELPERS = ["nonce-for", "debug-auth"]
# direct state edits that a remote attacker cannot make
DIRECT_EDITS = [
    r"\$wpdb->(query|insert|update|delete|replace)\b",
    r"\b(DELETE\s+FROM|INSERT\s+INTO|UPDATE\s+\S+\s+SET|DROP\s+TABLE)\b",
    r"\bsqlite3\b", r"\bmysql\s+.*-e\b", r"\bpsql\b.*-c\b",
    r"\bwp\s+(eval|db|option|post\s+meta|user)\b",
    r"wp-load\.php", r"\bdocker\s+exec\b",
]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_poc(eng, files):
    helpers = list(DEFAULT_HELPERS)
    hf = os.path.join(eng, "lab-helpers.txt")
    if os.path.isfile(hf):
        helpers += [ln.strip() for ln in open(hf) if ln.strip() and not ln.startswith("#")]
    pats = [(re.compile(re.escape(h)), f"lab-only helper '{h}'") for h in helpers]
    pats += [(re.compile(p, re.I), "direct DB/file edit") for p in DIRECT_EDITS]
    bad = 0
    for p in files:
        path = p if os.path.isfile(p) else os.path.join(eng, p)
        if not os.path.isfile(path):
            print(f"missing file: {p}", file=sys.stderr)
            return 1
        if path.endswith(".sh"):
            set_e = False  # a `source` that can fail silently lets same-named system commands run
            for i, ln in enumerate(open(path, errors="replace"), 1):
                st = ln.strip()
                set_e = set_e or bool(re.match(r"set\s+-[a-zA-Z]*e", st))
                if re.match(r"(source|\.)\s+\S", st) and not set_e and "||" not in st:
                    print(f"{p}:{i}: source without a guard; add "
                          "`|| { echo \"SETUP ERROR: cannot load <file>\"; exit 2; }`")
                    bad += 1
            for cmd in (["bash", "-n", path], ["shellcheck", "-x", "-S", "warning", "-f", "gcc", path]):
                if not shutil.which(cmd[0]):
                    print(f"{p}: {cmd[0]} is not installed (need {cmd[0]})")
                    bad += 1
                    continue
                r = subprocess.run(cmd, capture_output=True, text=True)
                if r.returncode:
                    print(f"{p}: {cmd[0]}: {(r.stdout + r.stderr).strip().splitlines()[0][:160]}")
                    bad += 1
        lines = open(path, errors="replace").read().splitlines()
        start = next((i for i, ln in enumerate(lines)
                      if "ATTACK" in ln and re.match(r"\s*(#|//|--|/\*|\*)", ln)), None)
        if start is None:
            print(f"{p}: no ATTACK marker — add a comment line '# --- ATTACK ---' where the attacker's actions start")
            bad += 1
            continue
        for i in range(start + 1, len(lines)):
            for rx, why in pats:
                if rx.search(lines[i]):
                    print(f"{p}:{i + 1}: {why}: {lines[i].strip()[:120]}")
                    bad += 1
                    break  # one report per line
    if bad:
        print(f"check-poc: {bad} problem(s). Redo those steps the way the attacker really would.")
        return 1
    print(f"check-poc: {len(files)} file(s) clean")
    return 0


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("attach", "list", "check-poc"):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    cmd, eng = sys.argv[1], os.path.abspath(sys.argv[2])
    if not os.path.isdir(eng):
        print(f"not a dir: {eng}", file=sys.stderr)
        return 1
    ledger = os.path.join(eng, "FINDINGS.md")
    existing = open(ledger).read() if os.path.isfile(ledger) else ""

    if cmd == "list":
        print(existing or "(empty)")
        return 0
    if cmd == "check-poc":
        if len(sys.argv) < 4:
            print("no files given", file=sys.stderr)
            return 2
        return check_poc(eng, sys.argv[3:])

    fid = sys.argv[3]
    files = sys.argv[4:]
    if not files:
        print("no files given", file=sys.stderr)
        return 2

    base = os.path.realpath(eng)
    rows = []
    for p in files:
        if not os.path.isfile(p) and not os.path.isfile(os.path.join(base, p)):
            print(f"missing file: {p} (looked in cwd and {base})", file=sys.stderr)
            return 1
        rp = os.path.realpath(p if os.path.isfile(p) else os.path.join(base, p))
        if not (rp == base or rp.startswith(base + os.sep)):
            print(f"evidence must live inside the engagement dir: {p}", file=sys.stderr)
            return 1
        rows.append((os.path.relpath(rp, base), os.path.getsize(rp), sha256(rp)))

    # idempotency: skip files already listed under this finding's section
    listed = set()
    m = re.search(rf"^## {re.escape(fid)} — evidence\n(.*?)(?=^## |\Z)", existing, re.M | re.S)
    if m:
        for ln in m.group(1).splitlines():
            parts = [c.strip() for c in ln.strip("|").split("|")]
            if parts and parts[0] and not parts[0].startswith(("file", "---")):
                listed.add(parts[0])
    new = [r for r in rows if r[0] not in listed]
    if not new:
        print(f"{fid}: all {len(rows)} file(s) already attached")
        return 0

    block = [f"\n## {fid} — evidence", "", "| file | bytes | sha256 |", "|---|---|---|"]
    block += [f"| {r[0]} | {r[1]} | {r[2]} |" for r in new]
    with open(ledger, "a") as f:
        f.write("\n".join(block) + "\n")
    print(f"{fid}: attached {len(new)} file(s) -> {ledger}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
