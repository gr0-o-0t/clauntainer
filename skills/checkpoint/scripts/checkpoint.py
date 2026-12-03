#!/usr/bin/env python3
"""Workspace checkpoint for pause/resume (see ../SKILL.md).

usage:
  checkpoint.py init  <workspace-dir> --task "<user's request, verbatim>"
  checkpoint.py check <workspace-dir>     reconcile STATE.md against the disk
  checkpoint.py hint  [root]              for the SessionStart hook: find STATE.md
                                          files under root (default cwd) and say
                                          how to resume

check prints: task, status, phase/next, jobs (pid alive? port open? output
present?), files modified after STATE.md, ledger counts, unfinished lanes.
"""
import datetime
import glob
import os
import re
import socket
import sys

TEMPLATE = """# STATE
updated: {now}
status: active

## Task (verbatim)
{task}

## Phase
Phase: setup
Next: <one concrete action>

## Lab
Up: <command that builds a fresh lab>
Check: <command that proves it is healthy>

## Jobs
| id | kind | status | pid | port | output | relaunch |
|---|---|---|---|---|---|---|

## Decisions / dead ends

## Unverified
"""

SKIP_DIRS = {".git", "src", "node_modules", "vendor", "__pycache__", "corpus"}
LEDGER_STATES = ["LEAD", "CONFIRMED", "FP", "DEAD", "PARKED", "NOT_A_VULN"]


def section(text, name):
    m = re.search(rf"^## {re.escape(name)}[^\n]*\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    return m.group(1).strip() if m else ""


def table_rows(block):
    lines = [ln for ln in block.splitlines() if ln.strip().startswith("|")]
    if len(lines) < 2:
        return []
    head = [c.strip().lower() for c in lines[0].strip().strip("|").split("|")]
    rows = []
    for ln in lines[2:]:
        cells = [c.strip() for c in ln.strip().strip("|").split("|")]
        rows.append(dict(zip(head, cells)))
    return rows


def pid_alive(pid):
    return pid.isdigit() and os.path.exists(f"/proc/{pid}")


def port_open(port):
    if not port.isdigit():
        return None
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", int(port))) == 0


def newer_files(ws, since, limit=25):
    out = []
    for root, dirs, files in os.walk(ws):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        if root[len(ws):].count(os.sep) >= 4:
            dirs[:] = []
        for f in files:
            p = os.path.join(root, f)
            try:
                mt = os.path.getmtime(p)
            except OSError:
                continue
            if mt > since and f != "STATE.md":
                out.append((mt, os.path.relpath(p, ws)))
    out.sort(reverse=True)
    return out[:limit], len(out)


def cmd_init(ws, task):
    path = os.path.join(ws, "STATE.md")
    if os.path.exists(path):
        print(f"exists, not overwritten: {path}")
        return 0
    os.makedirs(ws, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    with open(path, "w") as f:
        f.write(TEMPLATE.format(now=now, task=task.strip()))
    print(f"created {path}")
    return 0


def cmd_check(ws):
    path = os.path.join(ws, "STATE.md")
    if not os.path.isfile(path):
        print(f"no STATE.md in {ws} — run init, then rebuild state from the ledgers")
        return 1
    text = open(path).read()
    st_mtime = os.path.getmtime(path)
    status = re.search(r"^status:\s*(.+)$", text, re.M)
    phase = section(text, "Phase")
    print(f"== STATE.md (written {datetime.datetime.fromtimestamp(st_mtime):%Y-%m-%d %H:%M}, "
          f"status: {status.group(1).strip() if status else '?'})")
    print("\n-- Task (verbatim) --\n" + (section(text, "Task (verbatim)") or "(missing!)"))
    print("\n-- Phase --\n" + (phase or "(missing!)"))
    lab = section(text, "Lab")
    if lab:
        print("\n-- Lab --\n" + lab)

    jobs = table_rows(section(text, "Jobs"))
    print(f"\n-- Jobs ({len(jobs)}) --")
    for j in jobs:
        st = j.get("status", "?")
        notes = []
        pid, port, outp = j.get("pid", ""), j.get("port", ""), j.get("output", "").strip("` ")
        if pid.isdigit():
            notes.append("pid alive" if pid_alive(pid) else "pid DEAD")
        po = port_open(port)
        if po is not None:
            notes.append(f"port {port} {'open' if po else 'CLOSED'}")
        if outp:
            op = os.path.join(ws, outp)
            notes.append(f"output {'present' if os.path.exists(op) else 'MISSING'}")
        flag = ""
        if st in ("running", "active") and any(n.endswith(("DEAD", "CLOSED")) for n in notes):
            flag = "  <-- recorded running but not running: relaunch"
        elif st == "done" and "output MISSING" in notes:
            flag = "  <-- done but its output is gone: re-run"
        print(f"  {j.get('id', '?')} [{j.get('kind', '?')}] {st}: {', '.join(notes) or '-'}"
              f"{flag}\n      relaunch: {j.get('relaunch', '') or '(none recorded!)'}")

    lanes = sorted(glob.glob(os.path.join(ws, "lanes", "*.prompt.md")))
    if lanes:
        print(f"\n-- Lanes ({len(lanes)}) --")
        for pf in lanes:
            name = os.path.basename(pf)[: -len(".prompt.md")]
            prog = os.path.join(ws, "lanes", name + ".md")
            if not os.path.isfile(prog):
                print(f"  {name}: no progress file — relaunch from its prompt")
                continue
            body = open(prog).read()
            done = bool(re.search(r"^\s*DONE\b", body, re.M))
            print(f"  {name}: {'DONE' if done else 'UNFINISHED — relaunch with resume note'} "
                  f"({len(body.splitlines())} progress lines)")

    for ledger in ("CANDIDATES.md", "FINDINGS.md"):
        lp = os.path.join(ws, ledger)
        if os.path.isfile(lp):
            t = open(lp).read()
            counts = {s: len(re.findall(rf"\|\s*{s}\s*\|", t)) for s in LEDGER_STATES}
            print(f"\n-- {ledger}: " + ", ".join(f"{k} {v}" for k, v in counts.items() if v))
    vp = os.path.join(ws, "verify", "verdicts.md")
    if os.path.isfile(vp):
        vs = re.findall(r"^\s*VERDICT:\s*([A-Z_]+)", open(vp).read(), re.M)
        print(f"-- verify/verdicts.md: {len(vs)} verdict(s): "
              + ", ".join(f"{v} {vs.count(v)}" for v in sorted(set(vs))))
    else:
        print("-- verify/verdicts.md: none yet (nothing is CONFIRMED without it)")

    newer, total = newer_files(ws, st_mtime)
    if total:
        print(f"\n-- {total} file(s) changed AFTER the last checkpoint (newest first) --")
        for mt, p in newer:
            print(f"  {datetime.datetime.fromtimestamp(mt):%m-%d %H:%M}  {p}")
        print("  -> inspect these and record their meaning in STATE.md before relying on them")

    print("\nNext: follow the checkpoint skill's Resume steps (re-load the phase skill, "
          "fresh lab, relaunch from recorded specs, re-run `Next:`).")
    return 0


def cmd_hint(root):
    found = sorted(set(glob.glob(os.path.join(root, "STATE.md"))
                       + glob.glob(os.path.join(root, "*", "STATE.md"))
                       + glob.glob(os.path.join(root, "*", "*", "STATE.md"))))
    if not found:
        return 0
    print("This session was resumed or compacted. Workspace checkpoints found:")
    for f in found:
        m = re.search(r"^status:\s*(.+)$", open(f).read(), re.M)
        print(f"  {os.path.relpath(os.path.dirname(f), root) or '.'}  (status: {m.group(1).strip() if m else '?'})")
    print("Before any new work on one of these, load the checkpoint skill and follow its "
          "Resume steps, starting with: python3 ~/.claude/skills/checkpoint/scripts/checkpoint.py check <dir>")
    return 0


def main():
    a = sys.argv[1:]
    if not a or a[0] not in ("init", "check", "hint"):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    if a[0] == "hint":
        return cmd_hint(os.path.abspath(a[1] if len(a) > 1 else "."))
    if len(a) < 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    ws = os.path.abspath(a[1])
    if a[0] == "init":
        if len(a) < 4 or a[2] != "--task":
            print('usage: checkpoint.py init <dir> --task "<request>"', file=sys.stderr)
            return 2
        return cmd_init(ws, a[3])
    return cmd_check(ws)


if __name__ == "__main__":
    sys.exit(main())
