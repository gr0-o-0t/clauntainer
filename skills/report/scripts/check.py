#!/usr/bin/env python3
"""Run a report's reproduction on a fresh lab and record the results for render.py.

usage: check.py steps <findings.json> [--only ID ...]
       check.py fix   <findings.json> [--only ID ...]

steps: for each Demonstrated finding, start a fresh lab (reproduce.up), source
       reproduce.helpers, run every step's command in one shell, and compare the
       output with the step's "expected". Dates, long hex tokens (nonces,
       session ids) and the step's own "ignore" regexes are masked first;
       everything else must match exactly. Full log: raw/<ID>-steps.txt.
fix:   for each Demonstrated finding with a fix_diff: every `source` in the
       exploit and lab/*.sh fails hard (`|| { ...; exit 2; }`), bash -n +
       shellcheck on the exploit, `git apply --check` against the source checkout, then exploit on
       a fresh unpatched lab (must exit 0, last line RESULT: VULNERABLE), exploit
       on a fresh lab patched with this finding's diff only (must exit 1, RESULT:
       NOT VULNERABLE, and print the finding's fix_marker: the line naming the
       check that stopped it) and positive_control on that patched lab (must
       exit 0). A patched run without the fix_marker failed for some other
       reason (proxy blocked, setup broke) and is an ERROR, not a PASS.
       Exit 2 / SETUP ERROR, or a RESULT line that disagrees with the exit code,
       is an ERROR, never a pass or a fail. Full output (attach it):
       raw/<ID>-exploit-output.txt.

Commands run from the engagement dir (the parent of findings.json's dir).
Each log holds only the latest run (the date is in checks.json and the log).
Results go to checks.json next to findings.json, with a fingerprint of
everything the check depended on (steps or exploit + diff, helpers, lab/
except its run-time output: LAB_RUNTIME), so
render.py can refuse results that are stale. Prints one line per stage.
"""
import argparse
import datetime
import difflib
import fnmatch
import glob
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys

MASKS = [r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?",
         r"\b[0-9a-fA-F]{12,}\b"]
# What the lab writes while it runs (build logs, PIDs, applied-diff records, data):
# not part of the lab, so neither fingerprinted nor shipped.
LAB_RUNTIME = ("run", "*.log", "*.pid")


def lab_runtime(name):
    return any(fnmatch.fnmatch(name, pat) for pat in LAB_RUNTIME)


def load(findings_json):
    """(top-level dict, findings list); a bare list is findings with no top level."""
    data = json.load(open(findings_json))
    return ({}, data) if isinstance(data, list) else (data, data.get("findings", []))


def read_rel(eng, rel):
    p = os.path.join(eng, rel) if rel else None
    return open(p, "rb").read() if p and os.path.isfile(p) else b""


def fingerprint(eng, top, f, kind):
    """Hash of everything a steps/fix result depends on."""
    rep = top.get("reproduce", {})
    h = hashlib.sha256()
    h.update(json.dumps(rep, sort_keys=True).encode())
    h.update(read_rel(eng, rep.get("helpers")))
    lab = os.path.join(eng, "lab")
    for root, dirs, files in os.walk(lab):  # top-down; sorting dirs in place keeps the order fixed
        dirs[:] = sorted(d for d in dirs if not lab_runtime(d))
        for fn in sorted(files):
            if not lab_runtime(fn):
                h.update(fn.encode() + open(os.path.join(root, fn), "rb").read())
    if kind == "steps":
        h.update(json.dumps(f.get("steps_to_reproduce", []), sort_keys=True).encode())
    else:
        h.update(read_rel(eng, f.get("exploit")) + read_rel(eng, f.get("fix_diff")))
        h.update(json.dumps([f.get("positive_control", ""), f.get("fix_marker", "")]).encode())
    return h.hexdigest()


def run(eng, cmd, timeout=600):
    try:
        # one stream, in the order written, so the last line really is the last thing printed
        p = subprocess.run(["bash", "-c", cmd], cwd=eng, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True, timeout=timeout)
        return p.returncode, p.stdout
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        return 124, out + f"\n(timed out after {timeout}s)"


def lab_up(eng, top, diffs=()):
    up = top.get("reproduce", {}).get("up")
    if not up:
        return True, "no reproduce.up: using the running target"
    code, out = run(eng, " ".join([up, *map(shlex.quote, diffs)]))
    return code == 0, out.strip().splitlines()[-1] if out.strip() else f"exit {code}"


def mask(text, extra):
    for pat in MASKS + list(extra):
        text = re.sub(pat, "<masked>", text)
    return "\n".join(ln.rstrip() for ln in text.strip("\n").splitlines())


def check_steps(eng, top, f, log):
    steps = f.get("steps_to_reproduce") or []
    missing = [i for i, s in enumerate(steps, 1) if not (s.get("command") and s.get("expected"))]
    if not steps or missing:
        return "FAIL", f"step(s) {missing or 'none'} lack a command or expected output"
    ok, msg = lab_up(eng, top)
    if not ok:
        return "ERROR", f"lab did not start: {msg}"
    helpers = top.get("reproduce", {}).get("helpers")
    script = [f"source {shlex.quote(helpers)}"] if helpers else []
    for i, s in enumerate(steps, 1):
        script += [f"printf '\\n@@STEP {i}@@\\n'", s["command"]]
    code, out = run(eng, "\n".join(script))
    open(log, "w").write(out)
    parts = re.split(r"\n?@@STEP (\d+)@@\n", out)
    got = {int(parts[i]): parts[i + 1] for i in range(1, len(parts) - 1, 2)}
    for i, s in enumerate(steps, 1):
        want, have = mask(s["expected"], s.get("ignore", [])), mask(got.get(i, ""), s.get("ignore", []))
        if want != have:
            diff = list(difflib.unified_diff(want.splitlines(), have.splitlines(), "expected", "actual", lineterm="", n=0))
            return "FAIL", f"step {i} output differs:\n      " + "\n      ".join(diff[2:12])
    return "PASS", f"{len(steps)} steps match"


def unguarded_sources(path):
    """Line numbers that source a file without failing hard when it can't load.
    A helper file that failed to load lets the script call same-named system
    commands (login, step) and end with an exit code that reads as a result."""
    bad, set_e = [], False
    for i, ln in enumerate(open(path, errors="replace"), 1):
        s = ln.strip()
        if re.match(r"set\s+-[a-zA-Z]*e", s):
            set_e = True
        if re.match(r"(source|\.)\s+\S", s) and not set_e and "||" not in s:
            bad.append(i)
    return bad


def result_line(out):
    lines = [ln for ln in out.strip().splitlines() if ln.strip()]
    return lines[-1].strip() if lines else ""


def exploit_run(eng, top, f, diffs, out):
    """(state, line): state is VULNERABLE / NOT VULNERABLE / ERROR."""
    ok, msg = lab_up(eng, top, diffs)
    label = "patched" if diffs else "unpatched"
    if not ok:
        out.append(f"### {label}: lab did not start\n{msg}\n")
        return "ERROR", f"lab did not start: {msg}"
    code, text = run(eng, f"bash {shlex.quote(f['exploit'])}")
    line = result_line(text)
    out.append(f"### {label} build{' + ' + ' '.join(diffs) if diffs else ''}\n"
               f"$ bash {f['exploit']}\n{text.rstrip()}\n(exit {code})\n")
    if code == 0 and line.startswith("RESULT: VULNERABLE"):
        return "VULNERABLE", line
    if code == 1 and line.startswith("RESULT: NOT VULNERABLE"):
        return "NOT VULNERABLE", line
    return "ERROR", f"exit {code}, last line {line[:100]!r}"


def check_fix(eng, top, f, log):
    src = top.get("source")
    if not (src and f.get("exploit") and f.get("fix_diff")):
        return "FAIL", "needs top-level 'source' and the finding's 'exploit' and 'fix_diff'", {}
    if not top.get("reproduce", {}).get("up"):
        return "FAIL", "needs reproduce.up: a fix can only be checked on a lab", {}
    if not f.get("fix_marker"):
        return "FAIL", ("needs 'fix_marker': text the exploit prints on the patched build naming the check "
                        "that stopped it, e.g. 'blocked: target resolves to restricted IP'"), {}
    lab_sh = sorted(os.path.join("lab", n) for n in os.listdir(os.path.join(eng, "lab"))
                    if n.endswith(".sh")) if os.path.isdir(os.path.join(eng, "lab")) else []
    for sh in [f["exploit"]] + lab_sh:
        bad = unguarded_sources(os.path.join(eng, sh))
        if bad:
            return "FAIL", (f"{sh}:{bad[0]}: source without a guard; use "
                            "`source <file> || { echo \"SETUP ERROR: cannot load <file>\"; exit 2; }`"), {}
    code, out = run(eng, f"bash -n {shlex.quote(f['exploit'])}")
    if code:
        return "FAIL", f"bash -n: {out.strip()[:200]}", {}
    if not shutil.which("shellcheck"):
        return "ERROR", "shellcheck is not installed (need shellcheck)", {}
    code, out = run(eng, f"shellcheck -x -S warning -f gcc {shlex.quote(f['exploit'])}")
    if code:
        return "FAIL", f"shellcheck: {out.strip().splitlines()[0][:200]}", {}
    diff = os.path.abspath(os.path.join(eng, f["fix_diff"]))
    code, out = run(eng, f"git -C {shlex.quote(src)} apply --check {shlex.quote(diff)}")
    if code:
        return "FAIL", f"git apply --check: {out.strip()[:200]}", {}
    runs = []
    before, line_b = exploit_run(eng, top, f, (), runs)
    print(f"   unpatched: {line_b}")
    after, line_a = exploit_run(eng, top, f, (f["fix_diff"],), runs) if before == "VULNERABLE" else ("SKIPPED", "")
    if after == "NOT VULNERABLE" and f["fix_marker"] not in runs[-1]:
        after, line_a = "ERROR", (f"patched run printed RESULT: NOT VULNERABLE without the fix_marker "
                                  f"{f['fix_marker']!r}: it failed for another reason, not because of the fix")
    if after != "SKIPPED":
        print(f"   patched:   {line_a}")
    ctrl = None
    if after == "NOT VULNERABLE" and f.get("positive_control"):
        ctrl, text = run(eng, f["positive_control"])
        runs.append(f"### positive control on the patched build\n$ {f['positive_control']}\n{text.rstrip()}\n(exit {ctrl})\n")
        print(f"   control:   exit {ctrl}")
    open(log, "w").write(f"# {f['id']} exploit output, {datetime.datetime.now().isoformat(timespec='seconds')}\n\n"
                         + "\n".join(runs))
    detail = {"unpatched": before, "patched": after, "control_exit": ctrl}
    if "ERROR" in (before, after):
        return "ERROR", "setup error: " + (line_b if before == "ERROR" else line_a), detail
    if before != "VULNERABLE":
        return "FAIL", "the exploit does not succeed on the unpatched build", detail
    if after != "NOT VULNERABLE":
        return "FAIL", ("the fix does not stop the exploit: the root cause is wrong or incomplete; "
                        "fix the analysis, not only the diff"), detail
    if ctrl not in (None, 0):
        return "FAIL", "the positive control fails on the patched build: the fix breaks legitimate use", detail
    return "PASS", "fix stops the exploit" + (", legitimate use still works" if ctrl == 0 else ""), detail


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("kind", choices=("steps", "fix"))
    ap.add_argument("findings_json")
    ap.add_argument("--only", nargs="+", metavar="ID")
    a = ap.parse_args()

    base = os.path.dirname(os.path.abspath(a.findings_json))
    eng = os.path.dirname(base)
    top, findings = load(a.findings_json)
    checks_path = os.path.join(base, "checks.json")
    checks = json.load(open(checks_path)) if os.path.isfile(checks_path) else {}
    os.makedirs(os.path.join(eng, "raw"), exist_ok=True)

    todo = [f for f in findings if f.get("status") == "Demonstrated" and (not a.only or f.get("id") in a.only)]
    if a.kind == "fix":
        todo = [f for f in todo if f.get("fix_diff") or top.get("source")]
    failed = 0
    for f in todo:
        fid = f["id"]
        print(f"{fid} {a.kind}:")
        for old in glob.glob(os.path.join(eng, "raw", f"{fid}-{'steps' if a.kind == 'steps' else 'exploit-output'}*.txt")):
            os.remove(old)  # one log per finding and check: the latest run
        if a.kind == "steps":
            log = f"raw/{fid}-steps.txt"
            status, msg = check_steps(eng, top, f, os.path.join(eng, log))
            detail = {}
        else:
            log = f"raw/{fid}-exploit-output.txt"
            status, msg, detail = check_fix(eng, top, f, os.path.join(eng, log))
        print(f"   {status}: {msg}" + (f"  (log: {log})" if os.path.isfile(os.path.join(eng, log)) else ""))
        checks.setdefault(fid, {})[a.kind] = {
            "status": status, "message": msg.splitlines()[0], "date": datetime.date.today().isoformat(),
            "log": log if os.path.isfile(os.path.join(eng, log)) else None,
            "fingerprint": fingerprint(eng, top, f, a.kind), **detail}
        failed += status != "PASS"
    down = top.get("reproduce", {}).get("down")
    if down and todo:
        run(eng, down)
    with open(checks_path, "w") as fh:
        json.dump(checks, fh, indent=2)
        fh.write("\n")
    print(f"{len(todo) - failed}/{len(todo)} passed -> {os.path.relpath(checks_path, eng)}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
