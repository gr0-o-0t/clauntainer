#!/usr/bin/env python3
"""Deterministic crash triage for a fuzz campaign.

usage: triage.py <audit-dir> <surface>

- replays every crash artifact in fuzz/<surface>/crashes/ with the campaign's
  replay template (meta.json "replay"; {seed} -> crash file), 3x to verify
- parses sanitizer output: bug class, SUMMARY line, first target frames
- dedup key = sha1(bug_type|frame0|frame1); the SMALLEST repro per key becomes
  crashes/<hash8>-<class>/seed, the others move to its dups/
- verified = crashed 3/3 runs (30 s timeout each)
- output: triage/dedup.json + crashes/<hash8>-<class>/{seed, report.txt, bt.txt}
- appends one LEAD row per unique crash to the audit dir's CANDIDATES.md
- prints a short summary table; never dumps full reports
"""
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys

# frames in these symbols are runtime noise, not target code
FRAME_BLACKLIST = re.compile(
    r"sanitizer_common|asan_internal|__asan|_interceptor|__interceptor|"
    r"libc_start_main|__libc_start|_start\b|libgcc|clone\b|__clone", re.I)

BUG_TYPE = re.compile(r"^==\d+==ERROR: (?:AddressSanitizer|LeakSanitizer): (\S[^\n]*)", re.M)
UBSAN_ERR = re.compile(r"runtime error: ([^\n]+)", re.M)
SUMMARY = re.compile(r"^SUMMARY: (?:AddressSanitizer|LeakSanitizer): ([a-z-]+) ([^\n]*)", re.M)
FRAMES = re.compile(r"^\s*#(\d) 0x[0-9a-f]+ in (.+?)(?: \((.+?)\))?\s*$", re.M)
SEGV_ACCESS = re.compile(r"The signal is caused by a (READ|WRITE) memory access", re.M)


# symbolized frames need llvm-symbolizer (nix clang does not put it on PATH)
subprocess.run(["need", "llvm-symbolizer"], check=False)
ENV = {**os.environ, "ASAN_SYMBOLIZER_PATH": shutil.which("llvm-symbolizer") or "",
       "ASAN_OPTIONS": "abort_on_error=1:print_stacktrace=1:detect_leaks=0:symbolize=1",
       "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1"}


def run(cmd, cwd, timeout=30):
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, timeout=timeout, text=True,
                           errors="replace", env=ENV)
        return p.returncode, p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        return "timeout", ""
    except FileNotFoundError as e:
        return "missing", str(e)


def is_crash(rc, out):
    if rc in (77, 139, 134):
        return True
    if rc == "missing":
        return False
    return bool(BUG_TYPE.search(out) or "runtime error:" in out or "deadly signal" in out)


def split_frame(fnloc):
    # ASAN prints "#N 0xADDR in FUNC SRC:LINE" (module part absent) — the
    # FRAMES regex then captures "FUNC SRC:LINE" as one group. Split it.
    m = re.match(r"^(.*?)\s+(\S+:\d+)$", fnloc)
    if m:
        return m.group(1).strip(), m.group(2)
    return fnloc.strip(), ""


def parse_report(out):
    m = BUG_TYPE.search(out) or SUMMARY.search(out)
    if m:
        bug = m.group(1).split(" on address")[0].strip()
    else:
        ub = UBSAN_ERR.search(out)
        bug = (ub.group(1).split(" cannot be represented")[0].strip()
               if ub else ("segv" if "SEGV" in out else "crash"))
    frames = []
    for f in FRAMES.finditer(out):
        fn, loc_ = split_frame(f.group(2))
        if f.group(3):  # module part, e.g. (libc.so.6+0x...)
            loc_ = f"{loc_} ({f.group(3)})".strip()
        frames.append((f.group(1), fn, loc_))
    # match on fn AND location: sanitizer frames read as plain function names
    # (memcpy, operator new) but live in src/libsanitizer/...
    target = [(n, fn, loc_) for n, fn, loc_ in frames
              if not FRAME_BLACKLIST.search(f"{fn} {loc_}")]
    f0 = f"{target[0][1]} {target[0][2]}".strip() if target else (frames[0][1] if frames else "?")
    f1 = f"{target[1][1]} {target[1][2]}".strip() if len(target) > 1 else ""
    # ledger location: the target frame's file:line (basename), not the ASAN
    # SUMMARY line (which is the interceptor, e.g. memcpy in sanitizer_common)
    summ = SUMMARY.search(out)
    if target and target[0][2]:
        fl = re.search(r"(\S+?/)?([^/\s]+:\d+)$", target[0][2])
        loc = fl.group(2) if fl else target[0][2]
    else:
        loc = (summ.group(2).strip() if summ
               else bug + (SEGV_ACCESS.search(out).group(1) if SEGV_ACCESS.search(out) else ""))
    key = hashlib.sha1(f"{bug}|{f0}|{f1}".encode()).hexdigest()
    return bug, loc, key[:8], f0, f1


def main():
    if len(sys.argv) != 3 or "-h" in sys.argv or "--help" in sys.argv:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    audit, surface = os.path.abspath(sys.argv[1]), sys.argv[2]
    cam = os.path.join(audit, "fuzz", surface)
    meta_path = os.path.join(cam, "meta.json")
    if not os.path.isfile(meta_path):
        print(f"no campaign: {meta_path}", file=sys.stderr)
        return 1
    meta = json.load(open(meta_path))
    replay = meta.get("replay") or ""
    harness = meta.get("harness") or ""
    if not replay:
        # default: first word of the harness command takes the seed as last arg
        first = harness.split()
        if not first:
            print("meta.json has neither replay nor harness", file=sys.stderr)
            return 1
        replay = f"{first[0]} {{seed}}"
    replay = replay.replace("{seed}", "@SEED@")

    crashdir = os.path.join(cam, "crashes")
    triagedir = os.path.join(cam, "triage")
    os.makedirs(triagedir, exist_ok=True)
    dedup_path = os.path.join(triagedir, "dedup.json")
    dedup = json.load(open(dedup_path)) if os.path.isfile(dedup_path) else {}

    candidates = []
    if os.path.isdir(crashdir):
        for name in sorted(os.listdir(crashdir)):
            p = os.path.join(crashdir, name)
            if os.path.isfile(p) and not re.match(r"^[0-9a-f]{8}-", name):
                candidates.append(p)

    unique, skipped, flaky = [], 0, 0
    for seed in candidates:
        seed = os.path.abspath(seed)   # replay runs with cwd=$cam, not the audit dir
        rc, out = run(["bash", "-c", replay.replace("@SEED@", seed)], cam)
        if not is_crash(rc, out):
            skipped += 1
            continue
        ok = 0
        for _ in range(2):  # two more runs; first already done
            rc2, out2 = run(["bash", "-c", replay.replace("@SEED@", seed)], cam)
            if is_crash(rc2, out2):
                ok += 1
        if ok < 2:
            flaky += 1
            continue
        bug, loc, h8, f0, f1 = parse_report(out)
        size = os.path.getsize(seed)
        if h8 in dedup:
            # duplicate: keep the smallest repro as the crash's seed, park the rest
            dst = os.path.join(audit, os.path.dirname(dedup[h8]["repro"]))
            dups = os.path.join(dst, "dups")
            os.makedirs(dups, exist_ok=True)
            if size < dedup[h8]["size"]:
                os.replace(os.path.join(dst, "seed"),
                           os.path.join(dups, f"seed-{dedup[h8]['size']}b"))
                os.replace(seed, os.path.join(dst, "seed"))
                with open(os.path.join(dst, "report.txt"), "w") as f:
                    f.write(out)
                dedup[h8]["size"] = size
            else:
                os.replace(seed, os.path.join(dups, os.path.basename(seed)))
            skipped += 1
            continue
        dst = os.path.join(crashdir, f"{h8}-{re.sub(r'[^a-z0-9-]', '-', bug)[:24]}")
        os.makedirs(dst, exist_ok=True)
        os.replace(seed, os.path.join(dst, "seed"))
        with open(os.path.join(dst, "report.txt"), "w") as f:
            f.write(out)
        # backtrace under gdb (replay must be a plain command line for this)
        argv = shlex.split(replay.replace("@SEED@", os.path.join(dst, "seed")))
        rc_bt, bt = run(["gdb", "-q", "-batch", "-ex", "set pagination off", "-ex", "run",
                         "-ex", "bt", "--args", *argv], cam, timeout=120)
        if rc_bt != "missing":
            with open(os.path.join(dst, "bt.txt"), "w") as f:
                f.write(bt)
        dedup[h8] = {"class": bug, "location": loc, "size": size,
                     "repro": os.path.relpath(os.path.join(dst, "seed"), audit),
                     "frame0": f0, "frame1": f1, "verified": "3/3"}
        unique.append((h8, bug, loc, size, f0))

    with open(dedup_path, "w") as f:
        json.dump(dedup, f, indent=1)

    # CANDIDATES.md ledger rows
    if unique:
        ledger = os.path.join(audit, "CANDIDATES.md")
        with open(ledger, "a") as f:
            for h8, bug, loc, _size, f0 in unique:
                f.write(f"| F-{h8} | fuzz:{surface} | {loc} | {bug} | LEAD | repro: fuzz/{surface}/crashes/{h8}-*/seed |\n")

    if not candidates:
        print(f"[triage] {surface}: no crash artifacts in {crashdir}")
        return 0
    print(f"[triage] {surface}: {len(candidates)} artifact(s), "
          f"{len(unique)} unique, {skipped} dup/clean, {flaky} flaky")
    for h8, bug, loc, _size, f0 in unique:
        print(f"  F-{h8}  {bug:<28} {dedup[h8]['size']:>6}B  {loc}  frame0={f0}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
