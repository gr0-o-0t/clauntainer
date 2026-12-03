#!/usr/bin/env python3
"""List the project's published advisories that are still open in the tested version.

usage: open-advisories.py <audit-dir> --version X.Y.Z [--package NAME]

Reads raw/calibration/advisories.json (calibrate.sh list writes it) and prints
one row per advisory whose vulnerable_version_range for the package matches
the tested version: these are known bugs present in the build under test, and
so candidate links for chaining (references/chaining.md). Advisories already
fixed in the tested version are not chain links. --package defaults to the
repo name in .audit.json. Ranges are npm/GitHub style: "< 2.49.2",
">= 1.0.0, < 1.5.3", "= 1.2.3".
"""
import argparse
import json
import os
import re
import sys


def ver(s):
    """'2.50.0-408' -> (2, 50, 0); pre-release/build tags are ignored."""
    return tuple(int(x) for x in re.findall(r"\d+", s.split("-")[0].split("+")[0])[:3])


def in_range(v, rng):
    ops = {"<": lambda a, b: a < b, "<=": lambda a, b: a <= b, ">": lambda a, b: a > b,
           ">=": lambda a, b: a >= b, "=": lambda a, b: a == b}
    for part in rng.split(","):
        m = re.match(r"\s*(<=|>=|<|>|=)?\s*v?([\d][\w.\-+]*)\s*$", part)
        if not m:
            raise ValueError(f"cannot read range {rng!r}")
        if not ops[m.group(1) or "="](v, ver(m.group(2))):
            return False
    return True


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("audit_dir")
    ap.add_argument("--version", required=True, help="version of the tested build, e.g. 2.50.0")
    ap.add_argument("--package", help="package name in the advisories (default: repo from .audit.json)")
    a = ap.parse_args()
    path = os.path.join(a.audit_dir, "raw", "calibration", "advisories.json")
    if not os.path.isfile(path):
        sys.exit(f"no {path}: run calibrate.sh <audit-dir> list first")
    pkg = a.package
    if not pkg:
        meta = os.path.join(a.audit_dir, ".audit.json")
        pkg = json.load(open(meta))["repo"] if os.path.isfile(meta) else None
    if not pkg:
        sys.exit("pass --package (no .audit.json repo name)")
    v = ver(a.version)
    rows, unread = [], []
    for adv in json.load(open(path)):
        if adv.get("withdrawn_at"):
            continue
        for vuln in adv.get("vulnerabilities") or []:
            if (vuln.get("package") or {}).get("name") != pkg or not vuln.get("vulnerable_version_range"):
                continue
            try:
                hit = in_range(v, vuln["vulnerable_version_range"])
            except ValueError:
                unread.append(f"{adv.get('ghsa_id')}: {vuln['vulnerable_version_range']}")
                continue
            if hit:
                sev = adv.get("cvss_severities") or {}
                vec = next((sev[k]["vector_string"] for k in ("cvss_v3", "cvss_v4")
                            if (sev.get(k) or {}).get("vector_string")), "")
                rows.append((adv.get("ghsa_id"), vuln["vulnerable_version_range"], vec,
                             (adv.get("summary") or "")[:90]))
                break
    print(f"{len(rows)} advisory(ies) open in {pkg} {a.version}")
    if rows:
        print("| advisory | vulnerable range | vector | summary |\n|---|---|---|---|")
        for r in rows:
            print("| " + " | ".join(r) + " |")
    for u in unread:
        print(f"WARNING cannot read range, check by hand: {u}", file=sys.stderr)


if __name__ == "__main__":
    main()
