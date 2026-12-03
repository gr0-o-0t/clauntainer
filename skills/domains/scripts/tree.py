#!/usr/bin/env python3
"""Browse the domain playbook tree without reading node bodies.

usage: tree.py [NODE] [--depth N]     list NODE's subtree (default: roots), one line per node
       tree.py --check                validate every node (CI / after editing the tree)

A node is a directory under tree/ holding NODE.md with frontmatter
`name: <path relative to tree/>` and `when: <one line: signals that it applies>`.
Leaves (no child directories) hold the hunt checklist; inner nodes hold triage
for their subtree. Output: `<path>  [leaf]  <when>`, indented by depth.
"""
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tree")


def meta(d):
    """Frontmatter dict of d/NODE.md ({} when missing or malformed)."""
    p = os.path.join(d, "NODE.md")
    if not os.path.isfile(p):
        return {}
    m = re.match(r"---\n(.*?)\n---\n", open(p).read(), re.S)
    if not m:
        return {}
    return dict(re.findall(r"^(\w+):\s*(.*)$", m.group(1), re.M))


def children(d):
    return sorted(c for c in os.listdir(d) if os.path.isdir(os.path.join(d, c)) and not c.startswith("."))


def show(rel, depth, indent=0):
    d = os.path.join(ROOT, rel)
    for c in children(d):
        crel = os.path.join(rel, c) if rel else c
        cd = os.path.join(ROOT, crel)
        leaf = "  [leaf]" if not children(cd) else ""
        print(f"{'  ' * indent}{crel}{leaf}  {meta(cd).get('when', '(no when: line)')}")
        if depth > 1:
            show(crel, depth - 1, indent + 1)


def check():
    bad = 0
    for d, dirs, _ in os.walk(ROOT):
        dirs[:] = [x for x in dirs if not x.startswith(".")]
        rel = os.path.relpath(d, ROOT)
        if rel == ".":
            continue
        m = meta(d)
        if not m:
            print(f"{rel}: missing NODE.md or its --- frontmatter ---"); bad += 1; continue
        if m.get("name") != rel:
            print(f"{rel}: name is {m.get('name')!r}, expected {rel!r}"); bad += 1
        if not m.get("when", "").strip():
            print(f"{rel}: empty when: line"); bad += 1
    print(f"check: {bad} problem(s)" if bad else "check: tree ok")
    return 1 if bad else 0


def main(argv):
    if "-h" in argv or "--help" in argv:
        print(__doc__.strip()); return 0
    if "--check" in argv:
        return check()
    depth = 1
    if "--depth" in argv:
        i = argv.index("--depth"); depth = int(argv[i + 1]); del argv[i:i + 2]
    rel = argv[0].strip("/") if argv else ""
    if rel and not os.path.isfile(os.path.join(ROOT, rel, "NODE.md")):
        print(f"no such node: {rel} (run tree.py with no args for the roots)", file=sys.stderr); return 2
    if rel and not children(os.path.join(ROOT, rel)):
        print(f"{rel} is a leaf: read {os.path.normpath(os.path.join(ROOT, rel, 'NODE.md'))}"); return 0
    show(rel, depth)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
