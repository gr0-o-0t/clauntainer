"""Helpers render.py uses to build <workspace>/findings/. Not a command.

assemble()     one <ID>-<slug>/ folder per finding and per ledger candidate, with
               every artifact whose name carries the id (poc/F-001/, raw/F-001-*.txt)
               or that findings.json cites, at workspace-relative paths; lab/ once.
               Name matching skips archive*/ dirs (superseded material); a path
               findings.json cites explicitly is still copied.
               A candidate with no write-up gets a README with its ledger rows,
               verdict blocks and artifact list.
check_tree()   broken relative links (file or #anchor) in findings/README.md and
               every <folder>/README.md.
run_shipped()  runs each shipped exploit, on a fresh lab, by the command its
               README prints.
lint_shipped() every shipped script, in every folder (inferred and ruled-out
               ones too): syntax check, and no path climb from the script's own
               dir to src/ (scripts resolve src/ from the CWD, the engagement root).

Copies, never moves: the workspace stays intact.
"""
import os
import re
import shutil
import subprocess
import sys

SKIP_DIRS = {"findings", "submission", "report", "src", "vendor", "webroot", "env", "node_modules",
             ".git", ".venv", "__pycache__"}
ID_RE = re.compile(r"^[A-Z]+-[A-Z]*\d+$")
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
FENCE = re.compile(r"^[ \t]*```.*?^[ \t]*```[ \t]*$", re.M | re.S)


def strip_code(text):
    """Markdown without fenced blocks and `code spans` (links in code are not links)."""
    return re.sub(r"`[^`\n]*`", "", FENCE.sub("", text))


def anchors(text):
    """GitHub-style #anchors of a markdown file's headings."""
    heads = re.findall(r"^#{1,6}\s+(.*?)\s*$", FENCE.sub("", text), re.M)
    return {re.sub(r"[^\w\- ]", "", h.lower()).replace(" ", "-") for h in heads}


def check_tree(out):
    """['<file>: (<link>) <why>'] for broken relative links in the built findings/."""
    bad = []
    mds = [os.path.join(out, "README.md")] + sorted(
        os.path.join(out, d, "README.md") for d in os.listdir(out) if os.path.isfile(os.path.join(out, d, "README.md")))
    for md in filter(os.path.isfile, mds):
        here = os.path.dirname(md)
        for t in LINK_RE.findall(strip_code(open(md).read())):
            if re.match(r"[a-z][a-z0-9+.-]*:", t):  # http:, mailto:
                continue
            path, _, frag = t.partition("#")
            target = os.path.join(here, path) if path else md
            if not os.path.exists(target):
                bad.append(f"{os.path.relpath(md, out)}: ({t}) no such file")
            elif frag and (not os.path.isfile(target) or frag not in anchors(open(target).read())):
                bad.append(f"{os.path.relpath(md, out)}: ({t}) no heading for #{frag}")
    return bad


def slugify(s, n=6):
    words = re.findall(r"[a-z0-9]+", s.lower())
    return "-".join(words[:n]) or "untitled"


def id_key(i):
    """(prefix, letter, number) sort key; letter may be empty ('C-1' -> ('c','',1), 'C-A1' -> ('c','a',1))."""
    m = re.match(r"(.+?)-([A-Z]*)(\d+)$", i, re.I)
    return (m.group(1).lower(), m.group(2).lower(), int(m.group(3))) if m else (i.lower(), "", 0)


def id_pattern(fid):
    m = re.match(r"(.+?)-([A-Z]*)(\d+)$", fid, re.I)
    if not m:
        return re.compile(rf"(?<![a-z0-9]){re.escape(fid.lower())}(?![a-z0-9])")
    prefix, letter, num = m.groups()
    return re.compile(rf"(?<![a-z0-9]){prefix.lower()}[-_]?{letter.lower()}0*{int(num)}(?![0-9])", re.I)


def ledger_rows(path):
    """{id: [(header_cells, row_cells, raw_line)]} from markdown tables.

    A blank line does not end a ledger table: continuation rows reuse the
    file's last header unless the line itself is one (first cell "id").
    """
    rows, header, last_header = {}, None, None
    if not os.path.isfile(path):
        return rows
    for ln in open(path, encoding="utf-8", errors="replace"):
        if not ln.lstrip().startswith("|"):
            header = None
            continue
        cells = [c.strip() for c in ln.strip().strip("|").split("|")]
        if not cells:
            continue
        if cells[0].lower() == "id" or (header is None and last_header is None):
            header = [c.lower() for c in cells]
            last_header = header
            continue
        if header is None:
            header = last_header  # continuation of an earlier table
        if header and ID_RE.match(cells[0]):
            rows.setdefault(cells[0], []).append((header, cells, ln.rstrip()))
    return rows


def ledger(ws):
    """{id: [(source file, header, cells, raw)]} from CANDIDATES.md and FINDINGS.md."""
    out = {}
    for name in ("CANDIDATES.md", "FINDINGS.md"):
        for fid, rows in ledger_rows(os.path.join(ws, name)).items():
            out.setdefault(fid, []).extend((name, *r) for r in rows)
    return out


def verdict_blocks(path):
    """{id: [block text]} from verify/verdicts.md (blocks start at 'FINDING: <id>')."""
    blocks, cur, buf = {}, None, []
    if not os.path.isfile(path):
        return blocks

    def flush():
        if cur:
            blocks.setdefault(cur, []).append("\n".join(buf).rstrip())

    for ln in open(path, encoding="utf-8", errors="replace"):
        m = re.match(r"\s*FINDING:\s*(\S+)", ln)
        if m or ln.startswith("#"):
            flush()
            cur, buf = (m.group(1), [ln.rstrip()]) if m else (None, [])
        elif cur:
            buf.append(ln.rstrip())
    flush()
    return blocks


def cited_paths(f, ws):
    out = list(f.get("evidence", [])) + list(f.get("novelty_evidence", []))
    out += [a["path"] for a in f.get("attachments", []) if a.get("path")]
    out += [f[k] for k in ("fix_diff", "exploit") if f.get(k)]
    poc = f.get("poc")
    if isinstance(poc, dict):
        # machine-use fields and empty values are not paths; everything else is
        out += [v for k, v in poc.items() if k not in ("command", "marker") and isinstance(v, str) and v]
        poc = poc.get("command", "")
    if isinstance(poc, str):  # free-text command: keep only tokens that are real paths
        out += [t for t in poc.split("#")[0].split()
                if "/" in t and os.path.exists(os.path.join(ws, t))]
    return out


def tagged_paths(ws, pat):
    """Workspace-relative files/dirs whose basename carries the id."""
    hits = []
    for root, dirs, files in os.walk(ws):
        rel = os.path.relpath(root, ws)
        keep = []
        for d in dirs:
            p = os.path.join(rel, d) if rel != "." else d
            # archive*: superseded material kept on purpose; it must not ship next to the real exploit
            if d in SKIP_DIRS or d.startswith(("cal-webroot", "archive")) or os.path.islink(os.path.join(root, d)):
                continue
            if pat.search(d):
                hits.append(p)          # take the whole dir, don't descend
            else:
                keep.append(d)
        dirs[:] = keep
        for fn in files:
            if pat.search(fn):
                hits.append(os.path.join(rel, fn) if rel != "." else fn)
    return hits


def copy(ws, rel, dest_root):
    src = os.path.join(ws, rel)
    dst = os.path.join(dest_root, rel)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    if os.path.isdir(src):
        shutil.copytree(src, dst, symlinks=True, dirs_exist_ok=True)
    else:
        shutil.copy2(src, dst)


def assemble(ws, out, findings):
    """Fill out/ with lab/ and one folder per finding/candidate. findings: {id: finding}.
    Returns [{id, folder, title, status, writeup}] (writeup: True for findings.json entries)."""
    led = ledger(ws)
    verdicts = verdict_blocks(os.path.join(ws, "verify", "verdicts.md"))
    if os.path.isdir(os.path.join(ws, "lab")):
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from check import lab_runtime
        shutil.copytree(os.path.join(ws, "lab"), os.path.join(out, "lab"), symlinks=True,
                        ignore=lambda _, names: [n for n in names if lab_runtime(n)])
    ids = sorted(set(findings) | set(led), key=id_key)
    entries = []
    for fid in ids:
        f = findings.get(fid)
        rows = led.get(fid, [])
        title, status = (f.get("title", ""), f.get("status", "")) if f else ("", "")
        for _, header, cells, _ in rows:
            col = dict(zip(header, cells))
            title = title or col.get("title") or col.get("class") or (cells[1] if len(cells) > 1 else "")
            status = status or col.get("status", "")
        folder = f"{fid}-{slugify(title)}"
        dest = os.path.join(out, folder)
        os.makedirs(dest)
        rels, missing = [], []
        for rel in tagged_paths(ws, id_pattern(fid)) + (cited_paths(f, ws) if f else []):
            rel = os.path.normpath(rel)
            # normpath("") is ".": an empty cited path must never mean "the whole workspace"
            if rel in (".",) or rel in rels or rel == os.path.join("verify", "verdicts.md"):
                continue
            if os.path.exists(os.path.join(ws, rel)):
                copy(ws, rel, dest)
                rels.append(rel)
            else:
                missing.append(rel)
        if missing:
            print(f"WARNING {fid}: cited but missing: {', '.join(missing)}", file=sys.stderr)
        if not f:  # a lead with no write-up: its README is the internal record
            R = [f"# {fid}: {title}", "", f"Status: {status or 'unknown'}", ""]
            if rows:
                R += ["## Ledger", ""] + [f"{src}:  \n{raw}" for src, _, _, raw in rows] + [""]
            if fid in verdicts:
                R += ["## Verdict (verify/verdicts.md)", "", "```"] + verdicts[fid] + ["```", ""]
            R += ["## Artifacts", ""] + [f"- `{r}`" for r in rels] + (["- (none)"] if not rels else [])
            open(os.path.join(dest, "README.md"), "w").write("\n".join(R) + "\n")
        entries.append({"id": fid, "folder": folder, "title": title, "status": status, "writeup": bool(f)})
    return entries


# a script-relative climb to src/ breaks once the script is copied into findings/<folder>/
CLIMB_RE = re.compile(r"(__dirname|__filename|BASH_SOURCE|\$0\b|__file__|import\.meta)[^\n]*\.\.[^\n]*\bsrc\b")
SYNTAX = {".sh": ["bash", "-n"], ".js": ["node", "--check"], ".cjs": ["node", "--check"],
          ".mjs": ["node", "--check"], ".py": [sys.executable, "-m", "py_compile"]}


def lint_shipped(out):
    """['<path>: <why>'] for shipped scripts that would fail before reaching the target."""
    bad = []
    for root, _, files in os.walk(out):
        for fn in sorted(files):
            ext = os.path.splitext(fn)[1]
            if ext not in SYNTAX:
                continue
            path = os.path.join(root, fn)
            rel = os.path.relpath(path, out)
            text = open(path, encoding="utf-8", errors="replace").read()
            for n, ln in enumerate(text.splitlines(), 1):
                if CLIMB_RE.search(ln):
                    bad.append(f"{rel}:{n}: climbs from the script's dir to src/; resolve it from the CWD "
                               "(the engagement root) instead")
            if shutil.which(SYNTAX[ext][0]):
                p = subprocess.run(SYNTAX[ext] + [path], capture_output=True, text=True)
                if p.returncode:
                    bad.append(f"{rel}: {' '.join(SYNTAX[ext][:2])}: {(p.stderr or p.stdout).strip()[:200]}")
    return bad


def run_shipped(ws, top, shipped):
    """Run each shipped exploit by the command its README prints, on a fresh lab.
    shipped: [(id, command)]. Returns the ids that did not end RESULT: VULNERABLE, exit 0."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from check import lab_up, result_line, run
    failed = []
    for fid, cmd in shipped:
        ok, msg = lab_up(ws, top)
        code, out = run(ws, cmd) if ok else (2, f"SETUP ERROR: lab did not start: {msg}")
        line = result_line(out)
        good = code == 0 and line.startswith("RESULT: VULNERABLE")
        print(f"{fid} shipped exploit: {'PASS' if good else 'FAIL'}: {line[:100]} (exit {code})  $ {cmd}")
        if not good:
            failed.append(fid)
            print("   " + "\n   ".join(out.strip().splitlines()[-5:]), file=sys.stderr)
    down = top.get("reproduce", {}).get("down")
    if down and shipped:
        run(ws, down)
    return failed
