#!/usr/bin/env python3
"""Rank fuzz targets from the code graph (codebase-memory-mcp).

usage: targets.py <audit-dir> [--top 25] [--depth 8] [--coverage FILE]

Indexes <audit-dir>/src, then ranks functions that either reach a sink
(memory/alloc/unsafe/decompress/exec/deserialize calls) or consume raw bytes
(their signature takes []byte, char*, io.Reader, &[u8], str, ...). For each it
records the nearest public entry point (the call path that makes a crash there
reachable) and string literals from its body (dictionary tokens).

--coverage FILE  mark functions already reached by fuzzing (informational only:
                 a covered function is not a well-fuzzed one — edge values like an
                 empty slice or a negative length hide behind 90% line coverage).
                 Accepts `go tool cover -func` output, libFuzzer `-print_coverage=1`
                 output (COVERED_FUNC lines), or one function name per line.

Writes fuzz/TARGETS.md (ranked table) and fuzz/targets.json (used by
campaign.sh --target). Harness the top rows directly — see SKILL.md.
"""
import argparse, json, os, re, subprocess, sys

SINKS = {
    "mem":    "memcpy memmove memset strcpy strncpy strcat strncat sprintf vsprintf gets alloca",
    "alloc":  "malloc realloc calloc make ReadAll ReadFull with_capacity reserve Alloc",
    "unsafe": "unsafe Pointer transmute from_raw_parts get_unchecked",
    "decomp": "inflate Inflate zlib gzip flate lzma bz2 zstd decompress Decompress",
    "exec":   "system popen exec Exec Command spawn eval subprocess execve",
    "deser":  "pickle loads Unmarshal unserialize deserialize yaml marshal",
}
SINK_TOK = {t: cls for cls, toks in SINKS.items() for t in toks.split()}
# raw byte input (weight 2) vs text input (weight 1: often a name or key, not data)
BYTES_SIG = re.compile(r"\[\]byte|io\.Reader|char\s*\*|u?int8_t\s*\*|&\[u8\]|\bbytes\b|Buffer|Uint8Array|byte\[\]")
TEXT_SIG = re.compile(r"\bstring\b|&(mut )?str\b|\bstr\b")
SKIP_PATH = re.compile(r"(^|/)(vendor|third_party|testdata|tests?|examples?|fuzz(ing)?|benchmarks?|gen|tools|scripts|docs?)/|_test\.go$")
HARNESS = re.compile(r"^(Fuzz|fuzz_|LLVMFuzzerTestOneInput$)")
LITERAL = re.compile(r'"((?:[^"\\\n]|\\.){2,40})"')
DICT_SAFE = re.compile(r'^(?:[ !#-\[\]-~]|\\x[0-9a-fA-F]{2}|\\[\\"])+$')  # libFuzzer dict escapes only


def cbm(*args):
    out = subprocess.run(["codebase-memory-mcp", "cli", "--quiet", *args],
                         capture_output=True, text=True)
    if out.returncode:
        sys.exit(f"codebase-memory-mcp {args[0]} failed: {out.stderr.strip()[:300]}")
    return json.loads(out.stdout)


def covered_names(path):
    names = set()
    for line in open(path, errors="replace"):
        m = re.search(r"COVERED_FUNC: .*? (\S+) \S+:\d+", line)      # libFuzzer
        if m:
            names.add(m.group(1)); continue
        m = re.match(r"\S+:\d+:\s+(\S+)\s+([\d.]+)%", line)          # go tool cover -func
        if m:
            if float(m.group(2)) > 0: names.add(m.group(1))
            continue
        if line.strip() and " " not in line.strip():
            names.add(line.strip())
    return names


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("audit"); ap.add_argument("--top", type=int, default=25)
    ap.add_argument("--depth", type=int, default=8); ap.add_argument("--coverage")
    a = ap.parse_args()
    audit = os.path.abspath(a.audit); src = os.path.join(audit, "src")
    if not os.path.isdir(src): sys.exit(f"no {src}: run the audit skill's repo-setup.sh first")
    subprocess.run(["need", "codebase-memory-mcp"], check=True)

    proj = cbm("index_repository", "--repo-path", src)["project"]
    cols = ["name", "qualified_name", "label", "file_path", "start_line", "end_line", "signature",
            "complexity", "bt", "alloc_in_loop", "loop_depth", "unguarded_recursion",
            "is_exported", "is_entry_point"]
    q = ("MATCH (f:Function|Method) WHERE f.is_test = 'false' RETURN "
         + ", ".join(f"f.{c}" for c in cols) + " LIMIT 99998")
    res = cbm("query_graph", "--project", proj, "--format", "json", "--query", q,
              "--max-rows", "99998", "--max-output-tokens", "4000000")
    if res.get("has_more") or res.get("truncated"):
        print("[targets] WARN: function list truncated by codebase-memory-mcp", file=sys.stderr)
    rows = [dict(zip(cols, r)) for r in res["rows"]]
    entries = {r["name"] for r in rows if r["is_exported"] == "true" or r["is_entry_point"] == "true"}
    covered = covered_names(a.coverage) if a.coverage else set()

    cands = []
    for r in rows:
        if SKIP_PATH.search(r["file_path"] or "") or HARNESS.match(r["name"]):
            continue
        toks = set((r["bt"] or "").split())
        sinks = sorted({SINK_TOK[t] for t in toks if t in SINK_TOK})
        sig = r["signature"] or ""
        raw = 2 if BYTES_SIG.search(sig) else 1 if TEXT_SIG.search(sig) else 0
        if not sinks and not raw:
            continue
        flags = [f for f, on in (("unguarded-recursion", r["unguarded_recursion"] == "true"),
                                 ("alloc-in-loop", (r["alloc_in_loop"] or "0") not in ("0", "")),
                                 ("nested-loops", int(r["loop_depth"] or 0) >= 2)) if on]
        cx = int(r["complexity"] or 0)
        score = 3 * len(sinks) + raw + len(flags) + min(cx, 30) / 10
        cands.append(dict(r, sinks=sinks, raw_input=raw, flags=flags, score=round(score, 1),
                          covered=r["name"] in covered))
    cands.sort(key=lambda c: -c["score"])
    cands = cands[: a.top]

    for c in cands:
        tr = cbm("trace_path", "--project", proj, "--function-name", c["name"], "--direction", "inbound",
                 "--depth", str(a.depth), "--include-tests", "true", "--format", "json")
        callers = [row for g in tr.get("callers", {}).get("groups", []) for row in g["rows"]]
        ent = [(hop, n) for n, hop, test in callers if not test and n in entries]
        c["entry"] = (c["name"], 0) if c["name"] in entries else (min(ent)[::-1] if ent else None)
        c["harnesses"] = sorted({n for n, _, test in callers if test and HARNESS.match(n)})
        try:
            with open(os.path.join(src, c["file_path"]), errors="replace") as fh:
                body = fh.readlines()[int(c["start_line"]) - 1: int(c["end_line"])]
            c["literals"] = sorted({l for l in LITERAL.findall("".join(body)) if DICT_SAFE.match(l)})[:40]
        except (OSError, ValueError):
            c["literals"] = []
        for k in ("bt", "qualified_name"):
            c.pop(k, None)

    os.makedirs(os.path.join(audit, "fuzz"), exist_ok=True)
    with open(os.path.join(audit, "fuzz", "targets.json"), "w") as fh:
        json.dump({"project": proj, "targets": cands}, fh, indent=1)
    md = ["# Fuzz targets (code graph)", "",
          "Harness each row AT the function (not only at the public entry): a crash there is",
          "a LEAD until replayed through `entry` with a whole input (verify skill).", "",
          "| # | function | where | signature | why | entry (hops) | harnesses reaching it (static) | covered |",
          "|---|---|---|---|---|---|---|---|"]
    for i, c in enumerate(cands, 1):
        why = ", ".join(c["sinks"] + (["bytes-in" if c["raw_input"] == 2 else "text-in"] if c["raw_input"] else []) + c["flags"])
        ent = f"{c['entry'][0]} ({c['entry'][1]})" if c["entry"] else "—"
        hz = f"{len(c['harnesses'])} ({c['harnesses'][0]}…)" if c["harnesses"] else "none"
        md.append(f"| {i} | `{c['name']}` ({c['label']}) | {c['file_path']}:{c['start_line']} | "
                  f"`{(c['signature'] or '')[:60]}` | {why} | {ent} | {hz} | {'yes' if c['covered'] else ('?' if not covered else 'no')} |")
    with open(os.path.join(audit, "fuzz", "TARGETS.md"), "w") as fh:
        fh.write("\n".join(md) + "\n")
    print(f"[targets] {len(cands)} ranked of {len(rows)} functions -> {audit}/fuzz/TARGETS.md")


if __name__ == "__main__":
    main()
