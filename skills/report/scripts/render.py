#!/usr/bin/env python3
"""Render the report index, one write-up per finding, and report.json from findings.json.

usage: render.py <findings.json> [--title TITLE] [--draft | --submission]

Builds the deliverable, <engagement>/findings/, from findings.json (the only
hand-written file) and checks.json (check.py). Schema:
../references/findings-schema.md. Rebuilt from scratch on every run:

  findings/README.md         the index: scope, summary, Reproducing the findings,
                             Ruled out, other candidates, design notes
  findings/report.json       machine output: findings + computed CVSS + check results
  findings/lab/              the workspace's lab/, once
  findings/<ID>-<slug>/      README.md (the write-up), the artifacts at their
                             workspace paths (poc/<ID>/..., raw/<ID>-...), and
                             raw/<ID>-verdict.md (verdict block + ledger rows)

- computes CVSS v3.1 score and severity rating via cvss.py (same dir); a
  hand-written "severity" field must agree with the vector's rating
- "Why it happens" code is read from the source checkout by line range, never
  pasted; audit_notes stay in report.json only
- GATE, refuses to render on any of:
  - a required field missing (title, asset, weakness.cwe, weakness.name,
    cvss_vector, description, impact, recommendation)
  - an attachment or fix_diff path that doesn't exist
  - internal jargon in reader-facing text (lane, tier, nopriv, pass-1, GAIN, ...)
  - Demonstrated finding: no TRUE_POSITIVE verdict block (FINDING: <id> /
    VERDICT: ...) in <engagement>/verify/verdicts.md, or one without BOUNDARY,
    INTENT and REACHABILITY, with INTENT "documented...", REACHABILITY
    "unreachable...", or a LEGIT_EQUIVALENT other than "none..." and no DELTA;
    a step without action,
    command and expected; no root_cause.summary; no exploit; no current PASS
    from `check.py steps` in checks.json
  - Demonstrated finding in a code audit (top-level "source" set): no fix_diff,
    root_cause.code or reproduce.up/non_default_settings; no current PASS from
    `check.py fix`; that check's output file not in attachments
  - a "reachability" starting with "unreachable" or "none" (any status)
  - weakness.owasp that is not "Axx:2021 <that category's real name>"
  - novelty naming a related advisory (sibling, variant, GHSA-...) without
    calibration.advisory; a CVSS metric that differs from that advisory's
    vector (raw/calibration/advisories.json) without calibration.differences.<M>
  - a "chain" (findings-schema.md) with an unknown member, no member that is a
    finding here, a score not above every member finding, AC:L with an AC:H
    member, or a member's simulated_preconditions missing
  - an exploit that mentions simulating state without simulated_preconditions;
    simulated_preconditions with AC:L and no ac_justification
  - an S:C vector without a "scope_change" field naming the second component
  - after building: a broken relative link (file or #anchor); any shipped
    script (every folder, any status) that fails its syntax check or climbs
    from its own dir to src/; or a shipped exploit that does not end RESULT:
    VULNERABLE with exit 0 when run on a fresh lab by the command its README prints
- WARNS when impact names an endpoint or file that no step, the exploit or the
  verdict's DEMONSTRATED_PATHS ran, in a sentence without "could" or
  "(read in code, not run)"
--submission also builds <engagement>/submission/: one self-contained folder
  per Demonstrated finding (README with the lab section inlined, exploit, fix,
  evidence, lab/), no ledger or ruled-out folders, no verdict records; refuses
  internal jargon, broken links and bad scripts in it. The vendor gets one
  folder per vulnerability.
  --draft builds anyway under a DRAFT banner, writes no report.json and runs no
  shipped exploits.
"""
import argparse
import datetime
import json
import os
import re
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cvss  # noqa: E402
from check import fingerprint, load  # noqa: E402
from package import assemble, check_tree, ledger, lint_shipped, run_shipped, strip_code, verdict_blocks  # noqa: E402

REQUIRED = ("title", "asset", "cvss_vector", "description", "impact", "recommendation")
JARGON = [re.compile(r"\b(lanes?|nopriv|pass[- ]?\d|tier|lab-only)\b", re.I),
          re.compile(r"\b(GAIN|LEAD|LOWEST_ROLE|TRUE_POSITIVE|FALSE_POSITIVE|NOT_A_VULN|CANNOT_VERIFY)\b")]
OWASP_2021 = {"A01": "Broken Access Control", "A02": "Cryptographic Failures", "A03": "Injection",
              "A04": "Insecure Design", "A05": "Security Misconfiguration",
              "A06": "Vulnerable and Outdated Components", "A07": "Identification and Authentication Failures",
              "A08": "Software and Data Integrity Failures", "A09": "Security Logging and Monitoring Failures",
              "A10": "Server-Side Request Forgery (SSRF)"}
# novelty that ties a finding to a published advisory: its vector is the calibration baseline
RELATED_RE = re.compile(r"sibling|incomplete fix|variant|bypass of|known CVE|GHSA-", re.I)
METRICS = ("AV", "AC", "PR", "UI", "C", "I", "A")
LANG = {".py": "python", ".php": "php", ".js": "javascript", ".ts": "typescript", ".c": "c", ".h": "c",
        ".cc": "cpp", ".cpp": "cpp", ".go": "go", ".rb": "ruby", ".java": "java", ".rs": "rust", ".sh": "sh"}


def rating(score):
    """CVSS v3.1 qualitative severity rating."""
    if score == 0:
        return "None"
    return "Low" if score < 4 else "Medium" if score < 7 else "High" if score < 9 else "Critical"


def full_vector(v):
    return v if v.upper().startswith("CVSS:3.1/") else "CVSS:3.1/" + v


def load_verdicts(eng_dir):
    """{FINDING id: {FIELD: first line of value}} from the last block per id in verify/verdicts.md."""
    path = os.path.join(eng_dir, "verify", "verdicts.md")
    out = {}
    if not os.path.isfile(path):
        return out
    cur = None
    for ln in open(path, encoding="utf-8", errors="replace"):
        m = re.match(r"\s*FINDING:\s*(\S+)", ln)
        if m:
            cur = out[m.group(1)] = {}
            continue
        if ln.startswith("#"):
            cur = None
            continue
        m = re.match(r"\s*([A-Z_]+):\s*(.*)", ln)
        if m and cur is not None and m.group(1) not in cur:
            cur[m.group(1)] = m.group(2).strip()
    return out


def verdict_errors(fid, v):
    """A TRUE_POSITIVE block must name the boundary, intent and reachability, and beat any legit path."""
    errs = [f"{fid}: verdict block has no {k} (re-run the verify skill's verifier)"
            for k in ("BOUNDARY", "INTENT", "REACHABILITY") if not v.get(k)]
    low = {k: x.lower() for k, x in v.items()}
    if low.get("LEGIT_EQUIVALENT") and not low["LEGIT_EQUIVALENT"].startswith("none"):
        if not low.get("DELTA") or low["DELTA"].startswith("none"):
            errs.append(f"{fid}: LEGIT_EQUIVALENT is not 'none' but the verdict has no DELTA naming what "
                        "the legitimate path cannot do; with no delta the verdict is NOT_A_VULN")
    if low.get("INTENT", "").startswith("documented"):
        errs.append(f"{fid}: INTENT says the behaviour is documented as intended; that is NOT_A_VULN "
                    "unless the verifier writes 'INTENT: contradicted: <cite> — <why>'")
    if low.get("REACHABILITY", "").startswith(("unreachable", "none")):
        errs.append(f"{fid}: REACHABILITY says unreachable; move it to design_notes or ruled_out")
    return errs


def excerpt(path, spec):
    """[(line_no, text) | None for a gap] for a spec like '43-49' or '10-12,20'."""
    lines = open(path).read().splitlines()
    out = []
    for part in spec.split(","):
        a, _, b = part.strip().partition("-")
        a, b = int(a), int(b or a)
        if not 1 <= a <= b <= len(lines):
            raise ValueError(f"lines {part} outside 1-{len(lines)}")
        if out:
            out.append(None)
        out += [(n, lines[n - 1]) for n in range(a, b + 1)]
    return out


def owasp_errors(fid, owasp):
    m = re.match(r"\s*(A\d\d):2021\s+(.+?)\s*$", owasp)
    if not m:
        return [f"{fid}: weakness.owasp '{owasp}' is not 'Axx:2021 <name>'"]
    name = OWASP_2021.get(m.group(1))
    if not name:
        return [f"{fid}: weakness.owasp '{owasp}': no such OWASP 2021 category"]
    norm = lambda x: re.sub(r"\s*\(ssrf\)", "", x.lower()).strip()
    if norm(m.group(2)) != norm(name):
        return [f"{fid}: weakness.owasp '{owasp}': {m.group(1)}:2021 is '{name}'"]
    return []


def metrics(vector, scope_changed=False):
    """{AV, AC, PR, UI, C, I, A} from a v3.x vector, or from a v4.0 one mapped onto v3 terms
    (AC:H or AT:P -> AC:H; UI:P/A -> R; VC/VI/VA -> C/I/A, or SC/SI/SA when our v3
    vector is S:C, whose C/I/A describe the second component)."""
    m = dict(p.split(":", 1) for p in vector.split("/") if ":" in p and not p.startswith("CVSS"))
    if not vector.startswith("CVSS:4"):
        return {k: m.get(k) for k in METRICS}
    sys_ = "S" if scope_changed else "V"
    return {"AV": m.get("AV"), "AC": "H" if m.get("AC") == "H" or m.get("AT") == "P" else "L",
            "PR": m.get("PR"), "UI": "N" if m.get("UI") == "N" else "R",
            "C": m.get(sys_ + "C"), "I": m.get(sys_ + "I"), "A": m.get(sys_ + "A")}


def vendor_vector(eng, ghsa):
    """(vector, score) for an advisory in raw/calibration/advisories.json (v3 preferred), or None."""
    path = os.path.join(eng, "raw", "calibration", "advisories.json")
    if not os.path.isfile(path):
        return None
    for adv in json.load(open(path)):
        if ghsa in (adv.get("ghsa_id"), adv.get("cve_id")):
            sev = adv.get("cvss_severities") or {}
            for k in ("cvss_v3", "cvss_v4"):
                if (sev.get(k) or {}).get("vector_string"):
                    return sev[k]["vector_string"], sev[k].get("score")
            if (adv.get("cvss") or {}).get("vector_string"):
                return adv["cvss"]["vector_string"], adv["cvss"].get("score")
            return "", None
    return None


def calibration_errors(f, eng, read):
    fid, errs = f.get("id", "?"), []
    cal = f.get("calibration") or {}
    if RELATED_RE.search(str(f.get("novelty", ""))) and not cal.get("advisory"):
        errs.append(f"{fid}: novelty names a related advisory; add calibration.advisory (its GHSA id) "
                    "so its vector is compared with ours")
    if cal.get("advisory") and f.get("cvss_vector"):
        vv = vendor_vector(eng, cal["advisory"])
        if vv is None:
            errs.append(f"{fid}: calibration.advisory {cal['advisory']} not in raw/calibration/advisories.json "
                        "(run the audit skill's calibrate.sh)")
        elif vv[0]:
            ours, theirs = metrics(f["cvss_vector"]), metrics(vv[0], "S:C" in f["cvss_vector"])
            why = cal.get("differences") or {}
            errs += [f"{fid}: {k}:{ours[k]} differs from {cal['advisory']}'s {k}:{theirs[k]} ({vv[0]}); "
                     f"justify it in calibration.differences.{k}"
                     for k in METRICS if ours[k] != theirs[k] and not why.get(k)]
    sim = f.get("simulated_preconditions")
    if f.get("exploit") and re.search(r"simulat", read(f["exploit"]), re.I) and not sim:
        errs.append(f"{fid}: the exploit simulates state; list what it fakes in 'simulated_preconditions'")
    if sim and "AC:L" in f.get("cvss_vector", "") and not f.get("ac_justification"):
        errs.append(f"{fid}: simulated_preconditions (state the attacker cannot create) but AC:L; "
                    "use AC:H or explain in 'ac_justification'")
    return errs


def chain_errors(f, by_id, ledger_ids):
    """A chain needs known members, a new link, more impact than any member, and its links' preconditions."""
    fid, members = f.get("id", "?"), f["chain"]
    errs = [f"{fid}: chain member '{m}' is not a finding, a ledger id or a GHSA-/CVE- id"
            for m in members if m not in by_id and m not in ledger_ids and not re.match(r"(GHSA|CVE)-", m)]
    found = [by_id[m] for m in members if m in by_id]
    if not found:
        errs.append(f"{fid}: no chain member is a finding in this report; a chain of known bugs only "
                    "is not a new vulnerability (put it in design_notes)")
    try:
        score = cvss.calc(f["cvss_vector"])[0]
        best = max([(cvss.calc(m["cvss_vector"])[0], m["id"]) for m in found if m.get("cvss_vector")],
                   default=None)
        if best and score <= best[0]:
            errs.append(f"{fid}: chain scores {score:.1f}, not above member {best[1]} ({best[0]:.1f}); "
                        "say 'could be combined with ...' in the members' impact instead")
    except (KeyError, ValueError):
        pass  # the vector gate reports it
    if "AC:L" in f.get("cvss_vector", "") and not f.get("ac_justification"):
        errs += [f"{fid}: chain is AC:L but member {m['id']} is AC:H; use AC:H or explain in 'ac_justification'"
                 for m in found if "AC:H" in m.get("cvss_vector", "")]
    have = set(f.get("simulated_preconditions") or [])
    errs += [f"{fid}: member {m['id']} simulates '{p}'; the chain inherits it in simulated_preconditions"
             for m in found for p in m.get("simulated_preconditions") or [] if p not in have]
    return errs


def impact_warnings(f, v, exists):
    """Endpoints/files named in impact that the PoC dir, steps and DEMONSTRATED_PATHS never touched."""
    ran = [v.get("DEMONSTRATED_PATHS", "")] + [s.get("command", "") for s in f.get("steps_to_reproduce") or []]
    exp = exists(f["exploit"]) if f.get("exploit") else None
    if exp:  # the exploit and everything next to it that it calls (poc.py, payloads)
        d = os.path.dirname(exp)
        ran += [open(os.path.join(d, n), encoding="utf-8", errors="replace").read()
                for n in sorted(os.listdir(d)) if os.path.isfile(os.path.join(d, n))
                and os.path.getsize(os.path.join(d, n)) < 1 << 20]
    ran = " ".join(ran)
    out = []
    for sent in re.split(r"(?<=[.!?])\s+", f.get("impact", "")):
        if re.search(r"\bcould\b|read in code, not run", sent, re.I):
            continue
        for tok in re.findall(r"(?<![\w/.])/[A-Za-z][\w\-./{}:]*|\b[\w\-]+\.(?:ts|js|py|php|go|rb|java|c)\b", sent):
            tok = tok.rstrip(".,:;)")
            if tok not in ran:
                out.append(f"{f.get('id', '?')}: impact names '{tok}' but no step, exploit or DEMONSTRATED_PATHS "
                           "ran it; say 'could' or add '(read in code, not run)'")
    return out


def reader_text(f):
    """Reader-facing prose of a finding, with `code spans` removed."""
    rc = f.get("root_cause") or {}
    parts = [f.get(k) or "" for k in ("title", "description", "impact", "recommendation")]
    parts += [rc.get("summary") or ""] + [s.get("action") or "" for s in f.get("steps_to_reproduce") or []]
    parts += [a.get("description") or "" for a in f.get("attachments") or []]
    return re.sub(r"`[^`]*`", "", "\n".join(parts))


def gate_errors(f, verdicts, exists, top, checks, eng, read):
    fid = f.get("id", "?")
    errs = [f"{fid}: missing '{k}'" for k in REQUIRED if not f.get(k)]
    w = f.get("weakness") or {}
    errs += [f"{fid}: missing 'weakness.{k}'" for k in ("cwe", "name") if not w.get(k)]
    if w.get("owasp"):
        errs += owasp_errors(fid, w["owasp"])
    errs += calibration_errors(f, eng, read)
    if f.get("cvss_vector"):
        try:
            score = cvss.calc(f["cvss_vector"])[0]
            if f.get("severity") and f["severity"].lower() != rating(score).lower():
                errs.append(f"{fid}: severity '{f['severity']}' disagrees with the vector "
                            f"({rating(score)}, {score:.1f}); drop the field or fix the vector")
        except ValueError as e:
            errs.append(f"{fid}: bad cvss_vector: {e}")
    for pat in JARGON:
        errs += [f"{fid}: internal jargon '{m}' in reader-facing text; say it plainly"
                 for m in sorted(set(pat.findall(reader_text(f))))]
    code_audit = bool(top.get("source"))
    demonstrated = f.get("status") == "Demonstrated"
    steps = f.get("steps_to_reproduce") or []
    atts = f.get("attachments") or []
    rc = f.get("root_cause") or {}
    if demonstrated:
        v = verdicts.get(fid) or {}
        if v.get("VERDICT") != "TRUE_POSITIVE":
            errs.append(f"{fid}: status Demonstrated but verify/verdicts.md has "
                        f"{'VERDICT ' + v['VERDICT'] if v.get('VERDICT') else 'no verdict'} (run the verify skill)")
        else:
            errs += verdict_errors(fid, v)
        if not steps:
            errs.append(f"{fid}: missing 'steps_to_reproduce'")
        errs += [f"{fid}: step {i} needs action, command and expected (copied from a real run)"
                 for i, s in enumerate(steps, 1) if not (s.get("action") and s.get("command") and s.get("expected"))]
        if not atts:
            errs.append(f"{fid}: missing 'attachments'")
        if not rc.get("summary"):
            errs.append(f"{fid}: missing 'root_cause.summary' (the Why it happens section)")
        if not f.get("exploit"):
            errs.append(f"{fid}: missing 'exploit' (poc/{fid}/exploit.sh, exploit skill)")
        elif not exists(f["exploit"]):
            errs.append(f"{fid}: exploit missing on disk: {f['exploit']}")
        kinds = ("steps", "fix") if code_audit else ("steps",)
        for kind in kinds:
            c = checks.get(fid, {}).get(kind)
            if not c:
                errs.append(f"{fid}: {kind} never checked (run check.py {kind})")
            elif c["status"] != "PASS":
                errs.append(f"{fid}: check.py {kind} {c['status']}: {c['message']}")
            elif c["fingerprint"] != fingerprint(eng, top, f, kind):
                errs.append(f"{fid}: {kind} changed since check.py {kind} passed; run it again")
            elif kind == "fix" and c.get("log") not in [a.get("path") for a in atts]:
                errs.append(f"{fid}: attach the fix check output {c.get('log')}")
        if code_audit:
            rep = top.get("reproduce") or {}
            errs += [f"{fid}: missing '{k}'" for k in ("fix_diff",) if not f.get(k)]
            if not rc.get("code"):
                errs.append(f"{fid}: missing 'root_cause.code' (file + lines of the vulnerable code)")
            if not rep.get("up") or "non_default_settings" not in rep:
                errs.append(f"{fid}: code audit needs reproduce.up and reproduce.non_default_settings ([] if none)")
    elif steps:
        if any(not s.get("action") for s in steps):
            errs.append(f"{fid}: every step needs an 'action'")
        if not steps[-1].get("expected"):
            errs.append(f"{fid}: last step needs an 'expected' result the reader can check")
    for c in rc.get("code") or []:
        path = os.path.join(eng, top.get("source", ""), c.get("file", ""))
        try:
            excerpt(path, c.get("lines", ""))
        except (OSError, ValueError) as e:
            errs.append(f"{fid}: root_cause.code {c.get('file')}:{c.get('lines')}: {e}")
    for a in atts:
        if not a.get("path") or not a.get("description"):
            errs.append(f"{fid}: every attachment needs 'path' and 'description'")
        elif not exists(a["path"]):
            errs.append(f"{fid}: attachment missing on disk: {a['path']}")
    if f.get("fix_diff") and not exists(f["fix_diff"]):
        errs.append(f"{fid}: fix_diff missing on disk: {f['fix_diff']}")
    if str(f.get("reachability", "")).lower().startswith(("unreachable", "none")):
        errs.append(f"{fid}: reachability '{f['reachability']}': unreachable code is not a scored finding; "
                    "move it to design_notes or ruled_out")
    if "S:C" in f.get("cvss_vector", "") and not f.get("scope_change"):
        errs.append(f"{fid}: S:C vector without a 'scope_change' field naming the second impacted component")
    return errs


def fence(text, lang="", indent=""):
    return [f"{indent}```{lang}"] + [f"{indent}{ln}" for ln in text.rstrip("\n").splitlines()] + [f"{indent}```"]


def md_reproduce(rep, read):
    L = ["## Reproducing the findings", ""]
    if rep.get("about"):
        L += [rep["about"], ""]
    if rep.get("up"):
        L += ["Start a fresh lab. Every start begins from an empty state:", ""] + fence(rep["up"], "sh") + [""]
        if rep.get("down"):
            L += [f"Stop it with `{rep['down']}`.", ""]
        L += ["Each demonstrated finding has an exploit script that creates its own test data and ends with "
              "`RESULT: VULNERABLE` (exit code 0) or `RESULT: NOT VULNERABLE` (exit code 1). "
              "`SETUP ERROR` (exit code 2) means the test data could not be set up. "
              f"To check a fix, start the lab with the fix applied (`{rep['up']} <fix.diff>`) "
              "and run the exploit again.", ""]
    if rep.get("helpers"):
        L += [f"The manual steps expect a fresh lab and these helpers in your shell (`{rep['helpers']}`):", ""]
        L += fence(read(rep["helpers"]), "sh") + [""]
        L += ["Dates, nonces and session tokens in the expected output will differ on your run.", ""]
    if "non_default_settings" in rep:
        nd = rep["non_default_settings"]
        if nd:
            L += ["Lab settings that differ from a default install:", "", "| setting | why |", "|---|---|"]
            L += [f"| {s['setting']} | {s['reason']} |" for s in nd] + [""]
        else:
            L += ["The lab uses the default configuration.", ""]
    return L


def md_finding(r, read, top, eng, ctx):
    """The finding's README.md. Links are relative to its folder in findings/."""
    fid = r.get("id", "?")
    w = r["weakness"]
    weakness = " · ".join(x for x in (f"{w['cwe']} {w['name']}", w.get("owasp") and f"OWASP {w['owasp']}") if x)
    sev = r["severity"]
    sub = ctx.get("submission")
    if sub:
        intro = ("Run the commands below from this folder"
                 + (f", with the source checkout at `{top['source']}/`." if top.get("source") else "."))
    else:
        intro = (f"Part of [{ctx['report_title']}](../README.md). Run the commands below from the engagement root "
                 f"(`{ctx['eng_name']}/`).")
    L = [f"# {fid}: {r['title']}", "",
         *([f"> **DRAFT: unverified; do not distribute.**", ""] if ctx["draft"] else []),
         intro, "",
         "| | |", "|---|---|",
         f"| **Asset** | {r['asset']} |",
         f"| **Weakness** | {weakness} |",
         f"| **Severity** | **{sev['rating']}** — CVSS v{sev['cvss_version']} {sev['cvss_score']:.1f} "
         f"(`{sev['cvss_vector']}`) |",
         f"| **Status** | {r.get('status', '?')} |"]
    if r.get("scope_change"):
        L.append(f"| **Scope change** | {r['scope_change']} |")
    cal = r.get("calibration") or {}
    if cal.get("vendor_vector"):
        diff = "; ".join(f"{k}: {v}" for k, v in (cal.get("differences") or {}).items())
        score = f" ({cal['vendor_score']})" if cal.get("vendor_score") else ""
        L.append(f"| **Related advisory** | {cal['advisory']}: `{cal['vendor_vector']}`{score}"
                 + (f". Where ours differs: {diff}" if diff else "") + " |")
    if r.get("chain"):
        names = ctx.get("folders", {})
        L.append("| **Chain** | " + " → ".join(
            f"[{m}](../{names[m]}/README.md)" if m in names and not sub else m for m in r["chain"]) + " |")
    if r.get("simulated_preconditions"):
        L.append(f"| **Preconditions simulated in the lab** | {'; '.join(r['simulated_preconditions'])} |")
    # OSS audit fields (audit/fuzz pipeline), shown only when present
    for k in ("version_commit", "file_line", "function", "reachability", "novelty"):
        if r.get(k):
            v = f"`{r[k]}`" if k in ("version_commit", "file_line", "function") else r[k]
            L.append(f"| **{k.replace('_', ' ').capitalize()}** | {v} |")
    L += ["", "## Description", "", r["description"], "",
          "## Impact", "", r["impact"], ""]
    rc = r.get("root_cause") or {}
    if rc.get("summary"):
        L += ["## Why it happens", "", rc["summary"], ""]
        for c in rc.get("code") or []:
            path = os.path.join(eng, top.get("source", ""), c["file"])
            try:
                ex = excerpt(path, c["lines"])
            except (OSError, ValueError) as e:
                L += [f"`{c['file']}:{c['lines']}`: ({e})", ""]
                continue
            width = len(str(max(n for n, _ in filter(None, ex))))
            body = "\n".join("." * width if x is None else f"{x[0]:>{width}}  {x[1]}" for x in ex)
            L += [f"`{c['file']}`", ""] + fence(body, LANG.get(os.path.splitext(c["file"])[1], "")) + [""]
    steps = r.get("steps_to_reproduce") or []
    ver = r.get("verification") or {}
    if sub and top.get("reproduce"):
        L += md_reproduce(top["reproduce"], read)
    if steps or r.get("exploit"):
        L += ["## Steps to reproduce", ""]
        if r.get("exploit"):
            cmd = f"bash {r['exploit']}" if sub else f"bash findings/{ctx['folder']}/{r['exploit']}"
            L += [f"**Quick check:** on a fresh lab, run `{cmd}`. It ends with `RESULT: VULNERABLE`.", ""]
        if steps:
            where = "#reproducing-the-findings" if sub else "../README.md#reproducing-the-findings"
            L += ["**By hand**, on a fresh lab" + (f" with the helpers from [Reproducing the findings]({where}):"
                  if top.get("reproduce", {}).get("helpers") else ":"), ""]
        for i, s in enumerate(steps, 1):
            L.append(f"{i}. {s['action']}")
            if s.get("command"):
                L += [""] + fence(s["command"], "sh", "   ")
            if s.get("expected"):
                L += ["", "   Expected output:", ""] + fence(s["expected"], "text", "   ")
            L.append("")
        if ver.get("steps", {}).get("status") == "PASS":
            L += [f"These steps were run on a fresh lab on {ver['steps']['date']} and matched the expected output.", ""]
    L += ["## Recommendation", "", r["recommendation"], ""]
    if r.get("fix_diff"):
        L += [f"Suggested fix ([`{r['fix_diff']}`]({r['fix_diff']})):", ""] + fence(read(r["fix_diff"]), "diff") + [""]
        fx = ver.get("fix", {})
        if fx.get("status") == "PASS":
            ctrl = " The legitimate use still works with the fix." if fx.get("control_exit") == 0 else ""
            L += [f"Fix check ({fx['date']}): on a fresh lab the exploit ends with `RESULT: VULNERABLE`; "
                  f"with this diff applied it ends with `RESULT: NOT VULNERABLE`.{ctrl} "
                  f"Output: [`{fx['log']}`]({fx['log']}).", ""]
    # attachments: the author's list, plus the files every write-up links (author's wording wins)
    desc = {a["path"]: a["description"] for a in r.get("attachments") or []}
    rows = []
    for path, d in ([(r.get("exploit"), "exploit: ends with RESULT: VULNERABLE or RESULT: NOT VULNERABLE"),
                     (r.get("fix_diff"), "proposed fix")]
                    + list(desc.items())
                    + [(ver.get("steps", {}).get("log"), "the manual steps run on a fresh lab"),
                       (("lab/" if sub else "../lab/") if ctx["lab"] else None, "lab start/stop scripts and helpers"),
                       (ctx["record"], "verdict block and ledger rows")]):
        if path and path not in [p for p, _ in rows]:
            rows.append((path, desc.get(path, d)))
    L += ["## Attachments", "", "| file | what it shows |", "|---|---|"]
    L += [f"| [`{p}`]({p}) | {d} |" for p, d in rows] + [""]
    return L


def md_verdict(fid, led, verdicts):
    """raw/<ID>-verdict.md: the verdict block(s) and ledger rows. Everything else is in report.json."""
    L = [f"# {fid}: verdict and ledger", ""]
    if verdicts.get(fid):
        L += ["## Verdict (verify/verdicts.md)", ""] + fence("\n\n".join(verdicts[fid])) + [""]
    if led.get(fid):
        L += ["## Ledger rows", ""] + [f"{src}: `{raw.strip()}`" for src, _, _, raw in led[fid]] + [""]
    return L


def build_submission(eng_dir, out, demonstrated, folder, read, top, ctx):
    """<engagement>/submission/<folder>/ per Demonstrated finding. Returns problems found in it."""
    sub = os.path.join(eng_dir, "submission")
    if os.path.exists(sub):
        shutil.rmtree(sub)  # generated output
    os.makedirs(sub)
    bad = []
    for r in demonstrated:
        fid, name = r["id"], folder[r["id"]]
        d = os.path.join(sub, name)
        shutil.copytree(os.path.join(out, name), d, symlinks=True,
                        ignore=shutil.ignore_patterns(f"{fid}-verdict.md"))  # internal record
        if ctx["lab"]:
            shutil.copytree(os.path.join(out, "lab"), os.path.join(d, "lab"), symlinks=True)
        text = "\n".join(md_finding(r, read, top, eng_dir, {**ctx, "record": None, "folder": name,
                                                           "submission": True})) + "\n"
        open(os.path.join(d, "README.md"), "w").write(text)
        for pat in JARGON:
            bad += [f"submission/{name}/README.md: internal jargon '{m}'"
                    for m in sorted(set(pat.findall(strip_code(text))))]
    bad += [f"submission/{b}" for b in check_tree(sub) + lint_shipped(sub)]
    for b in bad:
        print(f"SUBMISSION {b}", file=sys.stderr)
    print(f"submission/ built: {len(demonstrated)} folder(s), one per demonstrated finding")
    return bad


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("findings_json")
    ap.add_argument("--title", default="Engagement report")
    ap.add_argument("--draft", action="store_true",
                    help="render despite gate errors, under a DRAFT banner")
    ap.add_argument("--submission", action="store_true",
                    help="also build <engagement>/submission/: one self-contained folder per Demonstrated "
                         "finding (write-up with the lab section, exploit, fix, lab/, evidence), no ledger folders")
    a = ap.parse_args()
    if a.draft and a.submission:
        ap.error("--submission needs a clean gate; drop --draft")

    base = os.path.dirname(os.path.abspath(a.findings_json))
    # paths are relative to the engagement dir; findings.json conventionally
    # lives in <engagement>/report/, so try the engagement dir (parent) as well
    eng_dir = os.path.dirname(base)
    top, findings = load(a.findings_json)
    checks_path = os.path.join(base, "checks.json")
    checks = json.load(open(checks_path)) if os.path.isfile(checks_path) else {}

    def resolve(p):
        return next((os.path.join(d, p) for d in (base, eng_dir) if os.path.isfile(os.path.join(d, p))), None)

    def read(p):
        q = resolve(p)
        return open(q).read() if q else f"(missing: {p})"

    verdicts = load_verdicts(eng_dir)
    errs = [e for f in findings for e in gate_errors(f, verdicts, resolve, top, checks, eng_dir, read)]
    by_id, ledger_ids = {f.get("id"): f for f in findings}, set(ledger(eng_dir))
    errs += [e for f in findings if f.get("chain") for e in chain_errors(f, by_id, ledger_ids)]
    for e in errs:
        print(f"GATE {e}", file=sys.stderr)
    for f in findings:
        for w in impact_warnings(f, verdicts.get(f.get("id"), {}), resolve):
            print(f"WARNING {w}", file=sys.stderr)
        n = len(re.findall(r"[.!?](?:\s|$)", re.sub(r"`[^`]*`", "", f.get("description", ""))))
        if n > 5:
            print(f"WARNING {f.get('id', '?')}: description has {n} sentences; aim for 3-5", file=sys.stderr)
    if errs and not a.draft:
        sys.exit(f"refusing to render: {len(errs)} gate error(s). Fix them, or pass --draft.")

    rows = []
    for f in findings:
        try:
            score = cvss.calc(f["cvss_vector"])[0]
        except (KeyError, ValueError):
            score = 0.0  # only reachable under --draft; the gate reported it
        r = {k: v for k, v in f.items() if k not in ("cvss_vector", "severity")}
        r["severity"] = {"rating": rating(score), "cvss_version": "3.1", "cvss_score": score,
                         "cvss_vector": full_vector(f.get("cvss_vector", ""))}
        r.setdefault("weakness", {}).setdefault("cwe", "?")
        r["weakness"].setdefault("name", "?")
        for k in ("title", "asset", "description", "impact", "recommendation"):
            r.setdefault(k, "(missing)")
        adv = (f.get("calibration") or {}).get("advisory")
        vv = vendor_vector(eng_dir, adv) if adv else None
        if vv:
            r["calibration"] = {**f["calibration"], "vendor_vector": vv[0], "vendor_score": vv[1]}
        if f.get("id") in checks:
            r["verification"] = {k: {x: v[x] for x in v if x != "fingerprint"} for k, v in checks[f["id"]].items()}
        rows.append(r)

    rows.sort(key=lambda r: -r["severity"]["cvss_score"])
    demonstrated = [r for r in rows if r.get("status") == "Demonstrated"]
    rest = [r for r in rows if r.get("status") != "Demonstrated"]
    out = os.path.join(eng_dir, "findings")
    if os.path.exists(out):
        shutil.rmtree(out)  # generated output: rebuilt from scratch, never hand-edited
    os.makedirs(out)
    entries = assemble(eng_dir, out, {f.get("id"): f for f in findings})
    folder = {e["id"]: e["folder"] for e in entries}
    draft = [f"> **DRAFT — {len(errs)} gate error(s): unverified findings; do not distribute.**", ""] if errs else []

    L = [f"# {a.title}", "", f"Generated {datetime.date.today().isoformat()} — clauntainer offsec skills", "", *draft]
    if top.get("scope"):
        L += ["## Scope", "", top["scope"], ""]
    L += ["## Summary", "",
          "| id | title | asset | severity | CVSS | status |",
          "|---|---|---|---|---|---|"]
    for r in rows:
        L.append(f"| [{r['id']}]({folder[r['id']]}/README.md) | {r['title']} | {r['asset']} | {r['severity']['rating']} "
                 f"| {r['severity']['cvss_score']:.1f} | {r.get('status', '?')} |")
    L += ["", f"**{len(demonstrated)} demonstrated** · {len(rest)} inferred/unproven", "",
          "Each finding has its own folder. Its `README.md` is the full write-up; next to it are the exploit, "
          "the fix and the evidence. `report.json` holds the same findings as data.", ""]
    if top.get("reproduce"):
        L += md_reproduce(top["reproduce"], read)
    ruled = {x.get("id") for x in top.get("ruled_out") or []}
    if top.get("ruled_out"):
        L += ["## Ruled out", "", "Real behaviour that crosses no privilege boundary.", "",
              "| id | behaviour | why it is not a vulnerability |", "|---|---|---|"]
        for x in top["ruled_out"]:
            xid = x.get("id", "")
            link = f"[{xid}]({folder[xid]}/README.md)" if xid in folder else xid
            L.append(f"| {link} | {x.get('title', '')} | {x.get('reason', '')} |")
        L.append("")
    others = [e for e in entries if not e["writeup"] and e["id"] not in ruled]
    if others:
        L += ["## Other candidates", "", "Leads that did not become findings. Each folder holds the ledger rows, "
              "verdict and artifacts.", "", "| id | status | lead |", "|---|---|---|"]
        L += [f"| [{e['id']}]({e['folder']}/README.md) | {e['status']} | {e['title']} |" for e in others] + [""]
    if top.get("design_notes"):
        L += ["## Design and hardening notes", "", top["design_notes"], ""]
    with open(os.path.join(out, "README.md"), "w") as fh:
        fh.write("\n".join(L) + "\n")

    led = ledger(eng_dir)
    vblocks = verdict_blocks(os.path.join(eng_dir, "verify", "verdicts.md"))
    ctx = {"report_title": a.title, "eng_name": os.path.basename(eng_dir), "folders": folder,
           "lab": os.path.isdir(os.path.join(out, "lab")), "draft": bool(errs)}
    shipped = []
    for r in rows:
        fid, d = r["id"], os.path.join(out, folder[r["id"]])
        rec = f"raw/{fid}-verdict.md"
        os.makedirs(os.path.join(d, "raw"), exist_ok=True)
        with open(os.path.join(d, "README.md"), "w") as fh:
            fh.write("\n".join(md_finding(r, read, top, eng_dir, {**ctx, "record": rec, "folder": folder[fid]})) + "\n")
        with open(os.path.join(d, rec), "w") as fh:
            fh.write("\n".join(md_verdict(fid, led, vblocks)) + "\n")
        if r.get("status") == "Demonstrated" and r.get("exploit"):
            shipped.append((fid, f"bash findings/{folder[fid]}/{r['exploit']}"))
    if not a.draft:
        with open(os.path.join(out, "report.json"), "w") as fh:
            json.dump(rows, fh, indent=2, ensure_ascii=False)
            fh.write("\n")

    bad = check_tree(out)
    for b in bad:
        print(f"BROKEN LINK {b}", file=sys.stderr)
    lint = lint_shipped(out)
    for b in lint:
        print(f"SHIPPED SCRIPT {b}", file=sys.stderr)
    bad += lint
    failed = [] if a.draft else run_shipped(eng_dir, top, shipped)
    if a.submission:
        bad += build_submission(eng_dir, out, demonstrated, folder, read, top, ctx)
    print(f"findings/ built: {len(rows)} write-up(s), {len(entries) - len(rows)} other folder(s)"
          + (", DRAFT (no report.json, shipped exploits not run)" if a.draft else ""))
    if (bad or failed) and not a.draft:
        sys.exit(f"build failed: {len(bad)} broken link(s) or shipped-script error(s), "
                 f"shipped exploit(s) failed: {', '.join(failed) or 'none'}")

if __name__ == "__main__":
    main()
