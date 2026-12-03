#!/usr/bin/env python3
"""Race condition tester: N identical requests fired simultaneously; report divergence.

usage: race.py <url> [-d DATA] [-H 'Key: value' ...] [-n 16] [--timeout 10] [--out DIR]

Writes a per-request table to <out>/web-test/race.md and prints
'VERDICT: DIVERGENT' or 'VERDICT: CONSISTENT' to stdout.
DIVERGENT means the final state may depend on interleaving — re-run once to
confirm before treating it as a finding.
"""
import argparse
import concurrent.futures as cf
import hashlib
import os
import time
import urllib.error
import urllib.request


def one(url, data, headers, timeout):
    body = data.encode() if data else None
    req = urllib.request.Request(url, data=body, headers=headers)
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            chunk = r.read(200_000)
            return {"status": r.status, "len": len(chunk),
                    "hash": hashlib.md5(chunk).hexdigest(),
                    "ms": int((time.monotonic() - t0) * 1000)}
    except urllib.error.HTTPError as e:
        chunk = e.read(200_000)
        return {"status": e.code, "len": len(chunk),
                "hash": hashlib.md5(chunk).hexdigest(),
                "ms": int((time.monotonic() - t0) * 1000)}
    except Exception as e:  # connection-level failure is itself a signal
        return {"status": f"ERR:{type(e).__name__}", "len": None, "hash": None,
                "ms": int((time.monotonic() - t0) * 1000)}


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("url")
    ap.add_argument("-d", default="", help="request body")
    ap.add_argument("-H", action="append", default=[], help="header 'Key: value' (repeatable)")
    ap.add_argument("-n", type=int, default=16, help="concurrent requests (default 16)")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--out", default=".", help="engagement dir")
    a = ap.parse_args()

    headers = {}
    for h in a.H:
        k, v = h.split(":", 1)
        headers[k.strip()] = v.strip()

    with cf.ThreadPoolExecutor(max_workers=a.n) as ex:
        futs = [ex.submit(one, a.url, a.d, headers, a.timeout) for _ in range(a.n)]
        results = [f.result() for f in futs]

    out_dir = os.path.join(a.out, "web-test")
    os.makedirs(out_dir, exist_ok=True)
    md = os.path.join(out_dir, "race.md")
    lines = [f"# Race test — {a.url}", "",
             f"n={a.n} body={a.d!r}", "",
             "| req | status | bytes | hash | ms |", "|---|---|---|---|---|"]
    lines += [f"| {i + 1} | {r['status']} | {r['len']} | {str(r['hash'])[:12]} | {r['ms']} |"
              for i, r in enumerate(results)]
    hashes = {r["hash"] for r in results if r["hash"]}
    statuses = {str(r["status"]) for r in results}
    verdict = "DIVERGENT" if (len(hashes) > 1 or len(statuses) > 1) else "CONSISTENT"
    lines += ["", f"**VERDICT: {verdict}**"]
    with open(md, "w") as f:
        f.write("\n".join(lines) + "\n")

    print(f"VERDICT: {verdict}")
    print(f"table -> {md}")


if __name__ == "__main__":
    main()
