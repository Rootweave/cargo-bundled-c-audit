"""Recall of the NVD matching against an independent oracle: RustSec's openssl-src advisories (OSV, crate version
ranges, CVE aliases). For each openssl-src version in data/index.tsv: the CVEs RustSec lists for that crate version,
and how many of them the index's NVD-derived advisories contain. Usage: python3 -I scripts/measure_openssl_oracle.py"""
import json
import os
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
rows = [l.rstrip("\n").split("\t") for l in open(os.path.join(ROOT, "data", "index.tsv")) if l.startswith("openssl-src\t")]
body = json.dumps({"queries": [{"package": {"name": "openssl-src", "ecosystem": "crates.io"}, "version": r[1]} for r in rows]}).encode()
res = json.loads(urllib.request.urlopen(urllib.request.Request("https://api.osv.dev/v1/querybatch", data=body, headers={"content-type": "application/json"}), timeout=120).read())["results"]
ids = sorted({v["id"] for r in res for v in r.get("vulns", [])})
aliases = {}
for i in ids:
    v = json.loads(urllib.request.urlopen(f"https://api.osv.dev/v1/vulns/{i}", timeout=60).read())
    aliases[i] = [a for a in v.get("aliases", []) + [i] if a.startswith("CVE-")]
total = found = 0
missed = {}
for r, q in zip(rows, res):
    ours = set(r[5].split(",")) if r[5] else set()
    oracle = {c for v in q.get("vulns", []) for c in aliases[v["id"]]}
    total += len(oracle)
    found += len(oracle & ours)
    for c in oracle - ours:
        missed.setdefault(c, []).append(r[3])
print(f"{len(rows)} openssl-src versions; RustSec CVEs per version: {total}; in the index: {found} ({found / total:.1%})" if total else "no oracle data")
for c, vs in sorted(missed.items()):
    print(" missed", c, "for OpenSSL", sorted(set(vs))[:6])
