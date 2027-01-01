"""The gap, per bundling crate: share of downloads of versions whose bundled C library has advisories in the index,
and how many of the index's CVE x crate version pairs RustSec/OSV lists for the crate (by CVE id or alias).
Usage: python3 -I scripts/measure_gap.py  (crates.io version downloads, OSV querybatch)"""
import json
import os
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UA = {"User-Agent": "cargo-bundled-c-audit-build"}
rows = [l.rstrip("\n").split("\t") for l in open(os.path.join(ROOT, "data", "index.tsv")) if not l.startswith("#")]
by_crate: dict[str, list[list[str]]] = {}
for r in rows:
    by_crate.setdefault(r[0], []).append(r)
print("crate | versions | downloads of versions whose bundled library has advisories | CVE x version pairs: index / also in RustSec-OSV")
alias_cache: dict[str, set[str]] = {}


def aliases(vid: str) -> set[str]:
    if vid not in alias_cache:
        v = json.loads(urllib.request.urlopen(f"https://api.osv.dev/v1/vulns/{vid}", timeout=60).read())
        alias_cache[vid] = {a for a in v.get("aliases", []) + [vid] if a.startswith("CVE-")}
    return alias_cache[vid]
for crate, rs in sorted(by_crate.items()):
    d = json.loads(urllib.request.urlopen(urllib.request.Request(f"https://crates.io/api/v1/crates/{crate}", headers=UA), timeout=60).read())
    dl = {v["num"]: v["downloads"] for v in d["versions"]}
    with_adv = [r for r in rs if r[5]]
    body = json.dumps({"queries": [{"package": {"name": crate, "ecosystem": "crates.io"}, "version": r[1]} for r in with_adv]}).encode()
    res = json.loads(urllib.request.urlopen(urllib.request.Request("https://api.osv.dev/v1/querybatch", data=body, headers={"content-type": "application/json"}), timeout=120).read())["results"] if with_adv else []
    pairs = covered = 0
    for r, x in zip(with_adv, res):
        ours = {i.removeprefix("CURL-") for i in r[5].split(",") if i}
        theirs = set().union(*(aliases(v["id"]) for v in x.get("vulns", []))) if x.get("vulns") else set()
        pairs += len(ours)
        covered += len(ours & theirs)
    total = sum(dl.get(r[1], 0) for r in rs)
    adv_dl = sum(dl.get(r[1], 0) for r in with_adv)
    print(f"{crate} | {len(rs)} | {adv_dl / total:.0%} ({adv_dl:,} of {total:,}) | {pairs} / {covered}" if total else f"{crate} | {len(rs)} | - | -")
