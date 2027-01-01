"""Builds data/index.tsv: per crate version of the crates in data/crates.tsv, the C library version it bundles and the
advisories that apply to that library version.

Usage: python3 -I scripts/build_index.py [--cache DIR]

Bundled versions: from the crate version's build metadata ("0.4.91+curl-8.22.0") or from the library's header inside
the .crate file (downloaded from static.crates.io once, kept in the cache, one second apart). Advisories: curl's own
OSV records (https://curl.se/docs/vuln.json; those that affect only the curl tool left out); other libraries are listed without advisories until their source is
added (the index says "unknown", never "none", for them).

index.tsv columns: crate, crate version, library, library version, advisory source, advisory ids (comma separated)."""

from __future__ import annotations

import io
import json
import os
import re
import sys
import tarfile
import time
import urllib.request

UA = {"User-Agent": "cargo-bundled-c-audit-build"}
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def get(url: str, timeout: int = 120) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
        return r.read()


def table() -> list[tuple[str, str, str, str]]:
    rows = []
    for line in open(os.path.join(ROOT, "data", "crates.tsv"), encoding="utf-8"):
        if line.strip() and not line.startswith("#"):
            crate, library, rule, arg = line.rstrip("\n").split("\t")
            rows.append((crate, library, rule, arg))
    return rows


def bundled_from_header(crate: str, version: str, arg: str, cache: str) -> str | None:
    path_re, ver_re = arg.split(" ", 1)
    local = os.path.join(cache, f"{crate}-{version}.crate")
    if not os.path.exists(local):
        data = get(f"https://static.crates.io/crates/{crate}/{crate}-{version}.crate")
        with open(local + ".tmp", "wb") as f:
            f.write(data)
        os.replace(local + ".tmp", local)
        time.sleep(1)  # a polite pace towards static.crates.io
    with tarfile.open(local, mode="r:gz") as t:
        for m in t.getmembers():
            if m.isfile() and re.search(path_re, m.name):
                text = t.extractfile(m).read().decode("utf-8", "replace")  # type: ignore[union-attr]
                mm = re.search(ver_re, text)
                if mm:
                    return ".".join(mm.groups())
    return None


def key(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


def semver_affected(version: str, ranges: list[dict]) -> bool:
    """OSV SEMVER ranges: introduced/fixed pairs (an open introduced affects every later version)."""
    for r in ranges:
        if r.get("type") != "SEMVER":
            continue
        intro = None
        for e in r.get("events", []):
            if "introduced" in e:
                intro = e["introduced"]
            elif "fixed" in e and intro is not None:
                if key(intro) <= key(version) < key(e["fixed"]):
                    return True
                intro = None
        if intro is not None and key(intro) <= key(version):
            return True
    return False


def curl_advisories() -> list[dict]:
    return json.loads(get("https://curl.se/docs/vuln.json"))


def main(argv: list[str]) -> int:
    cache = argv[argv.index("--cache") + 1] if "--cache" in argv else os.path.join(ROOT, "work", "crates")
    os.makedirs(cache, exist_ok=True)
    curl = curl_advisories()
    out = []
    failures = 0
    for crate, library, rule, arg in table():
        versions = json.loads(get(f"https://crates.io/api/v1/crates/{crate}"))["versions"]
        for v in versions:
            if v.get("yanked"):
                continue
            num = v["num"]
            try:
                if rule == "meta":
                    m = re.search(arg, num)
                    bundled = m.group(1) if m else None
                else:
                    bundled = bundled_from_header(crate, num, arg, cache)
            except Exception as e:  # noqa: BLE001 - reported; the other versions go on
                failures += 1
                print(f"FAILED {crate} {num}: {e}", file=sys.stderr)
                continue
            if bundled is None:
                continue
            if library == "curl":
                # curl-sys builds libcurl only: advisories that affect only the curl tool do not apply.
                ids = sorted(x["id"] for x in curl
                             if (x.get("database_specific") or {}).get("affects") != "tool"
                             and any(semver_affected(bundled, a.get("ranges", [])) for a in x.get("affected", [])))
                source = "curl.se/docs/vuln.json"
            else:
                ids, source = [], "unknown"
            out.append("\t".join([crate, num, library, bundled, source, ",".join(ids)]))
        print(f"{crate}: {sum(1 for o in out if o.startswith(crate + chr(9)))} versions", flush=True)
    with open(os.path.join(ROOT, "data", "index.tsv"), "w", encoding="utf-8") as f:
        f.write("# crate\tversion\tlibrary\tlibrary_version\tadvisory_source\tadvisories\n")
        f.write("".join(line + "\n" for line in sorted(out)))
    print(f"{len(out)} crate versions, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
