"""Checks data/index.tsv line by line (the commit job trusts only what passes).
Usage: python3 -I scripts/check_index.py data/index.tsv"""
import re
import sys

LINE = re.compile(r"[A-Za-z0-9_-]+\t[A-Za-z0-9.+_-]+\t[a-z0-9_-]+\t[0-9A-Za-z._-]+\t(?:unknown|NVD|curl\.se/docs/vuln\.json|sqlite\.org/cves\.html)\t(?:[A-Z0-9-]+(?:,[A-Z0-9-]+)*)?(?:\t(?:\d{4}-\d{2}-\d{2})?)?")


def main(path: str) -> int:
    lines = open(path, encoding="utf-8").read().splitlines()
    if not lines or not lines[0].startswith("# crate\t"):
        print("missing header"); return 1
    bad = [n for n, l in enumerate(lines[1:], 2) if not LINE.fullmatch(l)]
    if bad:
        print(f"bad lines: {bad[:10]}"); return 1
    if len(lines) < 100:
        print(f"only {len(lines) - 1} rows"); return 1
    print(f"{len(lines) - 1} rows ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
