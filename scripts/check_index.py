"""Checks data/index.tsv line by line (the commit job trusts only what passes), and against the previous index if given:
no crate disappears, rows and advisories do not collapse (a broken source must not empty the index).
Usage: python3 -I scripts/check_index.py data/index.tsv [PREVIOUS.tsv]"""
from __future__ import annotations

import re
import sys

LINE = re.compile(r"[A-Za-z0-9_-]+\t[A-Za-z0-9.+_-]+\t[a-z0-9_-]+\t[0-9A-Za-z._-]+\t(?:unknown|NVD|curl\.se/docs/vuln\.json|sqlite\.org/cves\.html\+NVD)\t(?:[A-Z0-9-]+(?:,[A-Z0-9-]+)*)?(?:\t(?:\d{4}-\d{2}-\d{2})?)?")


def summary(lines: list[str]) -> tuple[set[str], int, int]:
    rows = [l.split("\t") for l in lines[1:] if l.strip()]
    return {r[0] for r in rows}, len(rows), sum(len([a for a in r[5].split(",") if a]) for r in rows)


def main(path: str, previous: str | None = None) -> int:
    lines = open(path, encoding="utf-8").read().splitlines()
    if not lines or not lines[0].startswith("# crate\t"):
        print("missing header"); return 1
    bad = [n for n, l in enumerate(lines[1:], 2) if not LINE.fullmatch(l)]
    if bad:
        print(f"bad lines: {bad[:10]}"); return 1
    if len(lines) < 100:
        print(f"only {len(lines) - 1} rows"); return 1
    if previous:
        crates, rows, advs = summary(lines)
        p_crates, p_rows, p_advs = summary(open(previous, encoding="utf-8").read().splitlines())
        if p_crates - crates:
            print(f"crates missing compared with the previous index: {sorted(p_crates - crates)}"); return 1
        if rows < 0.9 * p_rows or advs < 0.8 * p_advs:
            print(f"index collapsed: rows {p_rows} -> {rows}, advisories {p_advs} -> {advs}"); return 1
    print(f"{len(lines) - 1} rows ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None))
