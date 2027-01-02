"""Builds data/index.tsv: per crate version of the crates in data/crates.tsv, the C library version it bundles and the
advisories that apply to that library version.

Usage: python3 -I scripts/build_index.py [--cache DIR]

Bundled versions: from the crate version's build metadata ("0.4.91+curl-8.22.0") or from the library's header inside
the .crate file (downloaded from static.crates.io once, kept in the cache, one second apart). Advisories: curl's own
OSV records (https://curl.se/docs/vuln.json; those that affect only the curl tool left out), SQLite's list
(https://www.sqlite.org/cves.html: affected when older than the fixed version); other libraries are listed without
advisories until their source is added (the index says "unknown", never "none", for them).

index.tsv columns: crate, crate version, library, library version, advisory source, advisory ids (comma separated),
end of life of the bundled library's line when it has passed (OpenSSL branches, from endoflife.date)."""

from __future__ import annotations

import io
import json
import os
import re
import sys
import tarfile
import time
import http.client
import urllib.error
import urllib.parse
import urllib.request

UA = {"User-Agent": "cargo-bundled-c-audit-build"}
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def get(url: str, timeout: int = 120) -> bytes:
    """The body at url; dropped connections and server errors are tried again (3 times, 5/10 s apart)."""
    for attempt in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code < 500 or attempt == 2:
                raise
        except (OSError, http.client.IncompleteRead):
            if attempt == 2:
                raise
        time.sleep(5 * (attempt + 1))
    raise AssertionError("unreachable")


def table() -> list[tuple[str, str, str, str]]:
    rows = []
    for line in open(os.path.join(ROOT, "data", "crates.tsv"), encoding="utf-8"):
        if line.strip() and not line.startswith("#"):
            crate, library, rule, arg = line.rstrip("\n").split("\t")[:4]
            rows.append((crate, library, rule, arg))
    return rows


NOT_BUNDLED = "not bundled"


def bundled_dirs(crate: str, version: str, dir_re: str, cache: str) -> list[str]:
    """Every library version a crate bundles side by side, from directory names in the .crate (lua-src: lua-5.1.5/,
    lua-5.4.9/, ...)."""
    local = os.path.join(cache, f"{crate}-{version}.crate")
    if not os.path.exists(local):
        data = get(f"https://static.crates.io/crates/{crate}/{crate}-{version}.crate")
        with open(local + ".tmp", "wb") as f:
            f.write(data)
        os.replace(local + ".tmp", local)
        time.sleep(1)
    with tarfile.open(local, mode="r:gz") as t:
        return sorted({m.group(1) for n in t.getnames() for m in [re.match(dir_re, n)] if m}, key=key)


def bundled_from_header(crate: str, version: str, arg: str, cache: str, per_library: bool = False) -> str | None:
    path_re, ver_re = arg.split(" ", 1)
    local = os.path.join(cache, f"{crate}-{version}.crate")
    if not os.path.exists(local):
        data = get(f"https://static.crates.io/crates/{crate}/{crate}-{version}.crate")
        with open(local + ".tmp", "wb") as f:
            f.write(data)
        os.replace(local + ".tmp", local)
        time.sleep(1)  # a polite pace towards static.crates.io
    with tarfile.open(local, mode="r:gz") as t:
        found = _search(t, path_re, ver_re)
        if found:
            return found
        members = t.getmembers()
        # Sources shipped as a tarball inside the crate (older libusb1-sys: libusb/libusb-1.0.2x.tar.gz).
        for m in members:
            if m.isfile() and m.name.endswith((".tar.gz", ".tgz")) and m.size < 64 * 1024 * 1024:
                inner = t.extractfile(m)
                if inner is None:
                    continue
                try:
                    with tarfile.open(fileobj=io.BytesIO(inner.read()), mode="r:gz") as nested:
                        found = _search(nested, r"(?:^|/)" + path_re.rsplit("/", 1)[-1], ver_re)
                except tarfile.TarError:
                    continue
                if found:
                    return found
        # (After the tarball search.) The library's own directory missing (libbpf-sys before it bundled elfutils): this version does not bundle it.
        top = re.match(r"([A-Za-z][A-Za-z0-9_-]*)/", path_re)
        # Only for crates with several libraries: elsewhere a renamed directory must show as "unknown", not vanish.
        if per_library and top and top.group(1) not in ("src", "vendor", "upstream") and not any(f"/{top.group(1)}/" in m.name for m in members):
            return NOT_BUNDLED
        # A version without any C/C++ source (nor a source tarball) does not bundle the library.
        if not any(m.isfile() and re.search(r"\.(?:c|cc|cpp|cxx)$|\.tar\.gz$|\.tgz$", m.name) for m in members):
            return NOT_BUNDLED
    return None


def _search(t: tarfile.TarFile, path_re: str, ver_re: str) -> str | None:
    """The version from the first file matching path_re whose text matches ver_re (groups joined by ".")."""
    for m in t.getmembers():
        if m.isfile() and re.search(path_re, m.name) and m.size < 16 * 1024 * 1024:
            f = t.extractfile(m)
            if f is None:
                continue
            mm = re.search(ver_re, f.read().decode("utf-8", "replace"), re.M)
            if mm:
                return ".".join(mm.groups())
    return None


def key(v: str) -> tuple:
    """Comparable version. Numbers (any count); letters right after them are OpenSSL's release letters and sort as a
    tuple (1.1.1 < 1.1.1a < 1.1.1z < 1.1.1za); a pre-release (-alpha1, -rc2, rc1) sorts before its release."""
    # A development snapshot ("1.11.2_DEV", libssh2) sorts as a pre-release of that version.
    v = re.sub(r"_dev$", "-dev", v.strip().lower())
    m = re.match(r"(\d+(?:\.\d+)*)([a-z]*)(.*)", v)
    if not m:
        return ((), (), 1, 0)
    nums = [int(x) for x in m.group(1).split(".")]
    nums += [0] * (6 - len(nums))
    letters, rest = m.group(2), m.group(3)
    pre = re.match(r"[-.]?(?:alpha|beta|pre|rc|dev|a|b)[-.]?(\d*)", (letters + rest) if letters and rest[:1].isdigit() else rest)
    if pre and (rest or (letters and rest[:1].isdigit())):
        return (tuple(nums), (), 0, int(pre.group(1) or 0))
    return (tuple(nums), tuple(ord(c) - 96 for c in letters), 1, 0)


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


def sqlite_advisories() -> tuple[list[tuple[str, str]], set[str]]:
    """SQLite's table of recent CVEs (https://www.sqlite.org/cves.html): (CVE id, first fixed version) for the rows with
    a fixed version, and every CVE the table lists (also those it marks as not a bug, which have no fixed version)."""
    import html
    text = get("https://www.sqlite.org/cves.html").decode("utf-8", "replace")
    out, listed = [], set()
    for row in re.findall(r"<tr><td valign='top'>(.*?)</tr>", text, re.S):
        cells = [html.unescape(re.sub(r"<[^>]+>", "", c)).strip() for c in re.findall(r"<td[^>]*>(.*?)</td>", "<td>" + row, re.S)]
        cves = re.findall(r"CVE-\d{4}-\d+", cells[0]) if cells else []
        listed.update(cves)
        if len(cells) >= 2 and cves:  # a row can list several CVEs
            m = re.match(r"(\d+\.\d+\.\d+)", cells[1])
            if m:
                out += [(c, m.group(1)) for c in cves]
    if len(out) < 10:
        raise RuntimeError("sqlite.org/cves.html: fewer rows than expected (page changed?)")
    return out, listed


#: NVD's names for the libraries (vendor:product; several where NVD uses more than one).
NVD_NAMES = {
    "sqlite": ["sqlite:sqlite"],
    "expat": ["libexpat_project:libexpat"],
    "freetype": ["freetype:freetype"],
    "zlib": ["zlib:zlib"],
    "libgit2": ["libgit2:libgit2"],
    "zstd": ["facebook:zstandard"],
    "bzip2": ["bzip2_project:bzip2", "bzip:bzip2"],
    "libheif": ["struktur:libheif"],
    "openssl": ["openssl:openssl"],
    "xz": ["tukaani:xz"],
    "pcre2": ["pcre:pcre2"],
    "libwebp": ["webmproject:libwebp"],
    "oniguruma": ["oniguruma_project:oniguruma"],
    "lz4": ["lz4_project:lz4"],
    "nghttp2": ["nghttp2:nghttp2"],
    "libssh2": ["libssh2:libssh2"],
    "hdf5": ["hdfgroup:hdf5"],
    "sdl2": ["libsdl:simple_directmedia_layer"],
    "libusb": ["libusb:libusb"],
    "lua": ["lua:lua"],
    "libzmq": ["zeromq:libzmq"],
    "libjpeg-turbo": ["libjpeg-turbo:libjpeg-turbo"],
    "libbpf": ["libbpf_project:libbpf"],
    "elfutils": ["elfutils_project:elfutils"],
}


def _cpe_version_in(match: dict, version: str) -> bool:
    """A cpeMatch of NVD configurations: an exact version in the criteria, or the version range bounds."""
    parts = match["criteria"].split(":")
    crit_version, update = parts[5], parts[6] if len(parts) > 6 else "*"
    # An update (rc1, beta2) names a pre-release; the versions here are releases.
    if update not in ("*", "-", ""):
        return False
    bounds = [match.get(k) for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")]
    if crit_version not in ("*", "-") and not any(bounds):
        return key(crit_version) == key(version)
    if crit_version == "-" and not any(bounds):
        return False  # "not applicable" without bounds says nothing about versions
    v = key(version)
    if match.get("versionStartIncluding") and v < key(match["versionStartIncluding"]):
        return False
    if match.get("versionStartExcluding") and v <= key(match["versionStartExcluding"]):
        return False
    if match.get("versionEndIncluding") and v > key(match["versionEndIncluding"]):
        return False
    if match.get("versionEndExcluding") and v >= key(match["versionEndExcluding"]):
        return False
    return crit_version in ("*", "-") or key(crit_version) == key(version)


NVD_TTL = 7 * 24 * 3600


def nvd_advisories(library: str, version: str, cache: dict, pause: float = 6.5) -> list[str]:
    """CVEs whose NVD configurations mark library@version vulnerable (vulnerable=true matches of the library's own
    name, the version within the match's bounds; "running with" platform entries do not count). NVD's version match
    does not apply version ranges, so all CVEs of each name are fetched (cached, refreshed after NVD_TTL) and the
    ranges are evaluated here."""
    ids: set[str] = set()
    for name in NVD_NAMES[library]:
        for item in _nvd_cves(name, cache, pause):
            cve = item["cve"]
            for conf in cve.get("configurations", []):
                for node in conf.get("nodes", []):
                    for m in node.get("cpeMatch", []):
                        if m.get("vulnerable") and ":".join(m["criteria"].split(":")[3:5]) == name and _cpe_version_in(m, version):
                            ids.add(cve["id"])
    return sorted(ids)


def _nvd_cves(name: str, cache: dict, pause: float) -> list[dict]:
    """All CVEs whose configurations name vendor:product (paged, 2,000 per page)."""
    entry = cache.get(name)
    now = time.time()
    if isinstance(entry, dict) and now - entry.get("fetched", 0) <= NVD_TTL and entry.get("vulnerabilities"):
        return entry["vulnerabilities"]
    items: list[dict] = []
    start = 0
    while True:
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0?" + urllib.parse.urlencode(
            {"virtualMatchString": f"cpe:2.3:a:{name}", "resultsPerPage": 2000, "startIndex": start})
        for attempt in range(4):
            try:
                page = json.loads(get(url))
                break
            except Exception:  # noqa: BLE001 - NVD rate limits (403/503): wait and retry
                time.sleep(30 * (attempt + 1))
        else:
            raise RuntimeError(f"NVD did not answer for {name}")
        time.sleep(pause)  # NVD asks for at most 5 requests per 30 s without an API key
        items += page.get("vulnerabilities", [])
        start += page.get("resultsPerPage", 0) or 2000
        if start >= page.get("totalResults", 0):
            break
    # A name NVD knows no CVE for is most likely a wrong name: fail rather than report "no advisories".
    if not items:
        raise RuntimeError(f"NVD has no CVE for {name} - check the name in NVD_NAMES")
    cache[name] = {"fetched": now, "vulnerabilities": items}
    return items


def openssl_end_of_life() -> dict[str, str]:
    """OpenSSL branch (e.g. "1.1.1", "3.0") -> end-of-life date, from https://endoflife.date/api/openssl.json."""
    out = {}
    for c in json.loads(get("https://endoflife.date/api/openssl.json")):
        if isinstance(c.get("eol"), str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", c["eol"]):
            out[str(c["cycle"])] = c["eol"]
    return out


def curl_advisories() -> list[dict]:
    return json.loads(get("https://curl.se/docs/vuln.json"))


def main(argv: list[str]) -> int:
    cache = argv[argv.index("--cache") + 1] if "--cache" in argv else os.path.join(ROOT, "work", "crates")
    os.makedirs(cache, exist_ok=True)
    not_compiled = {(l.split("\t")[0], l.split("\t")[1]) for l in open(os.path.join(ROOT, "data", "not-compiled.tsv"), encoding="utf-8")
                    if l.strip() and not l.startswith("#")}
    curl = curl_advisories()
    sqlite, sqlite_listed = sqlite_advisories()
    openssl_eol = openssl_end_of_life()
    today = time.strftime("%Y-%m-%d", time.gmtime())
    nvd_path = os.path.join(cache, "nvd-cache.json")
    nvd_cache: dict = json.load(open(nvd_path)) if os.path.exists(nvd_path) else {}
    # Per-version entries of an older cache format are of no use now.
    nvd_cache = {k: v for k, v in nvd_cache.items() if k.count(":") == 1}
    out = []
    failures = 0
    rows_table = table()
    multi = {c for c in {r[0] for r in rows_table} if sum(1 for r in rows_table if r[0] == c) > 1}
    for crate, library, rule, arg in rows_table:
        versions = json.loads(get(f"https://crates.io/api/v1/crates/{crate}"))["versions"]
        for v in versions:
            if v.get("yanked"):
                continue
            num = v["num"]
            try:
                if rule == "dirs":
                    bundled_all = bundled_dirs(crate, num, arg, cache)
                    bundled = bundled_all[0] if bundled_all else None
                elif rule == "meta":
                    meta_re, _, header = arg.partition(" || ")
                    m = re.search(meta_re, num)
                    # Versions without build metadata: the library's header, when the table gives one.
                    bundled = m.group(1) if m else (bundled_from_header(crate, num, header, cache) if header else None)
                else:
                    bundled = bundled_from_header(crate, num, arg, cache, per_library=crate in multi)
            except Exception as e:  # noqa: BLE001 - reported; the other versions go on
                failures += 1
                print(f"FAILED {crate} {num}: {e}", file=sys.stderr)
                continue
            for bundled in (bundled_all if rule == "dirs" and bundled_all else [bundled]):
                if bundled == NOT_BUNDLED:
                    continue
                if bundled is None:
                    # Not silently dropped: the CLI says the version could not be determined.
                    print(f"WARNING {crate} {num}: bundled {library} version not found (file layout of this version?)", file=sys.stderr)
                    out.append("\t".join([crate, num, library, "unknown", "unknown", "", ""]))
                    continue
                # A development snapshot named after the coming patch release ("1.11.2_DEV", libssh2) is matched as the
                # release before it (1.11.1): fixes since may or may not be in the snapshot, so its CVEs count.
                match = bundled
                snap = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)_DEV", bundled)
                if snap and int(snap.group(3)) > 0:
                    match = f"{snap.group(1)}.{snap.group(2)}.{int(snap.group(3)) - 1}"
                if library == "curl":
                    # curl-sys builds libcurl only: advisories that affect only the curl tool do not apply.
                    ids = sorted(x["id"] for x in curl
                                 if (x.get("database_specific") or {}).get("affects") != "tool"
                                 and any(semver_affected(match, a.get("ranges", [])) for a in x.get("affected", [])))
                    source = "curl.se/docs/vuln.json"
                elif library == "sqlite":
                    # SQLite's table covers recent CVEs only: NVD adds the ones it does not list (older ones mostly).
                    ids = sorted({cve for cve, fixed in sqlite if key(match) < key(fixed)}
                                 | {c for c in nvd_advisories(library, match, nvd_cache) if c not in sqlite_listed})
                    source = "sqlite.org/cves.html+NVD"
                elif library in NVD_NAMES:
                    ids = nvd_advisories(library, match, nvd_cache)
                    source = "NVD"
                else:
                    ids, source = [], "unknown"
                ids = [i for i in ids if (crate, i) not in not_compiled]
                # End of life of the bundled library's line (its later fixes are not assessed for it), where known.
                eol = ""
                if library == "openssl":
                    branch = bundled if bundled.startswith(("1.0.", "1.1.")) else ".".join(bundled.split(".")[:2])
                    branch = re.sub(r"[a-z]$", "", branch)
                    if openssl_eol.get(branch, "9999") <= today:
                        eol = openssl_eol[branch]
                out.append("\t".join([crate, num, library, bundled, source, ",".join(ids), eol]))
        print(f"{crate}: {sum(1 for o in out if o.startswith(crate + chr(9)))} versions", flush=True)
    with open(nvd_path, "w") as f:
        json.dump(nvd_cache, f)
    with open(os.path.join(ROOT, "data", "index.tsv"), "w", encoding="utf-8") as f:
        f.write("# crate\tversion\tlibrary\tlibrary_version\tadvisory_source\tadvisories\tend_of_life\n")
        f.write("".join(line + "\n" for line in sorted(out)))
    print(f"{len(out)} crate versions, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
