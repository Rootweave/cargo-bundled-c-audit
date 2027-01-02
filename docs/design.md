# Design notes

## Index (`scripts/build_index.py`, daily `.github/workflows/data.yml`)

1. **Crates** (`data/crates.tsv`): bundling crates, the library each bundles, and how to read the bundled version:
   - `meta`: from the crate version's build metadata (`0.4.91+curl-8.22.0`, `300.2.3+3.2.1`, `2.2.1+zstd.1.6.0`);
   - `header`: from the library's own header inside the `.crate` file (`SQLITE_VERSION`, `ZLIB_VERSION`, expat's
     `XML_*_VERSION`, ...). `.crate` files are downloaded from static.crates.io once (a second apart) and cached; their
     files are read, never extracted.
2. **Advisories**, per bundled library version:
   - curl: curl's own OSV records (curl.se/docs/vuln.json), SEMVER ranges; records curl marks as affecting only the
     curl tool are left out (curl-sys builds libcurl);
   - SQLite: sqlite.org/cves.html, affected when older than the fixed version (rows without one - "not a bug" - left
     out); the table covers recent CVEs only (from late 2019), so NVD (`sqlite:sqlite`) adds the CVEs it does not list;
   - the others: NVD. All CVEs of the library's NVD names (vendor:product, checked against NVD's CPE dictionary and
     known CVEs) are fetched once per name - NVD's own version match does not apply version ranges - and the
     configurations that mark the library itself vulnerable (`vulnerable: true`, the name's own CPE, the version
     inside the match's bounds) decide. Answers are cached and asked again after 7 days. A configured name without
     any CVE fails the build (most likely a wrong name).
   - `data/not-compiled.tsv`: advisories of parts a crate does not compile, checked against the crate's build script,
     are left out: zlib's MiniZip and untgz, the command-line tools of zstd, OpenSSL (apps, c_rehash), expat (xmlwf),
     HDF5 (gif2h5, tools/lib) and xz (xzgrep), SQLite's zipfile extension (not in the amalgamation). Found by searching
     the indexed advisories' descriptions for tools, scripts and extensions; each one read.
3. **End of life**: a bundled OpenSSL whose branch is past its end of life (endoflife.date) is flagged.
4. **Output**: `data/index.tsv` (crate, version, library, library version, advisory source, advisory ids, end of life),
   checked line by line (`scripts/check_index.py`) before the commit job commits it. The crate embeds it at build time.

## CLI (`src/`)

- `lockfile.rs`: registry packages of Cargo.lock (v1-v4).
- `features.rs`: in a project, `cargo metadata --format-version 1 --locked` gives each package's features; the crate's
  rule (`data/crates.tsv`, e.g. `yes_if:static-curl;else:fallback`) decides whether the bundled copy is compiled: yes,
  no, only if the build finds no system library, or another library (libz-sys with zlib-ng). Rules come from reading
  each crate's `build.rs` (latest version).
- A finding counts for the exit status unless its copy is not compiled.

## Precision

- Oracle: RustSec's openssl-src advisories (crate version ranges, CVE aliases): the index has 449 of 539 CVE x crate
  version pairs; all 90 missing ones are OpenSSL 1.1.0 releases, which NVD stopped assessing after its end of life
  (`scripts/measure_openssl_oracle.py`).

- lua-src bundles five Lua versions side by side: one index row each; the one compiled is chosen by the depending
  crate's feature (mlua-sys: lua51 ... lua55), which `cargo metadata` shows. Without features none counts.

## Known limits

- Build rules are read from the latest version of each crate; older versions may decide differently.
- Compile-time options inside a library are not modelled: SQLite advisories of optional extensions count for
  libsqlite3-sys (its bundled build enables FTS3, FTS5 and R-Tree; the session extension only with its `session`
  feature, whose advisories count either way).
- `fallback` (system library first) cannot be decided without building; the CLI says so.
- CVEs NVD has not analysed yet have no configurations and are not matched until NVD adds them.
- NVD coverage of a library is as good as NVD's configurations; a library's CVEs in parts a crate does not compile
  count unless listed in `data/not-compiled.tsv`.
- libssh2-sys: the version comes from libssh2's RELEASE-NOTES (the header's `_DEV` string lags behind releases). A
  snapshot named after the coming release (`1.11.2_DEV`; 1.11.2 is not released) is matched as the release before it
  (1.11.1): fixes made since may or may not be in the snapshot, so its CVEs count.
- curl-sys versions without build metadata bundle curl snapshots (`7.66.0-DEV`): matched as a pre-release of that
  version, so CVEs fixed in that release count.
- Sources shipped as a tarball inside the crate (older libusb1-sys) are read from the tarball. Sources downloaded at
  build time (sdl2-sys before 0.35 with `bundled`) are not in the index.
- 27 crate versions have no readable bundled version (18 old rdkafka-sys, 4 libnghttp2-sys 0.1.0-0.1.3 that keep it in
  build.rs, 3 libz-ng-sys, 2 early onig_sys); the CLI says so.
