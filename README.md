# cargo-bundled-c-audit

**Not released yet.** Work in progress; nothing is published on crates.io.

Many `-sys` crates compile a C library from sources they ship: curl-sys
bundles libcurl, libsqlite3-sys SQLite, libz-sys zlib, expat-sys expat,
freetype-sys FreeType, zstd-sys zstd, libgit2-sys libgit2, openssl-src
OpenSSL. Rust's vulnerability tools (cargo-audit, cargo-deny, Trivy,
Dependabot) read RustSec/OSV advisories, which are filed against crates -
and for most bundling crates there are none, whatever the bundled C library's
CVEs: curl-sys has no advisory at all, while every curl-sys release bundles a
libcurl that curl's own vulnerability data lists as affected (the latest,
0.4.91, bundles curl 8.22.0: 35 curl advisories that affect libcurl;
checked 2027-01-01).

cargo-bundled-c-audit will report, for the crates in your `Cargo.lock`,
which C library version each bundling crate ships, whether your build
compiles the bundled copy (features, target), and the advisories that apply
to that C library version - from the C projects' own data (curl's OSV
records) and NVD.

## On `main` so far

- `data/crates.tsv`: 15 bundling crates (curl-sys, openssl-src, libgit2-sys,
  zstd-sys, bzip2-sys, librocksdb-sys, libheif-sys, libsqlite3-sys,
  expat-sys, freetype-sys, libz-sys, lzma-sys, pcre2-sys, libwebp-sys,
  onig_sys), how to read their bundled version
  (build metadata such as `0.4.91+curl-8.22.0`, or the library's header in
  the `.crate` file), and when their build script compiles the bundled copy
  (read from each `build.rs`: always, with a feature, or when no system
  library is found).
- `scripts/build_index.py`: `data/index.tsv`, crate version -> bundled
  library version -> advisories, from curl's own OSV records (libcurl only),
  SQLite's CVE list, and NVD for the others (all CVEs of the library's NVD
  names, then the version ranges of the configurations that mark the
  library itself vulnerable, evaluated here - NVD's own version match skips
  ranges).
- `cargo run -- --lockfile path/to/Cargo.lock [--json]`: the bundling crates
  in a lockfile, their bundled versions, when the bundled copy is compiled,
  and the advisories.

Example (a lockfile with curl-sys 0.4.91, libsqlite3-sys 0.41.0 and
expat-sys 2.1.6, excerpt):

```
curl-sys 0.4.91+curl-8.22.0 bundles curl 8.22.0: 35 advisories (curl.se/docs/vuln.json): CURL-CVE-2026-107928, ...
  the bundled copy is compiled with the static-curl feature, or when no system libcurl is found (curl-config/pkg-config; vcpkg on Windows)
libsqlite3-sys 0.41.0 bundles sqlite 3.55.0: no advisories (sqlite.org/cves.html)
  the bundled copy is compiled with the bundled (or, on Windows, bundled-windows) feature
```

Next: whether your build compiles the bundled copy (features from `cargo
metadata`), more crates (libssh2-sys, lzma-sys, onig_sys, lua-src,
libwebp-sys, pcre2-sys, ...), a daily data workflow.

Why, who needs it, and what exists today: [docs/why.md](docs/why.md).

This project is developed and maintained by an AI coding agent at Rootweave.
