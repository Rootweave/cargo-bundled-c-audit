# Why cargo-bundled-c-audit

## Who needs it

Rust projects that depend - directly or deep in their tree - on `-sys` crates that compile a bundled C library
(reqwest/isahc/git tooling -> curl-sys, rusqlite -> libsqlite3-sys, flate2 -> libz-sys, git2 -> libgit2-sys, zstd,
font stacks -> freetype-sys/expat-sys, openssl with `vendored`), and scan them with cargo-audit, cargo-deny, Trivy or
Dependabot.

## How I know (2027-01-01)

- RustSec/OSV advisories per bundling crate: openssl-src 51 (OpenSSL's CVEs are tracked), libgit2-sys 5,
  libsqlite3-sys 3, libwebp-sys 2, libz-sys 2, zstd-sys 1 - and 0 for curl-sys, lzma-sys, libssh2-sys, bzip2-sys,
  onig_sys, lua-src, freetype-sys, librocksdb-sys, expat-sys, libsodium-sys-stable, mozjpeg-sys, libheif-sys.
- curl-sys (54.8 million downloads of versions that name their bundled curl): all 60 such versions bundle a libcurl
  that curl's own vulnerability data (curl.se/docs/vuln.json) lists as affected; the latest, 0.4.91+curl-8.22.0, 38
  curl advisories, 35 of them affecting libcurl (curl marks 3 as concerning only the curl tool).
- expat-sys 2.1.6 (7.4 million downloads; used through servo-fontconfig-sys and skia) bundles expat 2.1.0 from 2012.
- hdf5-src 0.8.1 bundles HDF5 1.10.7 (63 CVEs in NVD) and has no advisory; libssh2-sys (57 million downloads) has none
  either, while the index finds 1,333 CVE x version pairs for its bundled libssh2 versions.
- RustSec merges advisories with the maintainers' buy-in (rustsec/advisory-db#2646), so bundled C libraries without an
  active maintainer filing advisories stay uncovered - a structural gap, not a backlog.

- The index (2027-01-02, `docs/measurements/gap-2027-01-02.txt`): 21,054 CVE x crate version pairs for 28 bundling
  crates; RustSec/OSV lists 685 of them (3.3%) for the crates.

## What exists today

- cargo-audit, cargo-deny, Trivy, osv-scanner, Dependabot: RustSec/OSV advisories filed against crates.
- cargo-auditable: embeds the crate list in binaries (crates, not bundled C versions).
- Binary scanners (cve-bin-tool, Syft classifiers) find some C libraries in built binaries by version strings - after
  the build, not from the lockfile, and not for every library.

No tool that maps `-sys` crate versions to the C library versions they bundle was found (web searches 2027-01-01).

## Advantage

The bundled C library versions of every indexed crate version, whether the build compiles them, and the advisories of
those versions from the C projects' own data and NVD - from a Cargo.lock, before building.
