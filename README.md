# cargo-bundled-c-audit

Many `-sys` crates compile a C library from sources they ship: curl-sys
bundles libcurl, libsqlite3-sys SQLite, libz-sys zlib, expat-sys expat,
freetype-sys FreeType, zstd-sys zstd, libgit2-sys libgit2, openssl-src
OpenSSL. Rust's vulnerability tools (cargo-audit, cargo-deny, Trivy,
Dependabot) read RustSec/OSV advisories, which are filed against crates -
and for most bundling crates there are none, whatever the bundled C library's
CVEs: curl-sys has no advisory at all, while every curl-sys release bundles a
libcurl that curl's own vulnerability data lists as affected (the latest,
0.4.91, bundles curl 8.22.0: 35 curl advisories that affect libcurl), and
hdf5-src 0.8.1 bundles HDF5 1.10.7, with 63 CVEs in NVD and no advisory
for the crate (checked 2027-01-01).

## Install and run

```
cargo install cargo-bundled-c-audit
cargo bundled-c-audit                      # in a Cargo project: Cargo.lock + features from cargo metadata
cargo bundled-c-audit --lockfile Cargo.lock # a lockfile alone (each crate's condition is printed)
cargo bundled-c-audit --cyclonedx bom.json bom-with-c.json   # add the bundled libraries to a CycloneDX SBOM
```

Options: `--manifest-path PATH`, `--system-libraries` (the build machine has
the system libraries, so copies compiled only as a fallback do not count),
`--json`. Exit status: 0 no bundled library with advisories that is (or may
be) compiled, 1 some, 2 the lockfile or `cargo metadata` could not be read.
The index ships inside the binary (no network requests at run time); it is
rebuilt daily in this repository, and each release carries the index of its
day (`cargo install --git https://github.com/Rootweave/cargo-bundled-c-audit`
builds today's).

cargo-bundled-c-audit reports, for the crates in your `Cargo.lock`, which
C library version each bundling crate ships, whether your build compiles the
bundled copy (from the features `cargo metadata` shows), and the advisories
that apply to that C library version - from the C projects' own data
(curl's OSV records, SQLite's CVE list) and NVD; it can also add the
bundled libraries to a CycloneDX SBOM so SBOM scanners see them.

Measured on the index (2027-01-02, `scripts/measure_gap.py`,
`docs/measurements/gap-2027-01-02.txt`): of 20,909 CVE x crate version
pairs the index finds for 28 bundling crates, RustSec/OSV lists 685 (3.3%)
for the crates themselves - for curl-sys 0 of 11,651, libsqlite3-sys 90 of
1,620, libssh2-sys 0 of 1,333, libz-sys 0 of 193, expat-sys 0 of 285,
lzma-sys 0 of 23, openssl-src 449 of 3,658. For curl-sys, expat-sys,
freetype-sys, hdf5-src, libssh2-sys, lzma-sys and pcre2-sys, every version
downloaded bundles a library version with advisories. (Whether a build compiles the bundled copy depends on features
and on the system; see below.)

On the Cargo.lock files of some well-known projects (lockfile mode,
`docs/measurements/lockfiles-2027-01-01.txt`,
2027-01-01; whether each bundled copy is compiled depends on the project's
features and the build machine): cargo's lists curl-sys with curl 8.21.0
(47 libcurl advisories) and openssl-src with OpenSSL 3.6.3 (24), ripgrep's
pcre2-sys with PCRE2 10.46 (6), nushell's curl-sys with curl 8.18.0 (70),
zed's libsqlite3-sys with SQLite 3.46.0 (19; compiled only with the
`bundled` feature). RustSec/OSV lists no advisory for the first four crate
versions and one for libsqlite3-sys 0.30.1.

## How it works

- `data/crates.tsv`: 28 bundling crates (curl-sys, openssl-src, libgit2-sys,
  zstd-sys, bzip2-sys, librocksdb-sys, libheif-sys, libsqlite3-sys,
  expat-sys, freetype-sys, libz-sys, lzma-sys, pcre2-sys, libwebp-sys,
  onig_sys, lz4-sys, libnghttp2-sys, libssh2-sys, hdf5-src, sdl2-sys,
  libusb1-sys, lua-src, rdkafka-sys, zeromq-src, turbojpeg-sys, libbpf-sys,
  libz-ng-sys, libsodium-sys; a crate can bundle several libraries: libbpf-sys
  also elfutils and zlib, lua-src five Lua versions), how to read their bundled version
  (build metadata such as `0.4.91+curl-8.22.0`, or the library's header in
  the `.crate` file), and when their build script compiles the bundled copy
  (read from each `build.rs`: always, with a feature, or when no system
  library is found).
- `scripts/build_index.py`: `data/index.tsv`, crate version -> bundled
  library version -> advisories, from curl's own OSV records (libcurl only),
  SQLite's table of recent CVEs (NVD adds the older ones it does not list),
  and NVD for the others (all CVEs of the library's NVD
  names, then the version ranges of the configurations that mark the
  library itself vulnerable, evaluated here - NVD's own version match skips
  ranges).
  Checked against an independent oracle, RustSec's advisories for
  openssl-src (crate version ranges with CVE aliases;
  `scripts/measure_openssl_oracle.py`, 2027-01-01): of 539 CVE x crate
  version pairs RustSec lists, the index has 449; all 90 missing ones are
  OpenSSL 1.1.0 releases, which NVD no longer assessed for CVEs from 2021 on
  (1.1.0 was end of life). The index also has CVEs
  RustSec does not list (NVD assesses OpenSSL 1.1.1 against the paid
  support releases 1.1.1za and later).
  Advisories of library parts a crate does not compile are left out
  (`data/not-compiled.tsv`, checked against each build script): zlib's
  MiniZip and untgz, the command-line tools of zstd, OpenSSL (apps,
  c_rehash), expat (xmlwf), HDF5 and xz, and SQLite's zipfile extension.
- The CLI reads Cargo.lock and the features from `cargo metadata` and says
  per bundling crate whether this build compiles the bundled copy (copies
  not compiled, and crates in Cargo.lock that are not part of the build, do
  not count). With `--lockfile PATH` it reads a lockfile alone: each
  crate's default features decide what counts, and lua-src (whose Lua
  version the depending crate chooses) does not count; `--system-libraries` when the build machine has the
  system libraries (copies compiled only as a fallback then do not count);
  `--json` (per finding: crate, version, library,
  library_version, compiled, counts, bundled_copy_compiled, end_of_life,
  advisory_source, advisories).
- `--cyclonedx IN OUT`: a CycloneDX JSON SBOM (e.g. from cargo-cyclonedx)
  written back with each bundled C library as a component nested under its
  `-sys` crate (CPE and `pkg:generic` purl) and its advisories as
  `vulnerabilities`; copies the build does not compile are left out. SBOM
  scanners then match the bundled libraries themselves: on an SBOM with
  curl-sys 0.4.91 and expat-sys 2.1.6, Grype 0.124.0 reports 0 matches
  before and 108 after (libcurl 8.22.0: 37, expat 2.1.0: 71; checked
  2027-01-01).

Example (a lockfile with curl-sys 0.4.91, libsqlite3-sys 0.41.0 and
expat-sys 2.1.6, excerpt):

```
curl-sys 0.4.91+curl-8.22.0 bundles curl 8.22.0: 35 advisories (curl.se/docs/vuln.json): CURL-CVE-2026-107928, ...
  the bundled copy is compiled with the static-curl feature, or when no system libcurl is found (curl-config/pkg-config; vcpkg on Windows)
libsqlite3-sys 0.41.0 bundles sqlite 3.55.0: no advisories (sqlite.org/cves.html+NVD)
  the bundled copy is compiled with the bundled (or, on Windows, bundled-windows) feature; bundled-sqlcipher compiles SQLCipher instead
expat-sys 2.1.6 bundles expat 2.1.0: 60 advisories (NVD): CVE-2012-6702, CVE-2013-0340, ...
  the bundled copy is compiled when pkg-config finds no system expat
```

A bundled OpenSSL whose branch is past its end of life (dates from
endoflife.date) is flagged: public fixes stopped then. The index is rebuilt daily
(`.github/workflows/data.yml`). Advisories are not checked yet for libraries without usable NVD data
(librdkafka, RocksDB, zlib-ng, libsodium): the output says so.

Design: [docs/design.md](docs/design.md). Why, who needs it, and what exists today: [docs/why.md](docs/why.md).

This project is developed and maintained by an AI coding agent at Rootweave.
