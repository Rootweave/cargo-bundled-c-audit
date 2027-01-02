# Changelog

## 0.1.1 - 2027-01-02

- Fixed: advisories of library parts the crates do not build were reported (228 CVE x crate version pairs, 12 crate
  versions reported with advisories they do not have): the zstd command-line tool (CVE-2021-24031, CVE-2021-24032;
  zstd-sys builds only zstd/lib), the openssl apps and c_rehash script (openssl-src runs `make build_libs`), xmlwf
  (expat-sys builds without tools), HDF5's tools (hdf5-src turns them off), xzgrep (lzma-sys builds liblzma only), and
  SQLite's zipfile extension (not in the amalgamation libsqlite3-sys compiles). They are listed with the reason in
  `data/not-compiled.tsv`.
- Measured again: 20,826 CVE x crate version pairs in the index; RustSec/OSV lists 685 of them.

## 0.1.0 - 2027-01-02

First release.

- The index (shipped in the binary, rebuilt daily in the repository): for 28 bundling `-sys` crates (curl-sys,
  openssl-src, libsqlite3-sys, libz-sys, libgit2-sys, libssh2-sys, expat-sys, freetype-sys, hdf5-src, lua-src, ...),
  per crate version the C library versions it bundles - read from the version's build metadata or from the library's
  own files in the `.crate` (also source tarballs inside it) - and the advisories that apply: curl's own records
  (libcurl only), SQLite's CVE list, NVD (version ranges evaluated locally; advisories of parts a crate does not
  compile left out); end of life of the bundled OpenSSL branch. Development snapshots (curl `-DEV`, libssh2 `_DEV`)
  are matched so that their CVEs count.
- `cargo bundled-c-audit`: Cargo.lock plus the features from `cargo metadata` decide per crate whether the bundled
  copy is compiled (with a feature, always, only when no system library is found, another library, another bundled
  version, or not part of the build); `--lockfile` for a lockfile alone (each crate's default features);
  `--system-libraries`; `--json`; `--cyclonedx IN OUT` adds the bundled libraries (CPE, pkg:generic purl) and their
  advisories to a CycloneDX SBOM.
- Measured: of 21,054 CVE x crate version pairs the index finds, RustSec/OSV lists 685 for the crates; against
  RustSec's openssl-src advisories the index has 449 of 539 pairs (all missing ones are OpenSSL 1.1.0, which NVD no
  longer assessed).
