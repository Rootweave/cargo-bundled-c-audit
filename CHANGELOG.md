# Changelog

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
