# Changelog

## Unreleased

- End of life of the bundled OpenSSL branch (endoflife.date), shown per finding: its later fixes are not assessed.
- data/not-compiled.tsv: advisories of parts a crate does not compile (libz-sys: MiniZip, untgz), checked against
  build.rs, left out.
- Oracle check of the NVD matching against RustSec's openssl-src advisories (scripts/measure_openssl_oracle.py).
- More crates: lzma-sys (xz), pcre2-sys, libwebp-sys, onig_sys (oniguruma); NVD names checked against the CPE dictionary.
- In a Cargo project, features from `cargo metadata` decide per crate whether the bundled copy is compiled (rules
  in crates.tsv); copies not compiled do not count. --manifest-path; --lockfile for lockfile-only mode.
- When each crate compiles its bundled copy (crates.tsv, from the build scripts), shown per finding; SQLite
  advisories from sqlite.org/cves.html; NVD advisories (vulnerable configurations of the library itself) for expat,
  FreeType, zlib, libgit2, zstd, bzip2, libheif, OpenSSL.
- Crate table (data/crates.tsv), index builder (scripts/build_index.py: bundled versions from build metadata or
  headers; curl advisories from curl.se, libcurl only), CLI reading Cargo.lock (text/JSON, exit 0/1/2).
