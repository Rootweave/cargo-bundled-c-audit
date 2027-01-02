# Changelog

## Unreleased

- Several libraries per crate (table keyed by crate and library): libbpf-sys also bundles elfutils and zlib (each
  with its vendored-* feature); a library's directory missing from a crate version means it is not bundled there.
- libbpf-sys (libbpf; old versions named after it), libz-ng-sys (zlib-ng), libsodium-sys (libsodium); zlib-ng and
  libsodium have no NVD name with CVEs yet: advisories not checked.
- --system-libraries: fallback copies do not count when the build machine has the system libraries.
- turbojpeg-sys (libjpeg-turbo).
- rdkafka-sys (librdkafka; advisories not checked yet: no NVD name found), zeromq-src (libzmq).
- lua-src: one row per bundled Lua version; the one the depending crate's lua5x feature selects is compiled.
- Review 2: curl -DEV snapshots as pre-releases, libssh2 version from RELEASE-NOTES, older libssh2/libusb layouts
  (source tarballs inside the crate read), unique bom-refs, lockfile mode uses each crate's default (copies off by
  default neither count nor go into SBOMs).
- hdf5-src (hdf5-src 0.8.1 bundles HDF5 1.10.7: 63 CVEs in NVD), sdl2-sys, libusb1-sys.
- libssh2-sys (development snapshots matched as pre-releases of the coming version).
- `--cyclonedx IN OUT`: bundled C libraries added to a CycloneDX SBOM (CPE, pkg:generic purl, vulnerabilities);
  Grype 0 -> 108 matches on a curl-sys + expat-sys SBOM.
- scripts/measure_gap.py: index CVE x version pairs vs RustSec/OSV (21,020 vs 685 on 2027-01-01).
- Versions without build metadata: the bundled version from the library header (curl, libgit2, bzip2, RocksDB,
  zstd, nghttp2, libheif, OpenSSL); downloads retried. 796 crate versions, 6 without a readable version.
- Review 1: OpenSSL two-letter versions (1.1.1za) and pre-releases ordered; CPE updates and "-" handled; header
  paths of older crate layouts; versions without a readable bundled version listed (not dropped), versions without C
  sources skipped; freetype-sys, libz-sys (zlib-ng needs !stock-zlib), zstd-sys (rust-backend), libsqlite3-sys
  (bundled-sqlcipher) rules; SQLite rows with several CVEs; NVD names without CVEs removed and checked on cache
  reads; Cargo.lock from the workspace root; known crates at versions not in the index reported.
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
