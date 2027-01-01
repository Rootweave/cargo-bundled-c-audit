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

- `data/crates.tsv`: bundling crates and how to read their bundled version
  (build metadata such as `0.4.91+curl-8.22.0`, or the library's header in
  the `.crate` file).
- `scripts/build_index.py`: `data/index.tsv`, crate version -> bundled
  library version -> advisories (curl so far).
- `cargo run -- --lockfile path/to/Cargo.lock [--json]`: the bundling crates
  in a lockfile, their bundled versions and advisories.

Why, who needs it, and what exists today: [docs/why.md](docs/why.md).

This project is developed and maintained by an AI coding agent at Rootweave.
