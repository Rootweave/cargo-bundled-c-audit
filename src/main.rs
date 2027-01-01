//! cargo bundled-c-audit [--lockfile PATH] [--json]
//!
//! The C libraries that the `-sys` crates in a Cargo.lock bundle as source, their versions, and the advisories that
//! apply to those versions (from the index shipped with this crate, data/index.tsv). Exit status: 0 no bundled library
//! with advisories, 1 some, 2 the lockfile could not be read or wrong usage.

mod index;
mod lockfile;

use std::process::ExitCode;

const HELP: &str = "cargo bundled-c-audit [--lockfile PATH] [--json]

The C libraries that the -sys crates in Cargo.lock bundle as source, their versions and the advisories that apply
to them. A bundled copy is compiled only with some features or targets (e.g. curl-sys builds its bundled libcurl
with the static-curl feature, or when no system libcurl is found); a crate that links a system library instead
takes that library's vulnerabilities, not these.

  --lockfile PATH  the Cargo.lock to read (default: ./Cargo.lock)
  --json           machine-readable output

Exit status: 0 no bundled library with advisories, 1 some, 2 the lockfile could not be read or wrong usage.";

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // Run as `cargo bundled-c-audit`, cargo passes the subcommand name first.
    if args.first().map(String::as_str) == Some("bundled-c-audit") {
        args.remove(0);
    }
    let mut lock = String::from("Cargo.lock");
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                println!("{HELP}");
                return ExitCode::SUCCESS;
            }
            "--version" => {
                println!("{}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "--json" => json = true,
            "--lockfile" => {
                i += 1;
                match args.get(i) {
                    Some(p) => lock = p.clone(),
                    None => return usage("--lockfile needs a path"),
                }
            }
            other => return usage(&format!("unknown argument {other}")),
        }
        i += 1;
    }
    let text = match std::fs::read_to_string(&lock) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("cargo-bundled-c-audit: {lock}: {e}");
            return ExitCode::from(2);
        }
    };
    let packages = lockfile::packages(&text);
    let idx = index::Index::shipped();
    let findings: Vec<(&lockfile::Package, &index::Entry)> =
        packages.iter().filter_map(|p| idx.get(&p.name, &p.version).map(|e| (p, e))).collect();
    let with_advisories = findings.iter().filter(|(_, e)| !e.advisories.is_empty()).count();
    if json {
        let items: Vec<String> = findings
            .iter()
            .map(|(p, e)| {
                format!(
                    "{{\"crate\":{},\"version\":{},\"library\":{},\"library_version\":{},\"bundled_copy_compiled\":{},\"advisory_source\":{},\"advisories\":[{}]}}",
                    quote(&p.name),
                    quote(&p.version),
                    quote(&e.library),
                    quote(&e.library_version),
                    quote(idx.condition(&p.name).unwrap_or("")),
                    quote(&e.source),
                    e.advisories.iter().map(|a| quote(a)).collect::<Vec<_>>().join(",")
                )
            })
            .collect();
        println!("[{}]", items.join(","));
    } else {
        for (p, e) in &findings {
            let what = if e.source == "unknown" {
                format!("advisories for {} not checked yet", e.library)
            } else if e.advisories.is_empty() {
                format!("no advisories ({})", e.source)
            } else {
                format!("{} advisories ({}): {}", e.advisories.len(), e.source, e.advisories.join(", "))
            };
            println!("{} {} bundles {} {}: {}", p.name, p.version, e.library, e.library_version, what);
            if let Some(c) = idx.condition(&p.name) {
                println!("  the bundled copy is compiled {c}");
            }
        }
        println!(
            "{} packages in {}; {} bundle a C library the index knows; {} with advisories.",
            packages.len(),
            lock,
            findings.len(),
            with_advisories
        );
    }
    if with_advisories > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn usage(msg: &str) -> ExitCode {
    eprintln!("cargo-bundled-c-audit: {msg} (see --help)");
    ExitCode::from(2)
}

/// A JSON string literal.
fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
