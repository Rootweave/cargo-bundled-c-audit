//! cargo bundled-c-audit [--manifest-path PATH | --lockfile PATH] [--json]
//!
//! The C libraries that the `-sys` crates in a Cargo.lock bundle as source, their versions, and the advisories that
//! apply to those versions (from the index shipped with this crate, data/index.tsv). Exit status: 0 no bundled library
//! with advisories, 1 some, 2 the lockfile could not be read or wrong usage.

mod cyclonedx;
mod features;
mod index;
mod lockfile;

use features::Compiled;

use std::process::ExitCode;

const HELP: &str = "cargo bundled-c-audit [--manifest-path PATH | --lockfile PATH] [--system-libraries] [--json]
                      [--cyclonedx IN OUT] [--version]

The C libraries that the -sys crates in Cargo.lock bundle as source, their versions and the advisories that apply
to them, and whether your build compiles the bundled copy. In a Cargo project (or with --manifest-path), the
features each crate is built with come from `cargo metadata`; a crate whose bundled copy is not compiled does not
count. A crate that links a system library instead takes that library's vulnerabilities, not these.

  --manifest-path PATH  the Cargo.toml of the project (default: the one cargo finds from the current directory)
  --lockfile PATH       only read this Cargo.lock (no features: each crate's condition is printed instead)
  --json                machine-readable output
  --system-libraries    the build machine has the system libraries (pkg-config finds them): copies compiled only
                        when no system library is found do not count
  --cyclonedx IN OUT    write the CycloneDX JSON SBOM IN (e.g. from cargo-cyclonedx) to OUT with the bundled C
                        libraries added under their -sys crates (CPE, pkg:generic purl) and their advisories as
                        vulnerabilities; copies this build does not compile are left out

Exit status: 0 no compiled (or possibly compiled) bundled library with advisories, 1 some, 2 the lockfile or
cargo metadata could not be read, or wrong usage.";

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // Run as `cargo bundled-c-audit`, cargo passes the subcommand name first.
    if args.first().map(String::as_str) == Some("bundled-c-audit") {
        args.remove(0);
    }
    let mut lockfile: Option<String> = None;
    let mut manifest: Option<String> = None;
    let mut json = false;
    let mut system_libraries = false;
    let mut cdx: Option<(String, String)> = None;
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
            "--system-libraries" => system_libraries = true,
            "--cyclonedx" => {
                let (Some(a), Some(b)) = (args.get(i + 1), args.get(i + 2)) else { return usage("--cyclonedx needs an input and an output path") };
                cdx = Some((a.clone(), b.clone()));
                i += 2;
            }
            "--lockfile" | "--manifest-path" => {
                let flag = args[i].clone();
                i += 1;
                let Some(p) = args.get(i) else { return usage(&format!("{flag} needs a path")) };
                if flag == "--lockfile" {
                    lockfile = Some(p.clone());
                } else {
                    manifest = Some(p.clone());
                }
            }
            other => return usage(&format!("unknown argument {other}")),
        }
        i += 1;
    }
    if lockfile.is_some() && manifest.is_some() {
        return usage("--lockfile and --manifest-path exclude each other");
    }
    // Features from cargo metadata unless only a lockfile was given.
    // Features and the workspace root (its Cargo.lock) from cargo metadata, unless only a lockfile was given.
    let (features, lock) = if let Some(l) = lockfile {
        (None, l)
    } else {
        match features::from_cargo(manifest.as_deref()) {
            Ok((f, root)) => (Some(f), std::path::Path::new(&root).join("Cargo.lock").to_string_lossy().into_owned()),
            Err(e) => {
                eprintln!("cargo-bundled-c-audit: {e}");
                return ExitCode::from(2);
            }
        }
    };
    let text = match std::fs::read_to_string(&lock) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("cargo-bundled-c-audit: {lock}: {e}");
            return ExitCode::from(2);
        }
    };
    let packages = lockfile::packages(&text);
    let idx = index::Index::shipped();
    // All features of the build, for rules that depend on another crate's features (lua-src: mlua-sys's lua54).
    let all_features: std::collections::HashSet<String> = features.iter().flat_map(|f| f.values().flatten().cloned()).collect();
    let findings: Vec<Finding> = packages
        .iter()
        .flat_map(|p| idx.get(&p.name, &p.version).iter().map(move |e| (p, e)))
        .map(|(p, e)| {
            let rule = idx.rule(&p.name, &e.library);
            let key = (p.name.clone(), p.version.clone());
            // In features mode, a package missing from the resolve is not part of this build.
            let built = features.as_ref().map(|f| f.contains_key(&key));
            let (compiled, default_compiled) = if built == Some(false) {
                (Some(Compiled::NotBuilt), Some(Compiled::NotBuilt))
            } else {
                match rule.and_then(|r| r.strip_prefix("variant_feature:")) {
                    // One of several bundled versions, chosen by a feature named after it (lua + "54" for 5.4.x).
                    Some(prefix) => {
                        let feature = format!("{prefix}{}", e.library_version.split('.').take(2).collect::<String>());
                        let c = features.as_ref().map(|_| if all_features.contains(&feature) { Compiled::Yes } else { Compiled::OtherVersion });
                        (c, Some(Compiled::OtherVersion)) // without features: which one is compiled is unknown - none counts
                    }
                    None => {
                        let c = features.as_ref().and_then(|f| features::evaluate(rule?, f.get(&key)?));
                        // Without features (lockfile mode): the rule with the crate's default features ("default:").
                        (c, rule.and_then(|r| features::evaluate(r, &features::defaults(r))))
                    }
                }
            };
            Finding { package: p, entry: e, compiled, default_compiled }
        })
        .collect();
    if let Some((input, output)) = &cdx {
        let mut doc: serde_json::Value = match std::fs::read(input).map_err(|e| e.to_string()).and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string())) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("cargo-bundled-c-audit: {input}: {e}");
                return ExitCode::from(2);
            }
        };
        if doc["bomFormat"] != "CycloneDX" {
            eprintln!("cargo-bundled-c-audit: {input}: not a CycloneDX JSON SBOM");
            return ExitCode::from(2);
        }
        let bundled: Vec<cyclonedx::Bundled> = findings
            .iter()
            .filter(|f| f.entry.library_version != "unknown" && f.counts(system_libraries))
            .map(|f| cyclonedx::Bundled {
                crate_name: &f.package.name,
                crate_version: &f.package.version,
                library: &f.entry.library,
                library_version: &f.entry.library_version,
                source: &f.entry.source,
                advisories: &f.entry.advisories,
            })
            .collect();
        let added = cyclonedx::augment(&mut doc, &bundled, &cyclonedx::libraries());
        let text = serde_json::to_string_pretty(&doc).unwrap_or_default();
        if let Err(e) = std::fs::write(output, text + "\n") {
            eprintln!("cargo-bundled-c-audit: {output}: {e}");
            return ExitCode::from(2);
        }
        eprintln!("{output}: {added} bundled C libraries added");
    }
    let counts = |f: &&Finding| !f.entry.advisories.is_empty() && f.counts(system_libraries);
    let with_advisories = findings.iter().filter(counts).count();
    if json {
        let items: Vec<String> = findings
            .iter()
            .map(|f| {
                format!(
                    "{{\"crate\":{},\"version\":{},\"library\":{},\"library_version\":{},\"compiled\":{},\"counts\":{},\"bundled_copy_compiled\":{},\"end_of_life\":{},\"advisory_source\":{},\"advisories\":[{}]}}",
                    quote(&f.package.name),
                    quote(&f.package.version),
                    quote(&f.entry.library),
                    quote(&f.entry.library_version),
                    match f.compiled {
                        Some(c) => quote(compiled_word(c)),
                        None => "null".into(),
                    },
                    f.counts(system_libraries),
                    quote(idx.condition(&f.package.name, &f.entry.library).unwrap_or("")),
                    f.entry.end_of_life.as_deref().map(quote).unwrap_or_else(|| "null".into()),
                    quote(&f.entry.source),
                    f.entry.advisories.iter().map(|a| quote(a)).collect::<Vec<_>>().join(",")
                )
            })
            .collect();
        println!("[{}]", items.join(","));
    } else {
        for f in &findings {
            let e = f.entry;
            let what = if e.source == "unknown" {
                format!("advisories for {} not checked yet", e.library)
            } else if e.advisories.is_empty() {
                format!("no advisories ({})", e.source)
            } else {
                format!("{} advisories ({}): {}", e.advisories.len(), e.source, e.advisories.join(", "))
            };
            if e.library_version == "unknown" {
                println!("{} {} may bundle {} (no bundled version could be read for this crate version; advisories not checked)", f.package.name, f.package.version, e.library);
                continue;
            }
            println!("{} {} bundles {} {}: {}", f.package.name, f.package.version, e.library, e.library_version, what);
            if let Some(eol) = &e.end_of_life {
                println!("  {} {} reached its end of life on {eol}: public fixes stopped then (later CVEs may be unassessed for it, or fixed only in paid support releases)", e.library, e.library_version);
            }
            match f.compiled {
                Some(c) => println!("  compiled in this build: {}", compiled_word(c)),
                None => {
                    if let Some(c) = idx.condition(&f.package.name, &f.entry.library) {
                        println!("  the bundled copy is compiled {c}");
                    }
                }
            }
        }
        // Known bundling crates at versions the index does not have (newer than the index, or unreadable).
        for p in &packages {
            if idx.knows_crate(&p.name) && idx.get(&p.name, &p.version).is_empty() {
                println!("{} {}: this version is not in the index (it may not bundle the library, e.g. it fetches the source at build time or links a system library, or it is newer than the index)", p.name, p.version);
            }
        }
        println!(
            "{} packages in {}; {} bundle a C library the index knows; {} with advisories{}.",
            packages.len(),
            lock,
            findings.iter().map(|f| (&f.package.name, &f.package.version)).collect::<std::collections::HashSet<_>>().len(),
            findings.iter().filter(counts).map(|f| (&f.package.name, &f.package.version)).collect::<std::collections::HashSet<_>>().len(),
            if features.is_some() { " (compiled or possibly compiled in this build)" } else { "" }
        );
    }
    if with_advisories > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

struct Finding<'a> {
    package: &'a lockfile::Package,
    entry: &'a index::Entry,
    /// From the package's features (None without cargo metadata).
    compiled: Option<Compiled>,
    /// The rule's answer without any feature, used when `compiled` is unknown.
    default_compiled: Option<Compiled>,
}

impl Finding<'_> {
    /// Whether the bundled copy is (or may be) compiled: from the features, else from the crate's default. With
    /// `system_libraries`, copies compiled only when no system library is found do not count.
    fn counts(&self, system_libraries: bool) -> bool {
        match self.compiled.or(self.default_compiled) {
            Some(Compiled::No) | Some(Compiled::OtherLibrary) | Some(Compiled::OtherVersion) | Some(Compiled::NotBuilt) => false,
            Some(Compiled::IfNoSystemLibrary) => !system_libraries,
            _ => true,
        }
    }
}

fn compiled_word(c: Compiled) -> &'static str {
    match c {
        Compiled::Yes => "yes",
        Compiled::No => "no (links the system library)",
        Compiled::IfNoSystemLibrary => "only if the build finds no system library",
        Compiled::OtherLibrary => "no (builds another library instead)",
        Compiled::OtherVersion => "no (another of its bundled versions is built)",
        Compiled::NotBuilt => "no (the crate is in Cargo.lock but not part of this build)",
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
