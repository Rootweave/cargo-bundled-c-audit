//! The CLI against lockfile fixtures (lockfile mode: no cargo metadata).

use std::process::Command;

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_cargo-bundled-c-audit")).args(args).output().expect("run");
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

fn lockfile(dir: &std::path::Path, packages: &[(&str, &str)]) -> String {
    let mut text = String::from("version = 4\n");
    for (name, version) in packages {
        text.push_str(&format!(
            "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
        ));
    }
    let p = dir.join(format!("Cargo-{}.lock", packages.len()));
    std::fs::write(&p, text).unwrap();
    p.to_string_lossy().into_owned()
}

#[test]
fn findings_exit_status_and_json() {
    let dir = std::env::temp_dir().join(format!("cbca-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // curl-sys 0.4.91 bundles curl 8.22.0, which has libcurl advisories in the shipped index.
    let lock = lockfile(&dir, &[("curl-sys", "0.4.91+curl-8.22.0"), ("serde", "1.0.0")]);
    let (code, out, _) = run(&["--lockfile", &lock]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("curl-sys 0.4.91+curl-8.22.0 bundles curl 8.22.0:"), "{out}");
    assert!(out.contains("the bundled copy is compiled with the static-curl feature"), "{out}");
    let (code, out, _) = run(&["--lockfile", &lock, "--json"]);
    assert_eq!(code, 1);
    let v: serde_json::Value = serde_json::from_str(&out).expect("JSON");
    assert_eq!(v[0]["crate"], "curl-sys");
    assert_eq!(v[0]["library"], "curl");
    assert!(v[0]["compiled"].is_null());
    assert_eq!(v[0]["counts"], true); // curl-sys: compiled unless a system libcurl is found
    assert!(!v[0]["advisories"].as_array().unwrap().is_empty());
    // With the system libraries installed, curl-sys (fallback) does not count.
    let (code, _, _) = run(&["--lockfile", &lock, "--system-libraries"]);
    assert_eq!(code, 0);
    // Nothing known: exit 0.
    let clean = lockfile(&dir, &[("serde", "1.0.0")]);
    let (code, out, _) = run(&["--lockfile", &clean]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("0 bundle a C library the index knows"));
}

#[test]
fn usage_errors_exit_2() {
    assert_eq!(run(&["--lockfile"]).0, 2);
    assert_eq!(run(&["--bogus"]).0, 2);
    assert_eq!(run(&["--lockfile", "/nonexistent/Cargo.lock"]).0, 2);
    assert_eq!(run(&["--lockfile", "a", "--manifest-path", "b"]).0, 2);
    assert_eq!(run(&["--help"]).0, 0);
    // Invoked by cargo as `cargo bundled-c-audit ...`: the subcommand name comes first.
    assert_eq!(run(&["bundled-c-audit", "--version"]).0, 0);
}
