//! The features each package is built with, from `cargo metadata` (resolve.nodes), and the crate rules of
//! data/crates.tsv that decide from them whether a build compiles the bundled copy.

use std::collections::{HashMap, HashSet};
use std::process::Command;

pub type Features = HashMap<(String, String), HashSet<String>>;

/// (name, version) -> enabled features, and the workspace root (where Cargo.lock is), from `cargo metadata`.
pub fn from_cargo(manifest: Option<&str>) -> Result<(Features, String), String> {
    let mut cmd = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    cmd.args(["metadata", "--format-version", "1", "--locked"]);
    if let Some(m) = manifest {
        cmd.args(["--manifest-path", m]);
    }
    let out = cmd.output().map_err(|e| format!("cannot run cargo metadata: {e}"))?;
    if !out.status.success() {
        return Err(format!("cargo metadata failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).map_err(|e| format!("cargo metadata output: {e}"))?;
    let root = v["workspace_root"].as_str().unwrap_or(".").to_string();
    Ok((features_of(&v), root))
}

#[cfg(test)]
pub fn parse(json: &[u8]) -> Result<Features, String> {
    let v: serde_json::Value = serde_json::from_slice(json).map_err(|e| format!("cargo metadata output: {e}"))?;
    Ok(features_of(&v))
}

fn features_of(v: &serde_json::Value) -> Features {
    let mut ids: HashMap<&str, (String, String)> = HashMap::new();
    for p in v["packages"].as_array().into_iter().flatten() {
        if let (Some(id), Some(name), Some(version)) = (p["id"].as_str(), p["name"].as_str(), p["version"].as_str()) {
            ids.insert(id, (name.to_string(), version.to_string()));
        }
    }
    let mut out = HashMap::new();
    for node in v["resolve"]["nodes"].as_array().into_iter().flatten() {
        let Some(key) = node["id"].as_str().and_then(|id| ids.get(id)) else { continue };
        let features = node["features"].as_array().into_iter().flatten().filter_map(|f| f.as_str().map(String::from)).collect();
        out.insert(key.clone(), features);
    }
    out
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Compiled {
    Yes,
    No,
    /// Compiled only when the build finds no system library.
    IfNoSystemLibrary,
    /// The crate builds another library instead (libz-sys with zlib-ng).
    OtherLibrary,
    /// The crate bundles several versions and another one is built (lua-src).
    OtherVersion,
}

/// Evaluates a rule ("yes_if:static-curl;else:fallback") against a package's features.
pub fn evaluate(rule: &str, features: &HashSet<String>) -> Option<Compiled> {
    let holds = |cond: &str| {
        cond.split('&').all(|f| match f.strip_prefix('!') {
            Some(neg) => !features.contains(neg),
            None => features.contains(f),
        })
    };
    for clause in rule.split(';') {
        let (kind, arg) = clause.split_once(':')?;
        match kind {
            "yes_if" if holds(arg) => return Some(Compiled::Yes),
            "no_if" if holds(arg) => return Some(Compiled::No),
            "other_if" if holds(arg) => return Some(Compiled::OtherLibrary),
            "else" => {
                return match arg {
                    "yes" => Some(Compiled::Yes),
                    "no" => Some(Compiled::No),
                    "fallback" => Some(Compiled::IfNoSystemLibrary),
                    _ => None,
                }
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(fs: &[&str]) -> HashSet<String> {
        fs.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn rules() {
        assert_eq!(evaluate("yes_if:static-curl;else:fallback", &set(&["ssl", "static-curl"])), Some(Compiled::Yes));
        assert_eq!(evaluate("yes_if:static-curl;else:fallback", &set(&["ssl"])), Some(Compiled::IfNoSystemLibrary));
        assert_eq!(evaluate("no_if:pkg-config&!vendored;else:yes", &set(&["pkg-config"])), Some(Compiled::No));
        assert_eq!(evaluate("no_if:pkg-config&!vendored;else:yes", &set(&["pkg-config", "vendored"])), Some(Compiled::Yes));
        assert_eq!(evaluate("other_if:zlib-ng;yes_if:static;else:fallback", &set(&["zlib-ng", "static"])), Some(Compiled::OtherLibrary));
        assert_eq!(evaluate("yes_if:bundled;else:no", &set(&[])), Some(Compiled::No));
        assert_eq!(evaluate("garbage", &set(&[])), None);
    }

    #[test]
    fn metadata() {
        let json = br#"{"packages":[{"id":"registry+https://github.com/rust-lang/crates.io-index#curl-sys@0.4.91+curl-8.22.0","name":"curl-sys","version":"0.4.91+curl-8.22.0"}],
            "resolve":{"nodes":[{"id":"registry+https://github.com/rust-lang/crates.io-index#curl-sys@0.4.91+curl-8.22.0","features":["ssl","static-curl"]}]}}"#;
        let f = parse(json).unwrap();
        assert!(f[&("curl-sys".to_string(), "0.4.91+curl-8.22.0".to_string())].contains("static-curl"));
        assert!(parse(b"not json").is_err());
    }
}
