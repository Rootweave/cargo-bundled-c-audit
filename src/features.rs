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
    let mut declared: HashMap<&str, Vec<String>> = HashMap::new();
    for p in v["packages"].as_array().into_iter().flatten() {
        if let (Some(id), Some(name), Some(version)) = (p["id"].as_str(), p["name"].as_str(), p["version"].as_str()) {
            ids.insert(id, (name.to_string(), version.to_string()));
            // The features this version declares, as "declared:F" (rules ask whether a version predates a feature).
            declared.insert(id, p["features"].as_object().map(|o| o.keys().map(|k| format!("declared:{k}")).collect()).unwrap_or_default());
        }
    }
    let mut out = HashMap::new();
    for node in v["resolve"]["nodes"].as_array().into_iter().flatten() {
        let Some(id) = node["id"].as_str() else { continue };
        let Some(key) = ids.get(id) else { continue };
        let mut features: HashSet<String> = node["features"].as_array().into_iter().flatten().filter_map(|f| f.as_str().map(String::from)).collect();
        features.extend(declared.get(id).cloned().unwrap_or_default());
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
    /// The package is in Cargo.lock but not part of this build (an optional dependency that is off).
    NotBuilt,
}

/// The crate's default features named by the rule's "default:" clause (used when no features are known).
pub fn defaults(rule: &str) -> HashSet<String> {
    rule.split(';')
        .filter_map(|c| c.strip_prefix("default:"))
        .flat_map(|d| d.split(',').map(|f| f.trim().to_string()))
        .filter(|f| !f.is_empty())
        .collect()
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
            // Versions that predate feature F (it is not declared) compile the bundled copy (libbpf-sys < 1.3).
            "yes_unless_declared" if features.iter().any(|f| f.starts_with("declared:")) && !features.contains(&format!("declared:{arg}")) => {
                return Some(Compiled::Yes)
            }
            "default" => {}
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
        let libbpf = "no_if:novendor;yes_if:vendored-libbpf;yes_unless_declared:vendored-libbpf;else:no;default:vendored-libbpf";
        assert_eq!(evaluate(libbpf, &defaults(libbpf)), Some(Compiled::Yes)); // lockfile mode: defaults
        assert_eq!(evaluate(libbpf, &set(&["declared:novendor"])), Some(Compiled::Yes)); // old version
        assert_eq!(evaluate(libbpf, &set(&["declared:vendored-libbpf"])), Some(Compiled::No)); // new, feature off
        assert_eq!(evaluate(libbpf, &set(&["novendor", "declared:novendor"])), Some(Compiled::No));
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
