//! The registry packages of a Cargo.lock (versions 1 to 4): `[[package]]` tables with name, version and source.

#[derive(Debug, PartialEq, Eq)]
pub struct Package {
    pub name: String,
    pub version: String,
}

/// Packages from crates.io (a `source` starting with "registry+" or "sparse+"); path and git packages are left out.
pub fn packages(text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut current: Option<(Option<String>, Option<String>, Option<String>)> = None;
    let flush = |cur: &mut Option<(Option<String>, Option<String>, Option<String>)>, out: &mut Vec<Package>| {
        if let Some((Some(name), Some(version), Some(source))) = cur.take() {
            if source.starts_with("registry+") || source.starts_with("sparse+") {
                out.push(Package { name, version });
            }
        }
    };
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            flush(&mut current, &mut out);
            current = if line == "[[package]]" { Some((None, None, None)) } else { None };
            continue;
        }
        if let Some(cur) = current.as_mut() {
            if let Some((key, value)) = line.split_once('=') {
                let value = value.trim().trim_matches('"').to_string();
                match key.trim() {
                    "name" => cur.0 = Some(value),
                    "version" => cur.1 = Some(value),
                    "source" => cur.2 = Some(value),
                    _ => {}
                }
            }
        }
    }
    flush(&mut current, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_packages_only() {
        let text = "version = 4\n\n[[package]]\nname = \"curl-sys\"\nversion = \"0.4.91+curl-8.22.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"x\"\ndependencies = [\n \"libc\",\n]\n\n[[package]]\nname = \"mine\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"gitdep\"\nversion = \"1.0.0\"\nsource = \"git+https://example.org/x#abc\"\n\n[metadata]\nx = 1\n";
        assert_eq!(packages(text), vec![Package { name: "curl-sys".into(), version: "0.4.91+curl-8.22.0".into() }]);
    }
}
