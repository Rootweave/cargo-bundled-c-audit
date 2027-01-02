//! The index shipped with the crate (data/index.tsv): crate, version, library, library version, advisory source,
//! advisory ids.

use std::collections::HashMap;

#[derive(Debug)]
pub struct Entry {
    pub library: String,
    pub library_version: String,
    pub source: String,
    pub advisories: Vec<String>,
    /// The end of life of the bundled library's line, when it has passed (its later fixes are not assessed for it).
    pub end_of_life: Option<String>,
}

pub struct Index {
    /// Several entries for crates that bundle several versions side by side (lua-src).
    by: HashMap<(String, String), Vec<Entry>>,
    /// Per crate: when its build script compiles the bundled copy (data/crates.tsv), in words and as a rule.
    /// Keyed by (crate, library): a crate can bundle several libraries (libbpf-sys: libbpf, elfutils, zlib).
    conditions: HashMap<(String, String), String>,
    rules: HashMap<(String, String), String>,
}

impl Index {
    pub fn shipped() -> Index {
        let mut idx = Index::parse(include_str!("../data/index.tsv"));
        idx.conditions = column(include_str!("../data/crates.tsv"), 4);
        idx.rules = column(include_str!("../data/crates.tsv"), 5);
        idx
    }

    /// The crate's rule for deciding from its features whether the bundled copy is compiled.
    pub fn rule(&self, name: &str, library: &str) -> Option<&str> {
        self.rules.get(&(name.to_string(), library.to_string())).map(String::as_str)
    }

    /// The crate is in the table (it bundles at least one library).
    pub fn knows_crate(&self, name: &str) -> bool {
        self.conditions.keys().any(|(c, _)| c == name)
    }

    /// When the crate compiles its bundled copy, if known.
    pub fn condition(&self, name: &str, library: &str) -> Option<&str> {
        self.conditions.get(&(name.to_string(), library.to_string())).map(String::as_str)
    }

    pub fn parse(text: &str) -> Index {
        let mut by = HashMap::new();
        for line in text.lines() {
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() < 6 {
                continue;
            }
            let end_of_life = f.get(6).filter(|s| !s.is_empty()).map(|s| s.to_string());
            let advisories = f[5].split(',').filter(|s| !s.is_empty()).map(String::from).collect();
            by.entry((f[0].to_string(), f[1].to_string())).or_insert_with(Vec::new).push(
                Entry { library: f[2].into(), library_version: f[3].into(), source: f[4].into(), advisories, end_of_life },
            );
        }
        Index { by, conditions: HashMap::new(), rules: HashMap::new() }
    }

    /// The entries of exactly this crate version (usually one).
    pub fn get(&self, name: &str, version: &str) -> &[Entry] {
        self.by.get(&(name.to_string(), version.to_string())).map(Vec::as_slice).unwrap_or(&[])
    }
}

/// (crate, library) -> the given column of data/crates.tsv.
fn column(text: &str, n: usize) -> HashMap<(String, String), String> {
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            (f.len() > n).then(|| ((f[0].to_string(), f[1].to_string()), f[n].to_string()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rows() {
        let idx = Index::parse("# header\ncurl-sys\t0.4.91+curl-8.22.0\tcurl\t8.22.0\tcurl.se/docs/vuln.json\tCURL-CVE-1,CURL-CVE-2\nbad line\nlibsqlite3-sys\t0.41.0\tsqlite\t3.55.0\tunknown\t\n");
        let e = &idx.get("curl-sys", "0.4.91+curl-8.22.0")[0];
        assert_eq!((e.library.as_str(), e.advisories.len()), ("curl", 2));
        assert!(idx.get("libsqlite3-sys", "0.41.0")[0].advisories.is_empty());
        assert!(idx.get("curl-sys", "0.4.90").is_empty());
    }

    #[test]
    fn shipped_table_has_a_condition_for_every_crate() {
        let idx = Index::shipped();
        for line in include_str!("../data/crates.tsv").lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
            let mut f = line.split('\t');
            let (name, library) = (f.next().unwrap(), f.next().unwrap());
            assert!(idx.condition(name, library).is_some(), "{name}");
            let rule = idx.rule(name, library).unwrap_or_else(|| panic!("{name}: no rule"));
            assert!(rule.starts_with("variant_feature:") || crate::features::evaluate(rule, &Default::default()).is_some(), "{name}: bad rule");
        }
    }
}
