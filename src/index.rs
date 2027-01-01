//! The index shipped with the crate (data/index.tsv): crate, version, library, library version, advisory source,
//! advisory ids.

use std::collections::HashMap;

#[derive(Debug)]
pub struct Entry {
    pub library: String,
    pub library_version: String,
    pub source: String,
    pub advisories: Vec<String>,
}

pub struct Index {
    by: HashMap<(String, String), Entry>,
}

impl Index {
    pub fn shipped() -> Index {
        Index::parse(include_str!("../data/index.tsv"))
    }

    pub fn parse(text: &str) -> Index {
        let mut by = HashMap::new();
        for line in text.lines() {
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() != 6 {
                continue;
            }
            let advisories = f[5].split(',').filter(|s| !s.is_empty()).map(String::from).collect();
            by.insert(
                (f[0].to_string(), f[1].to_string()),
                Entry { library: f[2].into(), library_version: f[3].into(), source: f[4].into(), advisories },
            );
        }
        Index { by }
    }

    pub fn get(&self, name: &str, version: &str) -> Option<&Entry> {
        self.by.get(&(name.to_string(), version.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rows() {
        let idx = Index::parse("# header\ncurl-sys\t0.4.91+curl-8.22.0\tcurl\t8.22.0\tcurl.se/docs/vuln.json\tCURL-CVE-1,CURL-CVE-2\nbad line\nlibsqlite3-sys\t0.41.0\tsqlite\t3.55.0\tunknown\t\n");
        let e = idx.get("curl-sys", "0.4.91+curl-8.22.0").unwrap();
        assert_eq!((e.library.as_str(), e.advisories.len()), ("curl", 2));
        assert!(idx.get("libsqlite3-sys", "0.41.0").unwrap().advisories.is_empty());
        assert!(idx.get("curl-sys", "0.4.90").is_none());
    }
}
