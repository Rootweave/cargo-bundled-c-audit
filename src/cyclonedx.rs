//! Adds the bundled C libraries to a CycloneDX JSON SBOM (e.g. from cargo-cyclonedx): each as a component nested under
//! the -sys crate's component (pkg:cargo purl), with a CPE and a pkg:generic purl so SBOM tools (Grype,
//! Dependency-Track) match it themselves, and its advisories as `vulnerabilities` (CycloneDX 1.4 and later).

use serde_json::{json, Value};
use std::collections::HashMap;

pub struct Library {
    pub cpe: Option<String>,
    pub purl_name: String,
}

/// library -> CPE vendor:product and purl name (data/libraries.tsv).
pub fn libraries() -> HashMap<String, Library> {
    include_str!("../data/libraries.tsv")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            (f.len() >= 3).then(|| {
                let cpe = (f[1] != "-").then(|| f[1].to_string());
                (f[0].to_string(), Library { cpe, purl_name: f[2].to_string() })
            })
        })
        .collect()
}

/// One bundled copy to add: the crate (name, version), the library, its version, advisories.
pub struct Bundled<'a> {
    pub crate_name: &'a str,
    pub crate_version: &'a str,
    pub library: &'a str,
    pub library_version: &'a str,
    pub source: &'a str,
    pub advisories: &'a [String],
}

fn spec_at_least(doc: &Value, major: u64, minor: u64) -> bool {
    let v = doc["specVersion"].as_str().unwrap_or("");
    let mut it = v.split('.').map(|x| x.parse::<u64>().unwrap_or(0));
    let (ma, mi) = (it.next().unwrap_or(0), it.next().unwrap_or(0));
    (ma, mi) >= (major, minor)
}

/// The cargo purl of a component: pkg:cargo/NAME@VERSION (qualifiers ignored).
fn cargo_purl(c: &Value) -> Option<(String, String)> {
    let p = c["purl"].as_str()?;
    let rest = p.strip_prefix("pkg:cargo/")?;
    let rest = rest.split(['?', '#']).next()?;
    let (name, version) = rest.rsplit_once('@')?;
    Some((name.to_string(), version.replace("%2B", "+").replace("%2b", "+")))
}

/// Adds the bundled copies; returns how many components were added. Already present ones (same bom-ref) are kept.
pub fn augment(doc: &mut Value, bundled: &[Bundled], libs: &HashMap<String, Library>) -> usize {
    let by: HashMap<(&str, &str), Vec<&Bundled>> = bundled.iter().fold(HashMap::new(), |mut m, b| {
        m.entry((b.crate_name, b.crate_version)).or_default().push(b);
        m
    });
    let with_props = spec_at_least(doc, 1, 3);
    let mut vulns: Vec<(String, String, String)> = Vec::new(); // (id, source, ref)
    let mut added = 0;
    let mut refs = std::collections::HashSet::new();
    collect_refs(doc, &mut refs, 0);
    if let Some(cs) = doc.get_mut("components") {
        walk(cs, &by, libs, with_props, &mut vulns, &mut added, &mut refs, 0);
    }
    if !vulns.is_empty() && spec_at_least(doc, 1, 4) {
        let existing = doc.as_object_mut().unwrap().entry("vulnerabilities").or_insert_with(|| json!([]));
        if let Some(arr) = existing.as_array_mut() {
            for (id, source, r) in vulns {
                if let Some(v) = arr.iter_mut().find(|v| v["id"].as_str() == Some(id.as_str())) {
                    let affects = v.as_object_mut().unwrap().entry("affects").or_insert_with(|| json!([]));
                    if let Some(a) = affects.as_array_mut() {
                        if !a.iter().any(|x| x["ref"].as_str() == Some(r.as_str())) {
                            a.push(json!({"ref": r}));
                        }
                    }
                    continue;
                }
                let url = if id.starts_with("CURL-") {
                    format!("https://curl.se/docs/{}.html", id.trim_start_matches("CURL-"))
                } else {
                    format!("https://nvd.nist.gov/vuln/detail/{id}")
                };
                arr.push(json!({"id": id, "source": {"name": source, "url": url}, "affects": [{"ref": r}]}));
            }
        }
    }
    added
}

/// Every bom-ref already in the document.
fn collect_refs(v: &Value, out: &mut std::collections::HashSet<String>, depth: usize) {
    if depth > MAX_DEPTH {
        return;
    }
    for c in v["components"].as_array().into_iter().flatten() {
        if let Some(r) = c["bom-ref"].as_str() {
            out.insert(r.to_string());
        }
        collect_refs(c, out, depth + 1);
    }
}

/// Deepest nesting of components followed (SBOMs from cargo-cyclonedx are flat or shallow).
const MAX_DEPTH: usize = 64;

#[allow(clippy::too_many_arguments)]
fn walk(
    list: &mut Value,
    by: &HashMap<(&str, &str), Vec<&Bundled>>,
    libs: &HashMap<String, Library>,
    with_props: bool,
    vulns: &mut Vec<(String, String, String)>,
    added: &mut usize,
    refs: &mut std::collections::HashSet<String>,
    depth: usize,
) {
    if depth > MAX_DEPTH {
        return;
    }
    let Some(items) = list.as_array_mut() else { return };
    for comp in items.iter_mut() {
        // The components that were there before (not the ones added here) are walked further.
        if let Some(cs) = comp.get_mut("components") {
            walk(cs, by, libs, with_props, vulns, added, refs, depth + 1);
        }
        let Some((name, version)) = cargo_purl(comp) else { continue };
        let Some(list) = by.get(&(name.as_str(), version.as_str())) else { continue };
        let parent_ref = match comp["bom-ref"].as_str() {
            Some(r) => r.to_string(),
            None => {
                // A new bom-ref, unique in the document (two components can share a cargo purl).
                let base = format!("pkg:cargo/{name}@{version}");
                let mut r = base.clone();
                let mut n = 2;
                while refs.contains(&r) {
                    r = format!("{base}#{n}");
                    n += 1;
                }
                refs.insert(r.clone());
                comp["bom-ref"] = json!(r);
                r
            }
        };
        if comp.get("components").map(|c| !c.is_array()).unwrap_or(false) {
            continue;
        }
        let Some(obj) = comp.as_object_mut() else { continue };
        let nested = obj.entry("components").or_insert_with(|| json!([]));
        let Some(arr) = nested.as_array_mut() else { continue };
        for b in list {
            let lib = libs.get(b.library);
            let purl_name = lib.map(|l| l.purl_name.as_str()).unwrap_or(b.library);
            let bom_ref = format!("{parent_ref}#bundled:{purl_name}@{}", b.library_version);
            if arr.iter().any(|c| c["bom-ref"].as_str() == Some(bom_ref.as_str())) || !refs.insert(bom_ref.clone()) {
                continue;
            }
            let mut c = json!({
                "type": "library", "bom-ref": bom_ref, "name": purl_name, "version": b.library_version,
                "purl": format!("pkg:generic/{purl_name}@{}", b.library_version),
            });
            if let Some(cpe) = lib.and_then(|l| l.cpe.as_ref()) {
                c["cpe"] = json!(format!("cpe:2.3:a:{cpe}:{}:*:*:*:*:*:*:*", b.library_version));
            }
            if with_props {
                c["properties"] = json!([{"name": "rootweave:cargo-bundled-c-audit:bundled-by", "value": format!("{}@{}", b.crate_name, b.crate_version)}]);
            }
            arr.push(c);
            *added += 1;
            for a in b.advisories {
                vulns.push((a.clone(), b.source.to_string(), bom_ref.clone()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_nested_components_and_vulnerabilities_once() {
        let mut doc = json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
            {"type": "library", "bom-ref": "curl-sys", "name": "curl-sys", "version": "0.4.91+curl-8.22.0", "purl": "pkg:cargo/curl-sys@0.4.91%2Bcurl-8.22.0"},
            {"type": "library", "name": "serde", "version": "1.0.0", "purl": "pkg:cargo/serde@1.0.0"}]});
        let adv = vec!["CURL-CVE-2026-1".to_string(), "CURL-CVE-2026-2".to_string()];
        let b = [Bundled { crate_name: "curl-sys", crate_version: "0.4.91+curl-8.22.0", library: "curl", library_version: "8.22.0", source: "curl.se/docs/vuln.json", advisories: &adv }];
        let libs = libraries();
        assert_eq!(augment(&mut doc, &b, &libs), 1);
        let nested = &doc["components"][0]["components"][0];
        assert_eq!(nested["purl"], "pkg:generic/libcurl@8.22.0");
        assert_eq!(nested["cpe"], "cpe:2.3:a:haxx:curl:8.22.0:*:*:*:*:*:*:*");
        assert_eq!(doc["vulnerabilities"].as_array().unwrap().len(), 2);
        // Twice: nothing new.
        assert_eq!(augment(&mut doc, &b, &libs), 0);
        // Two components with the same purl and no bom-ref get distinct refs.
        let mut two = json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
            {"purl": "pkg:cargo/curl-sys@0.4.91+curl-8.22.0"}, {"purl": "pkg:cargo/curl-sys@0.4.91+curl-8.22.0"}]});
        assert_eq!(augment(&mut two, &b, &libs), 2);
        assert_ne!(two["components"][0]["bom-ref"], two["components"][1]["bom-ref"]);
        assert_eq!(doc["vulnerabilities"].as_array().unwrap().len(), 2);
        // CycloneDX 1.3: no vulnerabilities.
        let mut old = json!({"bomFormat": "CycloneDX", "specVersion": "1.3", "components": [{"purl": "pkg:cargo/curl-sys@0.4.91+curl-8.22.0"}]});
        assert_eq!(augment(&mut old, &b, &libs), 1);
        assert!(old.get("vulnerabilities").is_none());
    }
}
