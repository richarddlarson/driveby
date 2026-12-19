//! Nuclei templates (spec 10 §2, D-072): the request paths of the HTTP templates, read line by
//! line (never as YAML: a template is someone else's text, and only a few lines matter), and the
//! index DriveBy keeps of them: `path TAB id TAB severity TAB CVE,CVE` per line.

use std::collections::BTreeMap;

use crate::Error;

/// The longest path kept.
pub const MAX_PATH: usize = 512;
/// The longest template id kept.
pub const MAX_ID: usize = 100;
/// CVEs kept per template.
pub const MAX_CVES: usize = 8;
/// Paths kept per template.
pub const MAX_PATHS: usize = 32;
/// Templates a path may have before it counts as generic (`/`, `/login`) and is left out.
pub const MAX_TEMPLATES_PER_PATH: usize = 3;
/// The most index lines.
pub const MAX_LINES: usize = 500_000;

/// What a template says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Template {
    /// Its id.
    pub id: String,
    /// `info`, `low`, `medium`, `high`, `critical`, or `unknown`.
    pub severity: String,
    /// CVE ids, upper case.
    pub cves: Vec<String>,
    /// The paths it requests, without query.
    pub paths: Vec<String>,
}

fn id_ok(id: &str) -> bool {
    (1..=MAX_ID).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}

fn severity(text: &str) -> &'static str {
    match text
        .trim()
        .trim_matches(['"', '\''])
        .to_ascii_lowercase()
        .as_str()
    {
        "info" => "info",
        "low" => "low",
        "medium" => "medium",
        "high" => "high",
        "critical" => "critical",
        _ => "unknown",
    }
}

/// The well-formed CVE ids in `text`.
fn cves_in(text: &str, out: &mut Vec<String>) {
    let upper = text.to_ascii_uppercase();
    let mut rest = upper.as_str();
    while let Some(i) = rest.find("CVE-") {
        let tail = rest.get(i..).unwrap_or_default();
        let end = tail
            .bytes()
            .position(|c| !(c.is_ascii_digit() || c == b'-' || c.is_ascii_uppercase()))
            .unwrap_or(tail.len());
        let id = tail.get(..end).unwrap_or_default();
        let ok = id
            .strip_prefix("CVE-")
            .and_then(|r| r.split_once('-'))
            .is_some_and(|(y, n)| {
                y.len() == 4
                    && y.bytes().all(|c| c.is_ascii_digit())
                    && (4..=8).contains(&n.len())
                    && n.bytes().all(|c| c.is_ascii_digit())
            });
        if ok && !out.iter().any(|c| c == id) && out.len() < MAX_CVES {
            out.push(id.to_owned());
        }
        rest = tail.get(4..).unwrap_or_default();
    }
}

/// A request path as kept: from `/`, without the query or fragment, no template variables, no
/// spaces or controls, at most [`MAX_PATH`] bytes; the bare `/` is too generic to keep.
fn path(raw: &str) -> Option<String> {
    let end = raw.find(['?', '#']).unwrap_or(raw.len());
    let p = raw.get(..end)?;
    let ok = p.starts_with('/')
        && p.len() > 1
        && p.len() <= MAX_PATH
        && !p.contains("{{")
        && !p.contains('§')
        && p.bytes().all(|c| c.is_ascii_graphic());
    ok.then(|| p.to_owned())
}

/// What one HTTP template says, or `None` without an id.
pub fn template(text: &str) -> Option<Template> {
    let mut t = Template::default();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(id) = line.strip_prefix("id:") {
            let id = id.trim().trim_matches(['"', '\'']);
            if id_ok(id) && t.id.is_empty() {
                id.clone_into(&mut t.id);
            }
        } else if let Some(s) = trimmed.strip_prefix("severity:") {
            if t.severity.is_empty() {
                severity(s).clone_into(&mut t.severity);
            }
        } else if trimmed.starts_with("cve-id:") || trimmed.starts_with("- CVE-") {
            cves_in(trimmed, &mut t.cves);
        }
        // `{{BaseURL}}/a/b` and `{{RootURL}}/a/b`, quoted or not.
        for marker in ["{{BaseURL}}", "{{RootURL}}"] {
            let mut rest = trimmed;
            while let Some(i) = rest.find(marker) {
                let after = rest
                    .get(i.saturating_add(marker.len())..)
                    .unwrap_or_default();
                let end = after
                    .find(|c: char| c == '"' || c == '\'' || c.is_whitespace())
                    .unwrap_or(after.len());
                if let Some(p) = after.get(..end).and_then(path)
                    && !t.paths.contains(&p)
                    && t.paths.len() < MAX_PATHS
                {
                    t.paths.push(p);
                }
                rest = after;
            }
        }
        // A raw request's first line: `GET /a/b HTTP/1.1`.
        let mut words = trimmed.split(' ');
        if let (Some(method), Some(target), Some(version), None) =
            (words.next(), words.next(), words.next(), words.next())
            && (3..=7).contains(&method.len())
            && method.bytes().all(|c| c.is_ascii_uppercase())
            && version.starts_with("HTTP/1.")
            && let Some(p) = path(target)
            && !t.paths.contains(&p)
            && t.paths.len() < MAX_PATHS
        {
            t.paths.push(p);
        }
    }
    if t.id.is_empty() {
        return None;
    }
    if t.severity.is_empty() {
        "unknown".clone_into(&mut t.severity);
    }
    Some(t)
}

/// One index line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The path.
    pub path: String,
    /// The template's id.
    pub id: String,
    /// Its severity.
    pub severity: String,
    /// Its CVEs.
    pub cves: Vec<String>,
}

/// Builds the index from templates: one line per path and template, generic paths left out.
pub fn index(templates: &[Template]) -> String {
    let mut by_path: BTreeMap<&str, Vec<&Template>> = BTreeMap::new();
    for t in templates {
        for p in &t.paths {
            by_path.entry(p.as_str()).or_default().push(t);
        }
    }
    let mut out = String::new();
    for (p, ts) in by_path {
        if ts.len() > MAX_TEMPLATES_PER_PATH {
            continue;
        }
        for t in ts {
            out.push_str(p);
            out.push('\t');
            out.push_str(&t.id);
            out.push('\t');
            out.push_str(&t.severity);
            out.push('\t');
            out.push_str(&t.cves.join(","));
            out.push('\n');
        }
    }
    out
}

/// Reads an index; lines that aren't well formed are skipped and counted.
pub fn read_index(bytes: &[u8]) -> Result<(Vec<Entry>, usize), Error> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Malformed("index is not UTF-8"))?;
    let mut entries = Vec::new();
    let mut skipped = 0usize;
    for line in text.lines().filter(|l| !l.is_empty()) {
        let mut f = line.split('\t');
        let parsed = (|| {
            let p = path(f.next()?)?;
            let id = f.next().filter(|i| id_ok(i))?.to_owned();
            let sev = severity(f.next()?).to_owned();
            let mut cves = Vec::new();
            cves_in(f.next().unwrap_or_default(), &mut cves);
            f.next().is_none().then_some(Entry {
                path: p,
                id,
                severity: sev,
                cves,
            })
        })();
        match parsed {
            Some(e) => {
                if entries.len() >= MAX_LINES {
                    return Err(Error::TooLarge("index lines"));
                }
                entries.push(e);
            }
            None => skipped = skipped.saturating_add(1),
        }
    }
    Ok((entries, skipped))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    const TEMPLATE: &str = r#"id: CVE-2021-41773

info:
  name: Apache 2.4.49 - Path Traversal
  severity: high
  classification:
    cve-id: CVE-2021-41773
  tags: cve,apache

http:
  - method: GET
    path:
      - "{{BaseURL}}/icons/.%2e/%2e%2e/etc/passwd"
      - '{{BaseURL}}/cgi-bin/.%2e/.%2e/etc/passwd?x=1'
      - "{{BaseURL}}/{{path}}"
      - "{{BaseURL}}"
  - raw:
      - |
        POST /cgi-bin/.%2e/.%2e/bin/sh HTTP/1.1
        Host: {{Hostname}}
"#;

    #[test]
    fn templates_give_paths_and_cves() {
        let t = template(TEMPLATE).unwrap();
        assert_eq!(t.id, "CVE-2021-41773");
        assert_eq!(t.severity, "high");
        assert_eq!(t.cves, ["CVE-2021-41773"]);
        assert_eq!(
            t.paths,
            [
                "/icons/.%2e/%2e%2e/etc/passwd",
                "/cgi-bin/.%2e/.%2e/etc/passwd",
                "/cgi-bin/.%2e/.%2e/bin/sh"
            ]
        );
        assert!(template("info:\n  severity: high\n").is_none());
        assert!(template("id: bad id!\n").is_none());
    }

    #[test]
    fn the_index_leaves_out_generic_paths_and_reads_back() {
        let mut ts = vec![template(TEMPLATE).unwrap()];
        for i in 0..4 {
            ts.push(Template {
                id: format!("login-{i}"),
                severity: "info".into(),
                cves: vec![],
                paths: vec!["/login".into()],
            });
        }
        let text = index(&ts);
        assert!(!text.contains("/login"));
        let (entries, skipped) = read_index(text.as_bytes()).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].cves, ["CVE-2021-41773"]);
        let (_, skipped) = read_index(b"/a\tx\thigh\t\nnot a line\n/b\tbad id\tlow\t\n").unwrap();
        assert_eq!(skipped, 2);
    }

    proptest::proptest! {
        #[test]
        fn never_panics(text in ".{0,400}", bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..400)) {
            let _ = template(&text);
            let _ = read_index(&bytes);
        }
    }
}
