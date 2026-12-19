//! The rule pack (spec 11 §6, D-030, D-072): DriveBy's own rules, in `rules/*.yaml`, compiled into
//! the reporter, and the owner's, in `<data_dir>/rules/*.yaml`, loaded after them. A local rule
//! with a built-in rule's id is an error unless it says `override: true`. Each rule may carry
//! examples, payloads it must (or must not) match; `cargo test` runs every built-in rule's, and
//! `driveby rules test FILE` runs a file's.

pub mod classify;
pub mod command;
pub mod engine;

use std::collections::BTreeSet;
use std::path::Path;

use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::analyze;
use engine::{Category, Node, Severity, When};

/// The built-in rule files, in the order they load.
pub const BUILT_IN: &[(&str, &str)] = &[
    (
        "malware.yaml",
        include_str!("../../../../rules/malware.yaml"),
    ),
    (
        "exploit.yaml",
        include_str!("../../../../rules/exploit.yaml"),
    ),
    (
        "credential.yaml",
        include_str!("../../../../rules/credential.yaml"),
    ),
    (
        "proxy-abuse.yaml",
        include_str!("../../../../rules/proxy-abuse.yaml"),
    ),
    (
        "amplification-probe.yaml",
        include_str!("../../../../rules/amplification-probe.yaml"),
    ),
    ("recon.yaml", include_str!("../../../../rules/recon.yaml")),
    (
        "research-scan.yaml",
        include_str!("../../../../rules/research-scan.yaml"),
    ),
    (
        "crawler.yaml",
        include_str!("../../../../rules/crawler.yaml"),
    ),
    (
        "misdirected.yaml",
        include_str!("../../../../rules/misdirected.yaml"),
    ),
    ("benign.yaml", include_str!("../../../../rules/benign.yaml")),
];

/// The largest local rule file.
pub const MAX_FILE: u64 = 1024 * 1024;
/// Local rule files read, at most.
const MAX_FILES: usize = 64;

/// A rule as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDef {
    /// Its id: `http.phpunit-eval-stdin`.
    pub id: String,
    /// What it finds.
    pub title: String,
    /// The category it gives.
    pub category: Category,
    /// How much it matters.
    pub severity: Severity,
    /// CVE ids.
    #[serde(default)]
    pub cve: Vec<String>,
    /// MITRE ATT&CK techniques.
    #[serde(default)]
    pub attack: Vec<String>,
    /// Tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Links (shown, never fetched).
    #[serde(default)]
    pub references: Vec<String>,
    /// Replaces the built-in rule of the same id (local rules only).
    #[serde(default, rename = "override")]
    pub replaces: bool,
    /// The conditions.
    pub when: When,
    /// Payloads it must or must not match.
    #[serde(default)]
    pub examples: Vec<Example>,
}

/// A payload a rule must (or must not) match.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Example {
    /// The payload as text (YAML escapes allowed).
    pub payload: Option<String>,
    /// The payload as hex.
    pub payload_hex: Option<String>,
    /// `tcp` (the default) or `udp`.
    #[serde(default)]
    pub transport: Option<String>,
    /// The destination port (default 80 for TCP, 53 for UDP).
    pub port: Option<u16>,
    /// Whether the rule matches it (default true).
    #[serde(default = "yes")]
    pub matches: bool,
}

fn yes() -> bool {
    true
}

/// A compiled rule.
#[derive(Debug)]
pub struct Rule {
    /// Its id.
    pub id: String,
    /// What it finds.
    pub title: String,
    /// Its category.
    pub category: Category,
    /// Its severity.
    pub severity: Severity,
    /// CVE ids, upper case.
    pub cve: Vec<String>,
    /// ATT&CK techniques.
    pub attack: Vec<String>,
    /// Tags.
    pub tags: Vec<String>,
    /// Links.
    #[expect(dead_code, reason = "the reports show them (R-015)")]
    pub references: Vec<String>,
    /// The conditions.
    pub node: Node,
    /// Where it came from: `built-in` or the local file's name.
    pub origin: String,
}

/// The loaded rules.
#[derive(Debug, Default)]
pub struct Pack {
    /// In load order.
    pub rules: Vec<Rule>,
    /// `builtin-<hash>`, with `+local-<hash>` when local rules loaded.
    pub version: String,
}

fn id_ok(id: &str) -> bool {
    (1..=80).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
        && id.bytes().next().is_some_and(|c| c.is_ascii_alphanumeric())
}

fn cve_ok(cve: &str) -> bool {
    let Some((year, n)) = cve.strip_prefix("CVE-").and_then(|r| r.split_once('-')) else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|c| c.is_ascii_digit())
        && (4..=8).contains(&n.len())
        && n.bytes().all(|c| c.is_ascii_digit())
}

fn attack_ok(t: &str) -> bool {
    let Some(rest) = t.strip_prefix('T') else {
        return false;
    };
    let (main, sub) = rest.split_once('.').unwrap_or((rest, "000"));
    main.len() == 4 && sub.len() == 3 && main.bytes().chain(sub.bytes()).all(|c| c.is_ascii_digit())
}

/// The parser's limits: anchors and aliases barely allowed, a rule file's size at most.
fn options() -> serde_saphyr::Options {
    let mut budget = serde_saphyr::Budget::default();
    budget.max_reader_input_bytes = Some(usize::try_from(MAX_FILE).unwrap_or(usize::MAX));
    budget.max_events = 200_000;
    budget.max_aliases = 64;
    budget.max_anchors = 64;
    budget.max_depth = 32;
    budget.max_documents = 1;
    budget.max_nodes = 100_000;
    budget.max_total_scalar_bytes = 2 * 1024 * 1024;
    budget.max_merge_keys = 64;
    let mut options = serde_saphyr::Options::default();
    options.budget = Some(budget);
    options.with_snippet = false;
    options
}

/// Parses a rule file's text.
pub fn parse(text: &str) -> Result<Vec<RuleDef>, String> {
    parse_one(text)
}

/// Parses one YAML value (a `--filter` expression) within the same limits.
pub fn parse_one<T: for<'de> Deserialize<'de>>(text: &str) -> Result<T, String> {
    serde_saphyr::from_str_with_options::<T>(text, options()).map_err(|e| one_line(&e.to_string()))
}

/// An error's text on one line.
pub fn one_line(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("; ")
}

/// Compiles one rule, checking its fields.
pub fn compile(def: RuleDef, origin: &str) -> Result<(Rule, Vec<Example>), String> {
    let at = |e: String| format!("{}: {e}", def.id);
    if !id_ok(&def.id) {
        return Err(format!(
            "{}: an id is 1 to 80 lower-case letters, digits, '.', '_', '-'",
            def.id
        ));
    }
    if def.title.is_empty() || def.title.len() > 200 {
        return Err(at("a title of 1 to 200 characters".to_owned()));
    }
    let cve: Vec<String> = def.cve.iter().map(|c| c.to_ascii_uppercase()).collect();
    if let Some(bad) = cve.iter().find(|c| !cve_ok(c)) {
        return Err(at(format!("{bad} isn't a CVE id")));
    }
    if let Some(bad) = def.attack.iter().find(|t| !attack_ok(t)) {
        return Err(at(format!(
            "{bad} isn't an ATT&CK technique (T1190, T1110.001)"
        )));
    }
    if matches!(def.category, Category::ScanOnly | Category::Unknown) {
        return Err(at(
            "scan-only and unknown are given by DriveBy, not by rules".to_owned(),
        ));
    }
    let node = engine::compile(def.when).map_err(at)?;
    let rule = Rule {
        id: def.id,
        title: def.title,
        category: def.category,
        severity: def.severity,
        cve,
        attack: def.attack,
        tags: def.tags,
        references: def.references,
        node,
        origin: origin.to_owned(),
    };
    Ok((rule, def.examples))
}

/// The bytes and fields of an example.
fn example_input(e: &Example) -> Result<(analyze::Fields, Vec<u8>), String> {
    let payload = match (&e.payload, &e.payload_hex) {
        (Some(text), None) => text.as_bytes().to_vec(),
        (None, Some(hex)) => engine::hex("payload_hex", hex)?,
        _ => return Err("an example has payload or payload_hex".to_owned()),
    };
    let udp = match e.transport.as_deref() {
        None | Some("tcp") => false,
        Some("udp") => true,
        Some(_) => return Err("an example's transport is tcp or udp".to_owned()),
    };
    let port = e.port.unwrap_or(if udp { 53 } else { 80 });
    Ok((analyze::fields(udp, port, &payload), payload))
}

/// Runs a rule's examples; the failures, described.
pub fn check_examples(rule: &Rule, examples: &[Example]) -> Vec<String> {
    let mut failed = Vec::new();
    for (i, e) in examples.iter().enumerate() {
        match example_input(e) {
            Ok((fields, payload)) => {
                let got = rule.node.eval(&fields, &payload);
                if got != e.matches {
                    failed.push(format!(
                        "{}: example {} should {}match",
                        rule.id,
                        i.saturating_add(1),
                        if e.matches { "" } else { "not " }
                    ));
                }
            }
            Err(err) => failed.push(format!(
                "{}: example {}: {err}",
                rule.id,
                i.saturating_add(1)
            )),
        }
    }
    failed
}

fn hash_hex(texts: &[&str]) -> String {
    let mut h = Sha256::new();
    for t in texts {
        h.update(t.as_bytes());
        h.update([0]);
    }
    crate::rawdir::hex(h.finalize().get(..6).unwrap_or_default())
}

/// The built-in rules.
pub fn built_in() -> Result<Pack, String> {
    let mut rules = Vec::new();
    let mut ids = BTreeSet::new();
    for (name, text) in BUILT_IN {
        for def in parse(text).map_err(|e| format!("{name}: {e}"))? {
            let (rule, _) = compile(def, "built-in").map_err(|e| format!("{name}: {e}"))?;
            if !ids.insert(rule.id.clone()) {
                return Err(format!("{name}: {} is defined twice", rule.id));
            }
            rules.push(rule);
        }
    }
    let texts: Vec<&str> = BUILT_IN.iter().map(|(_, t)| *t).collect();
    Ok(Pack {
        rules,
        version: format!("builtin-{}", hash_hex(&texts)),
    })
}

/// The built-in rules and the owner's from `<data_dir>/rules/`; problems with the owner's files
/// are returned (the rules in question are left out).
pub fn load(data_dir: &Path) -> (Pack, Vec<String>) {
    let mut problems = Vec::new();
    let mut pack = match built_in() {
        Ok(pack) => pack,
        Err(e) => return (Pack::default(), vec![format!("built-in rules: {e}")]),
    };
    let dir = data_dir.join("rules");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return (pack, problems);
    };
    let mut files: Vec<_> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "yaml" || x == "yml"))
        .collect();
    files.sort();
    if files.len() > MAX_FILES {
        problems.push(format!("rules: only the first {MAX_FILES} files are read"));
        files.truncate(MAX_FILES);
    }
    let mut texts = Vec::new();
    let mut local_ids = BTreeSet::new();
    for path in files {
        let name = path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        let shown = driveby_config::escape(&name);
        let text = match std::fs::metadata(&path) {
            Ok(m) if m.len() > MAX_FILE => {
                problems.push(format!("rules/{shown}: larger than {MAX_FILE} bytes"));
                continue;
            }
            Ok(_) => match std::fs::read_to_string(&path) {
                Ok(t) => t,
                Err(e) => {
                    problems.push(format!("rules/{shown}: {e}"));
                    continue;
                }
            },
            Err(e) => {
                problems.push(format!("rules/{shown}: {e}"));
                continue;
            }
        };
        let defs = match parse(&text) {
            Ok(d) => d,
            Err(e) => {
                problems.push(format!("rules/{shown}: {}", driveby_config::escape(&e)));
                continue;
            }
        };
        for def in defs {
            let replaces = def.replaces;
            match compile(def, &format!("rules/{name}")) {
                Ok((rule, _)) => {
                    if local_ids.contains(&rule.id) {
                        problems.push(format!(
                            "rules/{shown}: {} is defined twice",
                            driveby_config::escape(&rule.id)
                        ));
                        continue;
                    }
                    match pack.rules.iter().position(|r| r.id == rule.id) {
                        Some(i) if replaces => {
                            local_ids.insert(rule.id.clone());
                            if let Some(slot) = pack.rules.get_mut(i) {
                                *slot = rule;
                            }
                        }
                        Some(_) => problems.push(format!(
                            "rules/{shown}: {} is a built-in rule's id; add `override: true` to \
                             replace it",
                            driveby_config::escape(&rule.id)
                        )),
                        None => {
                            local_ids.insert(rule.id.clone());
                            pack.rules.push(rule);
                        }
                    }
                }
                Err(e) => problems.push(format!("rules/{shown}: {}", driveby_config::escape(&e))),
            }
        }
        texts.push(text);
    }
    if !texts.is_empty() {
        let refs: Vec<&str> = texts.iter().map(String::as_str).collect();
        pack.version = format!("{}+local-{}", pack.version, hash_hex(&refs));
    }
    (pack, problems)
}

impl Pack {
    /// The rules a record matches, in pack order.
    pub fn matches<'a>(&'a self, fields: &analyze::Fields, payload: &[u8]) -> Vec<&'a Rule> {
        self.rules
            .iter()
            .filter(|r| r.node.eval(fields, payload))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_built_in_rule_compiles_and_passes_its_examples() {
        let mut failures = Vec::new();
        let mut count = 0;
        let mut categories = BTreeSet::new();
        for (name, text) in BUILT_IN {
            for def in parse(text).unwrap_or_else(|e| panic!("{name}: {e}")) {
                let (rule, examples) =
                    compile(def, "built-in").unwrap_or_else(|e| panic!("{name}: {e}"));
                assert!(!examples.is_empty(), "{name}: {} has no examples", rule.id);
                assert!(
                    examples.iter().any(|e| e.matches),
                    "{name}: {} has no example it matches",
                    rule.id
                );
                failures.extend(check_examples(&rule, &examples));
                categories.insert(rule.category);
                count += 1;
            }
        }
        assert_eq!(failures, Vec::<String>::new());
        let pack = built_in().unwrap();
        assert_eq!(pack.rules.len(), count);
        assert!(pack.version.starts_with("builtin-"));
        // Every category a rule can give has rules (spec 11 §6).
        for c in Category::ALL {
            if !matches!(c, Category::ScanOnly | Category::Unknown) {
                assert!(categories.contains(&c), "no rule for {}", c.name());
            }
        }
    }

    #[test]
    fn local_rules_add_and_override_only_when_asked() {
        let dir = std::env::temp_dir().join(format!("driveby-rules-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("rules")).unwrap();
        let any_id = &built_in().unwrap().rules[0].id.clone();
        std::fs::write(
            dir.join("rules/a.yaml"),
            format!(
                "- id: local.thing\n  title: Mine\n  category: recon\n  severity: low\n  when:\n    path: /mine\n\
                 - id: {any_id}\n  title: Clash\n  category: recon\n  severity: low\n  when:\n    path: /x\n\
                 - id: local.bad\n  title: Bad\n  category: recon\n  severity: low\n  when:\n    path_matches: '('\n"
            ),
        )
        .unwrap();
        std::fs::write(
            dir.join("rules/b.yaml"),
            format!(
                "- id: {any_id}\n  title: Replaced\n  category: benign\n  severity: info\n  override: true\n  when:\n    path: /y\n"
            ),
        )
        .unwrap();
        std::fs::write(dir.join("rules/c.yaml"), "not: [a list").unwrap();
        let (pack, problems) = load(&dir);
        assert_eq!(problems.len(), 3, "{problems:?}");
        assert!(problems.iter().any(|p| p.contains("override: true")));
        assert!(problems.iter().any(|p| p.contains("local.bad")));
        assert!(problems.iter().any(|p| p.contains("c.yaml")));
        assert!(pack.rules.iter().any(|r| r.id == "local.thing"));
        let replaced = pack.rules.iter().find(|r| r.id == *any_id).unwrap();
        assert_eq!(replaced.title, "Replaced");
        assert_eq!(replaced.origin, "rules/b.yaml");
        assert!(pack.version.contains("+local-"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn fields_are_checked() {
        let bad = |extra: &str| {
            let text = format!(
                "- id: x.y\n  title: T\n  category: exploit\n  severity: high\n{extra}  when:\n    path: /\n"
            );
            let def = parse(&text).unwrap().remove(0);
            compile(def, "test").map(|_| ())
        };
        assert!(bad("").is_ok());
        assert!(bad("  cve: [cve-2021-44228]\n").is_ok());
        assert!(bad("  cve: [CVE-21-1]\n").is_err());
        assert!(bad("  attack: [T1190, T1110.001]\n").is_ok());
        assert!(bad("  attack: [X1]\n").is_err());
        let wrong_id = parse("- id: Bad Id\n  title: T\n  category: exploit\n  severity: high\n  when:\n    path: /\n")
            .unwrap()
            .remove(0);
        assert!(compile(wrong_id, "t").is_err());
        let unknown = parse(
            "- id: a\n  title: T\n  category: unknown\n  severity: info\n  when:\n    path: /\n",
        )
        .unwrap()
        .remove(0);
        assert!(compile(unknown, "t").is_err());
        assert!(parse("- id: a\n  title: T\n  category: exploit\n  severity: high\n  colour: red\n  when:\n    path: /\n").is_err());
    }
}
