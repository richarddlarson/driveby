//! `driveby rules list|test FILE|coverage` (spec 13 §2, D-072).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;

use driveby_config::{Config, escape};
use driveby_record::{Event, Micros};

use super::engine::Category;
use crate::sketch::Table;
use crate::summary::{self, Sample};
use crate::{data, pipeline, show};

/// `driveby rules list`: every rule, built-in then local, and problems with local rules.
pub fn run_list(config: &Config) -> ExitCode {
    let (pack, problems) = super::load(&config.storage.data_dir);
    for line in list_lines(&pack) {
        println!("{line}");
    }
    println!("{} rules, version {}", pack.rules.len(), pack.version);
    for p in &problems {
        eprintln!("driveby rules: {p}");
    }
    if problems.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// One line per rule: id, category, severity, CVEs, and where it came from when local.
pub fn list_lines(pack: &super::Pack) -> Vec<String> {
    let width = pack.rules.iter().map(|r| r.id.len()).max().unwrap_or(0);
    pack.rules
        .iter()
        .map(|r| {
            let mut line = format!(
                "{:width$}  {:19}  {:8}  {}",
                r.id,
                r.category.name(),
                r.severity.name(),
                escape(&r.title)
            );
            if !r.cve.is_empty() || !r.attack.is_empty() {
                let refs: Vec<&str> = r.cve.iter().chain(&r.attack).map(String::as_str).collect();
                let _ = write!(line, " [{}]", refs.join(", "));
            }
            if r.origin != "built-in" {
                let _ = write!(line, " ({})", escape(&r.origin));
            }
            line
        })
        .collect()
}

/// `driveby rules test FILE`: compiles each rule and runs its examples.
pub fn run_test(file: &Path) -> ExitCode {
    let shown = escape(&file.display().to_string());
    let text = match std::fs::metadata(file) {
        Ok(m) if m.len() > super::MAX_FILE => {
            eprintln!(
                "driveby rules test: {shown}: larger than {} bytes",
                super::MAX_FILE
            );
            return ExitCode::from(2);
        }
        Ok(_) => match std::fs::read_to_string(file) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("driveby rules test: {shown}: {e}");
                return ExitCode::from(2);
            }
        },
        Err(e) => {
            eprintln!("driveby rules test: {shown}: {e}");
            return ExitCode::from(2);
        }
    };
    let (lines, ok) = test_lines(&text);
    for line in &lines {
        println!("{line}");
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// What `rules test` prints, and whether every rule passed.
pub fn test_lines(text: &str) -> (Vec<String>, bool) {
    let defs = match super::parse(text) {
        Ok(d) => d,
        Err(e) => return (vec![format!("not a rule file: {}", escape(&e))], false),
    };
    let built_in = super::built_in().unwrap_or_default();
    let mut lines = Vec::new();
    let mut failed = 0usize;
    let mut passed = 0usize;
    for def in defs {
        let id = escape(&def.id);
        let replaces = def.replaces;
        match super::compile(def, "test") {
            Ok((rule, examples)) => {
                let mut problems = super::check_examples(&rule, &examples);
                if examples.is_empty() {
                    problems.push(format!("{id}: no examples"));
                }
                if built_in.rules.iter().any(|r| r.id == rule.id) && !replaces {
                    problems.push(format!(
                        "{id}: a built-in rule's id; add `override: true` to replace it"
                    ));
                }
                if problems.is_empty() {
                    passed = passed.saturating_add(1);
                    lines.push(format!("ok    {id} ({} examples)", examples.len()));
                } else {
                    failed = failed.saturating_add(1);
                    lines.extend(problems.iter().map(|p| format!("FAIL  {}", escape(p))));
                }
            }
            Err(e) => {
                failed = failed.saturating_add(1);
                lines.push(format!("FAIL  {}", escape(&e)));
            }
        }
    }
    lines.push(format!("{passed} passed, {failed} failed"));
    (lines, failed == 0 && passed > 0)
}

/// Hours `rules coverage` looks back.
const COVERAGE_HOURS: u64 = 7 * 24;
/// Payloads and ports `rules coverage` lists.
const COVERAGE_TOP: usize = 20;
const HOUR: Micros = 3_600_000_000;

/// What the hour rollups of the last week say about records nothing recognized.
#[derive(Default)]
pub struct Coverage {
    /// Hour rollups read.
    pub hours: usize,
    /// Records by category.
    pub categories: Table,
    /// Unknown records by payload hash.
    pub payloads: Table,
    /// Unknown records by port.
    pub ports: Table,
    /// Unknown records kept as samples, by payload hash.
    pub samples: BTreeMap<String, Sample>,
}

/// Reads the hour rollups of every sensor from `now` back a week.
pub fn coverage(data_dir: &Path, now: Micros) -> Coverage {
    let mut c = Coverage::default();
    let Ok(sensors) = data::sensors(data_dir) else {
        return c;
    };
    let last = now - now % HOUR;
    for (sensor, _) in sensors {
        for i in 1..=COVERAGE_HOURS {
            let hour = last.saturating_sub(i.saturating_mul(HOUR));
            let path = pipeline::hour_path(data_dir, sensor.as_str(), hour);
            let Ok(s) = summary::read(&path) else {
                continue;
            };
            c.hours = c.hours.saturating_add(1);
            for (table, name) in [
                (&mut c.categories, "category"),
                (&mut c.payloads, "unknown_payload"),
                (&mut c.ports, "unknown_port"),
            ] {
                if let Some(t) = s.dimensions.get(name) {
                    table.merge(t);
                }
            }
            for sample in s
                .samples
                .get(Category::Unknown.name())
                .into_iter()
                .flatten()
            {
                let payload = match &sample.event {
                    Event::Conn(conn) => &conn.rx.0,
                    Event::Dgram(d) => &d.data.0,
                    _ => continue,
                };
                // A cut sample's hash isn't its record's: it can't be matched to a payload.
                if !sample.cut {
                    c.samples
                        .entry(summary::payload_key(payload))
                        .or_insert_with(|| sample.clone());
                }
            }
        }
    }
    c
}

/// What `rules coverage` prints.
pub fn coverage_lines(c: &Coverage) -> Vec<String> {
    if c.hours == 0 {
        return vec!["no hour rollups in the last week (driveby run builds them)".to_owned()];
    }
    let total = c.categories.total();
    let unknown = c
        .categories
        .get(Category::Unknown.name())
        .map_or(0, |r| r.count);
    let mut lines = vec![format!(
        "the last {} hours read: {unknown} of {total} records unknown",
        c.hours
    )];
    lines.push(String::new());
    lines.push("ports with the most unknown records:".to_owned());
    for (port, row) in c.ports.sorted().into_iter().take(COVERAGE_TOP) {
        lines.push(format!(
            "  {:10} {:>8} records  {:>6} sources",
            escape(port),
            row.count,
            row.sources.estimate()
        ));
    }
    lines.push(String::new());
    lines.push("the most common unknown payloads (hash, records, sources, a sample):".to_owned());
    for (hash, row) in c.payloads.sorted().into_iter().take(COVERAGE_TOP) {
        lines.push(format!(
            "  {hash} {:>8} records  {:>6} sources",
            row.count,
            row.sources.estimate()
        ));
        let Some(sample) = c.samples.get(hash.as_str()) else {
            continue;
        };
        let (port, payload) = match &sample.event {
            Event::Conn(conn) => (
                format!("tcp/{}", conn.orig_dport.unwrap_or(conn.dport)),
                &conn.rx.0,
            ),
            Event::Dgram(d) => (format!("udp/{}", d.dport), &d.data.0),
            _ => continue,
        };
        let preview = show::escape_bytes(payload, 160).join("");
        lines.push(format!("      {port} {preview}"));
    }
    lines
}

/// `driveby rules coverage`.
pub fn run_coverage(config: &Config) -> ExitCode {
    let c = coverage(&config.storage.data_dir, driveby_record::now_micros());
    for line in coverage_lines(&c) {
        println!("{line}");
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_files_are_tested() {
        let good = "- id: local.x\n  title: X\n  category: recon\n  severity: low\n  when:\n    path: /x\n  examples:\n    - payload: \"GET /x HTTP/1.1\\r\\n\\r\\n\"\n    - payload: \"GET /y HTTP/1.1\\r\\n\\r\\n\"\n      matches: false\n";
        let (lines, ok) = test_lines(good);
        assert!(ok, "{lines:?}");
        assert_eq!(lines[0], "ok    local.x (2 examples)");
        let wrong = good.replace("matches: false", "matches: true");
        let (lines, ok) = test_lines(&wrong);
        assert!(!ok);
        assert!(lines[0].contains("example 2 should match"), "{lines:?}");
        let (lines, ok) = test_lines(
            "- id: exploit.log4shell\n  title: X\n  category: recon\n  severity: low\n  when:\n    path: /x\n  examples:\n    - payload: \"GET /x HTTP/1.1\\r\\n\\r\\n\"\n",
        );
        assert!(!ok);
        assert!(lines[0].contains("override"));
        assert!(!test_lines("[").1);
        assert!(!test_lines("[]").1, "a file without rules doesn't pass");
    }

    #[test]
    fn the_list_names_every_rule() {
        let pack = super::super::built_in().unwrap();
        let lines = list_lines(&pack);
        assert_eq!(lines.len(), pack.rules.len());
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("exploit.log4shell ") && l.contains("CVE-2021-44228"))
        );
    }
}
