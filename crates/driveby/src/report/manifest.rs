//! `reports/manifest.json` (spec 12 §4, D-074): every report in the reports folder, its period, and
//! its numbers, for the index and for what the next run writes or deletes. Only DriveBy writes it;
//! a manifest that can't be read is started again (and the reports are written again as they come
//! due), never trusted in part.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Component, Path, PathBuf};

use driveby_record::Micros;
use serde::{Deserialize, Serialize};

use super::data::Headline;

/// The manifest's format.
pub const FORMAT: u32 = 1;

/// One report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// `run`, `calendar`, `rolling`, or `custom`.
    pub kind: String,
    /// The calendar unit (`day`) or rolling window (`24h`); empty for run and custom reports.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub unit: String,
    /// The page, relative to the reports folder (`periods/day/2026/12/18.html`).
    pub path: String,
    /// The period the data covers.
    pub start: Micros,
    /// Its end.
    pub end: Micros,
    /// The period for people.
    pub label: String,
    /// When it was written.
    pub generated: Micros,
    /// Its numbers.
    pub headline: Headline,
    /// The UI files it loads (`app-<hash>.js`, `app-<hash>.css`).
    pub assets: Vec<String>,
    /// Whether its data was cut to the size budget.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cut: bool,
}

/// The manifest.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// [`FORMAT`].
    pub format: u32,
    /// The end of the last run report's period: the next one starts there.
    #[serde(default)]
    pub runs_through: Option<Micros>,
    /// Per calendar unit: every period ending at or before this has been reported (or had no
    /// data).
    #[serde(default)]
    pub calendar_through: BTreeMap<String, Micros>,
    /// Per rolling window: the data it was last built through.
    #[serde(default)]
    pub rolling_through: BTreeMap<String, Micros>,
    /// Every UI file a report has loaded, so unused ones can be deleted.
    #[serde(default)]
    pub assets_seen: BTreeSet<String>,
    /// The reports, by kind, unit, and start.
    #[serde(default)]
    pub reports: Vec<Entry>,
    /// In the published folder: the settings its copies were redacted with (R-017).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redaction: Option<String>,
}

impl Manifest {
    /// The manifest in `dir`: empty if there is none, and also, with the reason, if it can't be
    /// read.
    pub fn load(dir: &Path) -> (Manifest, Option<String>) {
        let path = dir.join("manifest.json");
        let empty = Manifest {
            format: FORMAT,
            ..Manifest::default()
        };
        match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<Manifest>(&bytes) {
                Ok(m) if m.format == FORMAT && m.reports.iter().all(|e| safe(&e.path)) => (m, None),
                Ok(_) => (
                    empty,
                    Some("manifest.json is of another format; starting a new one".to_owned()),
                ),
                Err(e) => (
                    empty,
                    Some(format!("manifest.json: {e}; starting a new one")),
                ),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => (empty, None),
            Err(e) => (
                empty,
                Some(format!("manifest.json: {e}; starting a new one")),
            ),
        }
    }

    /// Writes it to `dir`.
    pub fn save(&self, dir: &Path) -> io::Result<()> {
        let json = serde_json::to_vec(self).map_err(io::Error::other)?;
        super::write_file(&dir.join("manifest.json"), &json)
    }

    /// Adds `entry`, replacing a report at the same path.
    pub fn put(&mut self, entry: Entry) {
        self.assets_seen.extend(entry.assets.iter().cloned());
        self.reports.retain(|e| e.path != entry.path);
        let at = self.reports.partition_point(|e| {
            (e.kind.as_str(), e.unit.as_str(), e.start)
                < (entry.kind.as_str(), entry.unit.as_str(), entry.start)
        });
        self.reports.insert(at, entry);
    }

    /// The latest report of `kind` and `unit` that starts before `start`.
    pub fn before(&self, kind: &str, unit: &str, start: Micros) -> Option<&Entry> {
        self.reports
            .iter()
            .filter(|e| e.kind == kind && e.unit == unit && e.start < start)
            .max_by_key(|e| e.start)
    }

    /// The UI files no report loads any more, except `keep`.
    pub fn unused_assets(&self, keep: &[&str]) -> Vec<String> {
        let used: BTreeSet<&str> = self
            .reports
            .iter()
            .flat_map(|e| e.assets.iter().map(String::as_str))
            .chain(keep.iter().copied())
            .collect();
        self.assets_seen
            .iter()
            .filter(|a| !used.contains(a.as_str()))
            .cloned()
            .collect()
    }
}

/// Whether `path` is one DriveBy could have written: relative, plain names of letters, digits,
/// `-`, and `_`, ending in `.html`. Paths are checked before a file is deleted or linked.
pub fn safe(path: &str) -> bool {
    let p = Path::new(path);
    p.extension().is_some_and(|e| e == "html")
        && !path.contains("//")
        && p.components().all(|c| match c {
            Component::Normal(name) => name.to_str().is_some_and(|n| {
                !n.starts_with('.')
                    && n.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            }),
            _ => false,
        })
}

/// The link from the page at `from` to the page at `to`, both relative to the reports folder.
pub fn link(from: &str, to: &str) -> String {
    let depth = Path::new(from).components().count().saturating_sub(1);
    format!("{}{to}", "../".repeat(depth))
}

/// `path` below `dir`, if it is [`safe`].
pub fn under(dir: &Path, path: &str) -> Option<PathBuf> {
    safe(path).then(|| dir.join(path))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use super::*;

    fn entry(kind: &str, unit: &str, path: &str, start: Micros, asset: &str) -> Entry {
        Entry {
            kind: kind.to_owned(),
            unit: unit.to_owned(),
            path: path.to_owned(),
            start,
            end: start + 1,
            label: String::new(),
            generated: 0,
            headline: Headline::default(),
            assets: vec![asset.to_owned()],
            cut: false,
        }
    }

    #[test]
    fn paths_are_checked() {
        for good in [
            "index.html",
            "periods/day/2026/12/18.html",
            "periods/1h/2026/11/01/0100-0500.html",
            "custom/20261218T1400Z_20261218T1500Z.html",
        ] {
            assert!(safe(good), "{good}");
        }
        for bad in [
            "/etc/passwd.html",
            "../x.html",
            "runs/../../x.html",
            "runs/.x.html",
            "runs/x.htm",
            "runs/a b.html",
            "runs//x.html",
            "javascript:x.html",
            "",
        ] {
            assert!(!safe(bad), "{bad}");
        }
        assert_eq!(
            link("periods/day/2026/12/18.html", "index.html"),
            "../../../../index.html"
        );
        assert_eq!(link("index.html", "latest/24h.html"), "latest/24h.html");
    }

    #[test]
    fn entries_are_kept_in_order_and_replaced() {
        let mut m = Manifest::default();
        m.put(entry(
            "calendar",
            "day",
            "periods/day/b.html",
            20,
            "app-1.js",
        ));
        m.put(entry(
            "calendar",
            "day",
            "periods/day/a.html",
            10,
            "app-1.js",
        ));
        m.put(entry("run", "", "runs/a.html", 5, "app-2.js"));
        m.put(entry(
            "calendar",
            "day",
            "periods/day/b.html",
            20,
            "app-3.js",
        ));
        let paths: Vec<&str> = m.reports.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            paths,
            ["periods/day/a.html", "periods/day/b.html", "runs/a.html"]
        );
        assert_eq!(
            m.before("calendar", "day", 20).unwrap().path,
            "periods/day/a.html"
        );
        assert!(m.before("calendar", "day", 10).is_none());
        m.reports.retain(|e| e.kind != "run");
        assert_eq!(m.unused_assets(&["app-3.js"]), ["app-2.js"]);
    }

    #[test]
    fn a_damaged_manifest_is_started_again() {
        let dir = std::env::temp_dir().join(format!("driveby-manifest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("manifest.json"), b"{not json").unwrap();
        let (m, problem) = Manifest::load(&dir);
        assert_eq!(m.reports.len(), 0);
        assert!(problem.unwrap().contains("starting a new one"));
        let mut bad = Manifest {
            format: FORMAT,
            ..Manifest::default()
        };
        bad.reports
            .push(entry("run", "", "../../etc/x.html", 1, "app-1.js"));
        std::fs::write(dir.join("manifest.json"), serde_json::to_vec(&bad).unwrap()).unwrap();
        assert!(Manifest::load(&dir).1.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
