//! The published copies (spec 12 §7, D-066, D-075): when `[publish] target` is set, every run,
//! calendar, and rolling report is also written, redacted ([`super::redact`]), to
//! `<data_dir>/published/` at the same path, with its own manifest and index. `driveby publish`
//! sends that folder, and nothing else, to the target. Custom reports stay local.
//!
//! The folder follows the reports folder: a report written there before publishing was turned on
//! is copied over the next runs ([`super::periodic`] gives each run a budget), a run report pruned
//! there is deleted here, and when the redaction settings change every copy is deleted and made
//! again with the new ones, so no copy ever shows what the settings now hide.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use driveby_config::Config;
use driveby_config::file::{PublishConfig, PublishTarget};
use serde::Serialize;

use super::manifest::{self, Entry, FORMAT, Manifest};
use super::redact::Redaction;
use super::{Shared, index, page, periodic, write};
use crate::summary::Sample;

/// The folder the published copies are written to, below the data folder.
pub const FOLDER: &str = "published";

/// The report folders below it (the index, the manifest, and `assets/` sit beside them).
const REPORT_FOLDERS: [&str; 3] = ["runs", "periods", "latest"];

/// The published folder and its settings.
pub struct Tree {
    /// `<data_dir>/published`.
    pub dir: PathBuf,
    publish: PublishConfig,
    listen: Vec<IpAddr>,
}

/// The settings that change what a copy shows, as recorded in its manifest.
#[derive(Serialize)]
struct Fingerprint<'a> {
    redact_sensor: bool,
    sensor_addresses: &'a [IpAddr],
    sensor_names: &'a [String],
    source_addresses: driveby_config::file::AddressDetail,
    credentials: driveby_config::file::Detail,
    payloads: driveby_config::file::Detail,
    noindex: bool,
    version: u32,
}

/// The redaction's own version: a change to what it hides makes every copy again.
const REDACTION_VERSION: u32 = 1;

impl Tree {
    /// The published folder for `config`, or `None` when publishing is off.
    pub fn new(config: &Config) -> Option<Tree> {
        (config.publish.target != PublishTarget::None).then(|| Tree {
            dir: config.storage.data_dir.join(FOLDER),
            publish: config.publish.clone(),
            listen: config.listen.addresses.clone(),
        })
    }

    /// The redaction for a report with `samples`.
    pub fn redaction(
        &self,
        samples: &std::collections::BTreeMap<String, Vec<Sample>>,
    ) -> Redaction {
        Redaction::new(&self.publish, &self.listen, samples)
    }

    /// Whether published pages ask not to be indexed.
    pub fn noindex(&self) -> bool {
        self.publish.noindex
    }

    fn fingerprint(&self) -> String {
        let p = &self.publish;
        serde_json::to_string(&Fingerprint {
            redact_sensor: p.redact_sensor,
            sensor_addresses: &p.sensor_addresses,
            sensor_names: &p.sensor_names,
            source_addresses: p.source_addresses,
            credentials: p.credentials,
            payloads: p.payloads,
            noindex: p.noindex,
            version: REDACTION_VERSION,
        })
        .unwrap_or_default()
    }
}

/// Brings the published folder in line with the reports folder's manifest `local`: deletes what
/// it no longer lists (and everything, if the settings changed), copies up to `budget` reports it
/// lacks (newest first), and rewrites the manifest and index if anything changed. Returns the
/// copies written.
pub fn sync(shared: &mut Shared, local: &Manifest, budget: usize) -> u64 {
    let Some(tree) = &shared.publish else {
        return 0;
    };
    let dir = tree.dir.clone();
    let fingerprint = tree.fingerprint();
    let noindex = tree.noindex();
    let (mut before, problem) = Manifest::load(&dir);
    shared
        .errors
        .extend(problem.map(|p| format!("published/{p}")));
    if before.redaction.as_deref() != Some(fingerprint.as_str()) {
        // New settings: no copy made with the old ones may stay.
        for folder in REPORT_FOLDERS {
            if let Err(e) = std::fs::remove_dir_all(dir.join(folder))
                && e.kind() != std::io::ErrorKind::NotFound
            {
                shared.errors.push(format!("published/{folder}: {e}"));
            }
        }
        before = Manifest::default();
    }
    let wanted: Vec<&Entry> = local
        .reports
        .iter()
        .filter(|e| e.kind != "custom")
        .collect();
    let exists = |e: &Entry| manifest::under(&dir, &e.path).is_some_and(|f| f.is_file());
    let mut missing: Vec<&Entry> = wanted.iter().copied().filter(|e| !exists(e)).collect();
    missing.sort_by_key(|e| std::cmp::Reverse(e.end));
    let tz = shared.tz().clone();
    let mut written = 0;
    for entry in missing.into_iter().take(budget) {
        let job = periodic::job_for(entry, local, &tz, false);
        match write(shared, &job) {
            Ok(Some(_)) => written += 1,
            Ok(None) => {}
            Err(e) => shared.errors.push(format!("published: {e}")),
        }
    }
    let reports: Vec<Entry> = wanted.into_iter().filter(|e| exists(e)).cloned().collect();
    let current = page::Assets::built_in();
    let mut published = Manifest {
        format: FORMAT,
        assets_seen: reports
            .iter()
            .flat_map(|e| e.assets.iter().cloned())
            .collect(),
        reports,
        redaction: Some(fingerprint),
        ..Manifest::default()
    };
    published
        .assets_seen
        .extend([current.js_name.clone(), current.css_name.clone()]);
    remove_strays(&dir, &published, &mut shared.errors);
    if published != before || !dir.join("index.html").is_file() {
        if let Err(e) = published.save(&dir) {
            shared.errors.push(format!("published/manifest.json: {e}"));
        }
        if let Err(e) = index::write_in(shared, &published, &dir, noindex) {
            shared.errors.push(format!("published/index.html: {e}"));
        }
    }
    written
}

/// Deletes the pages `published` doesn't list and the UI files none of them loads.
fn remove_strays(dir: &Path, published: &Manifest, errors: &mut Vec<String>) {
    let listed: std::collections::BTreeSet<PathBuf> = published
        .reports
        .iter()
        .filter_map(|e| manifest::under(dir, &e.path))
        .collect();
    for folder in REPORT_FOLDERS {
        let mut pages = Vec::new();
        html_files(&dir.join(folder), 0, &mut pages);
        for page in pages {
            if listed.contains(&page) {
                continue;
            }
            match std::fs::remove_file(&page) {
                Ok(()) => periodic::remove_empty_folders(&dir.join(folder), &page),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => errors.push(format!("{}: {e}", page.display())),
            }
        }
    }
    let Ok(entries) = std::fs::read_dir(dir.join("assets")) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if periodic::asset_name(&name) && !published.assets_seen.contains(&name) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// The `.html` files below `dir`, at most five folders down, without following links.
fn html_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 5 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if kind.is_dir() {
            html_files(&path, depth + 1, out);
        } else if kind.is_file() && path.extension().is_some_and(|e| e == "html") {
            out.push(path);
        }
    }
}
