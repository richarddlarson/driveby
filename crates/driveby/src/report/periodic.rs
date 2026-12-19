//! The reports `driveby run` writes (spec 12 §2, D-020, D-074), once the summaries for their
//! periods are complete:
//!
//! - a **run** report for the time since the last one, when anything arrived in it;
//! - each closed **calendar** period of the configured units, oldest first, at most
//!   [`CALENDAR_PER_RUN`] a run (a first run over a long history catches up over several);
//! - each **rolling** window, when the data has moved on;
//!
//! then deletes run reports older than `[reports] keep_runs` and UI files no report loads, and
//! rewrites the manifest and the index.

use std::path::Path;
use std::time::Duration;

use driveby_config::Config;
use driveby_record::Micros;
use jiff::Timestamp;

use super::manifest::{self, Entry, Manifest};
use super::{DAY, Job, Place, Shared, compact, index, lock_reports, page, published, write};
use crate::period::{self, Period};

/// The most calendar reports one run writes.
pub const CALENDAR_PER_RUN: usize = 100;

/// The longest run report: after a long pause, the calendar reports cover the rest.
const RUN_AT_MOST: Micros = DAY;

/// How long a run waits for `driveby report` to finish with the reports folder.
const LOCK_WAIT: Duration = Duration::from_secs(60);

/// The most published copies one run makes of reports written before publishing was turned on
/// (or before its settings changed).
pub const PUBLISH_PER_RUN: usize = 100;

/// What the report step did.
#[derive(Debug, Default)]
pub struct Outcome {
    /// Reports written.
    pub written: u64,
    /// Published copies made of older reports.
    pub published: u64,
    /// Run reports deleted as too old.
    pub deleted: u64,
    /// Problems.
    pub errors: Vec<String>,
}

pub(crate) fn at(t: Micros) -> Timestamp {
    Timestamp::from_microsecond(i64::try_from(t).unwrap_or(i64::MAX)).unwrap_or(Timestamp::MAX)
}

pub(crate) fn span(p: Period) -> Option<(Micros, Micros)> {
    Some((period::micros(p.start)?, period::micros(p.end)?))
}

/// Writes the reports that are due, for data complete through `through`.
pub fn update(config: &Config, through: Micros, now: Micros) -> Outcome {
    let mut out = Outcome::default();
    let lock = match lock_reports(&config.storage.data_dir, LOCK_WAIT) {
        Ok(lock) => lock,
        Err(e) => {
            out.errors.push(format!("reports: {e}"));
            return out;
        }
    };
    let mut shared = match Shared::new(config, now) {
        Ok(s) => s,
        Err(e) => {
            out.errors.push(format!("reports: {e}"));
            return out;
        }
    };
    let (mut manifest, problem) = Manifest::load(&shared.dir);
    let before = manifest.clone();
    shared.errors.extend(problem);
    let segment = config.storage.segment.micros();
    runs(&mut shared, &mut manifest, through, segment, &mut out);
    calendar(
        &mut shared,
        &mut manifest,
        &config.reports.calendar,
        through,
        &mut out,
    );
    rolling(
        &mut shared,
        &mut manifest,
        &config.reports.rolling,
        through,
        &mut out,
    );
    prune(
        &mut shared,
        &mut manifest,
        &config.reports.keep_runs,
        &mut out,
    );
    if manifest != before || !shared.dir.join("index.html").exists() {
        if let Err(e) = manifest.save(&shared.dir) {
            shared.errors.push(format!("manifest.json: {e}"));
        }
        if let Err(e) = index::write(&shared, &manifest) {
            shared.errors.push(format!("index.html: {e}"));
        }
    }
    out.published = published::sync(&mut shared, &manifest, PUBLISH_PER_RUN);
    drop(lock);
    out.errors
        .extend(shared.errors.into_iter().map(|e| format!("reports: {e}")));
    out
}

/// Writes again every report in the reports folder whose period overlaps `[start, end)`, after
/// `driveby reprocess` (R-018), with its published copy. Reports made on request are left as
/// they are: `driveby report` makes them again.
pub fn rewrite(config: &Config, start: Micros, end: Micros, now: Micros) -> Outcome {
    let mut out = Outcome::default();
    let lock = match lock_reports(&config.storage.data_dir, LOCK_WAIT * 2) {
        Ok(lock) => lock,
        Err(e) => {
            out.errors.push(format!("reports: {e}"));
            return out;
        }
    };
    let mut shared = match Shared::new(config, now) {
        Ok(s) => s,
        Err(e) => {
            out.errors.push(format!("reports: {e}"));
            return out;
        }
    };
    let (mut manifest, problem) = Manifest::load(&shared.dir);
    shared.errors.extend(problem);
    let tz = shared.tz().clone();
    let affected: Vec<Entry> = manifest
        .reports
        .iter()
        .filter(|e| e.kind != "custom" && e.start < end && e.end > start)
        .cloned()
        .collect();
    for entry in &affected {
        let job = job_for(entry, &manifest, &tz, true);
        match write(&mut shared, &job) {
            Ok(Some(w)) => {
                out.written += 1;
                if let Some(entry) = w.entry {
                    manifest.put(entry);
                }
            }
            Ok(None) => {}
            Err(e) => out.errors.push(format!("reports: {e}")),
        }
    }
    if out.written > 0 {
        if let Err(e) = manifest.save(&shared.dir) {
            shared.errors.push(format!("manifest.json: {e}"));
        }
        if let Err(e) = index::write(&shared, &manifest) {
            shared.errors.push(format!("index.html: {e}"));
        }
    }
    out.published = published::sync(&mut shared, &manifest, PUBLISH_PER_RUN);
    drop(lock);
    out.errors
        .extend(shared.errors.into_iter().map(|e| format!("reports: {e}")));
    out
}

/// The job that writes `entry`'s report again (into the reports folder only if `local`), as it
/// was first written: the same period, label, path, comparison, and link to the one before.
pub(crate) fn job_for<'a>(
    entry: &'a Entry,
    manifest: &Manifest,
    tz: &jiff::tz::TimeZone,
    local: bool,
) -> Job<'a> {
    let length = entry.end.saturating_sub(entry.start);
    let previous = match entry.kind.as_str() {
        "calendar" => period::calendar(&entry.unit, at(entry.start.saturating_sub(1)), tz)
            .ok()
            .and_then(span),
        "rolling" if entry.unit == "all" => None,
        _ => Some((entry.start.saturating_sub(length), entry.start)),
    };
    Job {
        kind: &entry.kind,
        unit: &entry.unit,
        start: entry.start,
        end: entry.end,
        label: entry.label.clone(),
        previous,
        before: (entry.kind == "calendar" || entry.kind == "run")
            .then(|| {
                manifest
                    .before(&entry.kind, &entry.unit, entry.start)
                    .map(|e| e.path.clone())
            })
            .flatten(),
        place: Place::Reports {
            path: entry.path.clone(),
            standalone: false,
        },
        skip_empty: false,
        local,
    }
}

/// The run report for the time since the last one.
fn runs(
    shared: &mut Shared,
    manifest: &mut Manifest,
    through: Micros,
    segment: Micros,
    out: &mut Outcome,
) {
    let start = manifest
        .runs_through
        .unwrap_or_else(|| through.saturating_sub(segment))
        .max(through.saturating_sub(RUN_AT_MOST));
    if through <= start {
        return;
    }
    let begins = at(start);
    let path = format!(
        "runs/{}/{}.html",
        begins.strftime("%Y/%m/%d"),
        compact(begins)
    );
    let job = Job {
        kind: "run",
        unit: "",
        start,
        end: through,
        label: period::show_period(
            Period {
                start: begins,
                end: at(through),
            },
            shared.tz(),
        ),
        previous: Some((start.saturating_sub(through - start), start)),
        before: manifest.before("run", "", start).map(|e| e.path.clone()),
        place: Place::Reports {
            path,
            standalone: false,
        },
        skip_empty: true,
        local: true,
    };
    match write(shared, &job) {
        Ok(Some(w)) => {
            out.written += 1;
            if let Some(entry) = w.entry {
                manifest.put(entry);
            }
        }
        Ok(None) => {}
        Err(e) => {
            // Tried again next run.
            out.errors.push(format!("reports: {e}"));
            return;
        }
    }
    manifest.runs_through = Some(through);
}

/// The closed calendar periods not yet reported, oldest first across the units.
fn calendar(
    shared: &mut Shared,
    manifest: &mut Manifest,
    units: &[String],
    through: Micros,
    out: &mut Outcome,
) {
    let Some(oldest) = shared.oldest() else {
        return;
    };
    let tz = shared.tz().clone();
    // The next period of each unit: the one starting where the last one done ended.
    let mut next: Vec<(&str, Option<Period>)> = units
        .iter()
        .map(|unit| {
            let from = manifest
                .calendar_through
                .get(unit)
                .copied()
                .unwrap_or(oldest);
            (unit.as_str(), period::calendar(unit, at(from), &tz).ok())
        })
        .collect();
    let mut budget = CALENDAR_PER_RUN;
    while budget > 0 {
        let due = next
            .iter()
            .enumerate()
            .filter_map(|(i, (_, p))| {
                let (start, end) = span((*p)?)?;
                (end <= through).then_some((end, start, i))
            })
            .min();
        let Some((end, start, i)) = due else {
            break;
        };
        let unit = next[i].0;
        let Some(p) = next[i].1 else {
            break;
        };
        let previous = period::calendar(unit, at(start.saturating_sub(1)), &tz)
            .ok()
            .and_then(span);
        let job = Job {
            kind: "calendar",
            unit,
            start,
            end,
            label: period::calendar_label(unit, p, &tz),
            previous,
            before: manifest
                .before("calendar", unit, start)
                .map(|e| e.path.clone()),
            place: Place::Reports {
                path: period::calendar_path(unit, p.start, &tz),
                standalone: false,
            },
            skip_empty: false,
            local: true,
        };
        match write(shared, &job) {
            Ok(Some(w)) => {
                out.written += 1;
                budget -= 1;
                if let Some(entry) = w.entry {
                    manifest.put(entry);
                }
            }
            Ok(None) => {}
            Err(e) => {
                out.errors.push(format!("reports: {e}"));
                return;
            }
        }
        manifest.calendar_through.insert(unit.to_owned(), end);
        next[i].1 = period::calendar(unit, p.end, &tz).ok();
    }
}

/// The rolling windows, rebuilt when the data has moved on.
fn rolling(
    shared: &mut Shared,
    manifest: &mut Manifest,
    windows: &[String],
    through: Micros,
    out: &mut Outcome,
) {
    let tz = shared.tz().clone();
    for window in windows {
        if manifest.rolling_through.get(window) == Some(&through) {
            continue;
        }
        let start = if window == "all" {
            shared.oldest()
        } else {
            period::ending(window, at(through), &tz)
                .ok()
                .and_then(|p| period::micros(p.start))
        };
        let Some(start) = start.filter(|s| *s < through) else {
            continue;
        };
        let path = format!("latest/{window}.html");
        if !manifest::safe(&path) {
            continue;
        }
        let job = Job {
            kind: "rolling",
            unit: window,
            start,
            end: through,
            label: period::rolling_label(window),
            previous: (window != "all").then(|| (start.saturating_sub(through - start), start)),
            before: None,
            place: Place::Reports {
                path,
                standalone: false,
            },
            skip_empty: false,
            local: true,
        };
        match write(shared, &job) {
            Ok(Some(w)) => {
                out.written += 1;
                if let Some(entry) = w.entry {
                    manifest.put(entry);
                }
                manifest.rolling_through.insert(window.clone(), through);
            }
            Ok(None) => {}
            Err(e) => out.errors.push(format!("reports: {e}")),
        }
    }
}

/// Deletes run reports older than `keep`, and the UI files no report loads any more.
fn prune(shared: &mut Shared, manifest: &mut Manifest, keep: &str, out: &mut Outcome) {
    let tz = shared.tz().clone();
    let Some(cutoff) = period::ending(keep, at(shared.now), &tz)
        .ok()
        .and_then(|p| period::micros(p.start))
    else {
        shared
            .errors
            .push(format!("reports.keep_runs: {keep:?} is not a duration"));
        return;
    };
    let dir = shared.dir.clone();
    let mut kept = Vec::with_capacity(manifest.reports.len());
    for entry in std::mem::take(&mut manifest.reports) {
        if entry.kind != "run" || entry.end >= cutoff || !entry.path.starts_with("runs/") {
            kept.push(entry);
            continue;
        }
        let Some(file) = manifest::under(&dir, &entry.path) else {
            kept.push(entry);
            continue;
        };
        match std::fs::remove_file(&file) {
            Ok(()) => out.deleted += 1,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                shared.errors.push(format!("{}: {e}", entry.path));
                kept.push(entry);
                continue;
            }
        }
        remove_empty_folders(&dir.join("runs"), &file);
    }
    manifest.reports = kept;
    let current = page::Assets::built_in();
    for name in manifest.unused_assets(&[&current.js_name, &current.css_name]) {
        if !asset_name(&name) {
            manifest.assets_seen.remove(&name);
            continue;
        }
        match std::fs::remove_file(dir.join("assets").join(&name)) {
            Ok(()) => {
                manifest.assets_seen.remove(&name);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                manifest.assets_seen.remove(&name);
            }
            Err(e) => shared.errors.push(format!("assets/{name}: {e}")),
        }
    }
}

/// Whether `name` is a UI file's: `app-` and 12 hex digits, then `.js` or `.css`.
pub(crate) fn asset_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("app-") else {
        return false;
    };
    let (hash, ext) = rest.split_at(rest.find('.').unwrap_or(rest.len()));
    hash.len() == 12
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && (ext == ".js" || ext == ".css")
}

/// Removes `file`'s folders up to `root` while they are empty.
pub(crate) fn remove_empty_folders(root: &Path, file: &Path) {
    let mut dir = file.parent();
    while let Some(d) = dir {
        if d == root || !d.starts_with(root) || std::fs::remove_dir(d).is_err() {
            break;
        }
        dir = d.parent();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asset_names_are_checked() {
        assert!(asset_name("app-0123456789ab.js"));
        assert!(asset_name("app-0123456789ab.css"));
        for bad in [
            "app-0123456789ab.html",
            "app-0123456789AB.js",
            "app-123.js",
            "../app-0123456789ab.js",
            "x-0123456789ab.js",
        ] {
            assert!(!asset_name(bad), "{bad}");
        }
    }
}
