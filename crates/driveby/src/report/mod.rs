//! Reports (spec 12, 13 §2; R-015 and R-016, D-073 and D-074): one report for a period, from the
//! summaries and rollups that cover it. `driveby report` writes one on request; `driveby run`
//! writes the run, calendar, and rolling reports as they come due ([`periodic`]), and both keep
//! the manifest and the index up to date.

pub mod data;
pub mod index;
pub mod manifest;
mod network;
pub mod page;
pub mod periodic;
pub mod published;
pub mod redact;

#[cfg(test)]
mod fixtures;

use std::collections::BTreeMap;
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use driveby_config::{Config, escape};
use driveby_record::{Micros, now_micros};
use jiff::Timestamp;
use jiff::tz::TimeZone;

use crate::feeds::catalog::Feed;
use crate::period::{self, Request};
use crate::pipeline;
use crate::rules::Pack;
use crate::summary::{self, Kind, Meta, ReadTally, Summary};
use manifest::{Entry, Manifest};

const MINUTE: Micros = 60_000_000;
const HOUR: Micros = 60 * MINUTE;
const DAY: Micros = 24 * HOUR;

/// The most steps a report's timeline has.
const MAX_STEPS: Micros = 1_500;

/// How `driveby report` was asked to run.
pub struct Options<'a> {
    /// The period.
    pub request: Request<'a>,
    /// One file with the UI inlined.
    pub standalone: bool,
    /// Where to write it, instead of `custom/` in the reports folder.
    pub out: Option<&'a Path>,
}

/// The timeline's step for a period: the finest that keeps it under [`MAX_STEPS`] steps, and never
/// finer than what the summaries hold.
fn step_for(length: Micros, finest: Micros) -> Micros {
    let step = [MINUTE, 5 * MINUTE, 15 * MINUTE, HOUR, 6 * HOUR, DAY]
        .into_iter()
        .find(|s| length.div_ceil(*s) <= MAX_STEPS)
        .unwrap_or(DAY);
    step.max(finest)
}

fn meta(sensor: &str, start: Micros, end: Micros) -> Meta {
    Meta {
        kind: Kind::Report,
        sensor: sensor.to_owned(),
        start,
        end,
        length: None,
        time_zone: None,
        schema_versions: std::collections::BTreeSet::new(),
        driveby_version: driveby_config::version_line("driveby"),
        rules_version: None,
        feeds: BTreeMap::new(),
        files: Vec::new(),
        inputs: Vec::new(),
        read: ReadTally::default(),
        built: 0,
    }
}

/// Every sensor's summaries for `[start, end)`, merged; `None` when nothing covers any of it.
fn gather(
    data_dir: &Path,
    sensors: &[String],
    start: Micros,
    end: Micros,
    tz: &jiff::tz::TimeZone,
    errors: &mut Vec<String>,
) -> Option<Summary> {
    let mut parts = Vec::new();
    let mut finest = MINUTE;
    for sensor in sensors {
        let cover = pipeline::cover(data_dir, sensor, start, end, tz);
        errors.extend(cover.errors);
        finest = finest.max(cover.step);
        parts.extend(cover.parts);
    }
    if parts.is_empty() {
        return None;
    }
    // Whole segments: the period widens to the summaries' edges.
    let first = parts.iter().map(|p| p.meta.start).min().unwrap_or(start);
    let last = parts.iter().map(|p| p.meta.end).max().unwrap_or(end);
    let (start, end) = (start.min(first), end.max(last));
    let step = step_for(end - start, finest);
    let start = start - start % step;
    parts.sort_by_key(|p| p.meta.start);
    Some(summary::merge(
        meta(&sensors.join(", "), start, end),
        step,
        &parts,
        now_micros(),
    ))
}

pub(crate) fn folder(path: &Path) -> io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(path)
}

/// Writes `bytes` to `path` through a temporary file and a rename.
pub(crate) fn write_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| io::Error::other("no folder"))?;
    folder(parent)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::other("no file name"))?;
    let temp = parent.join(format!(".{name}.tmp"));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o640)
        .open(&temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(&temp, path)
}

/// The UI's files in `dir`, written unless they are already there (their names are their
/// content's hash).
fn write_assets(dir: &Path, assets: &page::Assets) -> io::Result<()> {
    for (name, bytes) in [
        (&assets.js_name, page::APP_JS),
        (&assets.css_name, page::APP_CSS),
    ] {
        let path = dir.join(name);
        if !path.exists() {
            write_file(&path, bytes)?;
        }
    }
    Ok(())
}

/// Microseconds as the UI counts time, in milliseconds.
fn period_ms(t: Micros) -> u64 {
    t / 1000
}

fn compact(t: Timestamp) -> String {
    t.strftime("%Y%m%dT%H%MZ").to_string()
}

/// What every report written at one time shares.
pub struct Shared {
    /// The reports folder.
    pub dir: PathBuf,
    data_dir: PathBuf,
    tz: TimeZone,
    tz_name: String,
    sensors: Vec<String>,
    pack: Pack,
    feeds: Vec<Feed>,
    max_data: u64,
    /// When the reports are written.
    pub now: Micros,
    /// Problems met on the way, for the caller to print.
    pub errors: Vec<String>,
    /// The published copies' folder and settings, when publishing is on (R-017).
    pub publish: Option<published::Tree>,
    /// The soft limit's warning, if the disk is above it when the reports are written.
    pub disk: Option<String>,
    /// Where the sensor sits (R-019).
    pub network: network::Network,
}

impl Shared {
    /// For `config`, with the sensors in the data folder, the rules, and the feed catalog.
    pub fn new(config: &Config, now: Micros) -> Result<Shared, String> {
        let tz = crate::dump::time_zone(config)?;
        let data_dir = config.storage.data_dir.clone();
        let sensors = crate::data::sensors(&data_dir)
            .map_err(|e| format!("{}: {e}", data_dir.join("raw").display()))?
            .into_iter()
            .map(|(id, _)| id.as_str().to_owned())
            .collect();
        let (pack, problems) = crate::rules::load(&data_dir);
        let (feeds, _) = crate::feeds::catalog::all(&config.feeds);
        Ok(Shared {
            dir: config.reports.dir.clone(),
            data_dir,
            tz,
            tz_name: config.reports.time_zone.clone(),
            sensors,
            pack,
            feeds,
            max_data: config.reports.max_data.0,
            now,
            errors: problems
                .into_iter()
                .map(|p| format!("rules: {p}"))
                .collect(),
            publish: published::Tree::new(config),
            disk: crate::retention::soft_limit_warning(config),
            network: network::Network::from_config(config),
        })
    }

    /// The report time zone.
    pub fn tz(&self) -> &TimeZone {
        &self.tz
    }

    /// The sensors, joined for titles.
    fn sensor_names(&self) -> String {
        self.sensors.join(", ")
    }

    /// The start of the oldest hour any sensor has data for.
    pub fn oldest(&self) -> Option<Micros> {
        self.sensors
            .iter()
            .filter_map(|s| pipeline::oldest_hour(&self.data_dir, s))
            .min()
    }

    fn gather(&mut self, start: Micros, end: Micros) -> Option<Summary> {
        let (data_dir, sensors, tz) = (&self.data_dir, &self.sensors, &self.tz);
        gather(data_dir, sensors, start, end, tz, &mut self.errors)
    }
}

/// Where a report goes.
pub enum Place<'a> {
    /// In the reports folder, at this path below it; recorded in the manifest.
    Reports {
        /// The path below the reports folder.
        path: String,
        /// One file with the UI inlined.
        standalone: bool,
    },
    /// Anywhere else (`--out`): not in the manifest.
    Out {
        /// The file.
        path: &'a Path,
        /// One file with the UI inlined.
        standalone: bool,
    },
}

/// One report to write.
pub struct Job<'a> {
    /// `run`, `calendar`, `rolling`, or `custom`.
    pub kind: &'a str,
    /// The calendar unit or rolling window; empty for the others.
    pub unit: &'a str,
    /// The period.
    pub start: Micros,
    /// Its end.
    pub end: Micros,
    /// The period for people.
    pub label: String,
    /// The period to compare with, if any.
    pub previous: Option<(Micros, Micros)>,
    /// Where it goes.
    pub place: Place<'a>,
    /// The report before, of the same kind (a path below the reports folder).
    pub before: Option<String>,
    /// Write nothing when nothing arrived (run reports).
    pub skip_empty: bool,
    /// Write the local report, not only the published copy.
    pub local: bool,
}

/// A report written.
pub struct Written {
    /// Its file.
    pub path: PathBuf,
    /// Its manifest entry, when it went in the reports folder.
    pub entry: Option<Entry>,
    /// Whether its data was cut to fit the size budget.
    pub cut: bool,
}

/// Writes `page` with the UI's files: in `assets/` beside it with `--out`, in the reports
/// folder's (`below` is the page's path in it) otherwise; inlined when `standalone`.
fn write_page(
    file: &Path,
    below: Option<&str>,
    standalone: bool,
    title: &str,
    json: &str,
    noindex: bool,
) -> Result<(), String> {
    let assets = page::Assets::built_in();
    let html = if standalone {
        page::page(title, json, &page::Ui::Standalone, noindex)
    } else {
        let base = below.map_or_else(|| "assets/".to_owned(), |b| manifest::link(b, "assets/"));
        let parent = file.parent().unwrap_or(Path::new("."));
        let dir = parent.join(base.trim_end_matches('/'));
        write_assets(&dir, &assets).map_err(|e| format!("{}: {e}", dir.display()))?;
        page::page(
            title,
            json,
            &page::Ui::Linked {
                base: &base,
                assets: &assets,
            },
            noindex,
        )
    };
    write_file(file, html.as_bytes()).map_err(|e| format!("{}: {e}", file.display()))
}

/// Writes the published copy of a report: the same report built again with the redaction, at
/// the same path (`below`) in the published folder. Returns the level its data was cut to.
fn write_published(
    tree: &published::Tree,
    below: &str,
    merged: &Summary,
    ctx: data::Context<'_>,
    max_data: u64,
) -> Result<usize, String> {
    let file =
        manifest::under(&tree.dir, below).ok_or_else(|| format!("{below}: not a report's path"))?;
    let redaction = tree.redaction(&merged.samples);
    let ctx = data::Context {
        redact: Some(&redaction),
        ..ctx
    };
    let (json, level) = data::build(merged, &ctx, max_data);
    write_page(&file, Some(below), false, &ctx.title, &json, tree.noindex())?;
    Ok(level)
}

/// Writes `job`'s report, and its published copy when publishing is on; `None` when no summary
/// covers any of its period.
pub fn write(shared: &mut Shared, job: &Job<'_>) -> Result<Option<Written>, String> {
    let Some(merged) = shared.gather(job.start, job.end) else {
        return Ok(None);
    };
    let t = &merged.totals;
    if job.skip_empty && t.connections == 0 && t.datagrams == 0 && t.packets == 0 {
        return Ok(None);
    }
    let previous = job.previous.and_then(|(s, e)| shared.gather(s, e));
    let sensor = shared.sensor_names();
    let mut links = data::Links::default();
    if let Place::Reports { path, .. } = &job.place {
        links.index = Some(manifest::link(path, "index.html"));
        links.previous = job.before.as_deref().map(|b| manifest::link(path, b));
    }
    let ctx = data::Context {
        kind: job.kind,
        links,
        sensors: shared.sensors.len(),
        title: format!("DriveBy report: {sensor}, {}", job.label),
        sensor,
        version: driveby_config::version_line("driveby"),
        time_zone: shared.tz_name.clone(),
        label: job.label.clone(),
        start: merged.meta.start,
        end: merged.meta.end,
        now: shared.now,
        previous: previous.as_ref(),
        rules: &shared.pack,
        feeds: &shared.feeds,
        redact: None,
        disk: shared.disk.as_deref(),
        network: &shared.network,
    };
    let (path, standalone, below) = match &job.place {
        Place::Reports { path, standalone } => {
            let file = manifest::under(&shared.dir, path)
                .ok_or_else(|| format!("{path}: not a report's path"))?;
            (file, *standalone, Some(path.as_str()))
        }
        Place::Out { path, standalone } => (path.to_path_buf(), *standalone, None),
    };
    let mut level = 0;
    if job.local {
        let (json, at) = data::build(&merged, &ctx, shared.max_data);
        level = at;
        write_page(&path, below, standalone, &ctx.title, &json, false)?;
    }
    // The published copy (custom reports are not published).
    if let (Some(tree), Some(below), false) = (&shared.publish, below, job.kind == "custom") {
        let at = write_published(tree, below, &merged, ctx, shared.max_data)?;
        if !job.local {
            level = at;
        }
    }
    let assets = page::Assets::built_in();
    let entry = below.map(|below| Entry {
        kind: job.kind.to_owned(),
        unit: job.unit.to_owned(),
        path: below.to_owned(),
        start: job.start,
        end: job.end,
        label: job.label.clone(),
        generated: shared.now,
        headline: data::headline(&merged, job.kind == "rolling"),
        assets: if standalone {
            Vec::new()
        } else {
            vec![assets.js_name, assets.css_name]
        },
        cut: level > 0,
    });
    Ok(Some(Written {
        path,
        entry,
        cut: level > 0,
    }))
}

/// How long `driveby report` waits for a run that is writing reports.
const LOCK_WAIT: Duration = Duration::from_secs(120);

/// Holds `state/reports.lock`, which every writer of the reports folder takes, waiting up to
/// `wait` for another to finish.
pub fn lock_reports(data_dir: &Path, wait: Duration) -> Result<pipeline::Lock, String> {
    let started = Instant::now();
    loop {
        match pipeline::lock_named(data_dir, "reports.lock") {
            Ok(Some(lock)) => return Ok(lock),
            Ok(None) if started.elapsed() < wait => {
                std::thread::sleep(Duration::from_millis(250));
            }
            Ok(None) => return Err("another run is still writing reports".to_owned()),
            Err(e) => return Err(format!("state/reports.lock: {e}")),
        }
    }
}

/// What `driveby report` was asked for.
struct Asked<'a> {
    kind: &'a str,
    unit: &'a str,
    label: String,
    below: String,
    previous: Option<(Micros, Micros)>,
}

/// `--period` asks for that calendar period's report; the other forms for a custom one.
fn asked<'a>(calendar: Option<&'a str>, period: period::Period, tz: &TimeZone) -> Asked<'a> {
    let span = |p: period::Period| Some((period::micros(p.start)?, period::micros(p.end)?));
    if let Some(unit) = calendar {
        let just_before = period.start - jiff::SignedDuration::from_micros(1);
        Asked {
            kind: "calendar",
            unit,
            label: period::calendar_label(unit, period, tz),
            below: period::calendar_path(unit, period.start, tz),
            previous: period::calendar(unit, just_before, tz).ok().and_then(span),
        }
    } else {
        let length = period.end.duration_since(period.start);
        Asked {
            kind: "custom",
            unit: "",
            label: period::show_period(period, tz),
            below: format!(
                "custom/{}_{}.html",
                compact(period.start),
                compact(period.end)
            ),
            previous: period.start.checked_sub(length).ok().and_then(|s| {
                span(period::Period {
                    start: s,
                    end: period.start,
                })
            }),
        }
    }
}

/// Saves the manifest and writes the index, then brings the published folder in line.
fn save_manifest(shared: &mut Shared, manifest: &Manifest) {
    if let Err(e) = manifest.save(&shared.dir) {
        shared.errors.push(format!("manifest.json: {e}"));
    }
    if let Err(e) = index::write(shared, manifest) {
        shared.errors.push(format!("index.html: {e}"));
    }
    published::sync(shared, manifest, 0);
}

/// `driveby report`.
pub fn run(config: &Config, options: &Options<'_>) -> ExitCode {
    let fail = |e: &str| {
        eprintln!("driveby report: {}", escape(e));
        ExitCode::from(2)
    };
    let mut shared = match Shared::new(config, now_micros()) {
        Ok(s) => s,
        Err(e) => return fail(&e),
    };
    let period = match period::resolve(&options.request, "24h", shared.tz(), Timestamp::now()) {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let (Some(start), Some(end)) = (period::micros(period.start), period::micros(period.end))
    else {
        return fail("periods start in 1970 or later");
    };
    let Asked {
        kind,
        unit,
        label,
        below,
        previous,
    } = asked(options.request.period, period, shared.tz());
    let place = match options.out {
        Some(path) => Place::Out {
            path,
            standalone: options.standalone,
        },
        None => Place::Reports {
            path: below,
            standalone: options.standalone,
        },
    };
    let in_reports = matches!(place, Place::Reports { .. });
    let lock = if in_reports {
        match lock_reports(&config.storage.data_dir, LOCK_WAIT) {
            Ok(lock) => Some(lock),
            Err(e) => {
                eprintln!("driveby report: {}", escape(&e));
                return ExitCode::from(3);
            }
        }
    } else {
        None
    };
    let (mut manifest, problem) = if in_reports {
        Manifest::load(&shared.dir)
    } else {
        (Manifest::default(), None)
    };
    shared.errors.extend(problem);
    let job = Job {
        kind,
        unit,
        start,
        end,
        label,
        previous,
        before: (kind == "calendar")
            .then(|| manifest.before(kind, unit, start).map(|e| e.path.clone()))
            .flatten(),
        place,
        skip_empty: false,
        local: true,
    };
    let written = match write(&mut shared, &job) {
        Ok(Some(w)) => w,
        Ok(None) => {
            for e in &shared.errors {
                eprintln!("driveby report: {}", escape(e));
            }
            eprintln!(
                "driveby report: nothing is summarized for {} yet (`driveby run` builds summaries)",
                period::show_period(period, shared.tz())
            );
            return ExitCode::from(1);
        }
        Err(e) => return fail(&e),
    };
    if let Some(entry) = written.entry {
        manifest.put(entry);
        save_manifest(&mut shared, &manifest);
    }
    drop(lock);
    for e in &shared.errors {
        eprintln!("driveby report: {}", escape(e));
    }
    if written.cut {
        eprintln!(
            "driveby report: the data was cut to fit reports.max_data ({} bytes)",
            config.reports.max_data.0
        );
    }
    println!("{}", escape(&written.path.display().to_string()));
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_suit_the_period() {
        assert_eq!(step_for(HOUR, MINUTE), MINUTE);
        assert_eq!(step_for(DAY, MINUTE), MINUTE);
        assert_eq!(step_for(7 * DAY, MINUTE), 15 * MINUTE);
        assert_eq!(step_for(30 * DAY, MINUTE), HOUR);
        assert_eq!(step_for(365 * DAY, MINUTE), 6 * HOUR);
        assert_eq!(step_for(10 * 365 * DAY, MINUTE), DAY);
        // Never finer than the rollups.
        assert_eq!(step_for(DAY, HOUR), HOUR);
    }

    #[test]
    fn report_names_are_compact() {
        let t: Timestamp = "2026-12-18T14:05:00Z".parse().unwrap();
        assert_eq!(compact(t), "20261218T1405Z");
    }
}
