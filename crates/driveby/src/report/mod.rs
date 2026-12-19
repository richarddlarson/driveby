//! `driveby report` (spec 12, 13 §2; R-015, D-073): one report for a period, from the summaries
//! and rollups that cover it. Run, calendar, and rolling reports, the index, and the timers are
//! R-016.

pub mod data;
pub mod page;

#[cfg(test)]
mod fixtures;

use std::collections::BTreeMap;
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::Path;
use std::process::ExitCode;

use driveby_config::{Config, escape};
use driveby_record::{Micros, now_micros};
use jiff::Timestamp;

use crate::period::{self, Request};
use crate::pipeline;
use crate::summary::{self, Kind, Meta, ReadTally, Summary};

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

fn folder(path: &Path) -> io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(path)
}

/// Writes `bytes` to `path` through a temporary file and a rename.
fn write_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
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

fn compact(t: Timestamp) -> String {
    t.strftime("%Y%m%dT%H%MZ").to_string()
}

/// Writes the page (and the UI's files beside it, unless it is standalone); where it went.
fn write(
    config: &Config,
    options: &Options<'_>,
    title: &str,
    json: &str,
    period: period::Period,
) -> Result<std::path::PathBuf, String> {
    let (path, base) = if let Some(out) = options.out {
        (out.to_path_buf(), "assets/")
    } else {
        let name = format!("{}_{}.html", compact(period.start), compact(period.end));
        (config.reports.dir.join("custom").join(name), "../assets/")
    };
    let html = if options.standalone {
        page::page(title, json, &page::Ui::Standalone)
    } else {
        let assets = page::Assets::built_in();
        let parent = path.parent().unwrap_or(Path::new("."));
        let dir = parent.join(base.trim_end_matches('/'));
        write_assets(&dir, &assets).map_err(|e| format!("{}: {e}", dir.display()))?;
        page::page(
            title,
            json,
            &page::Ui::Linked {
                base,
                assets: &assets,
            },
        )
    };
    write_file(&path, html.as_bytes()).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}

/// `driveby report`.
pub fn run(config: &Config, options: &Options<'_>) -> ExitCode {
    let fail = |e: &str| {
        eprintln!("driveby report: {}", escape(e));
        ExitCode::from(2)
    };
    let tz = match crate::dump::time_zone(config) {
        Ok(tz) => tz,
        Err(e) => return fail(&e),
    };
    let now = Timestamp::now();
    let period = match period::resolve(&options.request, "24h", &tz, now) {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let (Some(start), Some(end)) = (period::micros(period.start), period::micros(period.end))
    else {
        return fail("periods start in 1970 or later");
    };
    let data_dir = &config.storage.data_dir;
    let sensors: Vec<String> = match crate::data::sensors(data_dir) {
        Ok(s) => s
            .into_iter()
            .map(|(id, _)| id.as_str().to_owned())
            .collect(),
        Err(e) => return fail(&format!("{}: {e}", data_dir.join("raw").display())),
    };
    let mut errors = Vec::new();
    let length = end - start;
    let Some(merged) = gather(data_dir, &sensors, start, end, &tz, &mut errors) else {
        for e in &errors {
            eprintln!("driveby report: {e}");
        }
        eprintln!(
            "driveby report: nothing is summarized for {} yet (`driveby run` builds summaries)",
            period::show_period(period, &tz)
        );
        return ExitCode::from(1);
    };
    let previous = gather(
        data_dir,
        &sensors,
        start.saturating_sub(length),
        start,
        &tz,
        &mut errors,
    );
    let (pack, problems) = crate::rules::load(data_dir);
    errors.extend(problems.into_iter().map(|p| format!("rules: {p}")));
    let (feeds, _) = crate::feeds::catalog::all(&config.feeds);
    let label = period::show_period(period, &tz);
    let sensor = sensors.join(", ");
    let ctx = data::Context {
        title: format!("DriveBy report: {sensor}, {label}"),
        sensor: sensor.clone(),
        version: driveby_config::version_line("driveby"),
        time_zone: config.reports.time_zone.clone(),
        label,
        start: merged.meta.start,
        end: merged.meta.end,
        now: now_micros(),
        previous: previous.as_ref(),
        rules: &pack,
        feeds: &feeds,
    };
    let (json, level) = data::build(&merged, &ctx, config.reports.max_data.0);
    let path = match write(config, options, &ctx.title, &json, period) {
        Ok(path) => path,
        Err(e) => return fail(&e),
    };
    for e in &errors {
        eprintln!("driveby report: {e}");
    }
    if level > 0 {
        eprintln!(
            "driveby report: the data was cut to fit reports.max_data ({} bytes)",
            config.reports.max_data.0
        );
    }
    println!("{}", escape(&path.display().to_string()));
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
