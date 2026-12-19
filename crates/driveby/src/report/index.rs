//! `reports/index.html` (spec 12 §4, D-074): the landing page, built by the report UI from the
//! manifest: the rolling reports, the calendar of periods, and the recent run reports.

use std::io;

use serde::Serialize;

use super::data::{Headline, SCHEMA};
use super::manifest::{Entry, Manifest};
use super::{Shared, page, period_ms, write_assets, write_file};

/// The most run reports the index lists.
const RUNS: usize = 100;

/// How far back the index lists calendar periods shorter than a day, from the newest.
const SUB_DAY: driveby_record::Micros = 7 * super::DAY;

#[derive(Serialize)]
struct IndexData<'a> {
    schema: u32,
    page: &'static str,
    title: String,
    sensor: String,
    version: String,
    generated: u64,
    time_zone: &'a str,
    sensors: usize,
    reports: Vec<EntryOut<'a>>,
}

#[derive(Serialize)]
struct EntryOut<'a> {
    kind: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    unit: &'a str,
    path: &'a str,
    start: u64,
    end: u64,
    label: &'a str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    cut: bool,
    headline: &'a Headline,
}

/// The entries the index lists: every report, except only the newest [`RUNS`] run reports and the
/// last [`SUB_DAY`] of periods shorter than a day, which would make it too big to open quickly.
fn listed(manifest: &Manifest) -> Vec<&Entry> {
    let mut newest: std::collections::BTreeMap<&str, driveby_record::Micros> =
        std::collections::BTreeMap::new();
    for e in manifest.reports.iter().filter(|e| e.kind == "calendar") {
        let latest = newest.entry(e.unit.as_str()).or_default();
        *latest = (*latest).max(e.start);
    }
    let mut runs: Vec<&Entry> = manifest
        .reports
        .iter()
        .filter(|e| e.kind == "run")
        .collect();
    runs.sort_by_key(|e| std::cmp::Reverse(e.start));
    runs.truncate(RUNS);
    let mut out: Vec<&Entry> = manifest
        .reports
        .iter()
        .filter(|e| {
            if e.kind == "run" {
                return false;
            }
            if e.kind == "calendar" && crate::period::sub_day(&e.unit) {
                let latest = newest.get(e.unit.as_str()).copied().unwrap_or(0);
                return e.start >= latest.saturating_sub(SUB_DAY);
            }
            true
        })
        .collect();
    out.extend(runs);
    out
}

/// Writes the index for `manifest` in the reports folder.
pub fn write(shared: &Shared, manifest: &Manifest) -> io::Result<()> {
    write_in(shared, manifest, &shared.dir, false)
}

/// Writes the index for `manifest` in `dir`; with `noindex`, for the published copy.
pub fn write_in(
    shared: &Shared,
    manifest: &Manifest,
    dir: &std::path::Path,
    noindex: bool,
) -> io::Result<()> {
    let sensor = shared.sensor_names();
    let data = IndexData {
        schema: SCHEMA,
        page: "index",
        title: format!("DriveBy reports: {sensor}"),
        sensor,
        version: driveby_config::version_line("driveby"),
        generated: period_ms(shared.now),
        time_zone: &shared.tz_name,
        sensors: shared.sensors.len(),
        reports: listed(manifest)
            .into_iter()
            .map(|e| EntryOut {
                kind: &e.kind,
                unit: &e.unit,
                path: &e.path,
                start: period_ms(e.start),
                end: period_ms(e.end),
                label: &e.label,
                cut: e.cut,
                headline: &e.headline,
            })
            .collect(),
    };
    let json = serde_json::to_string(&data).map_err(io::Error::other)?;
    let assets = page::Assets::built_in();
    write_assets(&dir.join("assets"), &assets)?;
    let html = page::page(
        &data.title,
        &json,
        &page::Ui::Linked {
            base: "assets/",
            assets: &assets,
        },
        noindex,
    );
    write_file(&dir.join("index.html"), html.as_bytes())
}
