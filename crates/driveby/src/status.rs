//! `driveby status` (spec 13 §2): whether each sensor is recording, the last minute's counts and
//! drops, disk use against the configured limits, and warnings. `--json` gives the same for
//! monitoring. What later roadmap items add (the last run, feed ages) joins it with them.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use driveby_config::units::DiskAmount;
use driveby_config::{Config, escape};
use driveby_record::event::{CaptureStats, ListenStats};
use driveby_record::{Event, FileState, Micros, SegmentReader, Source};
use serde::Serialize;

use crate::data::{self, SegmentFile};

/// A source counts as recording if its open file was written this recently (the sensors flush
/// every second and write `stats` every minute).
const FRESH: Duration = Duration::from_secs(90);

/// How far back from a sensor's newest folder to look for each source.
const LOOK_BACK_HOURS: usize = 7 * 24;

/// How much of a file's end is read for its last `stats` event.
const TAIL: u64 = 4 << 20;

/// Connections looked at for the "every source looks the same" check (spec 16 §3).
const SAME_SOURCE_MIN: usize = 20;

/// One source of one sensor.
#[derive(Debug, Serialize)]
pub struct SourceStatus {
    /// `listen`, `capture`, or `emulate`.
    pub source: &'static str,
    /// `recording`, `stalled`, or `stopped`.
    pub state: &'static str,
    /// The newest segment's start, in microseconds since the epoch.
    pub segment_start: Micros,
    /// Seconds since its file was last written.
    pub written_seconds_ago: u64,
    /// The last minute's listener counters, if any were found.
    pub listen: Option<ListenStats>,
    /// The last minute's capture counters, if any were found.
    pub capture: Option<CaptureStats>,
}

/// One sensor.
#[derive(Debug, Serialize)]
pub struct SensorStatus {
    /// Its id.
    pub id: String,
    /// Its sources, newest file first found.
    pub sources: Vec<SourceStatus>,
}

/// Disk use.
#[derive(Debug, Serialize)]
pub struct Disk {
    /// The data folder's file system: total bytes.
    pub total: u64,
    /// Bytes available.
    pub available: u64,
    /// Bytes under each top-level folder of the data folder.
    pub used: BTreeMap<String, u64>,
}

/// Everything `status` shows.
#[derive(Debug, Serialize)]
pub struct Status {
    /// The sensors with data.
    pub sensors: Vec<SensorStatus>,
    /// Disk use, if the data folder could be measured.
    pub disk: Option<Disk>,
    /// The last `driveby run`.
    pub last_run: Option<RunStatus>,
    /// The last `driveby publish` (R-017).
    pub last_publish: Option<crate::publish::LastPublish>,
    /// What needs attention.
    pub warnings: Vec<String>,
}

/// What the last `driveby run` did.
#[derive(Debug, Serialize)]
pub struct RunStatus {
    /// When it finished.
    pub finished: Micros,
    /// Files sealed.
    pub sealed: u64,
    /// Summaries written.
    pub summarized: u64,
    /// Rollups written.
    pub rolled_up: u64,
    /// Files that couldn't be sealed.
    pub seal_failures: usize,
    /// Raw hours it deleted (R-018).
    pub pruned_hours: u64,
}

/// The last run, with warnings for what it couldn't do.
fn last_run(config: &Config, warnings: &mut Vec<String>) -> Option<RunStatus> {
    let run = crate::pipeline::last_run(&config.storage.data_dir)?;
    for (file, why) in &run.seal.failures {
        warnings.push(format!(
            "not sealed: {}: {} (the original is kept; the next run tries again)",
            escape(file),
            escape(why)
        ));
    }
    for file in &run.tampered {
        warnings.push(format!(
            "{} doesn't match its hash in the seal log: it was changed after sealing (spec 05 §2)",
            escape(file)
        ));
    }
    for e in &run.errors {
        warnings.push(format!("the last run: {}", escape(e)));
    }
    // The soft limit is measured again below; other warnings of the run are kept.
    for w in run
        .warnings
        .iter()
        .filter(|w| !w.contains("retention.soft_limit ("))
    {
        warnings.push(format!("the last run: {}", escape(w)));
    }
    Some(RunStatus {
        finished: run.finished,
        sealed: run.seal.sealed,
        summarized: run.summarized,
        rolled_up: run.rolled_up,
        seal_failures: run.seal.failures.len(),
        pruned_hours: run.pruned.hours,
    })
}

/// The newest file of each source, looking back at most [`LOOK_BACK_HOURS`] hour folders.
fn newest_per_source(sensor_dir: &Path) -> io::Result<Vec<SegmentFile>> {
    let newest = data::newest(sensor_dir)?;
    let Some(last) = newest.last() else {
        return Ok(Vec::new());
    };
    let end = last.name.segment.end();
    let hour: Micros = 3_600_000_000;
    let start = end.saturating_sub(hour * LOOK_BACK_HOURS as u64);
    let mut by_source: BTreeMap<Source, SegmentFile> = BTreeMap::new();
    for file in data::between(sensor_dir, start, end)? {
        // Later files sort later, so the last one seen for a source is its newest.
        by_source.insert(file.name.source, file);
    }
    Ok(by_source.into_values().collect())
}

/// The events in the last [`TAIL`] bytes of a JSON Lines file (the first, partial line skipped).
fn tail_events(path: &Path) -> io::Result<Vec<Event>> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let from = len.saturating_sub(TAIL);
    file.seek(SeekFrom::Start(from))?;
    let mut reader = BufReader::new(file);
    if from > 0 {
        // Skip to the start of the next whole line.
        let mut skipped = Vec::new();
        std::io::BufRead::read_until(&mut reader, b'\n', &mut skipped)?;
    }
    Ok(SegmentReader::new(reader.take(TAIL))
        .filter_map(Result::ok)
        .collect())
}

fn age(path: &Path, now: SystemTime) -> u64 {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| now.duration_since(t).ok())
        .map_or(0, |d| d.as_secs())
}

/// The status of one sensor's sources, with warnings for the ones that need attention.
fn sensor(
    id: &str,
    dir: &Path,
    now: SystemTime,
    warnings: &mut Vec<String>,
) -> io::Result<SensorStatus> {
    let files = newest_per_source(dir)?;
    // The capture's statistics are its own file; they belong to the `capture` line.
    let stats_file = files
        .iter()
        .find(|f| f.name.source == Source::CaptureStats)
        .cloned();
    let mut sources = Vec::new();
    for file in files
        .iter()
        .filter(|f| f.name.source != Source::CaptureStats)
    {
        let written = age(&file.path, now);
        let state = match (file.name.state, written <= FRESH.as_secs()) {
            (FileState::Part, true) => "recording",
            (FileState::Part, false) => "stalled",
            _ => "stopped",
        };
        let source = file.name.source.word();
        if state == "stalled" {
            warnings.push(format!(
                "{id} {source}: its open file hasn't been written for {written} s; is the \
                 sensor running?"
            ));
        }
        let events_from = match file.name.source {
            Source::Capture => stats_file.as_ref().map(|f| f.path.clone()),
            _ => Some(file.path.clone()),
        };
        let events = match (&events_from, file.name.state) {
            (Some(path), FileState::Part | FileState::Closed) => {
                tail_events(path).unwrap_or_default()
            }
            _ => Vec::new(),
        };
        let last_stats = events.iter().rev().find_map(|e| match e {
            Event::Stats(s) => Some(s),
            _ => None,
        });
        if file.name.source == Source::Listen {
            same_source_warning(id, &events, warnings);
        }
        sources.push(SourceStatus {
            source,
            state,
            segment_start: file.name.segment.start(),
            written_seconds_ago: written,
            listen: last_stats.and_then(|s| s.listen),
            capture: last_stats.and_then(|s| s.capture),
        });
    }
    Ok(SensorStatus {
        id: id.to_owned(),
        sources,
    })
}

/// Spec 16 §3: Docker's userland proxy replaces every source address with its bridge's.
fn same_source_warning(id: &str, events: &[Event], warnings: &mut Vec<String>) {
    let sources: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            Event::Conn(c) => Some(c.src),
            _ => None,
        })
        .collect();
    if sources.len() >= SAME_SOURCE_MIN && sources.windows(2).all(|w| w[0] == w[1]) {
        warnings.push(format!(
            "{id} listen: the last {} connections all came from {}; a proxy (such as Docker's \
             userland proxy) may be hiding the real sources (spec 16 §3)",
            sources.len(),
            sources[0]
        ));
    }
}

/// Bytes under each top-level folder of `data_dir`.
pub(crate) fn usage(data_dir: &Path) -> BTreeMap<String, u64> {
    fn size(path: &Path) -> u64 {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return 0;
        };
        if meta.is_dir() {
            std::fs::read_dir(path).map_or(0, |entries| {
                entries.flatten().map(|e| size(&e.path())).sum()
            })
        } else {
            meta.len()
        }
    }
    let mut used = BTreeMap::new();
    if let Ok(entries) = std::fs::read_dir(data_dir) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                used.insert(name.to_owned(), size(&entry.path()));
            }
        }
    }
    used
}

/// Above `retention.soft_limit`? A percentage limits how full the disk is; a size limits how much
/// DriveBy keeps (spec 09 §7). The text says which, or `None`.
pub fn over_soft_limit(limit: DiskAmount, total: u64, in_use: u64, ours: u64) -> Option<String> {
    match limit {
        DiskAmount::Percent(p) => (in_use > limit.bytes(total)).then(|| {
            format!(
                "the data folder's disk is {}% full, above retention.soft_limit ({p}%)",
                in_use.saturating_mul(100) / total.max(1)
            )
        }),
        DiskAmount::Bytes(size) => (ours > size.0).then(|| {
            format!(
                "DriveBy's data uses {}, above retention.soft_limit ({})",
                human(ours),
                human(size.0)
            )
        }),
    }
}

fn disk(config: &Config, warnings: &mut Vec<String>) -> Option<Disk> {
    let data_dir = &config.storage.data_dir;
    let stat = rustix::fs::statvfs(data_dir).ok()?;
    let total = stat.f_blocks.saturating_mul(stat.f_frsize);
    let available = stat.f_bavail.saturating_mul(stat.f_frsize);
    let in_use = total.saturating_sub(stat.f_bfree.saturating_mul(stat.f_frsize));
    let used = usage(data_dir);
    let ours = used.values().sum();
    let min_free = config.storage.min_free_disk.bytes(total);
    if available < min_free {
        warnings.push(format!(
            "only {} free on the data folder's disk, below storage.min_free_disk: the sensors \
             record without payload bytes",
            human(available)
        ));
    }
    warnings.extend(over_soft_limit(
        config.retention.soft_limit,
        total,
        in_use,
        ours,
    ));
    Some(Disk {
        total,
        available,
        used,
    })
}

/// Collects the status.
pub fn collect(config: &Config, now: SystemTime) -> Result<Status, String> {
    let mut warnings = Vec::new();
    let data_dir = &config.storage.data_dir;
    let found = data::sensors(data_dir).map_err(|e| {
        let hint = if e.kind() == io::ErrorKind::PermissionDenied {
            " (run it as the driveby user, or root)"
        } else {
            ""
        };
        format!(
            "{}: {e}{hint}",
            escape(&data_dir.join("raw").display().to_string())
        )
    })?;
    let mut sensors = Vec::new();
    for (id, dir) in &found {
        match sensor(id.as_str(), dir, now, &mut warnings) {
            Ok(status) => sensors.push(status),
            Err(e) => warnings.push(format!("{}: {}", id.as_str(), escape(&e.to_string()))),
        }
    }
    let own = driveby_config::sensor_id(config);
    if !found.iter().any(|(id, _)| id == &own) {
        warnings.push(format!(
            "this machine's sensor ({}) has recorded nothing yet",
            own.as_str()
        ));
    }
    let disk = disk(config, &mut warnings);
    let last_run = last_run(config, &mut warnings);
    let last_publish = if config.publish.target == driveby_config::file::PublishTarget::None {
        None
    } else {
        let last = crate::publish::last_publish(&config.storage.data_dir);
        match &last {
            None => warnings.push(
                "publishing is on, but nothing has been published yet (`driveby publish`)"
                    .to_owned(),
            ),
            Some(p) => {
                if let Some(e) = &p.error {
                    warnings.push(format!("the last publish failed: {}", escape(e)));
                }
            }
        }
        last
    };
    Ok(Status {
        sensors,
        disk,
        last_run,
        last_publish,
        warnings,
    })
}

/// Bytes for people: `12.3 GiB`.
pub(crate) fn human(bytes: u64) -> String {
    let mut unit = 0;
    let mut scale = 1u64;
    let units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    while bytes / scale >= 1024 && unit + 1 < units.len() {
        scale *= 1024;
        unit += 1;
    }
    let name = units.get(unit).copied().unwrap_or("B");
    if unit == 0 {
        return format!("{bytes} B");
    }
    // One decimal, without floating point.
    let tenths = u128::from(bytes) * 10 / u128::from(scale);
    format!("{}.{} {name}", tenths / 10, tenths % 10)
}

fn listen_line(s: &ListenStats) -> String {
    let refused = s.refused_max_connections + s.refused_per_source + s.refused_accept_rate;
    let dropped = s.dropped_udp_rate + s.dropped_queue + s.dropped_write;
    format!(
        "last minute: {} connections, {} datagrams, {refused} refused by limits, {dropped} \
         dropped, {} without payload (disk)",
        s.accepted, s.dgrams, s.omitted_disk
    )
}

fn capture_line(s: &CaptureStats) -> String {
    format!(
        "last minute: {} packets, {} dropped by the kernel, {} by the rate limit, {} by the \
         writer, {} for disk",
        s.packets, s.kernel_drops, s.rate_drops, s.write_drops, s.disk_drops
    )
}

/// The status as text.
pub fn text(status: &Status, tz: &jiff::tz::TimeZone) -> Vec<String> {
    let mut lines = Vec::new();
    if status.sensors.is_empty() {
        lines.push("No sensor has recorded anything yet.".to_owned());
    }
    for sensor in &status.sensors {
        lines.push(format!("Sensor {}", sensor.id));
        for s in &sensor.sources {
            let segment = i64::try_from(s.segment_start)
                .ok()
                .and_then(|m| jiff::Timestamp::from_microsecond(m).ok())
                .map_or_else(String::new, |t| crate::period::show(t, tz));
            lines.push(format!(
                "  {:<8} {:<10} newest segment {segment}, written {} s ago",
                s.source, s.state, s.written_seconds_ago
            ));
            if let Some(l) = &s.listen {
                lines.push(format!("           {}", listen_line(l)));
            }
            if let Some(c) = &s.capture {
                lines.push(format!("           {}", capture_line(c)));
            }
        }
    }
    if let Some(disk) = &status.disk {
        let ours: u64 = disk.used.values().sum();
        let parts: Vec<String> = disk
            .used
            .iter()
            .filter(|(_, n)| **n > 0)
            .map(|(name, n)| format!("{} {}", escape(name), human(*n)))
            .collect();
        lines.push(format!(
            "Disk: DriveBy uses {} ({}); {} free of {}",
            human(ours),
            if parts.is_empty() {
                "nothing yet".to_owned()
            } else {
                parts.join(", ")
            },
            human(disk.available),
            human(disk.total)
        ));
    }
    match &status.last_run {
        Some(run) => {
            let finished = i64::try_from(run.finished)
                .ok()
                .and_then(|m| jiff::Timestamp::from_microsecond(m).ok())
                .map_or_else(String::new, |t| crate::period::show(t, tz));
            lines.push(format!(
                "Last run: {finished}; sealed {} files, wrote {} summaries and {} rollups{}",
                run.sealed,
                run.summarized,
                run.rolled_up,
                if run.seal_failures > 0 {
                    format!("; {} files not sealed", run.seal_failures)
                } else {
                    String::new()
                }
            ));
            if run.pruned_hours > 0
                && let Some(last) = lines.last_mut()
            {
                let _ = write!(last, "; pruned {} raw hours", run.pruned_hours);
            }
        }
        None => lines.push("Last run: none yet (`driveby run`)".to_owned()),
    }
    if let Some(p) = &status.last_publish {
        let finished = i64::try_from(p.finished)
            .ok()
            .and_then(|m| jiff::Timestamp::from_microsecond(m).ok())
            .map_or_else(String::new, |t| crate::period::show(t, tz));
        lines.push(format!(
            "Last publish: {finished}, {}: {}",
            escape(&p.target),
            if p.error.is_some() {
                "failed".to_owned()
            } else {
                escape(&p.done)
            }
        ));
    }
    if status.warnings.is_empty() {
        lines.push("No warnings.".to_owned());
    } else {
        lines.push("Warnings:".to_owned());
        lines.extend(status.warnings.iter().map(|w| format!("  - {w}")));
    }
    lines
}

/// `driveby status`.
pub fn run(config: &Config, json: bool) -> ExitCode {
    let status = match collect(config, SystemTime::now()) {
        Ok(status) => status,
        Err(e) => {
            eprintln!("driveby status: {e}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&status).unwrap_or_default()
        );
    } else {
        let tz = crate::dump::time_zone(config).unwrap_or(jiff::tz::TimeZone::UTC);
        for line in text(&status, &tz) {
            println!("{line}");
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use driveby_record::event::Stats;
    use driveby_record::{JsonlWriter, SegmentLength};

    #[test]
    fn the_soft_limit_is_the_disk_or_our_share() {
        let gib = 1 << 30;
        let percent = DiskAmount::Percent(80);
        assert_eq!(over_soft_limit(percent, 100 * gib, 79 * gib, 0), None);
        assert_eq!(
            over_soft_limit(percent, 100 * gib, 81 * gib, 0).as_deref(),
            Some("the data folder's disk is 81% full, above retention.soft_limit (80%)")
        );
        let size = DiskAmount::try_from("10GiB".to_owned()).unwrap();
        assert_eq!(over_soft_limit(size, 100 * gib, 99 * gib, 9 * gib), None);
        assert_eq!(
            over_soft_limit(size, 100 * gib, 20 * gib, 11 * gib).as_deref(),
            Some("DriveBy's data uses 11.0 GiB, above retention.soft_limit (10.0 GiB)")
        );
        assert_eq!(human(1536), "1.5 KiB");
        assert_eq!(human(1023), "1023 B");
    }

    #[test]
    fn sources_are_reported_with_their_last_minute() {
        let dir = std::env::temp_dir().join(format!("driveby-status-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sensor = dir.join("raw/vps1");
        std::fs::create_dir_all(&sensor).unwrap();
        let mut writer = JsonlWriter::new(sensor.clone(), Source::Listen, SegmentLength::M5);
        let now = driveby_record::now_micros();
        let listen = ListenStats {
            accepted: 412,
            refused_per_source: 3,
            ..ListenStats::default()
        };
        writer
            .write(
                &mut Event::Stats(Stats {
                    v: 1,
                    ts: now,
                    seq: 0,
                    period: 60_000_000,
                    listen: Some(listen),
                    capture: None,
                }),
                now,
            )
            .unwrap();
        writer.flush().unwrap();
        let toml = format!(
            "[sensor]\nid = \"other\"\n[storage]\ndata_dir = \"{}\"\n",
            dir.display()
        );
        let config = driveby_config::parse(toml.as_bytes()).unwrap().config;
        let status = collect(&config, SystemTime::now()).unwrap();
        assert_eq!(status.sensors.len(), 1);
        let source = &status.sensors[0].sources[0];
        assert_eq!((source.source, source.state), ("listen", "recording"));
        assert_eq!(source.listen, Some(listen));
        assert!(
            status.warnings[0].contains("(other) has recorded nothing"),
            "{:?}",
            status.warnings
        );
        let later = SystemTime::now() + Duration::from_secs(600);
        let stale = collect(&config, later).unwrap();
        assert_eq!(stale.sensors[0].sources[0].state, "stalled");
        let lines = text(&status, &jiff::tz::TimeZone::UTC);
        assert!(
            lines
                .iter()
                .any(|l| l.contains("412 connections, 0 datagrams, 3 refused")),
            "{lines:#?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
