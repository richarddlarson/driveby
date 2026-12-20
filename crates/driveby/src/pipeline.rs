//! `driveby run` and `driveby seal` (spec 09 §5–6, spec 13 §2, D-062): seal → summarize → roll
//! up, under one lock. Each run looks back from the oldest segment still waiting (kept in
//! `state/progress.json`), so it reads only recent folders, however long DriveBy has run.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::File;
use std::io;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use driveby_config::{Config, escape};
use driveby_record::time::UtcMinute;
use driveby_record::{FileState, Micros, Segment, SegmentReader, SensorId, Source, now_micros};
use jiff::Timestamp;
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};

use crate::data::{self, SegmentFile};
use crate::feeds::tables::Tables;
use crate::novelty;
use crate::rawdir::{self, Dir};
use crate::rules::{self, Pack};
use crate::seal::{self, Outcome};
use crate::summary::{self, Builder, FileMeta, Input, Kind, Meta, ReadTally};

const MINUTE: Micros = 60_000_000;
const HOUR: Micros = 60 * MINUTE;
const DAY: Micros = 24 * HOUR;
/// After a segment's next one ends, the sensors have closed both: wait this long for the rename.
const GRACE: Micros = MINUTE;
/// How far before the oldest waiting segment each run looks again.
const LOOK_BACK: Micros = DAY;

/// What a run remembers (`state/progress.json`).
#[derive(Debug, Default, Serialize, Deserialize)]
struct Progress {
    /// Per sensor: the start of the oldest segment not yet summarized.
    sensors: BTreeMap<String, Micros>,
    /// The time zone the day and month rollups were built in.
    time_zone: Option<String>,
}

/// What a run did (`state/last-run.json`, shown by `driveby status`).
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct LastRun {
    /// When it started.
    pub started: Micros,
    /// When it finished.
    pub finished: Micros,
    /// The seal step.
    pub seal: Outcome,
    /// Summaries written.
    pub summarized: u64,
    /// Rollups written.
    pub rolled_up: u64,
    /// Segments whose sealed files didn't match the seal log, below `raw/`.
    pub tampered: Vec<String>,
    /// Other problems.
    pub errors: Vec<String>,
    /// Every sensor's summaries are complete up to here: the end of the reports' data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub through: Option<Micros>,
    /// Reports written (R-016).
    #[serde(default)]
    pub reports: u64,
    /// Run reports deleted as older than `[reports] keep_runs`.
    #[serde(default)]
    pub reports_deleted: u64,
    /// Raw data deleted by retention and the disk budget (R-018).
    #[serde(default)]
    pub pruned: crate::retention::Pruned,
    /// What the owner should know that isn't a failure, such as the soft limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Where a run works.
pub struct Context {
    data_dir: PathBuf,
    raw: Dir,
    sealer: u32,
    tz: TimeZone,
    tz_name: String,
    version: String,
    now: Micros,
    segment: Micros,
    feeds: driveby_config::file::FeedsConfig,
    /// The feeds, loaded when the first summary needs them.
    tables: std::cell::OnceCell<Option<Arc<Tables>>>,
    /// The rules, loaded when the first summary needs them.
    rules: std::cell::OnceCell<Arc<Pack>>,
    /// LAN context (R-019).
    lan: Option<Arc<crate::lan::Lan>>,
    /// The router's port forwards (D-078).
    forwards: Option<Arc<crate::lan::Forwards>>,
}

impl Context {
    /// For `config` at `now`.
    pub fn new(config: &Config, now: Micros) -> Result<Context, String> {
        let data_dir = config.storage.data_dir.clone();
        let raw = Dir::open(&data_dir.join("raw")).map_err(|e| {
            format!(
                "{}: {e}",
                escape(&data_dir.join("raw").display().to_string())
            )
        })?;
        let sealer = Dir::open(&data_dir)
            .and_then(|d| d.owner())
            .map_err(|e| e.to_string())?;
        let tz = crate::dump::time_zone(config)?;
        Ok(Context {
            data_dir,
            raw,
            sealer,
            tz,
            tz_name: config.reports.time_zone.clone(),
            version: driveby_config::version_line("driveby"),
            now,
            segment: config.storage.segment.micros(),
            feeds: config.feeds.clone(),
            tables: std::cell::OnceCell::new(),
            rules: std::cell::OnceCell::new(),
            lan: crate::lan::Lan::from_config(&config.network).map(Arc::new),
            forwards: crate::lan::Forwards::from_config(&config.network).map(Arc::new),
        })
    }

    /// The feeds (`None` if none has been downloaded), loaded once; problems go in `run`.
    fn tables(&self, run: &mut LastRun) -> Option<Arc<Tables>> {
        self.tables
            .get_or_init(|| {
                let tables = Tables::load(&self.data_dir, &self.feeds);
                run.errors
                    .extend(tables.problems.iter().map(|p| format!("feed {p}")));
                (!tables.versions.is_empty()).then(|| Arc::new(tables))
            })
            .clone()
    }

    /// The built-in and local rules, loaded once; problems with local rules go in `run`.
    fn rules(&self, run: &mut LastRun) -> Arc<Pack> {
        Arc::clone(self.rules.get_or_init(|| {
            let (pack, problems) = rules::load(&self.data_dir);
            run.errors
                .extend(problems.into_iter().map(|p| format!("rules: {p}")));
            Arc::new(pack)
        }))
    }

    fn state(&self, name: &str) -> PathBuf {
        self.data_dir.join("state").join(name)
    }
}

/// Holds `state/run.lock` while it lives.
pub struct Lock(#[allow(dead_code, reason = "held for its lock")] File);

/// Takes the run lock, or `None` if another run holds it.
pub fn lock(data_dir: &Path) -> io::Result<Option<Lock>> {
    lock_named(data_dir, "run.lock")
}

/// Takes `state/<name>`, or `None` if another process holds it.
pub fn lock_named(data_dir: &Path, name: &str) -> io::Result<Option<Lock>> {
    let state = data_dir.join("state");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(&state)?;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o640)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(state.join(name))?;
    match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(Lock(file))),
        Err(rustix::io::Errno::WOULDBLOCK) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn load<T: for<'de> Deserialize<'de> + Default>(path: &Path) -> T {
    std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn save<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    let temp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&temp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(&temp)?;
    serde_json::to_writer_pretty(&mut file, value).map_err(io::Error::other)?;
    file.sync_all()?;
    std::fs::rename(&temp, path)
}

/// The last run, if any.
pub fn last_run(data_dir: &Path) -> Option<LastRun> {
    let bytes = std::fs::read(data_dir.join("state/last-run.json")).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn utc_folders(t: Micros) -> PathBuf {
    let m = UtcMinute::from_micros(t);
    PathBuf::from(format!(
        "{:04}/{:02}/{:02}/{:02}",
        m.year, m.month, m.day, m.hour
    ))
}

/// A segment's summary path.
pub fn summary_path(data_dir: &Path, sensor: &str, segment: Segment) -> PathBuf {
    let m = segment.start_utc();
    data_dir
        .join("summary")
        .join(sensor)
        .join(utc_folders(segment.start()))
        .join(format!(
            "{:04}{:02}{:02}T{:02}{:02}Z_{}.summary.json.zst",
            m.year,
            m.month,
            m.day,
            m.hour,
            m.minute,
            segment.length().label()
        ))
}

fn rollup_dir(data_dir: &Path, sensor: &str) -> PathBuf {
    data_dir.join("rollup").join(sensor)
}

/// An hour rollup's path.
pub fn hour_path(data_dir: &Path, sensor: &str, hour: Micros) -> PathBuf {
    let m = UtcMinute::from_micros(hour);
    rollup_dir(data_dir, sensor).join(format!(
        "hour/{:04}/{:02}/{:02}/{:02}.json.zst",
        m.year, m.month, m.day, m.hour
    ))
}

fn local(t: Micros, tz: &TimeZone) -> jiff::civil::Date {
    i64::try_from(t)
        .ok()
        .and_then(|m| Timestamp::from_microsecond(m).ok())
        .unwrap_or(Timestamp::UNIX_EPOCH)
        .to_zoned_datetime(tz.clone())
        .date()
}

fn day_path(data_dir: &Path, sensor: &str, day: jiff::civil::Date) -> PathBuf {
    rollup_dir(data_dir, sensor).join(format!(
        "day/{:04}/{:02}/{:02}.json.zst",
        day.year(),
        day.month(),
        day.day()
    ))
}

fn month_path(data_dir: &Path, sensor: &str, day: jiff::civil::Date) -> PathBuf {
    rollup_dir(data_dir, sensor).join(format!(
        "month/{:04}/{:02}.json.zst",
        day.year(),
        day.month()
    ))
}

fn modified(path: &Path) -> Option<Micros> {
    let time = std::fs::metadata(path).and_then(|m| m.modified()).ok()?;
    let since = time.duration_since(std::time::UNIX_EPOCH).ok()?;
    Micros::try_from(since.as_micros()).ok()
}

/// A calendar period in the report time zone containing `t`, in microseconds.
fn calendar(unit: &str, t: Micros, tz: &TimeZone) -> Option<(Micros, Micros)> {
    let at = Timestamp::from_microsecond(i64::try_from(t).ok()?).ok()?;
    let period = crate::period::calendar(unit, at, tz).ok()?;
    Some((
        crate::period::micros(period.start)?,
        crate::period::micros(period.end)?,
    ))
}

fn new_meta(ctx: &Context, kind: Kind, sensor: &str, start: Micros, end: Micros) -> Meta {
    Meta {
        kind,
        sensor: sensor.to_owned(),
        start,
        end,
        length: None,
        time_zone: matches!(kind, Kind::Day | Kind::Month).then(|| ctx.tz_name.clone()),
        schema_versions: BTreeSet::new(),
        driveby_version: ctx.version.clone(),
        rules_version: None,
        feeds: BTreeMap::new(),
        files: Vec::new(),
        inputs: Vec::new(),
        read: ReadTally::default(),
        built: 0,
    }
}

/// The summaries that cover a period, read for a report (R-015).
#[derive(Default)]
pub struct Cover {
    /// The summaries and rollups, in time order.
    pub parts: Vec<summary::Summary>,
    /// The coarsest series step among them.
    pub step: Micros,
    /// Files that could not be read.
    pub errors: Vec<String>,
}

/// Reads what covers `[start, end)` for `sensor`, coarsest first: a month or day rollup (in `tz`)
/// where the whole month or day is in the period and its rollup exists, an hour rollup for a
/// whole UTC hour, and segment summaries for the rest (each segment that overlaps the period, so
/// a report rounds out to whole segments).
pub fn cover(data_dir: &Path, sensor: &str, start: Micros, end: Micros, tz: &TimeZone) -> Cover {
    let mut c = Cover {
        step: MINUTE,
        ..Cover::default()
    };
    let read = |path: &Path, c: &mut Cover| -> Option<summary::Summary> {
        match summary::read(path) {
            Ok(s) => Some(s),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => {
                c.errors
                    .push(format!("{}: {e}", escape(&path.display().to_string())));
                None
            }
        }
    };
    let mut t = start;
    while t < end {
        let mut whole = None;
        for (unit, step) in [("month", HOUR), ("day", HOUR)] {
            let Some((s, e)) = calendar(unit, t, tz) else {
                continue;
            };
            if s != t || e > end {
                continue;
            }
            let path = if unit == "month" {
                month_path(data_dir, sensor, local(t, tz))
            } else {
                day_path(data_dir, sensor, local(t, tz))
            };
            if let Some(summary) = read(&path, &mut c) {
                whole = Some((summary, e, step));
                break;
            }
        }
        if whole.is_none()
            && t.is_multiple_of(HOUR)
            && t + HOUR <= end
            && let Some(summary) = read(&hour_path(data_dir, sensor, t), &mut c)
        {
            whole = Some((summary, t + HOUR, 5 * MINUTE));
        }
        if let Some((summary, next, step)) = whole {
            c.parts.push(summary);
            c.step = c.step.max(step);
            t = next;
            continue;
        }
        let stop = (t - t % HOUR + HOUR).min(end);
        for path in summaries_in_hour(data_dir, sensor, t) {
            if let Some(summary) = read(&path, &mut c)
                && summary.meta.end > t
                && summary.meta.start < stop
            {
                c.parts.push(summary);
            }
        }
        t = stop;
    }
    c.parts.sort_by_key(|s| s.meta.start);
    c
}

/// Reads every event of `file` into `builder` whose time is in the segment, and describes the file
/// if it belongs to the segment. A sealed file is checked against the seal log as it is read.
fn read_into(
    ctx: &Context,
    sensor: &SensorId,
    file: &SegmentFile,
    segment: Segment,
    builder: &mut Builder,
    logs: &mut BTreeMap<PathBuf, BTreeMap<(String, String), seal::LogEntry>>,
) -> Result<Option<FileMeta>, String> {
    let name = file.name.file_name();
    let open = rawdir::hour_of(&ctx.raw, sensor, &file.name)
        .and_then(|hour| rawdir::open_segment(&hour, &file.name, ctx.sealer));
    let mut input = match open {
        Ok(input) => input,
        Err(e) => {
            builder.meta().read.unreadable_files += 1;
            return Err(format!("{}: {e}", escape(&name)));
        }
    };
    if file.name.source == Source::Capture {
        let mut reader = driveby_parse::pcapng::Reader::new(&mut input);
        while let Some(item) = reader.next_packet() {
            match item {
                Ok(packet) => {
                    builder.meta().read.packets += 1;
                    if segment.contains(packet.micros) {
                        builder.add_packet(&packet);
                    }
                }
                Err(driveby_parse::pcapng::ReadError::Io(e)) => {
                    return Err(format!("{}: {e}", escape(&name)));
                }
                Err(driveby_parse::pcapng::ReadError::Format(_)) => {
                    builder.meta().read.bad_packet_files += 1;
                }
            }
        }
    } else {
        let mut reader = SegmentReader::new(&mut input);
        for event in reader.by_ref().filter_map(Result::ok) {
            if segment.contains(Builder::time_of(&event)) {
                builder.add(&event);
            }
        }
        let counts = reader.counts();
        builder.meta().read.add_counts(&counts);
    }
    if file.name.segment != segment {
        return Ok(None);
    }
    let size = std::fs::symlink_metadata(&file.path).map_or(0, |m| m.len());
    let hashed = input.sealed_hash().map_err(|e| e.to_string())?;
    let log_path = seal::log_path(&ctx.data_dir, &file.name);
    let log = logs
        .entry(log_path.clone())
        .or_insert_with(|| seal::read_log(&log_path));
    let logged = log.get(&(sensor.as_str().to_owned(), name.clone()));
    let tampered = match (&hashed, logged) {
        (Some((_, sha)), Some(entry)) => *sha != entry.sha256,
        (Some(_), None) => true,
        _ => false,
    };
    Ok(Some(FileMeta {
        name,
        size,
        sha256: hashed.map(|(_, sha)| sha),
        recovered: logged.is_some_and(|e| e.recovered),
        tampered,
    }))
}

/// Summarizes one segment from its files and the next segment's (connections that began in it
/// and ended later). `keep` is the novelty of the summary it replaces, when reprocessing: what
/// was new then stays new, and nothing is new for having been read again.
fn summarize(
    ctx: &Context,
    sensor: &SensorId,
    segment: Segment,
    files: &[SegmentFile],
    keep: Option<BTreeMap<String, Vec<String>>>,
    run: &mut LastRun,
) -> io::Result<()> {
    let length = segment.length().micros();
    let mut meta = new_meta(
        ctx,
        Kind::Segment,
        sensor.as_str(),
        segment.start(),
        segment.end(),
    );
    meta.length = Some(segment.length().label().to_owned());
    let mut builder = Builder::new(meta, MINUTE)
        .with_rules(ctx.rules(run))
        .with_lan(ctx.lan.clone())
        .with_forwards(ctx.forwards.clone());
    if let Some(tables) = ctx.tables(run) {
        builder = builder.with_tables(tables);
    }
    let mut logs = BTreeMap::new();
    let mut described = Vec::new();
    for file in files {
        let s = file.name.segment;
        let relevant =
            s == segment || (s.start() < segment.end() + length && s.end() > segment.end());
        if !relevant {
            continue;
        }
        match read_into(ctx, sensor, file, segment, &mut builder, &mut logs) {
            Ok(Some(meta)) => {
                if meta.tampered {
                    run.tampered.push(format!(
                        "{}/{}/{}",
                        sensor.as_str(),
                        file.name.hour_dir().display(),
                        meta.name
                    ));
                }
                described.push(meta);
            }
            Ok(None) => {}
            Err(e) => run.errors.push(format!("{}: {e}", sensor.as_str())),
        }
    }
    builder.meta().files = described;
    let mut summary = builder.finish(now_micros());
    if let Err(e) = novelty::mark(&ctx.data_dir, sensor.as_str(), &mut summary) {
        run.errors
            .push(format!("{}: first-seen sets: {e}", sensor.as_str()));
    }
    if let Some(keep) = keep {
        summary.novelty = keep;
    }
    summary::write(
        &summary_path(&ctx.data_dir, sensor.as_str(), segment),
        &summary,
    )
}

/// What the summary steps found for one sensor.
struct Found {
    /// The oldest segment with files.
    oldest: Option<Micros>,
    /// The oldest segment not yet summarized.
    waiting: Option<Micros>,
    /// The end of the newest segment with files.
    newest_end: Option<Micros>,
}

/// Seals and summarizes one sensor's segments from `from`.
fn sensor_steps(
    ctx: &Context,
    sensor: &SensorId,
    dir: &Path,
    from: Micros,
    run: &mut LastRun,
) -> Found {
    let until = ctx.now.saturating_add(HOUR);
    let listed = match data::between(dir, from, until) {
        Ok(files) => files,
        Err(e) => {
            run.errors.push(format!("{}: {e}", sensor.as_str()));
            return Found {
                oldest: None,
                waiting: Some(from),
                newest_end: None,
            };
        }
    };
    run.seal.add(seal::seal_all(
        &ctx.data_dir,
        &ctx.raw,
        sensor,
        &listed,
        ctx.now,
    ));
    let files = data::between(dir, from, until).unwrap_or(listed);

    let mut segments: BTreeMap<Segment, Vec<&SegmentFile>> = BTreeMap::new();
    for file in &files {
        segments.entry(file.name.segment).or_default().push(file);
    }
    let mut waiting = None;
    for (segment, own) in &segments {
        let length = segment.length().micros();
        let next_closed = ctx.now >= segment.end() + length + GRACE;
        let all_sealed = own.iter().all(|f| f.name.state == FileState::Sealed);
        let path = summary_path(&ctx.data_dir, sensor.as_str(), *segment);
        if path.exists() {
            continue;
        }
        if !next_closed || !all_sealed {
            waiting.get_or_insert(segment.start());
            continue;
        }
        match summarize(ctx, sensor, *segment, &files, None, run) {
            Ok(()) => run.summarized += 1,
            Err(e) => {
                waiting.get_or_insert(segment.start());
                run.errors
                    .push(format!("{}: summary: {e}", sensor.as_str()));
            }
        }
    }
    Found {
        oldest: segments.keys().next().map(|s| s.start()),
        waiting,
        newest_end: segments.keys().last().map(|s| s.end()),
    }
}

/// The summaries in a UTC hour folder.
fn summaries_in_hour(data_dir: &Path, sensor: &str, hour: Micros) -> Vec<PathBuf> {
    let folder = data_dir
        .join("summary")
        .join(sensor)
        .join(utc_folders(hour));
    let mut found: Vec<PathBuf> = std::fs::read_dir(folder).map_or_else(
        |_| Vec::new(),
        |entries| {
            entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.ends_with(".summary.json.zst") && !n.starts_with('.'))
                })
                .collect()
        },
    );
    found.sort();
    found
}

/// Builds a rollup from `inputs` if it is missing or older than any of them.
fn roll_up(
    ctx: &Context,
    path: &Path,
    meta: Meta,
    step: Micros,
    inputs: &[PathBuf],
    run: &mut LastRun,
) {
    if inputs.is_empty() {
        return;
    }
    let newest = inputs.iter().filter_map(|p| modified(p)).max();
    let current = modified(path);
    if current.is_some() && newest <= current {
        return;
    }
    let mut parts = Vec::with_capacity(inputs.len());
    let mut meta = meta;
    for input in inputs {
        match summary::read(input) {
            Ok(part) => {
                meta.inputs.push(Input {
                    name: input
                        .strip_prefix(&ctx.data_dir)
                        .unwrap_or(input)
                        .display()
                        .to_string(),
                    modified: modified(input).unwrap_or(0),
                });
                parts.push(part);
            }
            Err(e) => run
                .errors
                .push(format!("{}: {e}", escape(&input.display().to_string()))),
        }
    }
    let step = step.max(MINUTE);
    let mut rollup = summary::merge(meta, step, &parts, now_micros());
    if rollup.meta.kind == Kind::Hour {
        let sensor = rollup.meta.sensor.clone();
        rollup.bursts = novelty::bursts_for(&rollup, |t| hour_path(&ctx.data_dir, &sensor, t));
    }
    match summary::write(path, &rollup) {
        Ok(()) => run.rolled_up += 1,
        Err(e) => run
            .errors
            .push(format!("{}: {e}", escape(&path.display().to_string()))),
    }
}

/// Builds the hour, day, and month rollups that are due from `from`. A period is complete when
/// every segment in it is summarized (`waiting` is the oldest that isn't) and an hour has passed,
/// so the segment after its last one has closed whatever the segment length.
fn roll_ups(ctx: &Context, sensor: &str, from: Micros, waiting: Option<Micros>, run: &mut LastRun) {
    let complete_before = waiting
        .unwrap_or(ctx.now)
        .min(ctx.now.saturating_sub(HOUR + GRACE));
    let mut hour = from - from % HOUR;
    while hour + HOUR <= complete_before {
        let inputs = summaries_in_hour(&ctx.data_dir, sensor, hour);
        let meta = new_meta(ctx, Kind::Hour, sensor, hour, hour + HOUR);
        roll_up(
            ctx,
            &hour_path(&ctx.data_dir, sensor, hour),
            meta,
            5 * MINUTE,
            &inputs,
            run,
        );
        hour += HOUR;
    }
    // Days in the report time zone: the hour rollups inside, and summaries for any part hours.
    let mut day_start = calendar("day", from, &ctx.tz).map_or(from, |d| d.0);
    while let Some((start, end)) = calendar("day", day_start, &ctx.tz) {
        if end > complete_before {
            break;
        }
        let mut inputs = Vec::new();
        let mut h = start - start % HOUR;
        while h < end {
            if h >= start && h + HOUR <= end {
                let path = hour_path(&ctx.data_dir, sensor, h);
                if path.exists() {
                    inputs.push(path);
                }
            } else {
                // A time zone a half or quarter hour from UTC: take the segments inside the day.
                for path in summaries_in_hour(&ctx.data_dir, sensor, h) {
                    if summary::read(&path)
                        .is_ok_and(|s| s.meta.start >= start && s.meta.start < end)
                    {
                        inputs.push(path);
                    }
                }
            }
            h += HOUR;
        }
        let meta = new_meta(ctx, Kind::Day, sensor, start, end);
        let date = local(start, &ctx.tz);
        roll_up(
            ctx,
            &day_path(&ctx.data_dir, sensor, date),
            meta,
            HOUR,
            &inputs,
            run,
        );
        day_start = end;
    }
    // Months: their days.
    let mut month_start = calendar("month", from, &ctx.tz).map_or(from, |m| m.0);
    while let Some((start, end)) = calendar("month", month_start, &ctx.tz) {
        if end > complete_before {
            break;
        }
        let mut inputs = Vec::new();
        let mut d = start;
        while let Some((ds, de)) = calendar("day", d, &ctx.tz) {
            if ds >= end {
                break;
            }
            let path = day_path(&ctx.data_dir, sensor, local(ds, &ctx.tz));
            if path.exists() {
                inputs.push(path);
            }
            d = de;
        }
        let meta = new_meta(ctx, Kind::Month, sensor, start, end);
        roll_up(
            ctx,
            &month_path(&ctx.data_dir, sensor, local(start, &ctx.tz)),
            meta,
            HOUR,
            &inputs,
            run,
        );
        month_start = end;
    }
}

/// The oldest hour rollup's start, for rebuilding every day and month.
pub(crate) fn oldest_hour(data_dir: &Path, sensor: &str) -> Option<Micros> {
    let mut dir = rollup_dir(data_dir, sensor).join("hour");
    let mut parts = Vec::new();
    for _ in 0..4 {
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .ok()?
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(str::to_owned))
            .collect();
        names.sort();
        let first = names.into_iter().find(|n| !n.starts_with('.'))?;
        let number: u32 = first.split('.').next()?.parse().ok()?;
        parts.push(number);
        dir = dir.join(first);
    }
    match parts.as_slice() {
        [year, month, day, hour] => UtcMinute {
            year: *year,
            month: *month,
            day: *day,
            hour: *hour,
            minute: 0,
        }
        .to_micros(),
        _ => None,
    }
}

/// Seals, summarizes, and rolls up every sensor's data.
pub fn steps(ctx: &Context, seal_only: bool) -> LastRun {
    let mut run = LastRun {
        started: ctx.now,
        ..LastRun::default()
    };
    let progress_path = ctx.state("progress.json");
    let mut progress: Progress = load(&progress_path);
    let tz_changed = progress
        .time_zone
        .as_deref()
        .is_some_and(|tz| tz != ctx.tz_name);
    let sensors = match data::sensors(&ctx.data_dir) {
        Ok(sensors) => sensors,
        Err(e) => {
            run.errors.push(e.to_string());
            return run;
        }
    };
    for (sensor, dir) in sensors {
        let from = progress
            .sensors
            .get(sensor.as_str())
            .map_or(0, |t| t.saturating_sub(LOOK_BACK));
        if seal_only {
            match data::between(&dir, from, ctx.now.saturating_add(HOUR)) {
                Ok(files) => run.seal.add(seal::seal_all(
                    &ctx.data_dir,
                    &ctx.raw,
                    &sensor,
                    &files,
                    ctx.now,
                )),
                Err(e) => run.errors.push(format!("{}: {e}", sensor.as_str())),
            }
            continue;
        }
        let found = sensor_steps(ctx, &sensor, &dir, from, &mut run);
        // Never walk the calendar from 1970: start at the oldest data there is.
        let mut rollup_from = from.max(found.oldest.unwrap_or(ctx.now));
        if tz_changed {
            // Days and months are rebuilt in the new zone; the old ones go first, so no day of
            // the old zone is left behind.
            for kind in ["day", "month"] {
                let folder = rollup_dir(&ctx.data_dir, sensor.as_str()).join(kind);
                if let Err(e) = std::fs::remove_dir_all(&folder)
                    && e.kind() != io::ErrorKind::NotFound
                {
                    run.errors
                        .push(format!("{}: {e}", escape(&folder.display().to_string())));
                }
            }
            rollup_from = oldest_hour(&ctx.data_dir, sensor.as_str()).unwrap_or(rollup_from);
        }
        roll_ups(ctx, sensor.as_str(), rollup_from, found.waiting, &mut run);
        // Complete through the oldest segment still waiting, or else through the last one
        // whose summary is due: a quiet or stopped sensor doesn't hold reports back.
        let settled = ctx.now.saturating_sub(ctx.segment + GRACE);
        let settled = settled - settled % ctx.segment.max(1);
        let complete = found.waiting.map_or(settled, |w| w.min(settled));
        run.through = Some(run.through.map_or(complete, |t| t.min(complete)));
        let resume = found
            .waiting
            .or(found.newest_end)
            .unwrap_or_else(|| from.max(ctx.now.saturating_sub(LOOK_BACK)));
        progress.sensors.insert(sensor.as_str().to_owned(), resume);
    }
    if !seal_only {
        progress.time_zone = Some(ctx.tz_name.clone());
        if let Err(e) = save(&progress_path, &progress) {
            run.errors.push(format!("state/progress.json: {e}"));
        }
    }
    run.finished = now_micros();
    run
}

/// The start of a summary named by [`summary_path`], from its name.
fn summary_start(path: &Path) -> Option<Micros> {
    let name = path.file_name()?.to_str()?;
    let digits = |r: std::ops::Range<usize>| name.get(r)?.parse::<u32>().ok();
    if name.get(8..9) != Some("T") || name.get(13..14) != Some("Z") {
        return None;
    }
    UtcMinute {
        year: digits(0..4)?,
        month: digits(4..6)?,
        day: digits(6..8)?,
        hour: digits(9..11)?,
        minute: digits(11..13)?,
    }
    .to_micros()
}

/// What `driveby reprocess` did besides what a run counts.
#[derive(Debug, Default)]
pub struct Reprocessed {
    /// Summaries in the period kept as they were, their raw data pruned.
    pub kept: u64,
}

/// Summarizes again every segment in `[start, end)` that has a summary and still has its raw
/// data, with the current feeds and rules, then rebuilds the rollups over it (spec 09 §6).
pub fn reprocess(ctx: &Context, start: Micros, end: Micros) -> (LastRun, Reprocessed) {
    let mut run = LastRun {
        started: ctx.now,
        ..LastRun::default()
    };
    let mut done = Reprocessed::default();
    let sensors = match data::sensors(&ctx.data_dir) {
        Ok(sensors) => sensors,
        Err(e) => {
            run.errors.push(e.to_string());
            return (run, done);
        }
    };
    for (sensor, dir) in sensors {
        let id = sensor.as_str();
        // An hour more for the segment after the last: connections that began in it.
        let files = match data::between(&dir, start, end.saturating_add(HOUR)) {
            Ok(files) => files,
            Err(e) => {
                run.errors.push(format!("{id}: {e}"));
                continue;
            }
        };
        let mut segments: BTreeMap<Segment, bool> = BTreeMap::new();
        for file in &files {
            let s = file.name.segment;
            if s.start() < end && s.end() > start {
                let sealed = segments.entry(s).or_insert(true);
                *sealed &= file.name.state == FileState::Sealed;
            }
        }
        let mut redone: BTreeSet<PathBuf> = BTreeSet::new();
        for (segment, sealed) in &segments {
            let path = summary_path(&ctx.data_dir, id, *segment);
            // Not summarized yet: that is the run's to do.
            if !sealed || !path.exists() {
                continue;
            }
            let keep = summary::read(&path).ok().map(|old| old.novelty);
            match summarize(ctx, &sensor, *segment, &files, keep, &mut run) {
                Ok(()) => {
                    run.summarized += 1;
                    redone.insert(path);
                }
                Err(e) => run.errors.push(format!("{id}: summary: {e}")),
            }
        }
        let mut hour = start - start % HOUR;
        while hour < end {
            done.kept += summaries_in_hour(&ctx.data_dir, id, hour)
                .iter()
                .filter(|p| !redone.contains(*p))
                .filter(|p| summary_start(p).is_some_and(|t| t >= start && t < end))
                .count() as u64;
            hour += HOUR;
        }
        if !redone.is_empty() {
            // As in a run: rollups go only as far as the oldest segment not yet summarized.
            let waiting = files
                .iter()
                .map(|f| f.name.segment)
                .filter(|s| !summary_path(&ctx.data_dir, id, *s).exists())
                .map(Segment::start)
                .min();
            roll_ups(ctx, id, start, waiting, &mut run);
        }
    }
    run.finished = now_micros();
    (run, done)
}

/// `driveby reprocess --from --to`.
pub fn reprocess_command(config: &Config, from: &str, to: &str) -> ExitCode {
    let fail = |e: &str| {
        eprintln!("driveby reprocess: {}", escape(e));
        ExitCode::from(2)
    };
    let tz = match crate::dump::time_zone(config) {
        Ok(tz) => tz,
        Err(e) => return fail(&e),
    };
    let times = crate::period::parse_time(from, &tz).and_then(|f| {
        crate::period::parse_time(to, &tz)
            .map(|t| (crate::period::micros(f), crate::period::micros(t)))
    });
    let (start, end) = match times {
        Ok((Some(start), Some(end))) if start < end => (start, end),
        Ok(_) => return fail("--from must be before --to, and both after 1970"),
        Err(e) => return fail(&e),
    };
    let _lock = match lock(&config.storage.data_dir) {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            eprintln!("driveby reprocess: a run holds the lock; try again when it is done");
            return ExitCode::from(3);
        }
        Err(e) => {
            eprintln!(
                "driveby reprocess: state/run.lock: {}",
                escape(&e.to_string())
            );
            return ExitCode::FAILURE;
        }
    };
    let ctx = match Context::new(config, now_micros()) {
        Ok(ctx) => ctx,
        Err(e) => {
            eprintln!("driveby reprocess: {e}");
            return ExitCode::FAILURE;
        }
    };
    let (mut run, done) = reprocess(&ctx, start, end);
    let reports = crate::report::periodic::rewrite(config, start, end, ctx.now);
    run.errors.extend(reports.errors);
    println!(
        "driveby reprocess: {} segments summarized again ({} kept as they were: their raw data \
         was pruned), {} rollups, {} reports",
        run.summarized, done.kept, run.rolled_up, reports.written
    );
    for file in &run.tampered {
        eprintln!(
            "driveby reprocess: {} doesn't match the seal log: it was changed after sealing",
            escape(file)
        );
    }
    for e in &run.errors {
        eprintln!("driveby reprocess: {}", escape(e));
    }
    if run.errors.is_empty() && run.tampered.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn report(what: &str, run: &LastRun) {
    let s = &run.seal;
    let mut line = format!("driveby {what}: sealed {} files", s.sealed);
    if s.sealed > 0 {
        let _ = write!(
            line,
            " ({} recovered), {} to {} bytes",
            s.recovered, s.bytes_in, s.bytes_out
        );
    }
    if what == "run" {
        let _ = write!(
            line,
            "; {} summaries, {} rollups, {} reports",
            run.summarized, run.rolled_up, run.reports
        );
        if run.reports_deleted > 0 {
            let _ = write!(line, " ({} old run reports deleted)", run.reports_deleted);
        }
        if run.pruned.hours > 0 {
            let _ = write!(
                line,
                "; {} raw hours pruned ({})",
                run.pruned.hours,
                crate::status::human(run.pruned.bytes)
            );
        }
    }
    println!("{line}");
    for (file, why) in &s.failures {
        eprintln!(
            "driveby {what}: not sealed: {}: {}",
            escape(file),
            escape(why)
        );
    }
    for file in &run.tampered {
        eprintln!(
            "driveby {what}: {} doesn't match the seal log: it was changed after sealing",
            escape(file)
        );
    }
    for w in &run.warnings {
        eprintln!("driveby {what}: warning: {}", escape(w));
    }
    for e in &run.errors {
        eprintln!("driveby {what}: {}", escape(e));
    }
}

/// `driveby run` (seal, summarize, roll up, report) and `driveby seal`.
pub fn run(config: &Config, seal_only: bool, quiet_if_locked: bool) -> ExitCode {
    let what = if seal_only { "seal" } else { "run" };
    let _lock = match lock(&config.storage.data_dir) {
        Ok(Some(lock)) => lock,
        Ok(None) if quiet_if_locked => return ExitCode::SUCCESS,
        Ok(None) => {
            eprintln!("driveby {what}: another run holds the lock");
            return ExitCode::from(3);
        }
        Err(e) => {
            eprintln!("driveby {what}: state/run.lock: {}", escape(&e.to_string()));
            return ExitCode::FAILURE;
        }
    };
    let ctx = match Context::new(config, now_micros()) {
        Ok(ctx) => ctx,
        Err(e) => {
            eprintln!("driveby {what}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut run = steps(&ctx, seal_only);
    if !seal_only && let Some(through) = run.through {
        let reports = crate::report::periodic::update(config, through, ctx.now);
        run.reports = reports.written;
        run.reports_deleted = reports.deleted;
        run.errors.extend(reports.errors);
        // Then retention and the disk budget, once the reports have read what they need.
        let pruned = crate::retention::prune(config, now_micros(), false);
        run.pruned = pruned.pruned;
        run.warnings.extend(pruned.warnings);
        run.errors.extend(pruned.errors);
        run.finished = now_micros();
    }
    report(what, &run);
    if !seal_only && let Err(e) = save(&ctx.state("last-run.json"), &run) {
        eprintln!(
            "driveby run: state/last-run.json: {}",
            escape(&e.to_string())
        );
    }
    if run.seal.failures.is_empty() && run.tampered.is_empty() && run.errors.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use driveby_record::{JsonlWriter, SegmentLength, Source};

    const MIN: Micros = 60_000_000;
    // 2026-12-18 00:00 UTC.
    const DAY0: Micros = 1_797_552_000_000_000;

    fn config(dir: &Path, tz: &str) -> Config {
        let text = format!(
            "[sensor]\nid = \"vps1\"\n[storage]\ndata_dir = \"{}\"\n[reports]\ntime_zone = \"{tz}\"\n",
            dir.display()
        );
        driveby_config::parse(text.as_bytes()).unwrap().config
    }

    /// One connection a minute from 00:00 to 02:59, a sensor writing 5-minute listen segments.
    fn record(dir: &Path) {
        let sensor = dir.join("raw/vps1");
        std::fs::create_dir_all(&sensor).unwrap();
        let mut writer = JsonlWriter::new(sensor, Source::Listen, SegmentLength::M5);
        for minute in 0..180u64 {
            let at = DAY0 + minute * MIN;
            let mut event = summary::tests::conn(
                u8::try_from(minute % 250).unwrap(),
                if minute % 2 == 0 {
                    "203.0.113.9"
                } else {
                    "203.0.113.10"
                },
                22,
                at,
                b"SSH-2.0-test\r\n",
            );
            if let Event::Conn(c) = &mut event {
                // Ends 30 s later: some cross into the next segment.
                c.end = at + 30_000_000 + 30_000_000 * (minute % 5 / 4);
                c.ts = c.end;
            }
            let ended = Builder::time_of(&event).max(event.ts());
            writer.write(&mut event, ended).unwrap();
        }
        writer.close().unwrap();
    }
    use driveby_record::Event;

    use crate::summary::Builder;

    #[test]
    fn a_run_seals_summarizes_and_rolls_up() {
        let dir = std::env::temp_dir().join(format!("driveby-run-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        record(&dir);
        let config = config(&dir, "UTC");
        let _lock = lock(&dir).unwrap().unwrap();
        assert!(lock(&dir).unwrap().is_none(), "one run at a time");

        // Five hours later: everything is sealed, summarized, and rolled up into three hours.
        let ctx = Context::new(&config, DAY0 + 5 * 60 * MIN).unwrap();
        let run = steps(&ctx, false);
        assert_eq!(run.errors, Vec::<String>::new());
        // The last connection ends at 03:00, so the sensor wrote it to a 37th segment; it is
        // counted in 02:55, where it began.
        assert_eq!(run.seal.sealed, 37);
        assert_eq!(run.summarized, 37);
        assert_eq!(run.rolled_up, 3, "three hours; the day isn't over");
        let hour = summary::read(&hour_path(&dir, "vps1", DAY0 + 60 * MIN)).unwrap();
        assert_eq!(hour.totals.connections, 60, "every connection counted once");
        assert_eq!(hour.meta.inputs.len(), 12);
        let first = summary::read(&summary_path(
            &dir,
            "vps1",
            Segment::containing(DAY0, SegmentLength::M5),
        ))
        .unwrap();
        assert_eq!(first.totals.connections, 5);
        assert_eq!(first.meta.files.len(), 1);
        assert!(first.meta.files[0].sha256.is_some() && !first.meta.files[0].tampered);
        let log = std::fs::read_to_string(dir.join("state/seal/2026/12.jsonl")).unwrap();
        assert_eq!(log.lines().count(), 37);
        let last = summary::read(&summary_path(
            &dir,
            "vps1",
            Segment::containing(DAY0 + 180 * MIN, SegmentLength::M5),
        ))
        .unwrap();
        assert_eq!(last.totals.connections, 0);

        // Again: nothing to do.
        let again = steps(&ctx, false);
        assert_eq!(
            (again.seal.sealed, again.summarized, again.rolled_up),
            (0, 0, 0)
        );

        // The next day: hour 03 (its one segment is empty) and the day; the month isn't over.
        let ctx = Context::new(&config, DAY0 + DAY + 3 * 60 * MIN).unwrap();
        let next = steps(&ctx, false);
        assert_eq!(next.rolled_up, 2, "{next:?}");
        assert!(!month_path(&dir, "vps1", local(DAY0, &ctx.tz)).exists());
        let day = summary::read(&day_path(&dir, "vps1", local(DAY0, &ctx.tz))).unwrap();
        assert_eq!(day.totals.connections, 180);
        assert_eq!(day.meta.time_zone.as_deref(), Some("UTC"));

        // A new time zone rebuilds the days: in Kolkata (+05:30) the data spans two local days.
        let kolkata = config_with_tz(&dir, "Asia/Kolkata");
        let ctx = Context::new(&kolkata, DAY0 + 3 * DAY).unwrap();
        let rebuilt = steps(&ctx, false);
        assert!(rebuilt.errors.is_empty(), "{:?}", rebuilt.errors);
        let first_day = summary::read(&day_path(&dir, "vps1", local(DAY0, &ctx.tz))).unwrap();
        assert_eq!(first_day.meta.time_zone.as_deref(), Some("Asia/Kolkata"));
        let total: u64 = [DAY0, DAY0 + DAY]
            .iter()
            .filter_map(|t| summary::read(&day_path(&dir, "vps1", local(*t, &ctx.tz))).ok())
            .map(|s| s.totals.connections)
            .sum();
        assert_eq!(total, 180, "the days in Kolkata add up to the data");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn config_with_tz(dir: &Path, tz: &str) -> Config {
        config(dir, tz)
    }
}
