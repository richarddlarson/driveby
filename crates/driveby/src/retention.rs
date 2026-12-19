//! Retention and the disk budget (spec 09 §7, D-076): `driveby prune` and the prune step of
//! `driveby run`. Only raw hours whose every file is sealed and whose every segment is summarized
//! are deleted, oldest first; summaries, rollups, and reports never are. Deleting goes through
//! folder descriptors reached one plain name at a time (spec 17 §4), because the sensors' group
//! can write below `raw/`.

use std::collections::BTreeSet;
use std::io;
use std::path::Path;
use std::process::ExitCode;

use driveby_config::Config;
use driveby_config::escape;
use driveby_config::units::{DiskAmount, Keep};
use driveby_record::{FileState, Micros, Segment, now_micros};
use serde::{Deserialize, Serialize};

use crate::data;
use crate::pipeline::{self, summary_path};
use crate::rawdir::Dir;

const HOUR: Micros = 3_600_000_000;
/// After an hour ends, the sensors have moved on to the next one's folder.
const SETTLE: Micros = 2 * 60_000_000;
/// The disk budget never deletes the newest day of raw data: when other programs fill a shared
/// disk, deleting it all wouldn't help, and `dump` and `reprocess` would lose the recent past.
/// (`[retention] raw` may still be shorter.)
pub const BUDGET_KEEPS: Micros = 24 * HOUR;

/// How full the data folder's disk is, and how much of it is DriveBy's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// The file system's size.
    pub total: u64,
    /// Bytes in use on it, by anything.
    pub in_use: u64,
    /// Bytes below the data folder (measured only when a limit is a size).
    pub ours: u64,
}

impl Usage {
    /// After deleting `bytes`.
    fn less(self, bytes: u64) -> Usage {
        Usage {
            total: self.total,
            in_use: self.in_use.saturating_sub(bytes),
            ours: self.ours.saturating_sub(bytes),
        }
    }
}

/// Measures the data folder's disk; `ours` is walked only if `need_ours`.
pub fn measure(data_dir: &Path, need_ours: bool) -> io::Result<Usage> {
    let stat = rustix::fs::statvfs(data_dir)?;
    let total = stat.f_blocks.saturating_mul(stat.f_frsize);
    let in_use = total.saturating_sub(stat.f_bfree.saturating_mul(stat.f_frsize));
    let ours = if need_ours {
        crate::status::usage(data_dir).values().sum()
    } else {
        0
    };
    Ok(Usage {
        total,
        in_use,
        ours,
    })
}

/// Above `limit`? A percentage limits how full the disk is; a size, how much DriveBy keeps.
pub fn over(limit: DiskAmount, usage: Usage) -> bool {
    match limit {
        DiskAmount::Percent(_) => usage.in_use > limit.bytes(usage.total),
        DiskAmount::Bytes(size) => usage.ours > size.0,
    }
}

fn is_size(limit: DiskAmount) -> bool {
    matches!(limit, DiskAmount::Bytes(_))
}

/// One raw hour folder of one sensor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hour {
    /// The sensor's id.
    pub sensor: String,
    /// The hour's start (UTC).
    pub start: Micros,
    /// Its folder names below `raw/<sensor>/`.
    pub folders: [String; 4],
}

/// What is in an hour folder.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inside {
    /// The segment files' names.
    pub files: Vec<String>,
    /// Their size.
    pub bytes: u64,
    /// Whether the hour may go: over, every file sealed, every segment summarized.
    pub ready: bool,
}

/// Why an hour is deleted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Why {
    /// Older than `[retention] raw`.
    Age,
    /// The disk was above `[retention] hard_limit`.
    Budget,
}

/// What pruning would do.
#[derive(Debug, Default)]
pub struct Plan {
    /// The hours to delete (indexes into the list given), with what is in them and why.
    pub delete: Vec<(usize, Inside, Why)>,
    /// Hours older than `[retention] raw` kept because they aren't ready.
    pub kept_old: usize,
    /// Whether the disk was above the hard limit (after deleting old hours).
    pub over_hard: bool,
    /// Whether it is still above the soft limit after all of it.
    pub still_over: bool,
}

/// Plans the deletions. `hours` are in time order; `cutoff` is the end of the hours that are
/// older than `[retention] raw`; `inside` looks into an hour when it is needed. Above the hard
/// limit, the oldest ready hours that end by `floor` go until usage is below the soft limit. A
/// sensor's hours are taken in order: at its first hour that isn't ready, it gives no more.
#[allow(clippy::too_many_arguments, reason = "each is one input of the plan")]
pub fn plan(
    hours: &[Hour],
    cutoff: Option<Micros>,
    floor: Micros,
    usage: Usage,
    soft: DiskAmount,
    hard: DiskAmount,
    mut inside: impl FnMut(&Hour) -> Inside,
) -> Plan {
    let mut plan = Plan::default();
    let mut usage = usage;
    let mut taken = vec![false; hours.len()];
    if let Some(cutoff) = cutoff {
        for (i, hour) in hours.iter().enumerate() {
            if hour.start.saturating_add(HOUR) > cutoff {
                continue;
            }
            let found = inside(hour);
            if found.ready {
                usage = usage.less(found.bytes);
                taken[i] = true;
                plan.delete.push((i, found, Why::Age));
            } else {
                plan.kept_old += 1;
            }
        }
    }
    plan.over_hard = over(hard, usage);
    if plan.over_hard {
        let mut blocked: BTreeSet<&str> = BTreeSet::new();
        for (i, hour) in hours.iter().enumerate() {
            if !over(soft, usage) || hour.start.saturating_add(HOUR) > floor {
                break;
            }
            if taken[i] || blocked.contains(hour.sensor.as_str()) {
                continue;
            }
            let found = inside(hour);
            if found.ready {
                usage = usage.less(found.bytes);
                plan.delete.push((i, found, Why::Budget));
            } else {
                blocked.insert(&hour.sensor);
            }
        }
        plan.still_over = over(soft, usage);
    }
    plan
}

/// Every sensor's raw hours, in time order.
fn hours(data_dir: &Path, errors: &mut Vec<String>) -> Vec<Hour> {
    let mut all = Vec::new();
    let sensors = match data::sensors(data_dir) {
        Ok(sensors) => sensors,
        Err(e) => {
            errors.push(format!("raw: {e}"));
            return all;
        }
    };
    for (sensor, dir) in sensors {
        match data::hours(&dir) {
            Ok(found) => all.extend(found.into_iter().map(|(start, folders)| Hour {
                sensor: sensor.as_str().to_owned(),
                start,
                folders,
            })),
            Err(e) => errors.push(format!("{}: {e}", sensor.as_str())),
        }
    }
    all.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.sensor.cmp(&b.sensor)));
    all
}

/// Looks into an hour folder.
fn look(data_dir: &Path, hour: &Hour, now: Micros) -> Inside {
    let mut path = data_dir.join("raw").join(&hour.sensor);
    for name in &hour.folders {
        path.push(name);
    }
    let Ok(files) = data::files_in(&path) else {
        return Inside::default();
    };
    let over = hour.start.saturating_add(HOUR + SETTLE) <= now;
    let segments: BTreeSet<Segment> = files.iter().map(|f| f.name.segment).collect();
    let ready = over
        && files.iter().all(|f| f.name.state == FileState::Sealed)
        && segments
            .iter()
            .all(|s| summary_path(data_dir, &hour.sensor, *s).exists());
    Inside {
        bytes: files
            .iter()
            .filter_map(|f| std::fs::symlink_metadata(&f.path).ok())
            .map(|m| m.len())
            .sum(),
        files: files.into_iter().map(|f| f.name.file_name()).collect(),
        ready,
    }
}

/// Deletes an hour's segment files, then its folder and any folders above it left empty.
fn delete(raw: &Dir, hour: &Hour, files: &[String]) -> io::Result<()> {
    let [year, month, day, hour_name] = &hour.folders;
    let names = [hour.sensor.as_str(), year, month, day, hour_name];
    let folder = raw.walk(names)?;
    for name in files {
        match folder.remove(name) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    folder.sync()?;
    drop(folder);
    // The folder itself, then the day, month, and year while they are empty.
    for depth in (1..names.len()).rev() {
        let parent = raw.walk(names[..depth].iter().copied())?;
        if let Err(e) = parent.remove_dir(names[depth]) {
            if depth == names.len() - 1 {
                return Err(io::Error::new(
                    e.kind(),
                    format!("the folder holds files DriveBy didn't write ({e})"),
                ));
            }
            break;
        }
    }
    Ok(())
}

/// What a prune did (kept in `state/last-run.json`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Pruned {
    /// Raw hours deleted.
    pub hours: u64,
    /// Their size.
    pub bytes: u64,
    /// Of those, older than `[retention] raw`.
    pub by_age: u64,
    /// Of those, for the disk budget.
    pub for_budget: u64,
}

/// What [`prune`] did, or would do.
#[derive(Debug, Default)]
pub struct Outcome {
    /// What it deleted (or would).
    pub pruned: Pruned,
    /// Each hour: sensor, start, bytes, why.
    pub hours: Vec<(String, Micros, u64, Why)>,
    /// Things the owner should know, that aren't failures.
    pub warnings: Vec<String>,
    /// Failures.
    pub errors: Vec<String>,
}

/// Applies retention and the disk budget at `now`, deleting nothing if `dry_run`. The caller holds
/// the run lock.
pub fn prune(config: &Config, now: Micros, dry_run: bool) -> Outcome {
    let mut out = Outcome::default();
    let data_dir = &config.storage.data_dir;
    let r = &config.retention;
    let cutoff = match r.raw {
        Keep::Forever => None,
        Keep::For(d) => Some(now.saturating_sub(d.0.saturating_mul(1_000))),
    };
    let usage = match measure(data_dir, is_size(r.soft_limit) || is_size(r.hard_limit)) {
        Ok(u) => u,
        Err(e) => {
            out.errors
                .push(format!("{}: {e}", escape(&data_dir.display().to_string())));
            return out;
        }
    };
    // Nothing to look at: the common case, every five minutes.
    if cutoff.is_none() && !over(r.hard_limit, usage) {
        out.warnings.extend(soft_warning(config, usage));
        return out;
    }
    let all = hours(data_dir, &mut out.errors);
    let floor = now.saturating_sub(BUDGET_KEEPS);
    let plan = plan(
        &all,
        cutoff,
        floor,
        usage,
        r.soft_limit,
        r.hard_limit,
        |h| look(data_dir, h, now),
    );
    let raw = if dry_run {
        None
    } else {
        match Dir::open(&data_dir.join("raw")) {
            Ok(raw) => Some(raw),
            Err(e) => {
                out.errors.push(format!("raw: {e}"));
                return out;
            }
        }
    };
    let mut freed = 0;
    for (i, found, why) in &plan.delete {
        let Some(hour) = all.get(*i) else { continue };
        if let Some(raw) = &raw
            && let Err(e) = delete(raw, hour, &found.files)
        {
            out.errors.push(format!(
                "raw/{}/{}: {e}",
                hour.sensor,
                hour.folders.join("/")
            ));
            continue;
        }
        freed += found.bytes;
        out.pruned.hours += 1;
        out.pruned.bytes += found.bytes;
        match why {
            Why::Age => out.pruned.by_age += 1,
            Why::Budget => out.pruned.for_budget += 1,
        }
        out.hours
            .push((hour.sensor.clone(), hour.start, found.bytes, *why));
    }
    if plan.kept_old > 0 {
        out.warnings.push(format!(
            "{} raw hours older than retention.raw are kept: not every file in them is sealed \
             and summarized yet",
            plan.kept_old
        ));
    }
    if plan.still_over {
        out.warnings.push(
            "still above retention.soft_limit after deleting every raw hour that is summarized \
             and more than a day old: summaries, reports, the last day of raw data, and files \
             that aren't DriveBy's use the rest"
                .to_owned(),
        );
    } else {
        out.warnings.extend(soft_warning(config, usage.less(freed)));
    }
    out
}

/// The soft limit's warning, if usage is above it.
fn soft_warning(config: &Config, usage: Usage) -> Option<String> {
    crate::status::over_soft_limit(
        config.retention.soft_limit,
        usage.total,
        usage.in_use,
        usage.ours,
    )
}

/// The soft limit's warning now, for reports' notes and `driveby run`'s log.
pub fn soft_limit_warning(config: &Config) -> Option<String> {
    let need_ours = is_size(config.retention.soft_limit);
    let usage = measure(&config.storage.data_dir, need_ours).ok()?;
    soft_warning(config, usage)
}

/// `driveby prune [--dry-run]`.
pub fn run_command(config: &Config, dry_run: bool) -> ExitCode {
    let _lock = match pipeline::lock(&config.storage.data_dir) {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            eprintln!("driveby prune: a run holds the lock; try again when it is done");
            return ExitCode::from(3);
        }
        Err(e) => {
            eprintln!("driveby prune: state/run.lock: {}", escape(&e.to_string()));
            return ExitCode::FAILURE;
        }
    };
    let tz = crate::dump::time_zone(config).unwrap_or(jiff::tz::TimeZone::UTC);
    let out = prune(config, now_micros(), dry_run);
    for (sensor, start, bytes, why) in &out.hours {
        let at = i64::try_from(*start)
            .ok()
            .and_then(|m| jiff::Timestamp::from_microsecond(m).ok())
            .map_or_else(String::new, |t| crate::period::show(t, &tz));
        let why = match why {
            Why::Age => "older than retention.raw",
            Why::Budget => "for the disk budget",
        };
        println!("  {sensor} {at}  {}  {why}", crate::status::human(*bytes));
    }
    let p = &out.pruned;
    let verb = if dry_run { "would delete" } else { "deleted" };
    println!(
        "driveby prune: {verb} {} raw hours ({}): {} older than retention.raw, {} for the disk \
         budget",
        p.hours,
        crate::status::human(p.bytes),
        p.by_age,
        p.for_budget
    );
    for w in &out.warnings {
        eprintln!("driveby prune: warning: {}", escape(w));
    }
    for e in &out.errors {
        eprintln!("driveby prune: {}", escape(e));
    }
    if out.errors.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use driveby_config::units::Size;

    fn hour(sensor: &str, n: u64) -> Hour {
        Hour {
            sensor: sensor.to_owned(),
            start: n * HOUR,
            folders: Default::default(),
        }
    }

    fn sized(bytes: u64, ready: bool) -> Inside {
        Inside {
            files: Vec::new(),
            bytes,
            ready,
        }
    }

    #[test]
    fn old_hours_go_when_they_are_ready() {
        let hours: Vec<Hour> = (0..6).map(|n| hour("a", n)).collect();
        let usage = Usage {
            total: 1000,
            in_use: 100,
            ours: 100,
        };
        // Hours 0 to 3 are older than the cutoff; hour 2 isn't summarized yet.
        let plan = plan(
            &hours,
            Some(4 * HOUR),
            100 * HOUR,
            usage,
            DiskAmount::Percent(80),
            DiskAmount::Percent(90),
            |h| sized(10, h.start != 2 * HOUR),
        );
        let deleted: Vec<usize> = plan.delete.iter().map(|d| d.0).collect();
        assert_eq!(deleted, vec![0, 1, 3]);
        assert!(plan.delete.iter().all(|d| d.2 == Why::Age));
        assert_eq!(plan.kept_old, 1);
        assert!(!plan.over_hard);
    }

    #[test]
    fn the_budget_takes_the_oldest_until_below_the_soft_limit() {
        // Two sensors interleaved; 95 % full; each hour holds 4 % of the disk.
        let hours: Vec<Hour> = (0..5).flat_map(|n| [hour("a", n), hour("b", n)]).collect();
        let usage = Usage {
            total: 1000,
            in_use: 950,
            ours: 0,
        };
        let plan = plan(
            &hours,
            None,
            100 * HOUR,
            usage,
            DiskAmount::Percent(80),
            DiskAmount::Percent(90),
            |h| sized(40, !(h.sensor == "b" && h.start == HOUR)),
        );
        // a0, b0, a1 (b1 isn't ready, so b gives no more), a2: 950 - 160 = 790, below 800.
        let deleted: Vec<(&str, Micros)> = plan
            .delete
            .iter()
            .map(|d| (hours[d.0].sensor.as_str(), hours[d.0].start / HOUR))
            .collect();
        assert_eq!(deleted, vec![("a", 0), ("b", 0), ("a", 1), ("a", 2)]);
        assert!(plan.over_hard && !plan.still_over);
    }

    #[test]
    fn a_size_limit_counts_only_driveby_data() {
        let hours: Vec<Hour> = (0..3).map(|n| hour("a", n)).collect();
        let usage = Usage {
            total: 1000,
            in_use: 990,
            ours: 300,
        };
        let size = |n| DiskAmount::Bytes(Size(n));
        // The disk is nearly full of other things, but DriveBy keeps less than its limit.
        let none = plan(
            &hours,
            None,
            100 * HOUR,
            usage,
            size(250),
            size(400),
            |_| sized(100, true),
        );
        assert!(none.delete.is_empty() && !none.over_hard);
        // Over 280: down to 200, below 250.
        let some = plan(
            &hours,
            None,
            100 * HOUR,
            usage,
            size(250),
            size(280),
            |_| sized(100, true),
        );
        assert_eq!(some.delete.len(), 1);
        // Nothing ready: still over.
        let stuck = plan(
            &hours,
            None,
            100 * HOUR,
            usage,
            size(250),
            size(280),
            |_| sized(100, false),
        );
        assert!(stuck.delete.is_empty() && stuck.still_over);
        // The newest day stays: hours ending after the floor are never taken for the budget.
        let floor = plan(&hours, None, 2 * HOUR, usage, size(50), size(60), |_| {
            sized(100, true)
        });
        assert_eq!(floor.delete.len(), 2);
        assert!(floor.still_over);
    }
}
