//! Finding the sensors' segment files (spec 09 §1, §3): `raw/<sensor>/YYYY/MM/DD/HH/<name>`. Only
//! names the record format could have written are taken; anything else in the folders is ignored.

use std::io;
use std::path::{Path, PathBuf};

use driveby_record::time::UtcMinute;
use driveby_record::{Micros, SegmentName, SensorId};

/// One segment file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentFile {
    /// Its path.
    pub path: PathBuf,
    /// What its name says.
    pub name: SegmentName,
}

/// The sensors with folders under `<data_dir>/raw`, by id.
pub fn sensors(data_dir: &Path) -> io::Result<Vec<(SensorId, PathBuf)>> {
    let raw = data_dir.join("raw");
    let entries = match std::fs::read_dir(&raw) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        if let Some(id) = entry.file_name().to_str().and_then(SensorId::new) {
            found.push((id, entry.path()));
        }
    }
    found.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
    Ok(found)
}

/// The time range a folder covers: `parts` are its year and, as deep as it goes, month, day, and
/// hour.
fn folder_range(parts: &[u32]) -> Option<(Micros, Micros)> {
    let at = |year, month, day, hour| {
        UtcMinute {
            year,
            month,
            day,
            hour,
            minute: 0,
        }
        .to_micros()
    };
    match *parts {
        [y] => Some((at(y, 1, 1, 0)?, at(y + 1, 1, 1, 0)?)),
        [y, m] => {
            let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
            Some((at(y, m, 1, 0)?, at(ny, nm, 1, 0)?))
        }
        [y, m, d] => {
            let start = at(y, m, d, 0)?;
            Some((start, start + 86_400_000_000))
        }
        [y, m, d, h] => {
            let start = at(y, m, d, h)?;
            Some((start, start + 3_600_000_000))
        }
        _ => None,
    }
}

/// The numbered subfolders of `dir` at `depth` (0: years), with their numbers, sorted.
fn numbered(dir: &Path, depth: usize) -> io::Result<Vec<(u32, PathBuf)>> {
    let width = if depth == 0 { 4 } else { 2 };
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.len() != width || !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if entry.file_type()?.is_dir()
            && let Ok(n) = name.parse()
        {
            found.push((n, entry.path()));
        }
    }
    found.sort_unstable();
    Ok(found)
}

/// A sensor's hour folders, oldest first: each one's start and its folder names (`YYYY`, `MM`,
/// `DD`, `HH`).
pub fn hours(sensor_dir: &Path) -> io::Result<Vec<(Micros, [String; 4])>> {
    fn walk(
        dir: &Path,
        parts: &mut Vec<u32>,
        out: &mut Vec<(Micros, [String; 4])>,
    ) -> io::Result<()> {
        for (n, path) in numbered(dir, parts.len())? {
            parts.push(n);
            if let [y, m, d, h] = parts[..] {
                if let Some((start, _)) = folder_range(parts) {
                    out.push((
                        start,
                        [
                            format!("{y:04}"),
                            format!("{m:02}"),
                            format!("{d:02}"),
                            format!("{h:02}"),
                        ],
                    ));
                }
            } else {
                walk(&path, parts, out)?;
            }
            parts.pop();
        }
        Ok(())
    }
    let mut out = Vec::new();
    match walk(sensor_dir, &mut Vec::new(), &mut out) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        other => other?,
    }
    Ok(out)
}

/// The segment files directly in an hour folder.
pub fn files_in(hour: &Path) -> io::Result<Vec<SegmentFile>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(hour)? {
        let entry = entry?;
        let name = entry.file_name();
        if let Some(parsed) = name.to_str().and_then(SegmentName::parse)
            && entry.file_type()?.is_file()
        {
            found.push(SegmentFile {
                path: entry.path(),
                name: parsed,
            });
        }
    }
    Ok(found)
}

fn sort(files: &mut [SegmentFile]) {
    files.sort_by_key(|f| {
        (
            f.name.segment.start(),
            f.name.source,
            f.name.restart,
            f.name.state,
        )
    });
}

/// Every segment file of a sensor whose segment overlaps `[start, end)`, in time order. Folders
/// outside the range are never opened.
pub fn between(sensor_dir: &Path, start: Micros, end: Micros) -> io::Result<Vec<SegmentFile>> {
    fn walk(
        dir: &Path,
        parts: &mut Vec<u32>,
        range: (Micros, Micros),
        out: &mut Vec<SegmentFile>,
    ) -> io::Result<()> {
        for (n, path) in numbered(dir, parts.len())? {
            parts.push(n);
            let overlaps = folder_range(parts).is_some_and(|(s, e)| s < range.1 && e > range.0);
            if overlaps {
                if parts.len() == 4 {
                    out.extend(files_in(&path)?.into_iter().filter(|f| {
                        f.name.segment.start() < range.1 && f.name.segment.end() > range.0
                    }));
                } else {
                    walk(&path, parts, range, out)?;
                }
            }
            parts.pop();
        }
        Ok(())
    }
    let mut out = Vec::new();
    match walk(sensor_dir, &mut Vec::new(), (start, end), &mut out) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        other => other?,
    }
    sort(&mut out);
    Ok(out)
}

/// The files of a sensor's newest hour folder that holds any, in time order.
pub fn newest(sensor_dir: &Path) -> io::Result<Vec<SegmentFile>> {
    fn walk(dir: &Path, depth: usize) -> io::Result<Vec<SegmentFile>> {
        for (_, path) in numbered(dir, depth)?.into_iter().rev() {
            let found = if depth == 3 {
                files_in(&path)?
            } else {
                walk(&path, depth + 1)?
            };
            if !found.is_empty() {
                return Ok(found);
            }
        }
        Ok(Vec::new())
    }
    let mut found = match walk(sensor_dir, 0) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        other => other?,
    };
    sort(&mut found);
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use driveby_record::{FileState, Segment, SegmentLength, Source};

    fn temp(test: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("driveby-data-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn touch(sensor: &Path, at: &str, source: Source, state: FileState) -> SegmentName {
        let t: jiff::Timestamp = at.parse().unwrap();
        let name = SegmentName {
            segment: Segment::containing(
                Micros::try_from(t.as_microsecond()).unwrap(),
                SegmentLength::M5,
            ),
            source,
            restart: 1,
            state,
        };
        let path = name.path_in(sensor);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"").unwrap();
        name
    }

    fn micros(at: &str) -> Micros {
        let t: jiff::Timestamp = at.parse().unwrap();
        Micros::try_from(t.as_microsecond()).unwrap()
    }

    #[test]
    fn files_are_found_by_period_and_newest() {
        let data = temp("find");
        let sensor = data.join("raw/vps1");
        let a = touch(
            &sensor,
            "2026-12-18T13:57:00Z",
            Source::Listen,
            FileState::Closed,
        );
        let b = touch(
            &sensor,
            "2026-12-18T14:01:00Z",
            Source::Listen,
            FileState::Closed,
        );
        let c = touch(
            &sensor,
            "2026-12-18T14:01:00Z",
            Source::Capture,
            FileState::Closed,
        );
        let d = touch(
            &sensor,
            "2026-12-31T23:59:00Z",
            Source::Listen,
            FileState::Part,
        );
        // Not segment files: ignored.
        std::fs::write(sensor.join("2026/12/18/14/notes.txt"), b"").unwrap();
        std::fs::create_dir_all(sensor.join("2026/12/xx")).unwrap();
        std::fs::create_dir_all(data.join("raw/Not A Sensor")).unwrap();

        let names = |files: Vec<SegmentFile>| files.into_iter().map(|f| f.name).collect::<Vec<_>>();
        assert_eq!(sensors(&data).unwrap().len(), 1);
        assert_eq!(
            names(
                between(
                    &sensor,
                    micros("2026-12-18T13:59:00Z"),
                    micros("2026-12-18T14:03:00Z")
                )
                .unwrap()
            ),
            [a, b, c]
        );
        assert_eq!(
            names(
                between(
                    &sensor,
                    micros("2026-12-18T14:05:00Z"),
                    micros("2027-01-01T00:00:00Z")
                )
                .unwrap()
            ),
            [d]
        );
        assert_eq!(names(newest(&sensor).unwrap()), [d]);
        assert_eq!(between(&data.join("raw/none"), 0, Micros::MAX).unwrap(), []);
        assert_eq!(sensors(&data.join("nothing")).unwrap(), []);
        let _ = std::fs::remove_dir_all(&data);
    }
}
