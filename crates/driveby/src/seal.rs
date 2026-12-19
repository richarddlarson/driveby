//! Sealing (spec 09 §5, D-018, D-062): every closed segment, and every open one a crash left,
//! is compressed with zstd, read back and compared byte for byte, logged with its SHA-256, and
//! renamed into place before the original is deleted. A failure leaves the original.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use driveby_record::{FileState, Micros, SegmentName, SensorId};
use serde::{Deserialize, Serialize};

use crate::data::SegmentFile;
use crate::rawdir::{self, Dir, Hashing};

/// zstd level 9 (D-018): about a quarter of the original on typical traffic, and quick to read.
const LEVEL: i32 = 9;

/// An open file whose segment ended a full segment ago and that hasn't been written for this long
/// was left by a crash.
const ABANDONED_AFTER: std::time::Duration = std::time::Duration::from_secs(120);

/// One line of the seal log (`state/seal/<YYYY>/<MM>.jsonl`, by the segment's UTC month).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    /// The log's format.
    pub v: u32,
    /// When it was sealed.
    pub ts: Micros,
    /// The sensor.
    pub sensor: String,
    /// The sealed file's name.
    pub file: String,
    /// The original's size.
    pub original: u64,
    /// The sealed file's size.
    pub size: u64,
    /// The sealed file's SHA-256.
    pub sha256: String,
    /// Whether the original was an open file a crash left.
    pub recovered: bool,
}

/// What a seal step did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    /// Files sealed.
    pub sealed: u64,
    /// Of those, open files a crash left.
    pub recovered: u64,
    /// Bytes before and after.
    pub bytes_in: u64,
    /// Bytes after.
    pub bytes_out: u64,
    /// Files that couldn't be sealed: path below `raw/`, and why.
    pub failures: Vec<(String, String)>,
}

impl Outcome {
    /// Adds another step's outcome.
    pub fn add(&mut self, other: Outcome) {
        self.sealed += other.sealed;
        self.recovered += other.recovered;
        self.bytes_in += other.bytes_in;
        self.bytes_out += other.bytes_out;
        self.failures.extend(other.failures);
    }
}

/// Whether a file is ready to seal at `now`: closed, or open but abandoned.
pub fn ready(file: &SegmentFile, now: Micros, modified: Option<SystemTime>) -> bool {
    match file.name.state {
        FileState::Closed => true,
        FileState::Sealed => false,
        FileState::Part => {
            let segment = file.name.segment;
            let ended_long_ago = segment.end().saturating_add(segment.length().micros()) <= now;
            let quiet = modified
                .and_then(|m| SystemTime::now().duration_since(m).ok())
                .is_some_and(|age| age >= ABANDONED_AFTER);
            ended_long_ago && quiet
        }
    }
}

/// The seal log's file for a segment.
pub fn log_path(data_dir: &Path, name: &SegmentName) -> PathBuf {
    let t = name.segment.start_utc();
    data_dir
        .join("state/seal")
        .join(format!("{:04}", t.year))
        .join(format!("{:02}.jsonl", t.month))
}

/// Appends a line to the seal log and makes it durable.
fn append_log(path: &Path, entry: &LogEntry) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o750)
            .create(parent)?;
    }
    let mut file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o640)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)?;
    let mut line = serde_json::to_vec(entry).map_err(io::Error::other)?;
    line.push(b'\n');
    file.write_all(&line)?;
    file.sync_data()
}

/// The seal log entries of one month file, the latest for each sensor and name.
pub fn read_log(path: &Path) -> BTreeMap<(String, String), LogEntry> {
    let mut entries = BTreeMap::new();
    let Ok(file) = File::open(path) else {
        return entries;
    };
    for line in io::BufRead::lines(BufReader::new(file)).map_while(Result::ok) {
        if let Ok(entry) = serde_json::from_str::<LogEntry>(&line) {
            entries.insert((entry.sensor.clone(), entry.file.clone()), entry);
        }
    }
    entries
}

/// Whether two readers give the same bytes.
fn same(mut left: impl Read, mut right: impl Read) -> io::Result<bool> {
    let mut ours = vec![0u8; 64 << 10];
    let mut theirs = vec![0u8; 64 << 10];
    loop {
        let got = read_full(&mut left, &mut ours)?;
        let other = read_full(&mut right, &mut theirs)?;
        if got != other || ours.get(..got) != theirs.get(..other) {
            return Ok(false);
        }
        if got == 0 {
            return Ok(true);
        }
    }
}

fn read_full(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let rest = buf.get_mut(filled..).unwrap_or_default();
        match reader.read(rest) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Seals one file. `sealer` is the data folder's owner (this process, normally).
pub fn seal_file(
    data_dir: &Path,
    raw: &Dir,
    sensor: &SensorId,
    name: &SegmentName,
    now: Micros,
) -> io::Result<LogEntry> {
    let hour = rawdir::hour_of(raw, sensor, name)?;
    let original_name = name.file_name();
    let sealed = name.with_state(FileState::Sealed);
    let sealed_name = sealed.file_name();
    let mut original = hour.open_file(&original_name)?;

    // A crash between the rename and the delete leaves both: finish if they match.
    if hour.exists(&sealed_name)? {
        let sealed_file = hour.open_file(&sealed_name)?;
        if same(&mut original, rawdir::decoder(sealed_file)?)? {
            hour.remove(&original_name)?;
            hour.sync()?;
            let log = read_log(&log_path(data_dir, name));
            return log
                .get(&(sensor.as_str().to_owned(), sealed_name.clone()))
                .cloned()
                .ok_or_else(|| io::Error::other("sealed earlier, but missing from the seal log"));
        }
        return Err(io::Error::other(
            "a sealed file with this name exists and differs from the original",
        ));
    }

    let temp = format!(".{sealed_name}.tmp");
    match hour.remove(&temp) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let result = compress_and_check(&hour, &mut original, &temp);
    let (original_size, size, sha256) = match result {
        Ok(done) => done,
        Err(e) => {
            let _ = hour.remove(&temp);
            return Err(e);
        }
    };
    let entry = LogEntry {
        v: 1,
        ts: now,
        sensor: sensor.as_str().to_owned(),
        file: sealed_name.clone(),
        original: original_size,
        size,
        sha256,
        recovered: name.state == FileState::Part,
    };
    // Logged before it is in place, so a sealed file is never without its hash.
    append_log(&log_path(data_dir, name), &entry)?;
    hour.rename_new(&temp, &sealed_name)?;
    hour.sync()?;
    hour.remove(&original_name)?;
    hour.sync()?;
    Ok(entry)
}

/// Compresses `original` into `temp`, makes it durable, and checks that it reads back the same.
fn compress_and_check(
    hour: &Dir,
    original: &mut File,
    temp: &str,
) -> io::Result<(u64, u64, String)> {
    let out = hour.create_file(temp, 0o640)?;
    let mut encoder = zstd::Encoder::new(Hashing::new(out), LEVEL)?;
    encoder.include_checksum(true)?;
    encoder.long_distance_matching(false)?;
    let original_size = io::copy(&mut BufReader::new(&mut *original), &mut encoder)?;
    let hashing = encoder.finish()?;
    let (out, size, sha256) = hashing.finish();
    out.sync_all()?;
    drop(out);

    original.seek(SeekFrom::Start(0))?;
    let written = hour.open_file(temp)?;
    if !same(BufReader::new(&mut *original), rawdir::decoder(written)?)? {
        return Err(io::Error::other(
            "the compressed copy didn't read back the same",
        ));
    }
    Ok((original_size, size, sha256))
}

/// Seals every ready file in `files` (one sensor's).
pub fn seal_all(
    data_dir: &Path,
    raw: &Dir,
    sensor: &SensorId,
    files: &[SegmentFile],
    now: Micros,
) -> Outcome {
    let mut outcome = Outcome::default();
    for file in files {
        let modified = std::fs::symlink_metadata(&file.path)
            .and_then(|m| m.modified())
            .ok();
        if !ready(file, now, modified) {
            continue;
        }
        let mut one = Outcome::default();
        match seal_file(data_dir, raw, sensor, &file.name, now) {
            Ok(entry) => {
                one.sealed = 1;
                one.recovered = u64::from(entry.recovered);
                one.bytes_in = entry.original;
                one.bytes_out = entry.size;
            }
            Err(e) => {
                let below_raw = format!(
                    "{}/{}/{}",
                    sensor.as_str(),
                    file.name.hour_dir().display(),
                    file.name.file_name()
                );
                one.failures.push((below_raw, e.to_string()));
            }
        }
        outcome.add(one);
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use driveby_record::{Segment, SegmentLength, Source};
    use sha2::Digest as _;

    fn name(at: Micros, state: FileState) -> SegmentName {
        SegmentName {
            segment: Segment::containing(at, SegmentLength::M5),
            source: Source::Listen,
            restart: 1,
            state,
        }
    }

    const AT: Micros = 1_797_603_300_000_000; // 2026-12-18 14:15 UTC

    #[test]
    fn files_are_sealed_checked_and_logged() {
        let dir = std::env::temp_dir().join(format!("driveby-seal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sensor = SensorId::new("vps1").unwrap();
        let closed = name(AT, FileState::Closed);
        let path = closed.path_in(&dir.join("raw/vps1"));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let content = b"{\"t\":\"x\"}\n".repeat(5000);
        std::fs::write(&path, &content).unwrap();
        let raw = Dir::open(&dir.join("raw")).unwrap();

        let entry = seal_file(&dir, &raw, &sensor, &closed, AT + 1).unwrap();
        assert!(!path.exists(), "the original is gone");
        let sealed_path = closed
            .with_state(FileState::Sealed)
            .path_in(&dir.join("raw/vps1"));
        let sealed = std::fs::read(&sealed_path).unwrap();
        assert_eq!(entry.size, sealed.len() as u64);
        assert!(entry.size < entry.original / 10, "{entry:?}");
        assert_eq!(zstd::decode_all(&sealed[..]).unwrap(), content);
        assert_eq!(entry.sha256, rawdir::hex(&sha2::Sha256::digest(&sealed)));
        let log = read_log(&log_path(&dir, &closed));
        assert_eq!(log[&("vps1".to_owned(), entry.file.clone())], entry);

        // Reading it through the segment reader gives the content and the logged hash.
        let hour = rawdir::hour_of(&raw, &sensor, &closed).unwrap();
        let mut reader = rawdir::open_segment(
            &hour,
            &closed.with_state(FileState::Sealed),
            raw.owner().unwrap(),
        )
        .unwrap();
        let mut back = Vec::new();
        reader.read_to_end(&mut back).unwrap();
        assert_eq!(back, content);
        assert_eq!(
            reader.sealed_hash().unwrap(),
            Some((entry.size, entry.sha256.clone()))
        );
        // A sealed file owned by someone else would be refused (it can't be shown here without
        // root); one owned by us with a wrong name for its owner check:
        assert!(rawdir::open_segment(&hour, &closed.with_state(FileState::Sealed), 12345).is_err());

        // A crash after the rename leaves both; the next run finishes.
        std::fs::write(&path, &content).unwrap();
        assert_eq!(
            seal_file(&dir, &raw, &sensor, &closed, AT + 2).unwrap(),
            entry
        );
        assert!(!path.exists());
        // A different original under the same name is a failure, and both are kept.
        std::fs::write(&path, b"other\n").unwrap();
        assert!(seal_file(&dir, &raw, &sensor, &closed, AT + 3).is_err());
        assert!(path.exists() && sealed_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_files_wait_until_abandoned() {
        let file = |state| SegmentFile {
            path: PathBuf::new(),
            name: name(AT, state),
        };
        let old = SystemTime::now() - std::time::Duration::from_secs(600);
        let end = AT - AT % 300_000_000 + 300_000_000;
        assert!(ready(&file(FileState::Closed), AT, None));
        assert!(!ready(
            &file(FileState::Sealed),
            end + 10_000_000_000,
            Some(old)
        ));
        assert!(!ready(&file(FileState::Part), end + 299_000_000, Some(old)));
        assert!(ready(&file(FileState::Part), end + 300_000_000, Some(old)));
        assert!(!ready(
            &file(FileState::Part),
            end + 300_000_000,
            Some(SystemTime::now())
        ));
    }
}
