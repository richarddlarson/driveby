//! The sensors' side of the record format (spec 09 §4): segment files that open on their first
//! event, rotate at the segment boundary, and are closed with `fsync` and renamed without `.part`.
//! This code runs in the exposed processes, so it is small and uses only `std` and `rustix`.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::event::Event;
use crate::name::{FileState, MAX_RESTART, SegmentName, Source};
use crate::time::{Micros, Segment, SegmentLength};

/// The longest line a segment may hold, newline included (spec 09 §2).
pub const MAX_LINE: usize = 1 << 20;

/// The mode of new segment files: the sensor writes, the reporter (group `driveby`) reads.
pub const FILE_MODE: u32 = 0o640;

/// The mode new folders are created with: group-writable, so the reporter can rename and remove
/// sealed files (spec 05 §2). The setgid bit isn't asked for: Linux gives every folder made inside
/// a setgid folder that bit and its group, so folders under the package's `raw/` (`2770`, group
/// `driveby`) get both, and systemd's `RestrictSUIDSGID=yes` refuses a `mkdir` that asks for it
/// (D-058).
pub const DIR_MODE: u32 = 0o770;

const BUFFER: usize = 64 * 1024;

/// One source's segment files under `raw/<sensor>/`: which one is open, and the rotation.
#[derive(Debug)]
pub struct SegmentFiles {
    sensor_dir: PathBuf,
    source: Source,
    length: SegmentLength,
    header: Vec<u8>,
    current: Option<OpenFile>,
}

#[derive(Debug)]
struct OpenFile {
    name: SegmentName,
    file: BufWriter<File>,
}

impl SegmentFiles {
    /// Files of `source` with segments of `length` under `sensor_dir` (`<data_dir>/raw/<sensor>`).
    pub fn new(sensor_dir: PathBuf, source: Source, length: SegmentLength) -> SegmentFiles {
        SegmentFiles {
            sensor_dir,
            source,
            length,
            header: Vec::new(),
            current: None,
        }
    }

    /// Bytes written at the start of every new file (pcapng's section and interface blocks).
    pub fn set_header(&mut self, header: Vec<u8>) {
        self.header = header;
    }

    /// The open file's name, if one is open.
    pub fn current(&self) -> Option<SegmentName> {
        self.current.as_ref().map(|open| open.name)
    }

    /// The folder this writes under.
    pub fn sensor_dir(&self) -> &Path {
        &self.sensor_dir
    }

    /// Closes the open file if `now` is at or after its segment's end, and returns its name. A
    /// clock that went backwards keeps the open file until the clock passes its end (spec 06 §7).
    pub fn rotate_if_due(&mut self, now: Micros) -> io::Result<Option<SegmentName>> {
        match &self.current {
            Some(open) if now >= open.name.segment.end() => self.close(),
            _ => Ok(None),
        }
    }

    /// The file for something written at `now`, opening it if needed (after closing a finished
    /// one). The flag says whether the file was just opened.
    pub fn file_for(&mut self, now: Micros) -> io::Result<(&mut BufWriter<File>, bool)> {
        self.rotate_if_due(now)?;
        let opened = if self.current.is_none() {
            let segment = Segment::containing(now, self.length);
            self.current = Some(self.open(segment)?);
            true
        } else {
            false
        };
        match self.current.as_mut() {
            Some(open) => Ok((&mut open.file, opened)),
            None => Err(io::Error::other("no segment file is open")),
        }
    }

    /// Writes buffered bytes to the file (the sensors do this at least once a second).
    pub fn flush(&mut self) -> io::Result<()> {
        match self.current.as_mut() {
            Some(open) => open.file.flush(),
            None => Ok(()),
        }
    }

    /// Closes the open file: flush, `fsync`, rename without `.part` (never over an existing file),
    /// and `fsync` the folder. Returns the closed file's name.
    pub fn close(&mut self) -> io::Result<Option<SegmentName>> {
        let Some(open) = self.current.take() else {
            return Ok(None);
        };
        let name = open.name;
        let file = open
            .file
            .into_inner()
            .map_err(io::IntoInnerError::into_error)?;
        file.sync_all()?;
        drop(file);
        let dir = self.sensor_dir.join(name.hour_dir());
        let part = dir.join(name.file_name());
        let closed = dir.join(name.with_state(FileState::Closed).file_name());
        rename_no_replace(&part, &closed)?;
        sync_dir(&dir);
        Ok(Some(name.with_state(FileState::Closed)))
    }

    fn open(&self, segment: Segment) -> io::Result<OpenFile> {
        let first = SegmentName {
            segment,
            source: self.source,
            restart: 1,
            state: FileState::Part,
        };
        let dir = self.sensor_dir.join(first.hour_dir());
        DirBuilder::new()
            .recursive(true)
            .mode(DIR_MODE)
            .create(&dir)?;
        // A sensor restarted within a segment never touches the earlier file: it takes the next
        // restart number that no file of the segment has, in any state (spec 09 §3).
        for restart in 1..=MAX_RESTART {
            let name = SegmentName { restart, ..first };
            let taken = FileState::ALL.into_iter().any(|state| {
                dir.join(name.with_state(state).file_name())
                    .symlink_metadata()
                    .is_ok()
            });
            if taken {
                continue;
            }
            let file = OpenOptions::new()
                .append(true)
                .create_new(true)
                .mode(FILE_MODE)
                .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
                .open(dir.join(name.file_name()));
            match file {
                Ok(file) => {
                    let mut file = BufWriter::with_capacity(BUFFER, file);
                    file.write_all(&self.header)?;
                    return Ok(OpenFile { name, file });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::other(
            "every restart number of this segment is taken",
        ))
    }

    /// Bytes free for unprivileged users, and the size, of the filesystem holding the data.
    pub fn disk_space(&self) -> io::Result<(u64, u64)> {
        let stat = rustix::fs::statvfs(&self.sensor_dir)?;
        Ok((
            stat.f_bavail.saturating_mul(stat.f_frsize),
            stat.f_blocks.saturating_mul(stat.f_frsize),
        ))
    }
}

/// Renames `from` to `to`, never replacing an existing `to`. Filesystems without
/// `RENAME_NOREPLACE` (eCryptfs, some network filesystems) get a check first instead; the restart
/// numbers of `open` already keep two writers off one name.
fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    let flags = rustix::fs::RenameFlags::NOREPLACE;
    match rustix::fs::renameat_with(rustix::fs::CWD, from, rustix::fs::CWD, to, flags) {
        Err(rustix::io::Errno::INVAL | rustix::io::Errno::NOSYS) => {
            if to.symlink_metadata().is_ok() {
                return Err(io::Error::from(io::ErrorKind::AlreadyExists));
            }
            std::fs::rename(from, to)
        }
        result => result.map_err(io::Error::from),
    }
}

fn sync_dir(dir: &Path) {
    // Makes the rename durable. Best effort: the data itself is already on disk.
    if let Ok(dir) = File::open(dir) {
        let _ = dir.sync_all();
    }
}

/// Why an event wasn't written.
#[derive(Debug)]
pub enum WriteError {
    /// Its line would pass [`MAX_LINE`]; nothing was written.
    TooLarge,
    /// The file couldn't be opened or written.
    Io(io::Error),
}

impl std::fmt::Display for WriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WriteError::TooLarge => write!(f, "event larger than {MAX_LINE} bytes"),
            WriteError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for WriteError {}

impl From<io::Error> for WriteError {
    fn from(e: io::Error) -> Self {
        WriteError::Io(e)
    }
}

/// A JSON Lines segment writer: numbers events within each file and writes one line each.
#[derive(Debug)]
pub struct JsonlWriter {
    files: SegmentFiles,
    seq: u64,
    line: Vec<u8>,
}

impl JsonlWriter {
    /// A writer of `source`'s JSON Lines segments.
    pub fn new(sensor_dir: PathBuf, source: Source, length: SegmentLength) -> JsonlWriter {
        JsonlWriter {
            files: SegmentFiles::new(sensor_dir, source, length),
            seq: 0,
            line: Vec::with_capacity(4096),
        }
    }

    /// Writes `event` to the file of the segment containing `now` (the segment in which the
    /// connection ends, spec 09 §4), setting its `seq`.
    pub fn write(&mut self, event: &mut Event, now: Micros) -> Result<(), WriteError> {
        self.files.rotate_if_due(now)?;
        let seq = if self.files.current().is_some() {
            self.seq
        } else {
            0
        };
        event.set_seq(seq);
        self.line.clear();
        serde_json::to_writer(&mut self.line, event).map_err(io::Error::other)?;
        self.line.push(b'\n');
        if self.line.len() > MAX_LINE {
            return Err(WriteError::TooLarge);
        }
        let (file, _) = self.files.file_for(now)?;
        file.write_all(&self.line)?;
        self.seq = seq.saturating_add(1);
        Ok(())
    }

    /// See [`SegmentFiles::rotate_if_due`].
    pub fn rotate_if_due(&mut self, now: Micros) -> io::Result<Option<SegmentName>> {
        self.files.rotate_if_due(now)
    }

    /// See [`SegmentFiles::flush`].
    pub fn flush(&mut self) -> io::Result<()> {
        self.files.flush()
    }

    /// See [`SegmentFiles::close`].
    pub fn close(&mut self) -> io::Result<Option<SegmentName>> {
        self.files.close()
    }

    /// See [`SegmentFiles::disk_space`].
    pub fn disk_space(&self) -> io::Result<(u64, u64)> {
        self.files.disk_space()
    }

    /// The open file's name, if one is open.
    pub fn current(&self) -> Option<SegmentName> {
        self.files.current()
    }
}
