//! Working in folders another account can write to (spec 17 §4, D-062). `raw/` is writable by the
//! sensors' group, so a compromised sensor could put a symbolic link, a FIFO, or a hard link where
//! a segment should be. Everything here works relative to a folder descriptor reached one plain
//! name at a time with `O_NOFOLLOW`, opens only regular files with one link, and creates files with
//! `O_EXCL`, so DriveBy never reads, replaces, or deletes anything outside the folder it means.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use driveby_record::{FileState, SegmentName, SensorId};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, RenameFlags};
use sha2::{Digest as _, Sha256};

/// The largest zstd window DriveBy decompresses (32 MiB): its own files use 4 MiB.
const WINDOW_LOG_MAX: u32 = 25;

/// A name that can't leave the folder: not empty, not `.` or `..`, no `/` or NUL.
fn plain(name: &str) -> io::Result<&str> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a plain file name",
        ));
    }
    Ok(name)
}

/// An open folder.
#[derive(Debug)]
pub struct Dir(OwnedFd);

impl Dir {
    /// Opens a trusted folder by its path (the configured data folder, which may be a link).
    pub fn open(path: &Path) -> io::Result<Dir> {
        let fd = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Dir(fd))
    }

    /// A subfolder, which must not be a link.
    pub fn sub(&self, name: &str) -> io::Result<Dir> {
        let fd = rustix::fs::openat(
            &self.0,
            plain(name)?,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Dir(fd))
    }

    /// A subfolder several names down.
    pub fn walk<'a>(&self, names: impl IntoIterator<Item = &'a str>) -> io::Result<Dir> {
        let mut dir = Dir(self.0.try_clone()?);
        for name in names {
            dir = dir.sub(name)?;
        }
        Ok(dir)
    }

    /// Opens a regular file with one link for reading.
    pub fn open_file(&self, name: &str) -> io::Result<File> {
        // O_NONBLOCK so a FIFO put in a segment's place can't stall the run.
        let fd = rustix::fs::openat(
            &self.0,
            plain(name)?,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let stat = rustix::fs::fstat(&fd)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || stat.st_nlink != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "not a regular file with one link",
            ));
        }
        let flags = rustix::fs::fcntl_getfl(&fd)?;
        rustix::fs::fcntl_setfl(&fd, flags - OFlags::NONBLOCK)?;
        Ok(File::from(fd))
    }

    /// Creates a new file (never replacing one).
    pub fn create_file(&self, name: &str, mode: u32) -> io::Result<File> {
        let fd = rustix::fs::openat(
            &self.0,
            plain(name)?,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(mode),
        )?;
        // The umask may have taken bits off.
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(mode))?;
        Ok(File::from(fd))
    }

    /// Renames `from` to `to` in this folder, failing if `to` exists.
    pub fn rename_new(&self, from: &str, to: &str) -> io::Result<()> {
        rustix::fs::renameat_with(
            &self.0,
            plain(from)?,
            &self.0,
            plain(to)?,
            RenameFlags::NOREPLACE,
        )?;
        Ok(())
    }

    /// Removes a file (a link is removed, not followed).
    pub fn remove(&self, name: &str) -> io::Result<()> {
        rustix::fs::unlinkat(&self.0, plain(name)?, AtFlags::empty())?;
        Ok(())
    }

    /// Removes an empty subfolder (a link is not followed).
    pub fn remove_dir(&self, name: &str) -> io::Result<()> {
        rustix::fs::unlinkat(&self.0, plain(name)?, AtFlags::REMOVEDIR)?;
        Ok(())
    }

    /// Whether a name exists (without following a link).
    pub fn exists(&self, name: &str) -> io::Result<bool> {
        match rustix::fs::statat(&self.0, plain(name)?, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(rustix::io::Errno::NOENT) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Makes the folder's entries durable.
    pub fn sync(&self) -> io::Result<()> {
        rustix::fs::fsync(&self.0)?;
        Ok(())
    }

    /// The folder's owner.
    pub fn owner(&self) -> io::Result<u32> {
        Ok(rustix::fs::fstat(&self.0)?.st_uid)
    }
}

impl AsFd for Dir {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.0.as_fd()
    }
}

/// The hour folder of a segment file: `raw/<sensor>/YYYY/MM/DD/HH`.
pub fn hour_of(raw: &Dir, sensor: &SensorId, name: &SegmentName) -> io::Result<Dir> {
    let hour = name.hour_dir();
    let parts: Vec<&str> = hour.iter().filter_map(|p| p.to_str()).collect();
    raw.walk(std::iter::once(sensor.as_str()).chain(parts))
}

/// Counts and hashes the bytes read through it.
pub struct Hashing<R> {
    inner: R,
    hasher: Sha256,
    bytes: u64,
}

impl<R> Hashing<R> {
    /// Wraps a reader or writer.
    pub fn new(inner: R) -> Hashing<R> {
        Hashing {
            inner,
            hasher: Sha256::new(),
            bytes: 0,
        }
    }

    /// The bytes so far, and their SHA-256 in hex.
    pub fn finish(self) -> (R, u64, String) {
        let digest = self.hasher.finalize();
        (self.inner, self.bytes, hex(&digest))
    }
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        let read = buf.get(..n).unwrap_or_default();
        self.hasher.update(read);
        self.bytes += n as u64;
        Ok(n)
    }
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(buf.get(..n).unwrap_or_default());
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// A zstd decoder for a sealed file.
pub fn decoder<R: Read>(input: R) -> io::Result<zstd::Decoder<'static, BufReader<R>>> {
    let mut decoder = zstd::Decoder::new(input)?;
    decoder.window_log_max(WINDOW_LOG_MAX)?;
    Ok(decoder)
}

/// A segment's contents, decompressed if it is sealed. A sealed file must belong to `sealer` (the
/// data folder's owner, who seals); one that doesn't was not written by DriveBy.
pub struct SegmentReader {
    inner: Box<dyn BufRead>,
    sealed: Option<std::rc::Rc<std::cell::RefCell<Option<Hashing<File>>>>>,
}

/// Opens a segment file in its hour folder.
pub fn open_segment(hour: &Dir, name: &SegmentName, sealer: u32) -> io::Result<SegmentReader> {
    let file = hour.open_file(&name.file_name())?;
    if name.state != FileState::Sealed {
        return Ok(SegmentReader {
            inner: Box::new(BufReader::new(file)),
            sealed: None,
        });
    }
    let owner = rustix::fs::fstat(&file)?.st_uid;
    if owner != sealer {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a sealed file DriveBy didn't write (owner differs)",
        ));
    }
    let shared = std::rc::Rc::new(std::cell::RefCell::new(Some(Hashing::new(file))));
    let source = Shared(shared.clone());
    Ok(SegmentReader {
        inner: Box::new(BufReader::new(decoder(source)?)),
        sealed: Some(shared),
    })
}

/// Lets the decoder read the file while the reader keeps the hash.
struct Shared(std::rc::Rc<std::cell::RefCell<Option<Hashing<File>>>>);

impl Read for Shared {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.0.borrow_mut().as_mut() {
            Some(inner) => inner.read(buf),
            None => Ok(0),
        }
    }
}

impl SegmentReader {
    /// For a sealed file read to its end: its compressed size and SHA-256, after reading any bytes
    /// the decoder left (so the hash covers the whole file).
    pub fn sealed_hash(self) -> io::Result<Option<(u64, String)>> {
        drop(self.inner);
        let Some(shared) = self.sealed else {
            return Ok(None);
        };
        let Some(mut hashing) = shared.borrow_mut().take() else {
            return Ok(None);
        };
        io::copy(&mut hashing, &mut io::sink())?;
        let (_, bytes, sha) = hashing.finish();
        Ok(Some((bytes, sha)))
    }
}

impl Read for SegmentReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl BufRead for SegmentReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.inner.fill_buf()
    }

    fn consume(&mut self, amount: usize) {
        self.inner.consume(amount);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_and_odd_files_are_refused() {
        let dir = std::env::temp_dir().join(format!("driveby-rawdir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("a/b")).unwrap();
        std::fs::write(dir.join("a/b/file"), b"ok").unwrap();
        std::fs::write(dir.join("secret"), b"no").unwrap();
        std::os::unix::fs::symlink(dir.join("secret"), dir.join("a/b/link")).unwrap();
        std::os::unix::fs::symlink(dir.join("a/b"), dir.join("a/linked")).unwrap();
        std::fs::hard_link(dir.join("secret"), dir.join("a/b/hard")).unwrap();
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            dir.join("a/b/fifo"),
            Mode::from_raw_mode(0o600),
        )
        .unwrap();

        let root = Dir::open(&dir).unwrap();
        let b = root.walk(["a", "b"]).unwrap();
        let mut text = String::new();
        b.open_file("file")
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "ok");
        assert!(b.open_file("link").is_err(), "a link is not followed");
        assert!(b.open_file("hard").is_err(), "a second link is refused");
        assert!(
            b.open_file("fifo").is_err(),
            "a FIFO is refused without blocking"
        );
        assert!(
            root.walk(["a", "linked"]).is_err(),
            "a linked folder is refused"
        );
        assert!(root.sub("..").is_err() && b.open_file("../file").is_err());
        assert!(b.create_file("file", 0o640).is_err(), "never replaces");
        b.create_file("new", 0o640).unwrap();
        assert!(b.rename_new("new", "file").is_err());
        b.remove("link").unwrap();
        assert!(
            dir.join("secret").exists(),
            "removing a link leaves its target"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
