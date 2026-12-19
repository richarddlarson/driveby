//! A tar reader for downloaded archives (D-072): the Nuclei templates and the research-scanner
//! lists come as GitHub's `.tar.gz` archives. Only regular files are returned, with their paths;
//! links, devices, and folders are skipped and nothing is ever written to disk. ustar names (with
//! their prefix), GNU long names (`L`), and pax `path` records (`x`) are understood; global pax
//! headers (`g`) are skipped. Every size is bounded.

use std::io::Read;

use crate::Error;

/// A tar block.
const BLOCK: usize = 512;
/// The longest path kept.
pub const MAX_PATH: usize = 4096;
/// The largest metadata record (a long name or a pax header) read.
const MAX_META: u64 = 64 * 1024;

/// One regular file.
#[derive(Debug, PartialEq, Eq)]
pub struct File {
    /// Its path inside the archive, as written (`repo-v1/http/cves/x.yaml`).
    pub path: String,
    /// Its contents.
    pub data: Vec<u8>,
}

/// Reads a tar stream one file at a time.
pub struct Reader<R: Read> {
    inner: R,
    done: bool,
}

fn octal(field: &[u8]) -> Option<u64> {
    // GNU's base-256 form, for sizes past 8 GiB.
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        let mut n: u64 = u64::from(field.first()? & 0x7f);
        for &b in field.get(1..)? {
            n = n.checked_mul(256)?.checked_add(u64::from(b))?;
        }
        return Some(n);
    }
    let text = std::str::from_utf8(field).ok()?;
    let text = text.trim_matches(|c: char| c == '\0' || c == ' ');
    if text.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(text, 8).ok()
}

fn name(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(field.get(..end).unwrap_or_default()).into_owned()
}

/// A pax header's `path` record (`<len> path=<value>\n`).
fn pax_path(data: &[u8]) -> Option<String> {
    let mut rest = data;
    while !rest.is_empty() {
        let space = rest.iter().position(|&b| b == b' ')?;
        let len: usize = std::str::from_utf8(rest.get(..space)?).ok()?.parse().ok()?;
        let record = rest.get(space.checked_add(1)?..len)?;
        let record = record.strip_suffix(b"\n").unwrap_or(record);
        if let Some(value) = record.strip_prefix(b"path=") {
            return Some(String::from_utf8_lossy(value).into_owned());
        }
        rest = rest.get(len..)?;
    }
    None
}

impl<R: Read> Reader<R> {
    /// A reader of `inner`.
    pub fn new(inner: R) -> Reader<R> {
        Reader { inner, done: false }
    }

    fn block(&mut self) -> Result<Option<[u8; BLOCK]>, Error> {
        let mut block = [0u8; BLOCK];
        let mut filled = 0usize;
        while filled < BLOCK {
            let n = self
                .inner
                .read(block.get_mut(filled..).unwrap_or_default())
                .map_err(|_| Error::Malformed("tar read"))?;
            if n == 0 {
                return if filled == 0 {
                    Ok(None)
                } else {
                    Err(Error::Truncated)
                };
            }
            filled = filled.saturating_add(n);
        }
        Ok(Some(block))
    }

    /// Reads `size` bytes and the padding after them; keeps them if `keep`.
    fn body(&mut self, size: u64, keep: bool) -> Result<Vec<u8>, Error> {
        let padded = size.div_ceil(BLOCK as u64).saturating_mul(BLOCK as u64);
        let mut data = Vec::new();
        if keep {
            data.reserve(usize::try_from(size).map_err(|_| Error::TooLarge("tar entry"))?);
        }
        let mut taken = (&mut self.inner).take(padded);
        if keep {
            let mut limited = (&mut taken).take(size);
            limited
                .read_to_end(&mut data)
                .map_err(|_| Error::Malformed("tar read"))?;
        }
        let rest = std::io::copy(&mut taken, &mut std::io::sink())
            .map_err(|_| Error::Malformed("tar read"))?;
        let read = u64::try_from(data.len())
            .unwrap_or(u64::MAX)
            .saturating_add(rest);
        if read != padded {
            return Err(Error::Truncated);
        }
        Ok(data)
    }

    /// The next regular file of at most `max_size` bytes (larger ones are skipped), or `None` at
    /// the end.
    pub fn next_file(&mut self, max_size: u64) -> Result<Option<File>, Error> {
        let mut long_name: Option<String> = None;
        while !self.done {
            let Some(header) = self.block()? else {
                self.done = true;
                break;
            };
            if header.iter().all(|&b| b == 0) {
                // Two zero blocks end the archive; one is enough to stop.
                self.done = true;
                break;
            }
            let field = |from: usize, len: usize| header.get(from..from.saturating_add(len));
            let stored: u64 = field(148, 8)
                .and_then(octal)
                .ok_or(Error::Malformed("tar checksum"))?;
            let sum: u64 = header
                .iter()
                .enumerate()
                .map(|(i, &b)| {
                    if (148..156).contains(&i) {
                        32
                    } else {
                        u64::from(b)
                    }
                })
                .sum();
            if sum != stored {
                return Err(Error::Malformed("tar checksum"));
            }
            let size = field(124, 12)
                .and_then(octal)
                .ok_or(Error::Malformed("tar size"))?;
            let kind = header.get(156).copied().unwrap_or(0);
            match kind {
                b'L' | b'x' => {
                    if size > MAX_META {
                        return Err(Error::TooLarge("tar header"));
                    }
                    let data = self.body(size, true)?;
                    let path = if kind == b'L' {
                        Some(name(&data))
                    } else {
                        pax_path(&data)
                    };
                    if path.is_some() {
                        long_name = path;
                    }
                }
                b'0' | 0 => {
                    let mut path = if let Some(p) = long_name.take() {
                        p
                    } else {
                        let base = name(field(0, 100).unwrap_or_default());
                        let ustar = field(257, 5) == Some(b"ustar".as_slice());
                        let prefix = if ustar {
                            name(field(345, 155).unwrap_or_default())
                        } else {
                            String::new()
                        };
                        if prefix.is_empty() {
                            base
                        } else {
                            format!("{prefix}/{base}")
                        }
                    };
                    if path.len() > MAX_PATH {
                        path.truncate(
                            (0..=MAX_PATH)
                                .rev()
                                .find(|&i| path.is_char_boundary(i))
                                .unwrap_or(0),
                        );
                    }
                    let keep = size <= max_size;
                    let data = self.body(size, keep)?;
                    if keep {
                        return Ok(Some(File { path, data }));
                    }
                }
                _ => {
                    long_name = None;
                    self.body(size, false)?;
                }
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use super::*;

    /// A header block for `path` of `size` bytes and type `kind`.
    pub fn header(path: &str, size: usize, kind: u8) -> Vec<u8> {
        let mut h = vec![0u8; BLOCK];
        h[..path.len().min(100)].copy_from_slice(&path.as_bytes()[..path.len().min(100)]);
        h[100..108].copy_from_slice(b"0000644\0");
        h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        h[136..148].copy_from_slice(b"00000000000\0");
        h[156] = kind;
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        h
    }

    fn entry(out: &mut Vec<u8>, path: &str, data: &[u8], kind: u8) {
        out.extend(header(path, data.len(), kind));
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(BLOCK) * BLOCK, 0);
    }

    #[test]
    fn files_long_names_and_skips() {
        let mut tar = Vec::new();
        entry(&mut tar, "pax_global_header", b"52 comment=abc\n", b'g');
        entry(&mut tar, "repo/", b"", b'5');
        entry(&mut tar, "repo/a.txt", b"hello", b'0');
        entry(&mut tar, "repo/link", b"", b'2');
        let long = format!("repo/{}/b.yaml", "d".repeat(120));
        let record = format!("path={long}\n");
        let pax = format!("{} {record}", record.len() + 4);
        entry(&mut tar, "PaxHeader", pax.as_bytes(), b'x');
        entry(&mut tar, "truncated-name", b"id: x\n", b'0');
        entry(&mut tar, "repo/big.bin", &[7u8; 1000], b'0');
        entry(&mut tar, "repo/c.txt", b"", b'0');
        tar.extend([0u8; 1024]);
        let mut r = Reader::new(&tar[..]);
        let mut got = Vec::new();
        while let Some(f) = r.next_file(100).unwrap() {
            got.push((f.path, f.data));
        }
        assert_eq!(
            got,
            [
                ("repo/a.txt".to_owned(), b"hello".to_vec()),
                (long, b"id: x\n".to_vec()),
                ("repo/c.txt".to_owned(), Vec::new()),
            ]
        );
    }

    #[test]
    fn bad_archives_are_errors() {
        let mut tar = Vec::new();
        entry(&mut tar, "a", b"hello", b'0');
        let mut bad = tar.clone();
        bad[0] = b'b';
        assert!(Reader::new(&bad[..]).next_file(100).is_err());
        let cut = &tar[..BLOCK + 2];
        assert_eq!(Reader::new(cut).next_file(100), Err(Error::Truncated));
        assert_eq!(Reader::new(&[][..]).next_file(100), Ok(None));
    }

    proptest::proptest! {
        #[test]
        fn never_panics(bytes: Vec<u8>) {
            let mut r = Reader::new(&bytes[..]);
            for _ in 0..8 {
                if !matches!(r.next_file(1 << 20), Ok(Some(_))) {
                    break;
                }
            }
        }
    }
}
