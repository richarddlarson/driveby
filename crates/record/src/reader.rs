//! The reporter's side of the record format (spec 09 §2): a streaming reader of JSON Lines
//! segments that bounds every line, skips and counts what it can't read, and tolerates a torn last
//! line left by a crash.

use std::io::{self, BufRead};

use crate::event::Event;
use crate::writer::MAX_LINE;

/// What a reader skipped, and why.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadCounts {
    /// Complete lines read (including skipped ones).
    pub lines: u64,
    /// Events returned.
    pub events: u64,
    /// Lines longer than [`MAX_LINE`], skipped.
    pub too_long: u64,
    /// Lines that weren't a valid event of a known version, skipped.
    pub invalid: u64,
    /// A last line without its newline (a crash while writing), skipped: 0 or 1.
    pub torn: u64,
    /// Lines that were empty, skipped.
    pub empty: u64,
}

/// Why a line was skipped (the reader always continues with the next line).
#[derive(Debug)]
pub enum ReadError {
    /// The line passed [`MAX_LINE`].
    TooLong {
        /// The line's number, from 1.
        line: u64,
    },
    /// The line wasn't an event of a supported version.
    Invalid {
        /// The line's number, from 1.
        line: u64,
        /// What was wrong (from the JSON decoder, never quoting the line's bytes).
        reason: String,
    },
    /// The file couldn't be read; the reader stops.
    Io(io::Error),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::TooLong { line } => write!(f, "line {line}: longer than {MAX_LINE} bytes"),
            ReadError::Invalid { line, reason } => write!(f, "line {line}: {reason}"),
            ReadError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ReadError {}

/// Reads events from a JSON Lines segment, one line at a time, holding at most one line.
#[derive(Debug)]
pub struct SegmentReader<R> {
    input: R,
    line: Vec<u8>,
    counts: ReadCounts,
    done: bool,
}

impl<R: BufRead> SegmentReader<R> {
    /// A reader of `input` (already decompressed).
    pub fn new(input: R) -> SegmentReader<R> {
        SegmentReader {
            input,
            line: Vec::new(),
            counts: ReadCounts::default(),
            done: false,
        }
    }

    /// What was read and skipped so far.
    pub fn counts(&self) -> ReadCounts {
        self.counts
    }

    /// Reads the next line into `self.line`, up to [`MAX_LINE`] bytes. Returns whether the line
    /// ended with a newline, whether it was too long, or `None` at the end of the input.
    fn next_line(&mut self) -> io::Result<Option<(bool, bool)>> {
        self.line.clear();
        let mut too_long = false;
        loop {
            let buffer = match self.input.fill_buf() {
                Ok(buffer) => buffer,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if buffer.is_empty() {
                if self.line.is_empty() && !too_long {
                    return Ok(None);
                }
                return Ok(Some((false, too_long)));
            }
            let (chunk, found) = match buffer.iter().position(|&b| b == b'\n') {
                Some(at) => (buffer.get(..=at).unwrap_or(buffer), true),
                None => (buffer, false),
            };
            let used = chunk.len();
            if !too_long {
                if self.line.len() + used > MAX_LINE {
                    too_long = true;
                    self.line.clear();
                } else {
                    self.line.extend_from_slice(chunk);
                }
            }
            self.input.consume(used);
            if found {
                return Ok(Some((true, too_long)));
            }
        }
    }
}

impl<R: BufRead> Iterator for SegmentReader<R> {
    type Item = Result<Event, ReadError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.done {
                return None;
            }
            let (complete, too_long) = match self.next_line() {
                Ok(Some(line)) => line,
                Ok(None) => {
                    self.done = true;
                    return None;
                }
                Err(e) => {
                    self.done = true;
                    return Some(Err(ReadError::Io(e)));
                }
            };
            if !complete {
                // A torn last line: written by a sensor that stopped mid-write. Not an error.
                self.counts.torn += 1;
                self.done = true;
                return None;
            }
            self.counts.lines += 1;
            let number = self.counts.lines;
            if too_long {
                self.counts.too_long += 1;
                return Some(Err(ReadError::TooLong { line: number }));
            }
            let text = self.line.strip_suffix(b"\n").unwrap_or(&self.line);
            if text.is_empty() {
                self.counts.empty += 1;
                continue;
            }
            return Some(match serde_json::from_slice::<Event>(text) {
                Ok(event) if event.version() == crate::SCHEMA_VERSION => {
                    self.counts.events += 1;
                    Ok(event)
                }
                Ok(event) => {
                    self.counts.invalid += 1;
                    Err(ReadError::Invalid {
                        line: number,
                        reason: format!("unsupported record version {}", event.version()),
                    })
                }
                Err(e) => {
                    self.counts.invalid += 1;
                    Err(ReadError::Invalid {
                        line: number,
                        // serde_json's messages name the field or the position, and quote at most
                        // an unknown field's name or variant, which the caller escapes (D-039).
                        reason: e.to_string(),
                    })
                }
            });
        }
    }
}
