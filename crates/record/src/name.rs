//! Sensor names and segment file names (spec 09 §1, §3; D-017). Every name here is built from the
//! clock, the configuration's sensor id, and fixed words, never from traffic data (D-039).

use std::fmt;
use std::path::{Path, PathBuf};

use crate::time::{Segment, SegmentLength, UtcMinute};

/// The longest sensor id (spec 09 §1).
pub const SENSOR_ID_MAX: usize = 32;

/// A sensor id: 1 to 32 characters from `[a-z0-9-]`, not starting or ending with `-`. It names
/// the sensor's folders, so it can never contain a path separator or a dot.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SensorId(String);

impl SensorId {
    /// The id, if `text` is a valid one.
    pub fn new(text: &str) -> Option<SensorId> {
        let valid = !text.is_empty()
            && text.len() <= SENSOR_ID_MAX
            && text
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !text.starts_with('-')
            && !text.ends_with('-');
        valid.then(|| SensorId(text.to_owned()))
    }

    /// The default id from a host name: lowercased, every other character replaced by `-`, runs of
    /// `-` collapsed, trimmed, and cut to 32 characters; `sensor` if nothing is left.
    pub fn from_host_name(host: &str) -> SensorId {
        let mut id = String::new();
        for c in host.chars() {
            let c = c.to_ascii_lowercase();
            let c = if c.is_ascii_lowercase() || c.is_ascii_digit() {
                c
            } else {
                '-'
            };
            if c == '-' && (id.is_empty() || id.ends_with('-')) {
                continue;
            }
            if id.len() == SENSOR_ID_MAX {
                break;
            }
            id.push(c);
        }
        while id.ends_with('-') {
            id.pop();
        }
        SensorId::new(&id).unwrap_or_else(|| SensorId("sensor".to_owned()))
    }

    /// The id as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SensorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What wrote a segment file (spec 09 §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Source {
    /// `driveby-listen`'s events (JSON Lines).
    Listen,
    /// `driveby-capture`'s packets (pcapng).
    Capture,
    /// `driveby-capture`'s statistics (JSON Lines).
    CaptureStats,
    /// `driveby-emulate`'s events (JSON Lines, later: R-025).
    Emulate,
}

impl Source {
    /// Every source.
    pub const ALL: [Source; 4] = [
        Source::Listen,
        Source::Capture,
        Source::CaptureStats,
        Source::Emulate,
    ];

    /// The source's word in file names.
    pub const fn word(self) -> &'static str {
        match self {
            Source::Listen => "listen",
            Source::Capture => "capture",
            Source::CaptureStats => "capture-stats",
            Source::Emulate => "emulate",
        }
    }

    /// The file extension of its segments, without the state suffix.
    pub const fn extension(self) -> &'static str {
        match self {
            Source::Capture => "pcapng",
            Source::Listen | Source::CaptureStats | Source::Emulate => "jsonl",
        }
    }
}

/// A segment file's state, shown by its suffix (spec 09 §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileState {
    /// `.part`: being written.
    Part,
    /// No suffix: closed, waiting to be sealed.
    Closed,
    /// `.zst`: compressed and verified by `driveby seal`.
    Sealed,
}

impl FileState {
    /// Every state.
    pub const ALL: [FileState; 3] = [FileState::Part, FileState::Closed, FileState::Sealed];

    /// The suffix after the extension, with its dot, or nothing.
    pub const fn suffix(self) -> &'static str {
        match self {
            FileState::Part => ".part",
            FileState::Closed => "",
            FileState::Sealed => ".zst",
        }
    }
}

/// The largest restart number in a file name (spec 09 §3): a sensor started more often than this
/// within one segment writes nothing more to it.
pub const MAX_RESTART: u32 = 99;

/// Everything a segment file's name says:
/// `<YYYYMMDD>T<HHMM>Z_<length>_<source>[_<n>].<ext>[.part|.zst]`, where `_<n>` (2 to 99) appears
/// only when the sensor was restarted within the segment and the earlier file already existed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SegmentName {
    /// The segment.
    pub segment: Segment,
    /// What wrote it.
    pub source: Source,
    /// 1 for the first file of the segment, 2 or more after a restart.
    pub restart: u32,
    /// The file's state.
    pub state: FileState,
}

impl SegmentName {
    /// The file name.
    pub fn file_name(&self) -> String {
        let t = self.segment.start_utc();
        let restart = if self.restart > 1 {
            format!("_{}", self.restart)
        } else {
            String::new()
        };
        format!(
            "{:04}{:02}{:02}T{:02}{:02}Z_{}_{}{}.{}{}",
            t.year,
            t.month,
            t.day,
            t.hour,
            t.minute,
            self.segment.length().label(),
            self.source.word(),
            restart,
            self.source.extension(),
            self.state.suffix()
        )
    }

    /// The hour folder below a sensor's `raw/<sensor>/` folder: `YYYY/MM/DD/HH`.
    pub fn hour_dir(&self) -> PathBuf {
        let t = self.segment.start_utc();
        PathBuf::from(format!(
            "{:04}/{:02}/{:02}/{:02}",
            t.year, t.month, t.day, t.hour
        ))
    }

    /// The file's path below `sensor_dir` (`<data_dir>/raw/<sensor>`).
    pub fn path_in(&self, sensor_dir: &Path) -> PathBuf {
        sensor_dir.join(self.hour_dir()).join(self.file_name())
    }

    /// The same name in another state.
    #[must_use]
    pub const fn with_state(self, state: FileState) -> SegmentName {
        SegmentName { state, ..self }
    }

    /// Reads a file name, accepting exactly the names [`SegmentName::file_name`] writes.
    pub fn parse(name: &str) -> Option<SegmentName> {
        let (time, rest) = name.split_once('_')?;
        let (length, rest) = rest.split_once('_')?;
        let length = SegmentLength::from_label(length)?;
        let start = parse_start(time)?;
        if start % length.micros() != 0 {
            return None;
        }
        let (stem, state) = if let Some(stem) = rest.strip_suffix(FileState::Part.suffix()) {
            (stem, FileState::Part)
        } else if let Some(stem) = rest.strip_suffix(FileState::Sealed.suffix()) {
            (stem, FileState::Sealed)
        } else {
            (rest, FileState::Closed)
        };
        let (word, extension) = stem.rsplit_once('.')?;
        let (word, restart) = match word.rsplit_once('_') {
            Some((word, n)) => (word, n.parse().ok()?),
            None => (word, 1),
        };
        if !(1..=MAX_RESTART).contains(&restart) {
            return None;
        }
        let source = Source::ALL.into_iter().find(|s| s.word() == word)?;
        if source.extension() != extension {
            return None;
        }
        // Only exactly what `file_name` writes (no leading zeros, signs, or `_1`).
        let parsed = SegmentName {
            segment: crate::time::Segment::containing(start, length),
            source,
            restart,
            state,
        };
        (parsed.file_name() == name).then_some(parsed)
    }
}

fn parse_start(time: &str) -> Option<u64> {
    // `YYYYMMDDTHHMMZ`
    let bytes = time.as_bytes();
    if bytes.len() != 14
        || bytes.get(8) != Some(&b'T')
        || bytes.get(13) != Some(&b'Z')
        || !time
            .bytes()
            .enumerate()
            .all(|(i, b)| i == 8 || i == 13 || b.is_ascii_digit())
    {
        return None;
    }
    let number = |range: std::ops::Range<usize>| time.get(range)?.parse::<u32>().ok();
    UtcMinute {
        year: number(0..4)?,
        month: number(4..6)?,
        day: number(6..8)?,
        hour: number(9..11)?,
        minute: number(11..13)?,
    }
    .to_micros()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::{SegmentLength, UtcMinute};

    fn segment() -> Segment {
        let start = UtcMinute {
            year: 2026,
            month: 12,
            day: 18,
            hour: 14,
            minute: 15,
        }
        .to_micros()
        .unwrap();
        Segment::containing(start, SegmentLength::M5)
    }

    #[test]
    fn names_match_the_folder_schema() {
        let name = SegmentName {
            segment: segment(),
            source: Source::Listen,
            restart: 1,
            state: FileState::Sealed,
        };
        assert_eq!(name.file_name(), "20261218T1415Z_5m_listen.jsonl.zst");
        assert_eq!(
            name.path_in(Path::new("/var/lib/driveby/raw/vps1")),
            Path::new("/var/lib/driveby/raw/vps1/2026/12/18/14/20261218T1415Z_5m_listen.jsonl.zst")
        );
        let restarted = SegmentName {
            source: Source::CaptureStats,
            restart: 3,
            state: FileState::Part,
            ..name
        };
        assert_eq!(
            restarted.file_name(),
            "20261218T1415Z_5m_capture-stats_3.jsonl.part"
        );
        assert_eq!(
            name.with_state(FileState::Closed).file_name(),
            "20261218T1415Z_5m_listen.jsonl"
        );
    }

    #[test]
    fn every_name_parses_back() {
        for source in Source::ALL {
            for state in FileState::ALL {
                for restart in [1, 2, 10, 99] {
                    for length in SegmentLength::ALL {
                        let name = SegmentName {
                            segment: Segment::containing(segment().start(), length),
                            source,
                            restart,
                            state,
                        };
                        assert_eq!(
                            SegmentName::parse(&name.file_name()),
                            Some(name),
                            "{}",
                            name.file_name()
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn other_names_are_refused() {
        for bad in [
            "",
            "20261218T1415Z_5m_listen.pcapng",
            "20261218T1415Z_5m_listen_1.jsonl",
            "20261218T1415Z_5m_listen_02.jsonl",
            "20261218T1415Z_5m_listen_100.jsonl",
            "20261218T1415Z_5m_listen_+2.jsonl",
            "20261218T1417Z_5m_listen.jsonl",
            "20261218T1415Z_7m_listen.jsonl",
            "20261218T1415Z_5m_listen.jsonl.gz",
            "20261218T1415Z_5m_listen.jsonl.part.zst",
            "20261232T1415Z_5m_listen.jsonl",
            "2026121xT1415Z_5m_listen.jsonl",
            "20261218T1415Z_5m_../../etc.jsonl",
            "20261218T1415Z_5m_listen.jsonl ",
        ] {
            assert_eq!(SegmentName::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn sensor_ids() {
        assert!(SensorId::new("vps1").is_some());
        assert!(SensorId::new("home-pi-4").is_some());
        for bad in ["", "-a", "a-", "A", "a.b", "a/b", "..", &"a".repeat(33)] {
            assert_eq!(SensorId::new(bad), None, "{bad:?}");
        }
        assert_eq!(
            SensorId::from_host_name("Web-01.Example.COM").as_str(),
            "web-01-example-com"
        );
        assert_eq!(SensorId::from_host_name("--..--").as_str(), "sensor");
        assert_eq!(SensorId::from_host_name(&"x".repeat(40)).as_str().len(), 32);
        assert_eq!(SensorId::from_host_name("café").as_str(), "caf");
    }
}
