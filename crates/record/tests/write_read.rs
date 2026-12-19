//! The writer and the reader together (spec 18 §1–2): rotation at segment boundaries, restarts
//! within a segment, the clock going backwards, torn last lines, and any event sequence round
//! tripping.

// Test helpers may unwrap and index like the tests themselves (clippy.toml covers only `#[test]`).
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::naive_bytecount)]

use std::fs;
use std::io::BufReader;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use driveby_record::event::{Bytes, Dgram, Event, Limits};
use driveby_record::name::{FileState, SegmentName};
use driveby_record::time::{MICROS_PER_SECOND, UtcMinute};
use driveby_record::{JsonlWriter, SegmentLength, SegmentReader, Source, WriteError};
use proptest::prelude::*;

fn temp_dir(test: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "record-{test}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn at(hour: u32, minute: u32, second: u64) -> u64 {
    UtcMinute {
        year: 2026,
        month: 12,
        day: 18,
        hour,
        minute,
    }
    .to_micros()
    .unwrap()
        + second * MICROS_PER_SECOND
}

fn dgram(ts: u64, data: &[u8]) -> Event {
    Event::Dgram(Dgram {
        v: 1,
        ts,
        seq: 99,
        src: "192.0.2.1".parse::<IpAddr>().unwrap(),
        sport: 1234,
        dst: "198.51.100.7".parse::<IpAddr>().unwrap(),
        dport: 123,
        data: Bytes(data.to_vec()),
        len: data.len() as u64,
        truncated: false,
        omitted: None,
    })
}

fn read_all(path: &Path) -> (Vec<Event>, driveby_record::ReadCounts) {
    let mut reader = SegmentReader::new(BufReader::new(fs::File::open(path).unwrap()));
    let events = reader.by_ref().map(Result::unwrap).collect();
    (events, reader.counts())
}

fn files(dir: &Path) -> Vec<String> {
    let mut names = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(d).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                names.push(path.strip_prefix(dir).unwrap().display().to_string());
            }
        }
    }
    names.sort();
    names
}

#[test]
fn segments_rotate_at_the_boundary_and_close_on_request() {
    let dir = temp_dir("rotate");
    let mut writer = JsonlWriter::new(dir.clone(), Source::Listen, SegmentLength::M5);
    for second in [0, 1, 299] {
        writer
            .write(&mut dgram(at(14, 15, second), b"a"), at(14, 15, second))
            .unwrap();
    }
    assert_eq!(
        files(&dir),
        ["2026/12/18/14/20261218T1415Z_5m_listen.jsonl.part"]
    );
    // The first write after the boundary closes the old file and opens the next.
    writer
        .write(&mut dgram(at(14, 20, 0), b"b"), at(14, 20, 0))
        .unwrap();
    // The hour changes: a new folder.
    assert_eq!(
        writer
            .rotate_if_due(at(15, 0, 3))
            .unwrap()
            .map(|n| n.file_name()),
        Some("20261218T1420Z_5m_listen.jsonl".to_owned())
    );
    writer
        .write(&mut dgram(at(15, 0, 3), b"c"), at(15, 0, 3))
        .unwrap();
    writer.close().unwrap();
    assert_eq!(
        files(&dir),
        [
            "2026/12/18/14/20261218T1415Z_5m_listen.jsonl",
            "2026/12/18/14/20261218T1420Z_5m_listen.jsonl",
            "2026/12/18/15/20261218T1500Z_5m_listen.jsonl",
        ]
    );
    let (events, counts) = read_all(&dir.join("2026/12/18/14/20261218T1415Z_5m_listen.jsonl"));
    assert_eq!(events.iter().map(Event::seq).collect::<Vec<_>>(), [0, 1, 2]);
    assert_eq!(counts.events, 3);
    let (events, _) = read_all(&dir.join("2026/12/18/14/20261218T1420Z_5m_listen.jsonl"));
    assert_eq!(events.iter().map(Event::seq).collect::<Vec<_>>(), [0]);
    let mode = fs::metadata(dir.join("2026/12/18/14/20261218T1420Z_5m_listen.jsonl")).unwrap();
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&mode.permissions()) & 0o777 & !0o640,
        0
    );
}

#[test]
fn a_restart_within_a_segment_takes_the_next_number() {
    let dir = temp_dir("restart");
    for (i, state_after) in [true, false, true].into_iter().enumerate() {
        let mut writer = JsonlWriter::new(dir.clone(), Source::Listen, SegmentLength::M5);
        writer
            .write(&mut dgram(at(14, 16, i as u64), b"x"), at(14, 16, i as u64))
            .unwrap();
        writer.flush().unwrap();
        if state_after {
            writer.close().unwrap();
        } else {
            // A crash: the `.part` file stays behind and must not be reused.
            std::mem::forget(writer);
        }
    }
    assert_eq!(
        files(&dir),
        [
            "2026/12/18/14/20261218T1415Z_5m_listen.jsonl",
            "2026/12/18/14/20261218T1415Z_5m_listen_2.jsonl.part",
            "2026/12/18/14/20261218T1415Z_5m_listen_3.jsonl",
        ]
    );
    for name in files(&dir) {
        let file_name = name.rsplit('/').next().unwrap();
        assert!(SegmentName::parse(file_name).is_some(), "{name}");
    }
}

#[test]
fn a_clock_that_goes_back_keeps_the_open_file() {
    let dir = temp_dir("clock");
    let mut writer = JsonlWriter::new(dir.clone(), Source::Listen, SegmentLength::M5);
    writer
        .write(&mut dgram(at(14, 17, 0), b"a"), at(14, 17, 0))
        .unwrap();
    writer
        .write(&mut dgram(at(14, 5, 0), b"b"), at(14, 5, 0))
        .unwrap();
    assert_eq!(
        writer.current().unwrap().file_name(),
        "20261218T1415Z_5m_listen.jsonl.part"
    );
    // A forward jump closes it at once.
    writer
        .write(&mut dgram(at(18, 0, 0), b"c"), at(18, 0, 0))
        .unwrap();
    writer.close().unwrap();
    assert_eq!(files(&dir).len(), 2);
}

#[test]
fn oversized_events_are_refused_whole() {
    let dir = temp_dir("large");
    let mut writer = JsonlWriter::new(dir.clone(), Source::Listen, SegmentLength::M5);
    let huge = vec![0u8; 800 * 1024];
    assert!(matches!(
        writer.write(&mut dgram(at(14, 15, 0), &huge), at(14, 15, 0)),
        Err(WriteError::TooLarge)
    ));
    assert_eq!(files(&dir), Vec::<String>::new());
}

#[test]
fn hostile_lines_are_skipped_and_counted() {
    let mut input = Vec::new();
    input.extend_from_slice(serde_json::to_string(&dgram(1, b"ok")).unwrap().as_bytes());
    input.extend_from_slice(b"\n\n{\"v\":1,\"t\":\"dgram\",\"\x1b[2J\":1}\n");
    input.extend_from_slice(b"{\"v\":2,\"t\":\"limits\",\"ts\":1,\"seq\":0,\"src\":\"x\"}\n");
    input.extend(std::iter::repeat_n(b'x', (1 << 20) + 5));
    input.push(b'\n');
    input.extend_from_slice(serde_json::to_string(&dgram(2, b"ok")).unwrap().as_bytes());
    input.extend_from_slice(b"\n{\"v\":1,\"t\":\"dg");
    let mut reader = SegmentReader::new(&input[..]);
    let results: Vec<_> = reader.by_ref().collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 2);
    let counts = reader.counts();
    assert_eq!(
        (
            counts.lines,
            counts.events,
            counts.empty,
            counts.invalid,
            counts.too_long,
            counts.torn
        ),
        (6, 2, 1, 2, 1, 1)
    );
    // Errors never quote the line's bytes.
    for error in results.iter().filter_map(|r| r.as_ref().err()) {
        assert!(!error.to_string().contains('\x1b'), "{error}");
    }
}

fn any_event() -> impl Strategy<Value = Event> {
    (
        any::<u64>(),
        proptest::collection::vec(any::<u8>(), 0..300),
        any::<u16>(),
    )
        .prop_map(|(ts, data, n)| {
            if n % 2 == 0 {
                dgram(ts, &data)
            } else {
                Event::Limits(Limits {
                    v: 1,
                    ts,
                    seq: 0,
                    src: String::from_utf8_lossy(&data).into_owned(),
                    max_connections: u64::from(n),
                    per_source: 0,
                    accept_rate: 1,
                    udp_rate: u64::MAX,
                })
            }
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn any_events_round_trip_and_any_cut_reads_every_complete_line(
        events in proptest::collection::vec(any_event(), 1..40),
        cut in any::<prop::sample::Index>(),
    ) {
        let dir = temp_dir("prop");
        let mut writer = JsonlWriter::new(dir.clone(), Source::Listen, SegmentLength::M60);
        let mut written = events.clone();
        for event in &mut written {
            writer.write(event, at(14, 0, 0)).unwrap();
        }
        let name = writer.close().unwrap().unwrap();
        let path = name.path_in(&dir);
        let (read, counts) = read_all(&path);
        prop_assert_eq!(&read, &written);
        prop_assert_eq!(counts.torn, 0);
        prop_assert_eq!(name.state, FileState::Closed);

        let bytes = fs::read(&path).unwrap();
        let cut = cut.index(bytes.len() + 1);
        let complete = bytes[..cut].iter().filter(|&&b| b == b'\n').count();
        let mut reader = SegmentReader::new(&bytes[..cut]);
        let got: Vec<Event> = reader.by_ref().map(Result::unwrap).collect();
        prop_assert_eq!(got.len(), complete);
        prop_assert_eq!(&got[..], &written[..complete]);
        let torn = u64::from(cut > 0 && bytes[cut - 1] != b'\n');
        prop_assert_eq!(reader.counts().torn, torn);
        fs::remove_dir_all(&dir).unwrap();
    }
}
