//! What's new (spec 11 §7, D-072): first-seen sets and bursts.
//!
//! `state/seen/<sensor>/<dimension>.bin` holds a sorted list of 64-bit hashes of every key a
//! dimension has had on that sensor. As each segment is summarized, its keys not in the set are
//! its **novelty** and join the set. Only the keys a segment's summary keeps (its top
//! [`crate::summary::SEGMENT_KEYS`]) are looked at.
//!
//! A **burst** is a key whose count in an hour is at least [`BURST_MIN`] and at least
//! [`BURST_FACTOR`] times the median of the same hour on each of the four weeks before, all four
//! hour rollups being there. Bursts are found as an hour rollup is built (spec 11 says "the
//! segment"; an hour compares like with like whatever the segment length).

use std::collections::BTreeMap;
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::Path;

use driveby_record::Micros;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::summary::{self, Summary};

/// The dimensions with first-seen sets.
pub const SEEN: &[&str] = &[
    "source",
    "asn",
    "http_path",
    "user_agent",
    "ja4",
    "hassh",
    "payload",
    "rule",
    "cve",
    "lan_host",
    "lan_chatter",
];
/// The most hashes a set keeps (64 MiB); past it, keys are no longer added.
pub const MAX_SEEN: usize = 8_000_000;
/// New keys listed per dimension in a segment's summary.
pub const NOVELTY_KEYS: usize = 200;

/// The dimensions bursts are looked for in.
pub const BURSTS: &[&str] = &[
    "port", "protocol", "category", "rule", "cve", "asn", "country", "ja4", "hassh",
];
/// Keys per dimension compared.
const BURST_KEYS: usize = 50;
/// The fewest events a burst has.
pub const BURST_MIN: u64 = 20;
/// How many times the median a burst is.
pub const BURST_FACTOR: u64 = 10;
/// Bursts listed per summary.
pub const MAX_BURSTS: usize = 200;
const WEEK: Micros = 7 * 24 * 3_600_000_000;

/// A key much busier than usual.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Burst {
    /// The dimension.
    pub dimension: String,
    /// The key.
    pub key: String,
    /// The hour it happened in.
    pub hour: Micros,
    /// Its count that hour.
    pub count: u64,
    /// The median of the same hour over the four weeks before.
    pub median: u64,
}

fn hash(key: &str) -> u64 {
    let digest = Sha256::digest(key.as_bytes());
    let mut first = [0u8; 8];
    first.copy_from_slice(digest.get(..8).unwrap_or(&[0; 8]));
    u64::from_le_bytes(first)
}

fn read_set(path: &Path) -> io::Result<Vec<u64>> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let (words, rest) = bytes.as_chunks::<8>();
    if !rest.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a set of hashes",
        ));
    }
    let mut set: Vec<u64> = words.iter().map(|w| u64::from_le_bytes(*w)).collect();
    // A set DriveBy wrote is sorted; one that isn't is put right.
    if !set.is_sorted() {
        set.sort_unstable();
    }
    set.dedup();
    Ok(set)
}

fn write_set(path: &Path, set: &[u64]) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| io::Error::other("no folder"))?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(parent)?;
    let temp = path.with_extension("new");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o640)
        .open(&temp)?;
    let mut bytes = Vec::with_capacity(set.len().saturating_mul(8));
    for h in set {
        bytes.extend_from_slice(&h.to_le_bytes());
    }
    file.write_all(&bytes)?;
    file.sync_all()?;
    std::fs::rename(&temp, path)
}

/// Records the summary's new keys in its novelty list and adds them to the sensor's sets.
pub fn mark(data_dir: &Path, sensor: &str, summary: &mut Summary) -> io::Result<()> {
    let dir = data_dir.join("state/seen").join(sensor);
    for &dimension in SEEN {
        let Some(table) = summary.dimensions.get(dimension) else {
            continue;
        };
        let path = dir.join(format!("{dimension}.bin"));
        let mut set = read_set(&path)?;
        // Oldest first, so the list shows the first new keys.
        let mut keys = table.sorted();
        keys.sort_by(|a, b| a.1.first.cmp(&b.1.first).then_with(|| a.0.cmp(b.0)));
        let mut new = Vec::new();
        let mut added = Vec::new();
        for (key, _) in keys {
            let h = hash(key);
            if set.binary_search(&h).is_err() && !added.contains(&h) {
                if new.len() < NOVELTY_KEYS {
                    new.push(key.clone());
                }
                added.push(h);
            }
        }
        if added.is_empty() {
            continue;
        }
        if set.len() < MAX_SEEN {
            added.truncate(MAX_SEEN - set.len());
            set.extend(added);
            set.sort_unstable();
            write_set(&path, &set)?;
        }
        summary.novelty.insert(dimension.to_owned(), new);
    }
    Ok(())
}

fn median(mut counts: [u64; 4]) -> u64 {
    counts.sort_unstable();
    counts[1].saturating_add(counts[2]).div_ceil(2)
}

/// The bursts of an hour rollup, given the same hour's rollups of the four weeks before (all four
/// needed).
pub fn bursts(hour: &Summary, before: &[Summary]) -> Vec<Burst> {
    let Ok(before) = <&[Summary; 4]>::try_from(before) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for &dimension in BURSTS {
        let Some(table) = hour.dimensions.get(dimension) else {
            continue;
        };
        for (key, row) in table.sorted().into_iter().take(BURST_KEYS) {
            if row.count < BURST_MIN {
                break;
            }
            let counts = before.each_ref().map(|s| {
                s.dimensions
                    .get(dimension)
                    .and_then(|t| t.get(key))
                    .map_or(0, |r| r.count)
            });
            let m = median(counts);
            if row.count >= m.max(1).saturating_mul(BURST_FACTOR) {
                found.push(Burst {
                    dimension: dimension.to_owned(),
                    key: key.clone(),
                    hour: hour.meta.start,
                    count: row.count,
                    median: m,
                });
            }
        }
    }
    // The largest jumps first.
    found.sort_by(|a, b| {
        let ratio = |x: &Burst| x.count / x.median.max(1);
        ratio(b).cmp(&ratio(a)).then_with(|| b.count.cmp(&a.count))
    });
    found.truncate(MAX_BURSTS);
    found
}

/// Reads the same hour of the four weeks before `start` with `path_of`, then finds the bursts.
pub fn bursts_for(hour: &Summary, path_of: impl Fn(Micros) -> std::path::PathBuf) -> Vec<Burst> {
    let before: Vec<Summary> = (1..=4u64)
        .filter_map(|w| hour.meta.start.checked_sub(w * WEEK))
        .filter_map(|t| summary::read(&path_of(t)).ok())
        .collect();
    bursts(hour, &before)
}

/// The novelty lists of a rollup's parts, merged (oldest part first), at most `keys` each.
pub fn merge_novelty(
    ours: &mut BTreeMap<String, Vec<String>>,
    part: &BTreeMap<String, Vec<String>>,
    keys: usize,
) {
    for (dimension, list) in part {
        let mine = ours.entry(dimension.clone()).or_default();
        for key in list {
            if mine.len() >= keys {
                break;
            }
            if !mine.contains(key) {
                mine.push(key.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::summary::tests::{conn, meta};
    use crate::summary::{Builder, Kind};

    const HOUR: Micros = 3_600_000_000;
    const T0: Micros = 1_766_000_000_000_000 - 1_766_000_000_000_000 % HOUR;

    fn summary(start: Micros, conns: &[(&str, u16, usize)]) -> Summary {
        let mut b = Builder::new(meta(Kind::Hour, start, start + HOUR), 300_000_000);
        let mut id = 0u8;
        for (src, port, n) in conns {
            for _ in 0..*n {
                id = id.wrapping_add(1);
                b.add(&conn(id, src, *port, start, b"x"));
            }
        }
        b.finish(start)
    }

    #[test]
    fn first_seen_keys_are_novel_once() {
        let dir = std::env::temp_dir().join(format!("driveby-seen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut a = summary(T0, &[("192.0.2.1", 22, 1), ("192.0.2.2", 23, 1)]);
        mark(&dir, "s", &mut a).unwrap();
        assert_eq!(a.novelty["source"], ["192.0.2.1", "192.0.2.2"]);
        let mut b = summary(T0 + 1, &[("192.0.2.2", 22, 1), ("192.0.2.3", 22, 1)]);
        mark(&dir, "s", &mut b).unwrap();
        assert_eq!(b.novelty["source"], ["192.0.2.3"]);
        let mut c = summary(T0 + 2, &[("192.0.2.3", 22, 1)]);
        mark(&dir, "s", &mut c).unwrap();
        assert!(!c.novelty.contains_key("source"));
        // Another sensor has its own sets.
        let mut d = summary(T0 + 3, &[("192.0.2.3", 22, 1)]);
        mark(&dir, "t", &mut d).unwrap();
        assert_eq!(d.novelty["source"], ["192.0.2.3"]);
        // A damaged set is an error, not an empty set.
        std::fs::write(dir.join("state/seen/s/source.bin"), b"abc").unwrap();
        assert!(mark(&dir, "s", &mut c).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn bursts_need_four_weeks_and_a_large_jump() {
        let hour = summary(T0, &[("192.0.2.1", 23, 40), ("192.0.2.2", 22, 25)]);
        let usual = |w: u64| {
            summary(
                T0 - w * WEEK,
                &[("192.0.2.9", 23, 2), ("192.0.2.9", 22, 10)],
            )
        };
        let before: Vec<Summary> = (1..=4).map(usual).collect();
        let found = bursts(&hour, &before);
        let ports: Vec<(&str, &str, u64, u64)> = found
            .iter()
            .map(|b| (b.dimension.as_str(), b.key.as_str(), b.count, b.median))
            .collect();
        assert!(ports.contains(&("port", "tcp/23", 40, 2)));
        assert!(
            !ports.iter().any(|p| p.1 == "tcp/22"),
            "25 is not 10 times 10"
        );
        assert_eq!(bursts(&hour, &before[..3]), vec![]);
        assert_eq!(median([0, 9, 1, 2]), 2);
    }

    #[test]
    fn novelty_lists_merge_bounded() {
        let mut ours = BTreeMap::new();
        let a = BTreeMap::from([("source".to_owned(), vec!["a".to_owned(), "b".to_owned()])]);
        let b = BTreeMap::from([("source".to_owned(), vec!["b".to_owned(), "c".to_owned()])]);
        merge_novelty(&mut ours, &a, 3);
        merge_novelty(&mut ours, &b, 3);
        assert_eq!(ours["source"], ["a", "b", "c"]);
        merge_novelty(
            &mut ours,
            &BTreeMap::from([("source".to_owned(), vec!["d".to_owned()])]),
            3,
        );
        assert_eq!(ours["source"].len(), 3);
    }
}
