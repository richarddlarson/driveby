//! Mergeable counters for summaries (spec 09 §6, D-019, D-062): a `HyperLogLog` distinct count and a
//! bounded top-K table whose totals stay exact.
//!
//! The `HyperLogLog` uses Ertl's improved estimator ("New cardinality estimation algorithms for
//! `HyperLogLog` sketches", 2017), which is accurate over the whole range without empirical bias
//! tables. Small sketches are sparse (a sorted list of registers), so a key seen from three
//! sources costs twelve bytes, not a dense array. Hashes are SHA-256 based, so sketches written by
//! one version of DriveBy merge with those of any other.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use driveby_record::Micros;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};

/// The precision of the totals' distinct-source count: 16,384 registers, about 0.8 % error.
pub const TOTAL_PRECISION: u8 = 14;
/// The precision of each table row's distinct-source count: 1,024 registers, about 3.3 % error.
pub const ROW_PRECISION: u8 = 10;

/// A stable 64-bit hash of an address, the same in every version and on every machine.
pub fn address_hash(address: IpAddr) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(b"driveby address\0");
    match address.to_canonical() {
        IpAddr::V4(v4) => hasher.update(v4.octets()),
        IpAddr::V6(v6) => hasher.update(v6.octets()),
    }
    let digest = hasher.finalize();
    let mut first = [0u8; 8];
    first.copy_from_slice(digest.get(..8).unwrap_or(&[0; 8]));
    u64::from_be_bytes(first)
}

/// A `HyperLogLog` sketch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hll {
    p: u8,
    registers: Registers,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Registers {
    /// `index << 6 | rank`, sorted by index, one entry per index.
    Sparse(Vec<u32>),
    /// One byte per register.
    Dense(Vec<u8>),
}

impl Hll {
    /// An empty sketch with `2^p` registers (`p` from 4 to 18).
    pub fn new(p: u8) -> Hll {
        Hll {
            p: p.clamp(4, 18),
            registers: Registers::Sparse(Vec::new()),
        }
    }

    fn m(&self) -> usize {
        1 << self.p
    }

    /// The largest rank: the hash bits below the index, plus one.
    fn max_rank(&self) -> u8 {
        64 - self.p + 1
    }

    /// Adds a hashed item.
    pub fn insert(&mut self, hash: u64) {
        let index = u32::try_from(hash >> (64 - u32::from(self.p))).unwrap_or(0);
        let rest = hash << self.p;
        let rank = u8::try_from(rest.leading_zeros() + 1)
            .unwrap_or(u8::MAX)
            .min(self.max_rank());
        self.set(index, rank);
    }

    fn set(&mut self, index: u32, rank: u8) {
        match &mut self.registers {
            Registers::Dense(registers) => {
                if let Some(r) = registers.get_mut(index as usize) {
                    *r = (*r).max(rank);
                }
            }
            Registers::Sparse(entries) => {
                match entries.binary_search_by_key(&index, |e| e >> 6) {
                    Ok(i) => {
                        if let Some(e) = entries.get_mut(i)
                            && u32::from(rank) > *e & 63
                        {
                            *e = index << 6 | u32::from(rank);
                        }
                    }
                    Err(i) => entries.insert(i, index << 6 | u32::from(rank)),
                }
                // Dense is smaller once a quarter of the registers are set.
                if entries.len() * 4 >= self.m() {
                    self.densify();
                }
            }
        }
    }

    fn densify(&mut self) {
        if let Registers::Sparse(entries) = &self.registers {
            let mut dense = vec![0u8; self.m()];
            for e in entries {
                if let Some(r) = dense.get_mut((e >> 6) as usize) {
                    *r = u8::try_from(e & 63).unwrap_or(0);
                }
            }
            self.registers = Registers::Dense(dense);
        }
    }

    /// Adds every item of `other`. Both must have the same precision; a different one is reported.
    pub fn merge(&mut self, other: &Hll) -> Result<(), String> {
        if self.p != other.p {
            return Err(format!(
                "sketches of precision {} and {} don't merge",
                self.p, other.p
            ));
        }
        match &other.registers {
            Registers::Sparse(entries) => {
                for e in entries {
                    self.set(e >> 6, u8::try_from(e & 63).unwrap_or(0));
                }
            }
            Registers::Dense(theirs) => {
                self.densify();
                if let Registers::Dense(ours) = &mut self.registers {
                    for (a, b) in ours.iter_mut().zip(theirs) {
                        *a = (*a).max(*b);
                    }
                }
            }
        }
        Ok(())
    }

    /// How many registers hold each rank (index 0 to `max_rank`).
    #[cfg_attr(not(test), expect(dead_code, reason = "the reports read it (R-016)"))]
    fn histogram(&self) -> Vec<u32> {
        let mut counts = vec![0u32; usize::from(self.max_rank()) + 1];
        let mut set = 0u32;
        let mut add = |rank: usize| {
            if let Some(c) = counts.get_mut(rank) {
                *c += 1;
            }
        };
        match &self.registers {
            Registers::Sparse(entries) => {
                for e in entries {
                    add((e & 63) as usize);
                    set += 1;
                }
                // Sparse entries never hold rank 0.
                if let Some(c) = counts.first_mut() {
                    *c += u32::try_from(self.m()).unwrap_or(0) - set;
                }
            }
            Registers::Dense(registers) => {
                for r in registers {
                    add(usize::from(*r));
                }
            }
        }
        counts
    }

    /// The estimated number of distinct items.
    #[cfg_attr(not(test), expect(dead_code, reason = "the reports read it (R-016)"))]
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "the estimate is finite, non-negative, and far below 2^64"
    )]
    pub fn estimate(&self) -> u64 {
        let counts = self.histogram();
        let m = f64::from(u32::try_from(self.m()).unwrap_or(0));
        let q = usize::from(self.max_rank()) - 1;
        let at = |k: usize| f64::from(counts.get(k).copied().unwrap_or(0));
        let mut z = m * tau(1.0 - at(q + 1) / m);
        for k in (1..=q).rev() {
            z = f64::midpoint(z, at(k));
        }
        z += m * sigma(at(0) / m);
        let alpha = 1.0 / (2.0 * std::f64::consts::LN_2);
        let estimate = alpha * m * m / z;
        if estimate.is_finite() {
            estimate.round() as u64
        } else {
            0
        }
    }
}

#[allow(
    clippy::float_cmp,
    reason = "the series ends when adding a term no longer changes it"
)]
#[cfg_attr(not(test), expect(dead_code, reason = "the reports read it (R-016)"))]
fn sigma(mut x: f64) -> f64 {
    if x >= 1.0 {
        return f64::INFINITY;
    }
    let mut y = 1.0;
    let mut z = x;
    loop {
        x *= x;
        let before = z;
        z += x * y;
        y += y;
        if z == before {
            return z;
        }
    }
}

#[allow(
    clippy::float_cmp,
    reason = "the series ends when adding a term no longer changes it"
)]
#[cfg_attr(not(test), expect(dead_code, reason = "the reports read it (R-016)"))]
fn tau(mut x: f64) -> f64 {
    if x <= 0.0 || x >= 1.0 {
        return 0.0;
    }
    let mut y = 1.0;
    let mut z = 1.0 - x;
    loop {
        x = x.sqrt();
        let before = z;
        y *= 0.5;
        z -= (1.0 - x).powi(2) * y;
        if z == before {
            return z / 3.0;
        }
    }
}

/// A sketch as stored: `{"p":10,"sparse":[…]}` or `{"p":14,"dense":"<base64>"}`.
#[derive(Serialize, Deserialize)]
struct HllFile {
    p: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sparse: Option<Vec<u32>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dense: Option<String>,
}

impl Serialize for Hll {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let file = match &self.registers {
            Registers::Sparse(entries) => HllFile {
                p: self.p,
                sparse: Some(entries.clone()),
                dense: None,
            },
            Registers::Dense(registers) => HllFile {
                p: self.p,
                sparse: None,
                dense: Some(STANDARD.encode(registers)),
            },
        };
        file.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Hll {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let file = HllFile::deserialize(deserializer)?;
        if !(4..=18).contains(&file.p) {
            return Err(D::Error::custom("a sketch's precision is 4 to 18"));
        }
        let mut hll = Hll::new(file.p);
        let max_rank = u32::from(hll.max_rank());
        match (file.sparse, file.dense) {
            (Some(entries), None) => {
                let in_order = entries
                    .windows(2)
                    .all(|w| matches!(w, [a, b] if a >> 6 < b >> 6));
                let valid = entries
                    .iter()
                    .all(|e| (e >> 6) < (1 << file.p) && (1..=max_rank).contains(&(e & 63)));
                if !in_order || !valid {
                    return Err(D::Error::custom("invalid sparse sketch"));
                }
                hll.registers = Registers::Sparse(entries);
            }
            (None, Some(text)) => {
                let registers = STANDARD
                    .decode(text.as_bytes())
                    .map_err(|_| D::Error::custom("invalid base64 in a sketch"))?;
                if registers.len() != hll.m() || registers.iter().any(|r| u32::from(*r) > max_rank)
                {
                    return Err(D::Error::custom("invalid dense sketch"));
                }
                hll.registers = Registers::Dense(registers);
            }
            _ => return Err(D::Error::custom("a sketch is sparse or dense")),
        }
        Ok(hll)
    }
}

/// Longer keys are cut to this many bytes (at a character boundary) and marked with `…`.
pub const MAX_KEY: usize = 1024;

/// A key as a table stores it.
pub fn key(text: &str) -> String {
    if text.len() <= MAX_KEY {
        return text.to_owned();
    }
    let mut end = MAX_KEY;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", text.get(..end).unwrap_or_default())
}

/// The counters of one key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    /// Events.
    pub count: u64,
    /// Payload bytes.
    pub bytes: u64,
    /// The first event's time.
    pub first: Micros,
    /// The last event's time.
    pub last: Micros,
    /// Distinct sources.
    pub sources: Hll,
}

impl Row {
    fn new() -> Row {
        Row {
            count: 0,
            bytes: 0,
            first: Micros::MAX,
            last: 0,
            sources: Hll::new(ROW_PRECISION),
        }
    }

    /// Counts one event.
    pub fn add(&mut self, at: Micros, bytes: u64, source: u64) {
        self.count += 1;
        self.bytes = self.bytes.saturating_add(bytes);
        self.first = self.first.min(at);
        self.last = self.last.max(at);
        self.sources.insert(source);
    }

    fn merge(&mut self, other: &Row) {
        self.count = self.count.saturating_add(other.count);
        self.bytes = self.bytes.saturating_add(other.bytes);
        self.first = self.first.min(other.first);
        self.last = self.last.max(other.last);
        // Every row has the same precision.
        let _ = self.sources.merge(&other.sources);
    }
}

/// A key and its counters, as stored (a list, not an object: keys come from traffic, and a list
/// can't collide with anything a report's JavaScript treats specially).
#[derive(Serialize, Deserialize)]
struct KeyedRow {
    key: String,
    #[serde(flatten)]
    row: Row,
}

/// Counters by key, at most `K` keys; the rest are added to `other`, so totals stay exact.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Table {
    rows: HashMap<String, Row>,
    other: Option<Row>,
}

impl Table {
    /// Counts one event for `key`.
    pub fn add(&mut self, key_text: &str, at: Micros, bytes: u64, source: u64) {
        if let Some(row) = self.rows.get_mut(key_text) {
            row.add(at, bytes, source);
        } else {
            let mut row = Row::new();
            row.add(at, bytes, source);
            self.rows.insert(key(key_text), row);
        }
    }

    /// Adds another table's counts (then [`Table::truncate`] bounds it again).
    pub fn merge(&mut self, other: &Table) {
        for (k, row) in &other.rows {
            self.rows
                .entry(k.clone())
                .and_modify(|r| r.merge(row))
                .or_insert_with(|| row.clone());
        }
        if let Some(theirs) = &other.other {
            self.other.get_or_insert_with(Row::new).merge(theirs);
        }
    }

    /// The rows, largest count first (ties by key).
    pub fn sorted(&self) -> Vec<(&String, &Row)> {
        let mut rows: Vec<_> = self.rows.iter().collect();
        rows.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| a.0.cmp(b.0)));
        rows
    }

    /// Keeps the `k` largest keys and adds the rest to `other`.
    pub fn truncate(&mut self, k: usize) {
        if self.rows.len() <= k {
            return;
        }
        let dropped: Vec<String> = self
            .sorted()
            .into_iter()
            .skip(k)
            .map(|(key, _)| key.clone())
            .collect();
        for key in dropped {
            if let Some(row) = self.rows.remove(&key) {
                self.other.get_or_insert_with(Row::new).merge(&row);
            }
        }
    }

    /// A key's row.
    #[cfg_attr(not(test), expect(dead_code, reason = "the reports read it (R-016)"))]
    pub fn get(&self, key: &str) -> Option<&Row> {
        self.rows.get(key)
    }

    /// The row for the keys not kept.
    #[cfg_attr(not(test), expect(dead_code, reason = "the reports read it (R-016)"))]
    pub fn other(&self) -> Option<&Row> {
        self.other.as_ref()
    }

    /// The number of keys kept.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether nothing was counted.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty() && self.other.is_none()
    }

    /// Every event counted, kept or not.
    #[cfg_attr(not(test), expect(dead_code, reason = "the reports read it (R-016)"))]
    pub fn total(&self) -> u64 {
        self.rows
            .values()
            .chain(self.other.iter())
            .fold(0u64, |sum, r| sum.saturating_add(r.count))
    }
}

#[derive(Serialize, Deserialize)]
struct TableFile {
    rows: Vec<KeyedRow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    other: Option<Row>,
}

impl Serialize for Table {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        TableFile {
            rows: self
                .sorted()
                .into_iter()
                .map(|(key, row)| KeyedRow {
                    key: key.clone(),
                    row: row.clone(),
                })
                .collect(),
            other: self.other.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Table {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let file = TableFile::deserialize(deserializer)?;
        let mut rows = HashMap::with_capacity(file.rows.len());
        for keyed in file.rows {
            rows.entry(keyed.key)
                .and_modify(|r: &mut Row| r.merge(&keyed.row))
                .or_insert(keyed.row);
        }
        Ok(Table {
            rows,
            other: file.other,
        })
    }
}

/// Counts by key per time step, for the keys a [`Table`] would keep.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Series {
    /// The first step's start.
    pub start: Micros,
    /// The step, in microseconds.
    pub step: Micros,
    /// The number of steps.
    pub len: usize,
    /// Counts per step, by key; `other` holds the keys not kept.
    pub keys: BTreeMap<String, Vec<u64>>,
}

/// The key series keep for what they drop.
pub const OTHER: &str = "(other)";

impl Series {
    /// An empty series of `len` steps of `step` from `start`.
    pub fn new(start: Micros, step: Micros, len: usize) -> Series {
        Series {
            start,
            step: step.max(1),
            len,
            keys: BTreeMap::new(),
        }
    }

    /// Adds `n` to `key` at time `at` (ignored outside the series).
    pub fn add(&mut self, key_text: &str, at: Micros, n: u64) {
        let Some(offset) = at.checked_sub(self.start) else {
            return;
        };
        let Ok(index) = usize::try_from(offset / self.step) else {
            return;
        };
        if index >= self.len {
            return;
        }
        let len = self.len;
        let counts = self
            .keys
            .entry(key(key_text))
            .or_insert_with(|| vec![0; len]);
        if let Some(c) = counts.get_mut(index) {
            *c = c.saturating_add(n);
        }
    }

    /// Adds another series, re-binned to this one's steps.
    pub fn merge(&mut self, other: &Series) {
        for (k, counts) in &other.keys {
            for (i, n) in counts.iter().enumerate() {
                if *n > 0 {
                    let at = other.start + other.step * i as u64;
                    self.add(k, at, *n);
                }
            }
        }
    }

    /// Keeps the `k` keys with the largest totals; the rest go to [`OTHER`].
    pub fn truncate(&mut self, k: usize) {
        let mut totals: Vec<(u64, String)> = self
            .keys
            .iter()
            .filter(|(key, _)| key.as_str() != OTHER)
            .map(|(key, c)| (c.iter().sum(), key.clone()))
            .collect();
        if totals.len() <= k {
            return;
        }
        totals.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        for (_, key) in totals.into_iter().skip(k) {
            if let Some(counts) = self.keys.remove(&key) {
                let len = self.len;
                let other = self
                    .keys
                    .entry(OTHER.to_owned())
                    .or_insert_with(|| vec![0; len]);
                for (o, n) in other.iter_mut().zip(counts) {
                    *o = o.saturating_add(n);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn hashed(items: impl IntoIterator<Item = u32>) -> Vec<u64> {
        items
            .into_iter()
            .map(|i| address_hash(IpAddr::from(i.to_be_bytes())))
            .collect()
    }

    fn sketch(p: u8, hashes: &[u64]) -> Hll {
        let mut hll = Hll::new(p);
        for h in hashes {
            hll.insert(*h);
        }
        hll
    }

    #[test]
    fn estimates_are_close_across_the_range() {
        for n in [0u32, 1, 2, 10, 100, 1_000, 5_000, 20_000, 100_000, 300_000] {
            let hashes = hashed(0..n);
            for (p, tolerance) in [(TOTAL_PRECISION, 0.03), (ROW_PRECISION, 0.12)] {
                let estimate = sketch(p, &hashes).estimate();
                let error = (f64::from(u32::try_from(estimate).unwrap()) - f64::from(n)).abs()
                    / f64::from(n.max(1));
                assert!(error <= tolerance, "p {p}, n {n}: estimate {estimate}");
            }
        }
    }

    #[test]
    fn mapped_addresses_count_once() {
        let v4: IpAddr = "203.0.113.9".parse().unwrap();
        let mapped: IpAddr = "::ffff:203.0.113.9".parse().unwrap();
        assert_eq!(address_hash(v4), address_hash(mapped));
        assert_ne!(
            address_hash(v4),
            address_hash("203.0.113.10".parse().unwrap())
        );
        // Stable across versions: a sketch written today must merge with one written later.
        assert_eq!(
            address_hash(v4),
            0x15c0_3e88_aafa_d396,
            "{:#x}",
            address_hash(v4)
        );
    }

    #[test]
    fn tables_keep_the_largest_and_total_the_rest() {
        let mut table = Table::default();
        for (i, key) in ["a", "b", "b", "c", "c", "c"].iter().enumerate() {
            table.add(key, i as u64, 10, i as u64);
        }
        table.truncate(2);
        assert_eq!(table.len(), 2);
        assert_eq!(table.get("c").unwrap().count, 3);
        assert_eq!(table.other().unwrap().count, 1);
        assert_eq!(table.total(), 6);
        let long = "x".repeat(2000);
        table.add(&long, 9, 0, 9);
        assert!(
            table
                .sorted()
                .iter()
                .any(|(k, _)| k.len() == MAX_KEY + '…'.len_utf8())
        );
    }

    #[test]
    fn series_rebin_and_bound() {
        let minute = 60_000_000;
        let mut fine = Series::new(0, minute, 10);
        fine.add("tcp", 0, 1);
        fine.add("tcp", 9 * minute, 2);
        fine.add("udp", 5 * minute, 4);
        fine.add("tcp", 10 * minute, 100);
        let mut coarse = Series::new(0, 5 * minute, 2);
        coarse.merge(&fine);
        assert_eq!(coarse.keys["tcp"], [1, 2]);
        assert_eq!(coarse.keys["udp"], [0, 4]);
        coarse.truncate(1);
        assert_eq!(coarse.keys.keys().collect::<Vec<_>>(), ["(other)", "udp"]);
    }

    proptest! {
        #[test]
        fn merging_equals_counting_the_union(
            a in proptest::collection::vec(any::<u64>(), 0..3000),
            b in proptest::collection::vec(any::<u64>(), 0..3000),
        ) {
            let mut merged = sketch(ROW_PRECISION, &a);
            merged.merge(&sketch(ROW_PRECISION, &b)).unwrap();
            let mut both = a.clone();
            both.extend(&b);
            let direct = sketch(ROW_PRECISION, &both);
            prop_assert_eq!(merged.estimate(), direct.estimate());
            let mut other_way = sketch(ROW_PRECISION, &b);
            other_way.merge(&sketch(ROW_PRECISION, &a)).unwrap();
            prop_assert_eq!(other_way.estimate(), direct.estimate());
            prop_assert_eq!(merged.histogram(), direct.histogram());
        }

        #[test]
        fn sketches_survive_storage(items in proptest::collection::vec(any::<u64>(), 0..2000)) {
            let hll = sketch(ROW_PRECISION, &items);
            let text = serde_json::to_string(&hll).unwrap();
            let back: Hll = serde_json::from_str(&text).unwrap();
            prop_assert_eq!(back.estimate(), hll.estimate());
            prop_assert_eq!(back, hll);
        }

        #[test]
        fn totals_stay_exact(
            events in proptest::collection::vec((0u8..40, 0u64..1000, any::<u64>()), 0..400),
            k in 1usize..20,
            split in 0usize..400,
        ) {
            let (first, second) = events.split_at(split.min(events.len()));
            let mut tables = [Table::default(), Table::default()];
            for (table, part) in tables.iter_mut().zip([first, second]) {
                for (key, bytes, source) in part {
                    table.add(&key.to_string(), *bytes, *bytes, *source);
                }
                table.truncate(k);
            }
            let [mut a, b] = tables;
            a.merge(&b);
            a.truncate(k);
            prop_assert_eq!(a.total(), events.len() as u64);
            prop_assert!(a.len() <= k);
            let bytes: u64 = a.sorted().iter().map(|(_, r)| r.bytes).sum::<u64>()
                + a.other().map_or(0, |r| r.bytes);
            prop_assert_eq!(bytes, events.iter().map(|e| e.1).sum::<u64>());
            let text = serde_json::to_string(&a).unwrap();
            let back: Table = serde_json::from_str(&text).unwrap();
            prop_assert_eq!(back, a);
        }
    }
}
