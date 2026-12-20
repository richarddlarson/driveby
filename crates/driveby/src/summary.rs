//! Summaries and rollups (spec 09 §6, D-019, D-062): everything a report needs about a period,
//! as mergeable counters. A summary covers one segment; a rollup merges summaries into an hour, a
//! day, or a month, with the same format. The parsers (R-012, D-070) add the protocol and its
//! fields; dimensions that need the feeds or rules (R-013, R-014) join as those are built; `format`
//! changes when the meaning of a field does.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, BufReader, Write};
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::Path;
use std::sync::Arc;

use driveby_record::event::{CaptureStats, CloseCounts, ListenStats, Stats};
use driveby_record::{Event, Micros, ReadCounts};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::feeds::agents::Family;
use crate::feeds::tables::{Enrichment, Tables};
use crate::rules::{Pack, classify};
use crate::sketch::{self, Hll, Series, Table};
use crate::{analyze, rawdir};

/// The summary format.
pub const FORMAT: u32 = 1;
/// Keys kept per dimension in a segment's summary.
pub const SEGMENT_KEYS: usize = 5_000;
/// Keys kept per dimension in a rollup.
pub const ROLLUP_KEYS: usize = 50_000;
/// Sources described individually.
pub const TOP_SOURCES: usize = 2_000;
/// Ports listed per source; the rest are counted.
pub const SOURCE_PORTS: usize = 64;
/// Keys per series; the rest are `(other)`.
pub const SERIES_KEYS: usize = 20;
/// Samples per category, each from a different source.
pub const SAMPLES: usize = 20;
/// New keys listed per dimension in a rollup.
pub const NOVELTY_KEYS: usize = 1_000;
/// Samples per rule (`rule:<id>`), each from a different source.
pub const RULE_SAMPLES: usize = 5;
/// User agents whose family a builder remembers.
const FAMILIES: usize = 65_536;
/// A sample's payload is cut to this many bytes.
pub const SAMPLE_BYTES: usize = 16 << 10;
/// TCP flows followed per segment to find SYN-only scans; more are counted, not followed.
pub const MAX_FLOWS: usize = 200_000;

/// What a summary covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// One segment.
    Segment,
    /// A UTC hour.
    Hour,
    /// A day in the report time zone.
    Day,
    /// A month in the report time zone.
    Month,
    /// A report's period (built when a report is, never written).
    Report,
}

/// A segment file a summary read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMeta {
    /// Its name.
    pub name: String,
    /// Its size on disk.
    pub size: u64,
    /// Its SHA-256, for sealed files.
    pub sha256: Option<String>,
    /// Whether the sensor left it open (a crash).
    pub recovered: bool,
    /// Whether its hash differs from the seal log's.
    pub tampered: bool,
}

/// An input of a rollup and when it was last written.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Input {
    /// Its path below the sensor's summary or rollup folder.
    pub name: String,
    /// Its modification time.
    pub modified: Micros,
}

/// Where a summary came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meta {
    /// What it covers.
    pub kind: Kind,
    /// The sensor.
    pub sensor: String,
    /// The first instant.
    pub start: Micros,
    /// The instant after the last.
    pub end: Micros,
    /// The segment length (segments only).
    pub length: Option<String>,
    /// The report time zone (days and months).
    pub time_zone: Option<String>,
    /// The record schema versions read.
    pub schema_versions: BTreeSet<u32>,
    /// The DriveBy version that built it.
    pub driveby_version: String,
    /// The rule pack's version (R-014).
    pub rules_version: Option<String>,
    /// Each feed used and its version (R-013).
    pub feeds: BTreeMap<String, String>,
    /// The files read (segments only).
    pub files: Vec<FileMeta>,
    /// The inputs merged (rollups only).
    pub inputs: Vec<Input>,
    /// Lines read and skipped.
    pub read: ReadTally,
    /// When it was built.
    pub built: Micros,
}

/// [`ReadCounts`], summed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadTally {
    /// Lines read.
    pub lines: u64,
    /// Events read.
    pub events: u64,
    /// Lines over the length limit.
    pub too_long: u64,
    /// Lines that weren't events.
    pub invalid: u64,
    /// Torn last lines.
    pub torn: u64,
    /// Files that couldn't be read at all.
    pub unreadable_files: u64,
    /// Packets read from capture files.
    #[serde(default)]
    pub packets: u64,
    /// Capture files that ended in a format error (their packets before it were read).
    #[serde(default)]
    pub bad_packet_files: u64,
}

impl ReadTally {
    /// Adds a reader's counts.
    pub fn add_counts(&mut self, c: &ReadCounts) {
        self.lines += c.lines;
        self.events += c.events;
        self.too_long += c.too_long;
        self.invalid += c.invalid;
        self.torn += c.torn;
    }

    fn merge(&mut self, o: &ReadTally) {
        self.lines += o.lines;
        self.events += o.events;
        self.too_long += o.too_long;
        self.invalid += o.invalid;
        self.torn += o.torn;
        self.unreadable_files += o.unreadable_files;
        self.packets += o.packets;
        self.bad_packet_files += o.bad_packet_files;
    }
}

/// The totals.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Totals {
    /// TCP connections.
    pub connections: u64,
    /// UDP datagrams.
    pub datagrams: u64,
    /// Packets the capture wrote.
    pub packets: u64,
    /// Payload bytes received.
    pub bytes: u64,
    /// Distinct sources.
    pub sources: Hll,
    /// SYN-only scans (from the packets, R-012).
    pub syn_only_scans: Option<u64>,
}

/// One source address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRow {
    /// The address.
    pub address: IpAddr,
    /// Events.
    pub count: u64,
    /// Payload bytes.
    pub bytes: u64,
    /// First and last times.
    pub first: Micros,
    /// The last time.
    pub last: Micros,
    /// Events per port (`tcp/22`), the largest [`SOURCE_PORTS`].
    pub ports: BTreeMap<String, u64>,
    /// Events to ports not listed.
    pub other_ports: u64,
    /// What the feeds said about it when the summary was built (R-013).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrichment: Option<Enrichment>,
    /// Its records by category (R-015).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub categories: BTreeMap<String, u64>,
}

impl SourceRow {
    fn merge(&mut self, o: &SourceRow) {
        // Parts merge oldest first: the newest snapshot wins.
        if o.enrichment.is_some() {
            self.enrichment.clone_from(&o.enrichment);
        }
        self.count += o.count;
        self.bytes = self.bytes.saturating_add(o.bytes);
        self.first = self.first.min(o.first);
        self.last = self.last.max(o.last);
        for (port, n) in &o.ports {
            *self.ports.entry(port.clone()).or_default() += n;
        }
        self.other_ports += o.other_ports;
        for (category, n) in &o.categories {
            *self.categories.entry(category.clone()).or_default() += n;
        }
        self.bound_ports();
    }

    fn bound_ports(&mut self) {
        if self.ports.len() <= SOURCE_PORTS {
            return;
        }
        let mut by_count: Vec<(u64, String)> =
            self.ports.iter().map(|(p, n)| (*n, p.clone())).collect();
        by_count.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        for (n, port) in by_count.into_iter().skip(SOURCE_PORTS) {
            self.ports.remove(&port);
            self.other_ports += n;
        }
    }
}

/// A complete record kept as an example.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sample {
    /// Its rank: the samples kept are the lowest, so merging keeps a fair choice.
    pub rank: u64,
    /// Its source.
    pub source: IpAddr,
    /// Whether its payload was cut to [`SAMPLE_BYTES`].
    pub cut: bool,
    /// The public port it was sent to, when it came through a router's forward (D-078).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public: Option<u16>,
    /// The record.
    pub event: Event,
}

/// The counters of the limits' `limits` events.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitCounts {
    /// Refused at `max_connections`.
    pub max_connections: u64,
    /// Refused at `per_source`.
    pub per_source: u64,
    /// Refused at `accept_rate`.
    pub accept_rate: u64,
    /// Dropped at `udp_rate`.
    pub udp_rate: u64,
}

/// The sensors' health.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Health {
    /// Minutes with a `stats` event, by source (`listen`, `capture`): uptime, and gaps by
    /// difference.
    pub minutes: BTreeMap<String, u64>,
    /// Sensor starts.
    pub starts: u64,
    /// Sensor stops.
    pub stops: u64,
    /// The listener's counters, summed (gauges: their largest value).
    pub listen: ListenStats,
    /// The capture's counters, summed.
    pub capture: CaptureStats,
    /// What the limits refused, summed.
    pub limits: LimitCounts,
}

/// A summary or rollup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    /// [`FORMAT`].
    pub format: u32,
    /// Where it came from.
    pub meta: Meta,
    /// The totals.
    pub totals: Totals,
    /// Counts over time, by dimension.
    pub series: BTreeMap<String, Series>,
    /// Counts by key, by dimension (`source`, `port`, `payload`, `sni`, …).
    pub dimensions: BTreeMap<String, Table>,
    /// The busiest sources.
    pub sources: Vec<SourceRow>,
    /// Example records, by category.
    pub samples: BTreeMap<String, Vec<Sample>>,
    /// Keys first seen on this sensor, by dimension (R-014).
    pub novelty: BTreeMap<String, Vec<String>>,
    /// Keys much busier than the same hour of the four weeks before (hours and longer, R-014).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bursts: Vec<crate::novelty::Burst>,
    /// The sensors' health.
    pub health: Health,
}

fn add_close(a: &mut CloseCounts, b: &CloseCounts) {
    for (x, y) in [
        (&mut a.peer_closed, b.peer_closed),
        (&mut a.peer_reset, b.peer_reset),
        (&mut a.idle, b.idle),
        (&mut a.total, b.total),
        (&mut a.rx_cap, b.rx_cap),
        (&mut a.memory, b.memory),
        (&mut a.tls, b.tls),
        (&mut a.replied, b.replied),
        (&mut a.shutdown, b.shutdown),
        (&mut a.error, b.error),
    ] {
        *x = x.saturating_add(y);
    }
}

/// Adds the listener's counters; the gauges keep their largest value.
pub fn add_listen(a: &mut ListenStats, b: &ListenStats) {
    for (x, y) in [
        (&mut a.accepted, b.accepted),
        (&mut a.rx_bytes, b.rx_bytes),
        (&mut a.tx_bytes, b.tx_bytes),
        (&mut a.dgrams, b.dgrams),
        (&mut a.refused_max_connections, b.refused_max_connections),
        (&mut a.refused_per_source, b.refused_per_source),
        (&mut a.refused_accept_rate, b.refused_accept_rate),
        (&mut a.dropped_udp_rate, b.dropped_udp_rate),
        (&mut a.dropped_queue, b.dropped_queue),
        (&mut a.dropped_write, b.dropped_write),
        (&mut a.omitted_disk, b.omitted_disk),
        (&mut a.accept_errors, b.accept_errors),
    ] {
        *x = x.saturating_add(y);
    }
    for (x, y) in [
        (&mut a.open, b.open),
        (&mut a.queue_depth, b.queue_depth),
        (&mut a.buffered_bytes, b.buffered_bytes),
        (&mut a.sources_tracked, b.sources_tracked),
    ] {
        *x = (*x).max(y);
    }
    add_close(&mut a.closed, &b.closed);
}

/// Adds the capture's counters.
pub fn add_capture(a: &mut CaptureStats, b: &CaptureStats) {
    for (x, y) in [
        (&mut a.packets, b.packets),
        (&mut a.bytes, b.bytes),
        (&mut a.kernel_packets, b.kernel_packets),
        (&mut a.kernel_drops, b.kernel_drops),
        (&mut a.rate_drops, b.rate_drops),
        (&mut a.write_drops, b.write_drops),
        (&mut a.disk_drops, b.disk_drops),
    ] {
        *x = x.saturating_add(y);
    }
}

impl Health {
    fn add_stats(&mut self, s: &Stats) {
        if let Some(l) = &s.listen {
            *self.minutes.entry("listen".to_owned()).or_default() += 1;
            add_listen(&mut self.listen, l);
        }
        if let Some(c) = &s.capture {
            *self.minutes.entry("capture".to_owned()).or_default() += 1;
            add_capture(&mut self.capture, c);
        }
    }

    fn merge(&mut self, o: &Health) {
        for (k, n) in &o.minutes {
            *self.minutes.entry(k.clone()).or_default() += n;
        }
        self.starts += o.starts;
        self.stops += o.stops;
        add_listen(&mut self.listen, &o.listen);
        add_capture(&mut self.capture, &o.capture);
        self.limits.max_connections += o.limits.max_connections;
        self.limits.per_source += o.limits.per_source;
        self.limits.accept_rate += o.limits.accept_rate;
        self.limits.udp_rate += o.limits.udp_rate;
    }
}

fn rank(parts: &[&[u8]]) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(b"driveby sample\0");
    for part in parts {
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut first = [0u8; 8];
    first.copy_from_slice(digest.get(..8).unwrap_or(&[0; 8]));
    u64::from_be_bytes(first)
}

/// The payload hash key: the first 16 bytes of its SHA-256, in hex.
pub fn payload_key(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    rawdir::hex(digest.get(..16).unwrap_or_default())
}

/// How many samples a key keeps: [`SAMPLES`] per category, [`RULE_SAMPLES`] per rule.
fn sample_limit(key: &str) -> usize {
    if key.starts_with("rule:") {
        RULE_SAMPLES
    } else {
        SAMPLES
    }
}

/// Keeps the lowest-ranked samples, at most one per source.
fn choose_samples(key: &str, samples: &mut Vec<Sample>) {
    samples.sort_by_key(|s| s.rank);
    let mut seen = BTreeSet::new();
    samples.retain(|s| seen.insert(s.source));
    samples.truncate(sample_limit(key));
}

/// The separator of a `cube` key's fields: a control character, which no field can hold (feed
/// labels are cleaned of them, and the other fields are DriveBy's own names).
pub const CUBE_SEPARATOR: char = '\u{1f}';
/// The fields of a `cube` key, in order.
pub const CUBE_FIELDS: [&str; 6] = [
    "category",
    "country",
    "asn",
    "port",
    "protocol",
    "source_type",
];

/// A TCP flow seen in the packets: was there a SYN, and did the source send anything after it?
#[derive(Clone, Copy)]
struct Flow {
    at: Micros,
    syn: bool,
    more: bool,
}

/// Addresses whose enrichment a builder remembers.
const ENRICHED: usize = 65_536;

/// Builds a summary from events and packets.
pub struct Builder {
    summary: Summary,
    sources: HashMap<IpAddr, SourceRow>,
    flows: HashMap<(IpAddr, u16, u16), Flow>,
    flows_unfollowed: u64,
    tables: Option<Arc<Tables>>,
    enriched: HashMap<IpAddr, Arc<Enrichment>>,
    rules: Arc<Pack>,
    families: HashMap<String, Option<Family>>,
    lan: Option<Arc<crate::lan::Lan>>,
    forwards: Option<Arc<crate::lan::Forwards>>,
}

impl Builder {
    /// A builder for `[start, end)`; series have `step` from `start`.
    pub fn new(meta: Meta, step: Micros) -> Builder {
        let steps =
            usize::try_from(meta.end.saturating_sub(meta.start).div_ceil(step.max(1))).unwrap_or(0);
        let series = ["transport", "port", "protocol", "category", "sensor"]
            .into_iter()
            .map(|name| (name.to_owned(), Series::new(meta.start, step, steps)))
            .collect();
        Builder {
            summary: Summary {
                format: FORMAT,
                meta,
                totals: Totals {
                    connections: 0,
                    datagrams: 0,
                    packets: 0,
                    bytes: 0,
                    sources: Hll::new(sketch::TOTAL_PRECISION),
                    syn_only_scans: None,
                },
                series,
                dimensions: BTreeMap::new(),
                sources: Vec::new(),
                samples: BTreeMap::new(),
                novelty: BTreeMap::new(),
                bursts: Vec::new(),
                health: Health::default(),
            },
            sources: HashMap::new(),
            flows: HashMap::new(),
            flows_unfollowed: 0,
            tables: None,
            enriched: HashMap::new(),
            rules: Arc::new(Pack::default()),
            families: HashMap::new(),
            lan: None,
            forwards: None,
        }
    }

    /// Classifies records with `pack` (R-014), recording its version in the meta.
    #[must_use]
    pub fn with_rules(mut self, pack: Arc<Pack>) -> Builder {
        self.summary.meta.rules_version = Some(pack.version.clone());
        self.rules = pack;
        self
    }

    /// The family a user agent claims, remembered for the builder's life.
    fn family(&mut self, agent: &str) -> Option<Family> {
        let tables = self.tables.as_ref()?;
        if let Some(f) = self.families.get(agent) {
            return f.clone();
        }
        let f = tables.agent_family(agent);
        if self.families.len() < FAMILIES {
            self.families.insert(agent.to_owned(), f.clone());
        }
        f
    }

    /// Enriches sources with `tables` (R-013), recording the feeds' versions in the meta.
    #[must_use]
    /// LAN context (spec 11 §8, R-019): arrivals are counted as internal or external, and the
    /// capture's frames from internal hosts give their MAC addresses and chatter.
    pub fn with_lan(mut self, lan: Option<Arc<crate::lan::Lan>>) -> Builder {
        self.lan = lan;
        self
    }

    /// The router's port forwards (D-078): arrivals through one are counted at the public port,
    /// and by forward.
    #[must_use]
    pub fn with_forwards(mut self, forwards: Option<Arc<crate::lan::Forwards>>) -> Builder {
        self.forwards = forwards;
        self
    }

    /// The public port of an arrival from `src` at `local`, counting the forward it came through.
    fn forwarded(
        &mut self,
        udp: bool,
        src: IpAddr,
        local: u16,
        at: Micros,
        len: u64,
    ) -> Option<u16> {
        let public = self.forwards.as_ref()?.public(udp, src, local)?;
        let transport = if udp { "udp" } else { "tcp" };
        let source = sketch::address_hash(src);
        self.dimension(
            "forward",
            &format!("{transport} {public} {local}"),
            at,
            len,
            source,
        );
        Some(public)
    }

    pub fn with_tables(mut self, tables: Arc<Tables>) -> Builder {
        self.summary.meta.feeds.clone_from(&tables.versions);
        self.tables = Some(tables);
        self
    }

    /// What the feeds say about `src` (canonical), remembered for the builder's life.
    fn enrichment(&mut self, src: IpAddr) -> Option<Arc<Enrichment>> {
        let tables = self.tables.as_ref()?;
        if let Some(e) = self.enriched.get(&src) {
            return Some(Arc::clone(e));
        }
        let e = Arc::new(tables.lookup(src));
        if self.enriched.len() < ENRICHED {
            self.enriched.insert(src, Arc::clone(&e));
        }
        Some(e)
    }

    /// The time an event counts at: a connection where it began, anything else when it happened.
    pub fn time_of(event: &Event) -> Micros {
        match event {
            Event::Conn(c) => c.start,
            other => other.ts(),
        }
    }

    /// The meta, to record files and counts while reading.
    pub fn meta(&mut self) -> &mut Meta {
        &mut self.summary.meta
    }

    /// A frame the capture kept in LAN context: from an internal host, its MAC address (with its
    /// registered organization) and, when sent to a group, its discovery chatter.
    fn lan_packet(
        &mut self,
        packet: &driveby_parse::pcapng::Packet,
        frame: Option<&driveby_parse::packet::Frame>,
    ) {
        use driveby_parse::packet::Frame;
        let Some(lan) = self.lan.clone() else { return };
        let ethernet = (packet.link_type == 1)
            .then(|| crate::lan::ethernet(&packet.data))
            .flatten();
        let (src, group, service) = match frame {
            Some(Frame::Ip(h)) => (
                h.src.to_canonical(),
                ethernet.map_or_else(|| crate::lan::group_address(h.dst), |e| e.group),
                crate::lan::service(&h.transport),
            ),
            // ARP is chatter whether it was broadcast or answered to the sensor.
            Some(Frame::Arp) => match ethernet.and_then(|e| e.arp_sender) {
                Some(ip) => (ip, true, "ARP".to_owned()),
                None => return,
            },
            None => return,
        };
        if !lan.internal(src) {
            return;
        }
        let at = packet.micros;
        let source = sketch::address_hash(src);
        let len = u64::from(packet.original_len);
        if let Some(e) = ethernet {
            let mac = crate::lan::mac_text(e.source);
            let vendor = self.tables.as_ref().and_then(|t| t.vendor(e.source));
            let key = match vendor {
                Some(v) => format!("{mac} {src} {v}"),
                None => format!("{mac} {src}"),
            };
            self.dimension("lan_mac", &key, at, len, source);
        }
        if group {
            self.dimension("lan_chatter", &format!("{src} {service}"), at, len, source);
        }
    }

    fn dimension(&mut self, name: &str, key: &str, at: Micros, bytes: u64, source: u64) {
        self.summary
            .dimensions
            .entry(name.to_owned())
            .or_default()
            .add(key, at, bytes, source);
    }

    fn traffic(
        &mut self,
        src: IpAddr,
        port: &str,
        transport: &str,
        at: Micros,
        payload: &[u8],
        len: u64,
    ) {
        let source = sketch::address_hash(src);
        let src = src.to_canonical();
        self.summary.totals.bytes = self.summary.totals.bytes.saturating_add(len);
        self.summary.totals.sources.insert(source);
        self.dimension("source", &src.to_string(), at, len, source);
        self.dimension("port", port, at, len, source);
        if let Some(class) = crate::lan::class(src) {
            self.dimension("address_class", class, at, len, source);
        }
        if let Some(lan) = &self.lan {
            let internal = lan.internal(src);
            let scope = if internal { "internal" } else { "external" };
            self.dimension("scope", scope, at, len, source);
            if internal {
                self.dimension("lan_host", &src.to_string(), at, len, source);
            }
        }
        if !payload.is_empty() {
            self.dimension("payload", &payload_key(payload), at, len, source);
        }
        for (series, key) in [("transport", transport), ("port", port)] {
            if let Some(s) = self.summary.series.get_mut(series) {
                s.add(key, at, 1);
            }
        }
        let row = self.sources.entry(src).or_insert_with(|| SourceRow {
            address: src,
            count: 0,
            bytes: 0,
            first: at,
            last: at,
            ports: BTreeMap::new(),
            other_ports: 0,
            enrichment: None,
            categories: BTreeMap::new(),
        });
        row.count += 1;
        row.bytes = row.bytes.saturating_add(len);
        row.first = row.first.min(at);
        row.last = row.last.max(at);
        *row.ports.entry(port.to_owned()).or_default() += 1;
        if let Some(e) = self.enrichment(src) {
            if let Some(country) = &e.country {
                self.dimension("country", country, at, len, source);
            }
            if let Some(place) = e.place() {
                self.dimension("city", &place, at, len, source);
            }
            if let Some(network) = e.network() {
                self.dimension("asn", &network, at, len, source);
            }
            self.dimension("source_type", e.primary_type(), at, len, source);
            for list in &e.lists {
                self.dimension("list", list, at, len, source);
            }
        }
    }

    /// Counts what the parsers found in a record and classifies it (R-014); the sample keys it
    /// belongs under: its category and `rule:<id>` for each rule it matched.
    fn analysis(
        &mut self,
        a: analyze::Analysis,
        src: IpAddr,
        payload: &[u8],
        at: Micros,
        len: u64,
    ) -> Vec<String> {
        let source = sketch::address_hash(src);
        self.dimension("protocol", &a.protocol, at, len, source);
        if let Some(s) = self.summary.series.get_mut("protocol") {
            s.add(&a.protocol, at, 1);
        }
        for (dimension, key) in a.keys {
            self.dimension(dimension, &key, at, len, source);
        }
        let identity = self.enrichment(src.to_canonical());
        let family = a
            .fields
            .user_agent
            .as_deref()
            .and_then(|agent| self.family(agent));
        if let Some(f) = &family {
            self.dimension("ua_family", &f.key(), at, len, source);
        }
        let rules = Arc::clone(&self.rules);
        let tables = self.tables.clone();
        let verdict = classify::classify(
            &rules,
            tables.as_deref(),
            identity.as_deref(),
            family.as_ref(),
            &a.fields,
            payload,
        );
        let category = verdict.category().name();
        self.dimension("category", category, at, len, source);
        // What `driveby rules coverage` lists: the payloads and ports nothing recognized.
        if verdict.category() == crate::rules::engine::Category::Unknown {
            let port = format!("{}/{}", a.fields.transport, a.fields.port);
            self.dimension("unknown_port", &port, at, len, source);
            self.dimension("unknown_payload", &payload_key(payload), at, len, source);
        }
        if let Some(s) = self.summary.series.get_mut("category") {
            s.add(category, at, 1);
        }
        // The cube the report's filters recompute tables from (R-015, D-073).
        let port = format!("{}/{}", a.fields.transport, a.fields.port);
        let cube = [
            category,
            identity
                .as_ref()
                .and_then(|e| e.country.as_deref())
                .unwrap_or_default(),
            &identity
                .as_ref()
                .and_then(|e| e.network())
                .unwrap_or_default(),
            &port,
            &a.protocol,
            identity.as_ref().map_or("other", |e| e.primary_type()),
        ]
        .join(&CUBE_SEPARATOR.to_string());
        self.dimension("cube", &cube, at, len, source);
        if let Some(row) = self.sources.get_mut(&src.to_canonical()) {
            *row.categories.entry(category.to_owned()).or_default() += 1;
        }
        // A crawler a user agent or a rule names, verified when the address is in a crawler's
        // published range.
        let claimed = match &family {
            Some(Family::Ai(name, _) | Family::Crawler(name)) => Some(name.clone()),
            _ => verdict
                .rules
                .iter()
                .find(|r| r.category == crate::rules::engine::Category::Crawler)
                .and_then(|_| a.fields.user_agent.as_deref().map(crawler_name)),
        };
        if let Some(name) = claimed {
            let verified = identity
                .as_ref()
                .is_some_and(|e| e.types.iter().any(|t| t.starts_with("crawler:")));
            let dimension = if verified {
                "crawler_verified"
            } else {
                "crawler_unverified"
            };
            self.dimension(dimension, &name, at, len, source);
        }
        let mut keys = vec![category.to_owned()];
        for rule in &verdict.rules {
            self.dimension("rule", &rule.id, at, len, source);
            for tag in &rule.tags {
                self.dimension("tag", tag, at, len, source);
            }
            keys.push(format!("rule:{}", rule.id));
        }
        for (dimension, list) in [
            ("cve", &verdict.cves),
            ("kev", &verdict.kev),
            ("nuclei", &verdict.nuclei),
        ] {
            for key in list {
                self.dimension(dimension, key, at, len, source);
            }
        }
        keys
    }

    /// Counts one captured packet (the caller keeps only those in the period): SYN fingerprints
    /// and scanner tells, and the flows that find SYN-only scans.
    pub fn add_packet(&mut self, packet: &driveby_parse::pcapng::Packet) {
        use driveby_parse::packet::{self, Frame, Transport};
        let frame = packet::parse(packet.link_type, &packet.data);
        if self.lan.is_some() {
            self.lan_packet(packet, frame.as_ref().ok());
        }
        let Ok(Frame::Ip(h)) = frame else {
            return;
        };
        let Transport::Tcp(tcp) = &h.transport else {
            return;
        };
        let at = packet.micros;
        let source = sketch::address_hash(h.src);
        let src = h.src.to_canonical();
        if tcp.syn && !tcp.ack {
            // The initial TTL is the next power of two at or above what arrived (32, 64, 128, 255).
            let initial = match h.ttl {
                0..=32 => 32,
                33..=64 => 64,
                65..=128 => 128,
                _ => 255,
            };
            let layout = tcp.layout();
            let fingerprint = format!("{initial}:{}:{layout}", tcp.window);
            self.dimension("syn_fingerprint", &fingerprint, at, 0, source);
            let syn = driveby_parse::feed::Syn {
                version: if h.src.is_ipv4() { 4 } else { 6 },
                ttl: initial,
                window: tcp.window,
                mss: tcp.options.iter().find_map(|o| match o {
                    packet::TcpOption::Mss(v) => Some(*v),
                    _ => None,
                }),
                scale: tcp.options.iter().find_map(|o| match o {
                    packet::TcpOption::Ws(v) => Some(*v),
                    _ => None,
                }),
                layout: &layout,
                payload: tcp.payload_len > 0,
            };
            if let Some(guess) = self.tables.as_ref().and_then(|t| t.os_guess(&syn)) {
                let guess = guess.to_owned();
                self.dimension("os_guess", &guess, at, 0, source);
            }
            for tell in packet::tells(&h) {
                self.dimension("scanner_tell", tell, at, 0, source);
            }
        }
        // A scan through a router's forward is a scan of the public port (D-078).
        let dport = self
            .forwards
            .as_ref()
            .and_then(|f| f.public(false, src, tcp.dport))
            .unwrap_or(tcp.dport);
        let key = (src, tcp.sport, dport);
        let syn = tcp.syn && !tcp.ack;
        if let Some(flow) = self.flows.get_mut(&key) {
            if syn {
                flow.syn = true;
            } else if !tcp.rst {
                flow.more = true;
            }
        } else if self.flows.len() < MAX_FLOWS {
            self.flows.insert(
                key,
                Flow {
                    at,
                    syn,
                    more: !syn && !tcp.rst,
                },
            );
        } else {
            self.flows_unfollowed += 1;
        }
    }

    fn sample(
        &mut self,
        rank: u64,
        source: IpAddr,
        event: &Event,
        keys: &[String],
        public: Option<u16>,
    ) {
        let mut event = event.clone();
        let mut cut = false;
        let payload = match &mut event {
            Event::Conn(c) => Some(&mut c.rx.0),
            Event::Dgram(d) => Some(&mut d.data.0),
            _ => None,
        };
        if let Some(bytes) = payload
            && bytes.len() > SAMPLE_BYTES
        {
            bytes.truncate(SAMPLE_BYTES);
            cut = true;
        }
        let sample = Sample {
            rank,
            source: source.to_canonical(),
            cut,
            public,
            event,
        };
        for key in keys {
            let samples = self.summary.samples.entry(key.clone()).or_default();
            samples.push(sample.clone());
            // Keep the list short while building.
            if samples.len() > sample_limit(key) * 4 {
                choose_samples(key, samples);
            }
        }
    }

    /// Counts one event (the caller keeps only those in the period).
    pub fn add(&mut self, event: &Event) {
        self.summary.meta.schema_versions.insert(event.version());
        let at = Builder::time_of(event);
        match event {
            Event::Conn(c) => {
                self.summary.totals.connections += 1;
                let local = c.orig_dport.unwrap_or(c.dport);
                let public = self.forwarded(false, c.src, local, at, c.rx_len);
                let dport = public.unwrap_or(local);
                let port = format!("tcp/{dport}");
                self.traffic(c.src, &port, "tcp", at, &c.rx.0, c.rx_len);
                let source = sketch::address_hash(c.src);
                if let Some(sni) = c.tls.as_ref().and_then(|t| t.sni.as_deref()) {
                    self.dimension("sni", sni, at, c.rx_len, source);
                }
                let keys = self.analysis(analyze::conn_to(c, dport), c.src, &c.rx.0, at, c.rx_len);
                let r = rank(&[&c.id.0]);
                self.sample(r, c.src, event, &keys, public);
            }
            Event::Dgram(d) => {
                self.summary.totals.datagrams += 1;
                let public = self.forwarded(true, d.src, d.dport, at, d.len);
                let dport = public.unwrap_or(d.dport);
                let port = format!("udp/{dport}");
                self.traffic(d.src, &port, "udp", at, &d.data.0, d.len);
                let keys = self.analysis(analyze::dgram_to(d, dport), d.src, &d.data.0, at, d.len);
                let src = d.src.to_canonical().to_string();
                let r = rank(&[
                    &d.ts.to_be_bytes(),
                    &d.seq.to_be_bytes(),
                    src.as_bytes(),
                    &d.sport.to_be_bytes(),
                ]);
                self.sample(r, d.src, event, &keys, public);
            }
            Event::Sensor(s) => match s.kind {
                driveby_record::event::SensorKind::Start => self.summary.health.starts += 1,
                driveby_record::event::SensorKind::Stop => self.summary.health.stops += 1,
            },
            Event::Stats(s) => {
                if let Some(c) = &s.capture {
                    self.summary.totals.packets =
                        self.summary.totals.packets.saturating_add(c.packets);
                }
                self.summary.health.add_stats(s);
                // Minutes up, by source, over time: a report's gaps (R-016, D-074).
                if let Some(series) = self.summary.series.get_mut("sensor") {
                    if s.listen.is_some() {
                        series.add("listen", at, 1);
                    }
                    if s.capture.is_some() {
                        series.add("capture", at, 1);
                    }
                }
            }
            Event::Limits(l) => {
                let limits = &mut self.summary.health.limits;
                limits.max_connections += l.max_connections;
                limits.per_source += l.per_source;
                limits.accept_rate += l.accept_rate;
                limits.udp_rate += l.udp_rate;
            }
        }
    }

    /// The finished summary.
    pub fn finish(mut self, now: Micros) -> Summary {
        let followed = !self.flows.is_empty() || self.flows_unfollowed > 0;
        let flows = std::mem::take(&mut self.flows);
        let mut scans = 0u64;
        for ((src, _, dport), flow) in flows {
            if flow.syn && !flow.more {
                scans += 1;
                let source = sketch::address_hash(src);
                self.dimension("scan_port", &format!("tcp/{dport}"), flow.at, 0, source);
            }
        }
        if followed {
            self.summary.totals.syn_only_scans = Some(scans);
        }
        let mut sources: Vec<SourceRow> = std::mem::take(&mut self.sources).into_values().collect();
        for row in &mut sources {
            row.bound_ports();
        }
        self.summary.sources = sources;
        self.summary.meta.built = now;
        self.summary.dimensions.retain(|_, t| !t.is_empty());
        bound(&mut self.summary, SEGMENT_KEYS);
        // Only the rows kept get a snapshot.
        let mut rows = std::mem::take(&mut self.summary.sources);
        for row in &mut rows {
            row.enrichment = self.enrichment(row.address).map(|e| (*e).clone());
        }
        self.summary.sources = rows;
        self.summary
    }
}

/// A crawler's name from its user agent: the first word with "bot", "crawl", or "spider" in it
/// (`Googlebot/2.1` → `Googlebot`), else the agent's first 40 bytes.
fn crawler_name(agent: &str) -> String {
    let word = agent
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'))
        .find(|w| {
            let w = w.to_ascii_lowercase();
            w.contains("bot") || w.contains("crawl") || w.contains("spider")
        });
    let name = word.unwrap_or(agent);
    let mut end = name.len().min(40);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    name.get(..end).unwrap_or_default().to_owned()
}

/// Bounds every table, series, source list, and sample list.
fn bound(summary: &mut Summary, keys: usize) {
    for table in summary.dimensions.values_mut() {
        table.truncate(keys);
    }
    for series in summary.series.values_mut() {
        series.truncate(SERIES_KEYS);
    }
    summary.sources.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.address.cmp(&b.address))
    });
    summary.sources.truncate(TOP_SOURCES);
    for (key, samples) in &mut summary.samples {
        choose_samples(key, samples);
    }
}

/// Merges summaries into a rollup with `meta`, its series in steps of `step`.
pub fn merge(meta: Meta, step: Micros, parts: &[Summary], now: Micros) -> Summary {
    let mut rollup = Builder::new(meta, step).summary;
    rollup.series.clear();
    let mut sources: HashMap<IpAddr, SourceRow> = HashMap::new();
    let steps = usize::try_from(
        rollup
            .meta
            .end
            .saturating_sub(rollup.meta.start)
            .div_ceil(step.max(1)),
    )
    .unwrap_or(0);
    for part in parts {
        let r = &mut rollup;
        r.meta.schema_versions.extend(&part.meta.schema_versions);
        r.meta.read.merge(&part.meta.read);
        for (feed, version) in &part.meta.feeds {
            r.meta.feeds.insert(feed.clone(), version.clone());
        }
        if part.meta.rules_version.is_some() {
            r.meta.rules_version.clone_from(&part.meta.rules_version);
        }
        let t = &mut r.totals;
        t.connections += part.totals.connections;
        t.datagrams += part.totals.datagrams;
        t.packets = t.packets.saturating_add(part.totals.packets);
        t.bytes = t.bytes.saturating_add(part.totals.bytes);
        let _ = t.sources.merge(&part.totals.sources);
        if let Some(n) = part.totals.syn_only_scans {
            *t.syn_only_scans.get_or_insert(0) += n;
        }
        for (name, series) in &part.series {
            r.series
                .entry(name.clone())
                .or_insert_with(|| Series::new(r.meta.start, step, steps))
                .merge(series);
        }
        for (name, table) in &part.dimensions {
            let ours = r.dimensions.entry(name.clone()).or_default();
            ours.merge(table);
            // Bound as it grows, so a month never holds every key of every segment at once.
            if ours.len() > ROLLUP_KEYS * 2 {
                ours.truncate(ROLLUP_KEYS);
            }
        }
        for row in &part.sources {
            sources
                .entry(row.address)
                .and_modify(|ours| ours.merge(row))
                .or_insert_with(|| row.clone());
        }
        for (category, samples) in &part.samples {
            let ours = r.samples.entry(category.clone()).or_default();
            ours.extend(samples.iter().cloned());
            choose_samples(category, ours);
        }
        crate::novelty::merge_novelty(&mut r.novelty, &part.novelty, NOVELTY_KEYS);
        r.bursts.extend(part.bursts.iter().cloned());
        r.health.merge(&part.health);
    }
    rollup.sources = sources.into_values().collect();
    rollup.bursts.truncate(crate::novelty::MAX_BURSTS);
    rollup.meta.built = now;
    bound(&mut rollup, ROLLUP_KEYS);
    rollup
}

/// The zstd level for summaries and rollups.
const LEVEL: i32 = 9;

/// Writes a summary to `path` through a temporary file and a rename (replacing an older one).
pub fn write(path: &Path, summary: &Summary) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| io::Error::other("no folder"))?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(parent)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("summary");
    let temp = parent.join(format!(".{name}.tmp"));
    let _ = std::fs::remove_file(&temp);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(&temp)?;
    let mut encoder = zstd::Encoder::new(file, LEVEL)?;
    encoder.include_checksum(true)?;
    serde_json::to_writer(&mut encoder, summary).map_err(io::Error::other)?;
    let mut file = encoder.finish()?;
    file.flush()?;
    file.sync_all()?;
    std::fs::rename(&temp, path)?;
    File::open(parent)?.sync_all()
}

/// Reads a summary.
pub fn read(path: &Path) -> io::Result<Summary> {
    let file = File::open(path)?;
    let decoder = rawdir::decoder(file)?;
    let summary: Summary =
        serde_json::from_reader(BufReader::new(decoder)).map_err(io::Error::other)?;
    if summary.format != FORMAT {
        return Err(io::Error::other(format!(
            "summary format {} (this DriveBy reads {FORMAT})",
            summary.format
        )));
    }
    Ok(summary)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use driveby_record::event::{Bytes, Close, Conn, ConnId, Dgram, Mode, Tls};

    pub(crate) fn meta(kind: Kind, start: Micros, end: Micros) -> Meta {
        Meta {
            kind,
            sensor: "vps1".to_owned(),
            start,
            end,
            length: Some("5m".to_owned()),
            time_zone: None,
            schema_versions: BTreeSet::new(),
            driveby_version: "test".to_owned(),
            rules_version: None,
            feeds: BTreeMap::new(),
            files: Vec::new(),
            inputs: Vec::new(),
            read: ReadTally::default(),
            built: 0,
        }
    }

    pub(crate) fn conn(n: u8, src: &str, port: u16, at: Micros, payload: &[u8]) -> Event {
        Event::Conn(Conn {
            v: 1,
            ts: at + 1_000_000,
            seq: u64::from(n),
            id: ConnId([n; 16]),
            start: at,
            end: at + 1_000_000,
            src: src.parse().unwrap(),
            sport: 40000,
            dst: "198.51.100.2".parse().unwrap(),
            dport: port,
            orig_dport: None,
            mode: Mode::Banner,
            preset: None,
            tls: (port == 443).then(|| Tls {
                sni: Some("example.test".to_owned()),
                ..Tls::default()
            }),
            rx: Bytes(payload.to_vec()),
            rx_len: payload.len() as u64,
            rx_truncated: false,
            rx_omitted: None,
            chunks: Vec::new(),
            tx_len: 0,
            replies: 0,
            greeted: false,
            close: Close::PeerClosed,
        })
    }

    const MIN: Micros = 60_000_000;
    const T0: Micros = 1_797_603_300_000_000;

    fn segment(events: &[Event], start: Micros) -> Summary {
        let mut b = Builder::new(meta(Kind::Segment, start, start + 5 * MIN), MIN);
        for e in events {
            b.add(e);
        }
        b.finish(start + 10 * MIN)
    }

    /// A raw-IP IPv4 TCP packet with `flags` (0x02 SYN, 0x10 ACK, 0x04 RST).
    fn tcp_packet(
        src: [u8; 4],
        sport: u16,
        dport: u16,
        flags: u8,
        ip_id: u16,
        at: Micros,
    ) -> driveby_parse::pcapng::Packet {
        let mut ip = vec![0x45, 0, 0, 40];
        ip.extend_from_slice(&ip_id.to_be_bytes());
        ip.extend_from_slice(&[0, 0, 50, 6, 0, 0]);
        ip.extend_from_slice(&src);
        ip.extend_from_slice(&[198, 51, 100, 2]);
        ip.extend_from_slice(&sport.to_be_bytes());
        ip.extend_from_slice(&dport.to_be_bytes());
        ip.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 0x04, 0x00, 0, 0, 0, 0]);
        driveby_parse::pcapng::Packet {
            link_type: driveby_parse::packet::LINK_RAW,
            micros: at,
            data: ip,
            original_len: 40,
        }
    }

    #[test]
    fn packets_give_scans_tells_and_fingerprints() {
        let mut b = Builder::new(meta(Kind::Segment, T0, T0 + 5 * MIN), MIN);
        // A SYN-only scan of two ports by one source (zmap's IP id), and a SYN that got an ACK.
        b.add_packet(&tcp_packet([203, 0, 113, 9], 50000, 23, 0x02, 54321, T0));
        b.add_packet(&tcp_packet(
            [203, 0, 113, 9],
            50000,
            2323,
            0x02,
            54321,
            T0 + 1,
        ));
        b.add_packet(&tcp_packet([203, 0, 113, 9], 50000, 2323, 0x04, 0, T0 + 2));
        b.add_packet(&tcp_packet([192, 0, 2, 1], 41000, 22, 0x02, 7, T0 + 3));
        b.add_packet(&tcp_packet([192, 0, 2, 1], 41000, 22, 0x10, 8, T0 + 4));
        // Not a packet DriveBy can read: ignored.
        b.add_packet(&driveby_parse::pcapng::Packet {
            link_type: 1,
            micros: T0,
            data: vec![1, 2, 3],
            original_len: 3,
        });
        let s = b.finish(T0 + 10 * MIN);
        assert_eq!(s.totals.syn_only_scans, Some(2));
        let scans = &s.dimensions["scan_port"];
        assert_eq!(scans.get("tcp/23").map(|r| r.count), Some(1));
        assert_eq!(scans.get("tcp/2323").map(|r| r.count), Some(1));
        assert_eq!(scans.get("tcp/22").map(|r| r.count), None);
        assert_eq!(
            s.dimensions["scanner_tell"].get("zmap").map(|r| r.count),
            Some(2)
        );
        assert_eq!(
            s.dimensions["syn_fingerprint"]
                .get("64:1024:")
                .map(|r| r.count),
            Some(3)
        );
    }

    #[test]
    fn without_packets_there_is_no_scan_count() {
        let b = Builder::new(meta(Kind::Segment, T0, T0 + 5 * MIN), MIN);
        assert_eq!(b.finish(T0).totals.syn_only_scans, None);
    }

    #[test]
    fn a_segment_is_summarized() {
        let big = vec![b'A'; SAMPLE_BYTES + 10];
        let events = [
            conn(1, "203.0.113.9", 22, T0, b"SSH-2.0-x\r\n"),
            conn(2, "203.0.113.9", 23, T0 + MIN, b""),
            conn(3, "::ffff:198.51.100.7", 443, T0 + 2 * MIN, &big),
            Event::Dgram(Dgram {
                v: 1,
                ts: T0 + 4 * MIN,
                seq: 0,
                src: "192.0.2.1".parse().unwrap(),
                sport: 5353,
                dst: "198.51.100.2".parse().unwrap(),
                dport: 53,
                data: Bytes(b"q".to_vec()),
                len: 1,
                truncated: false,
                omitted: None,
            }),
        ];
        let s = segment(&events, T0);
        assert_eq!((s.totals.connections, s.totals.datagrams), (3, 1));
        assert_eq!(s.totals.sources.estimate(), 3);
        assert_eq!(s.dimensions["port"].get("tcp/22").unwrap().count, 1);
        assert_eq!(s.dimensions["port"].get("udp/53").unwrap().count, 1);
        assert_eq!(
            s.dimensions["source"].get("198.51.100.7").unwrap().count,
            1,
            "mapped addresses are shown as IPv4"
        );
        assert_eq!(s.dimensions["sni"].get("example.test").unwrap().count, 1);
        assert_eq!(
            s.dimensions["payload"].len(),
            3,
            "an empty payload has no hash"
        );
        assert_eq!(s.series["transport"].keys["tcp"], [1, 1, 1, 0, 0]);
        assert_eq!(s.series["transport"].keys["udp"], [0, 0, 0, 0, 1]);
        assert_eq!(s.sources[0].address.to_string(), "203.0.113.9");
        assert_eq!(s.sources[0].ports.len(), 2);
        // Without rules, records are unknown, or scan-only without a payload.
        let samples = &s.samples["unknown"];
        assert_eq!(samples.len(), 3, "one per source");
        assert!(samples.iter().any(|x| x.cut));
        assert_eq!(s.samples["scan-only"].len(), 1);
        assert_eq!(s.dimensions["category"].get("unknown").unwrap().count, 3);
        assert_eq!(s.series["category"].keys["scan-only"], [0, 1, 0, 0, 0]);
    }

    #[test]
    fn records_are_classified_by_the_rules() {
        let pack = Arc::new(crate::rules::built_in().unwrap());
        let mut b =
            Builder::new(meta(Kind::Segment, T0, T0 + 5 * MIN), MIN).with_rules(Arc::clone(&pack));
        let exploit = b"GET /vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php HTTP/1.1\r\n\r\n";
        for (id, src, at) in [
            (1, "203.0.113.9", T0),
            (2, "203.0.113.10", T0 + 1),
            (3, "203.0.113.9", T0 + 2),
        ] {
            b.add(&conn(id, src, 80, at, exploit));
        }
        b.add(&conn(9, "192.0.2.1", 80, T0, b"GET / HTTP/1.1\r\n\r\n"));
        let s = b.finish(T0 + 10 * MIN);
        assert_eq!(s.meta.rules_version.as_deref(), Some(pack.version.as_str()));
        assert_eq!(s.dimensions["category"].get("exploit").unwrap().count, 3);
        assert_eq!(s.dimensions["category"].get("recon").unwrap().count, 1);
        assert_eq!(
            s.dimensions["rule"]
                .get("exploit.phpunit-eval-stdin")
                .unwrap()
                .count,
            3
        );
        assert_eq!(s.dimensions["cve"].get("CVE-2017-9841").unwrap().count, 3);
        assert_eq!(s.samples["exploit"].len(), 2, "one per source");
        assert_eq!(s.samples["rule:exploit.phpunit-eval-stdin"].len(), 2);
        assert_eq!(s.samples["rule:recon.http-probe"].len(), 1);
        assert!(!s.samples.contains_key("unknown"));
    }

    #[test]
    fn rollups_add_up_and_survive_storage() {
        let a = segment(&[conn(1, "203.0.113.9", 22, T0, b"x")], T0);
        let b = segment(
            &[
                conn(2, "203.0.113.9", 22, T0 + 5 * MIN, b"y"),
                conn(3, "203.0.113.10", 80, T0 + 6 * MIN, b"GET /"),
            ],
            T0 + 5 * MIN,
        );
        let hour = merge(meta(Kind::Hour, T0, T0 + 60 * MIN), 5 * MIN, &[a, b], 0);
        assert_eq!(hour.totals.connections, 3);
        assert_eq!(hour.totals.sources.estimate(), 2);
        assert_eq!(hour.dimensions["port"].get("tcp/22").unwrap().count, 2);
        assert_eq!(hour.series["transport"].keys["tcp"][..3], [1, 2, 0]);
        assert_eq!(hour.sources[0].count, 2);
        assert_eq!(hour.samples["unknown"].len(), 2);

        let dir = std::env::temp_dir().join(format!("driveby-summary-{}", std::process::id()));
        let path = dir.join("a/b/hour.json.zst");
        write(&path, &hour).unwrap();
        write(&path, &hour).unwrap();
        assert_eq!(read(&path).unwrap(), hour);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
