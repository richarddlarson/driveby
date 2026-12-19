//! The data a report page embeds (spec 12 §3, §6; D-073): one merged summary, cut to the size
//! budget, as the report UI reads it (`ui/src/lib/data.ts`). Everything from traffic stays as it
//! came; the UI shows it as text with control characters made visible.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use driveby_record::{Event, Micros};
use serde::{Deserialize, Serialize};

use crate::feeds::catalog::Feed;
use crate::novelty::Burst;
use crate::report::redact::Redaction;
use crate::rules::Pack;
use crate::sketch::{Row, Series, Table};
use crate::summary::{CUBE_FIELDS, CUBE_SEPARATOR, Health, ReadTally, Summary, payload_key};

/// The data format's version (`DATA_SCHEMA` in the UI).
pub const SCHEMA: u32 = 1;

/// The dimensions a report leaves out: the cube goes separately, and sources are listed with
/// their enrichment instead.
const SKIP: [&str; 8] = [
    "cube",
    "source",
    "scope",
    "address_class",
    "lan_host",
    "lan_mac",
    "lan_chatter",
    "forward",
];

/// How much of the summary a report keeps; the levels are tried in order until one fits.
#[derive(Clone, Copy, Debug)]
pub struct Level {
    /// Rows per table.
    pub rows: usize,
    /// Rows of the cube.
    pub cube: usize,
    /// Sources.
    pub sources: usize,
    /// Samples per key.
    pub samples: usize,
    /// Payload bytes per sample.
    pub sample_bytes: usize,
}

/// The levels, fullest first.
pub const LEVELS: [Level; 5] = [
    Level {
        rows: 200,
        cube: 5_000,
        sources: 500,
        samples: 20,
        sample_bytes: 4096,
    },
    Level {
        rows: 100,
        cube: 2_000,
        sources: 250,
        samples: 10,
        sample_bytes: 2048,
    },
    Level {
        rows: 50,
        cube: 1_000,
        sources: 100,
        samples: 5,
        sample_bytes: 1024,
    },
    Level {
        rows: 25,
        cube: 500,
        sources: 50,
        samples: 3,
        sample_bytes: 512,
    },
    Level {
        rows: 10,
        cube: 200,
        sources: 20,
        samples: 1,
        sample_bytes: 256,
    },
];

/// What describes the report, besides the summary.
pub struct Context<'a> {
    /// The kind of report: `run`, `calendar`, `rolling`, or `custom` (spec 12 §2).
    pub kind: &'a str,
    /// Its links to other reports.
    pub links: Links,
    /// How many sensors' data it holds.
    pub sensors: usize,
    /// The page's title.
    pub title: String,
    /// The sensors, joined.
    pub sensor: String,
    /// The DriveBy version line.
    pub version: String,
    /// The report time zone's name.
    pub time_zone: String,
    /// The period as people read it.
    pub label: String,
    /// The period the summaries cover (whole segments).
    pub start: Micros,
    /// Its end.
    pub end: Micros,
    /// When it was built.
    pub now: Micros,
    /// The previous period of the same length, if anything covers it.
    pub previous: Option<&'a Summary>,
    /// The rules, for their titles and badges.
    pub rules: &'a Pack,
    /// The feed catalog, for credits.
    pub feeds: &'a [Feed],
    /// What the published copy leaves out; `None` for the local report.
    pub redact: Option<&'a Redaction>,
    /// The disk is above `[retention] soft_limit` (R-018): said in the local run and rolling
    /// reports, which show the present.
    pub disk: Option<&'a str>,
    /// Where the sensor sits (R-019).
    pub network: &'a super::network::Network,
}

/// Where a report's navigation goes, relative to the page (R-016, D-074). The paths are ones
/// DriveBy wrote, never anything from traffic; the UI checks their shape again.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Links {
    /// The index.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<String>,
    /// The report before, of the same kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
    /// The report after, of the same kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

/// A report's numbers, for the manifest and the index (spec 12 §4).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Headline {
    /// Connections.
    pub connections: u64,
    /// Datagrams.
    pub datagrams: u64,
    /// Packets captured.
    pub packets: u64,
    /// Distinct sources (an estimate).
    pub sources: u64,
    /// Countries.
    pub countries: usize,
    /// Networks.
    pub networks: usize,
    /// Arrivals by category.
    #[serde(default)]
    pub categories: BTreeMap<String, u64>,
    /// Arrivals over the period in at most [`SPARK`] steps, for a small trend line.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spark: Vec<u64>,
}

/// The most steps of a [`Headline`]'s trend line.
pub const SPARK: usize = 48;

/// `summary`'s numbers; with `spark`, its arrivals over time too.
pub fn headline(summary: &Summary, spark: bool) -> Headline {
    let t = totals(summary);
    let mut out = Headline {
        connections: t.connections,
        datagrams: t.datagrams,
        packets: t.packets,
        sources: t.sources,
        countries: t.countries,
        networks: t.networks,
        categories: summary.dimensions.get("category").map_or_default(|table| {
            table
                .sorted()
                .into_iter()
                .map(|(k, r)| (k.clone(), r.count))
                .collect()
        }),
        spark: Vec::new(),
    };
    if spark && let Some(series) = summary.series.get("category") {
        let mut steps = vec![0u64; series.len];
        for counts in series.keys.values() {
            for (sum, n) in steps.iter_mut().zip(counts) {
                *sum = sum.saturating_add(*n);
            }
        }
        let per = steps.len().div_ceil(SPARK).max(1);
        out.spark = steps.chunks(per).map(|c| c.iter().sum()).collect();
    }
    out
}

#[derive(Serialize)]
struct Period {
    start: u64,
    end: u64,
    label: String,
}

#[derive(Serialize)]
struct Totals {
    connections: u64,
    datagrams: u64,
    packets: u64,
    bytes: u64,
    sources: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    scans: Option<u64>,
    countries: usize,
    networks: usize,
}

#[derive(Serialize)]
struct Previous {
    period: Period,
    totals: Totals,
    categories: BTreeMap<String, u64>,
    countries: Vec<String>,
}

#[derive(Serialize)]
struct SeriesOut {
    start: u64,
    step: u64,
    len: usize,
    keys: BTreeMap<String, Vec<u64>>,
}

/// A row: `[key, count, bytes, sources, first, last]` (times in milliseconds).
type RowOut = (String, u64, u64, u64, u64, u64);

#[derive(Serialize)]
struct TableOut {
    rows: Vec<RowOut>,
    /// Counts of the keys left out, as a row keyed `""`.
    #[serde(skip_serializing_if = "Option::is_none")]
    other: Option<RowOut>,
    /// Keys before the cut.
    keys: usize,
}

/// A cube cell: the six fields of [`crate::summary::CUBE_FIELDS`], count, bytes.
type CubeOut = (String, String, String, String, String, String, u64, u64);

#[derive(Serialize)]
pub(super) struct SourceOut {
    pub(super) address: String,
    pub(super) count: u64,
    pub(super) bytes: u64,
    pub(super) first: u64,
    pub(super) last: u64,
    pub(super) ports: Vec<(String, u64)>,
    pub(super) other_ports: u64,
    pub(super) categories: BTreeMap<String, u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) place: Option<String>,
    /// Latitude and longitude in degrees.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) coordinates: Option<[f64; 2]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) network: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) registered: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) types: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) cloud_region: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) lists: Vec<String>,
}

#[derive(Serialize)]
struct SampleOut {
    /// The sample lists it is in: a category, or `rule:<id>`.
    keys: Vec<String>,
    time: u64,
    transport: &'static str,
    source: String,
    sport: u16,
    destination: String,
    port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    redirected_from: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    close: Option<serde_json::Value>,
    /// Payload bytes received, in all.
    length: u64,
    /// The payload as kept, in base64.
    payload: String,
    /// Whether `payload` is shorter than `length`.
    cut: bool,
    /// The payload hash key, when the whole payload is here.
    #[serde(skip_serializing_if = "Option::is_none")]
    payload_key: Option<String>,
    decoded: serde_json::Value,
    /// What the published copy changed (`sensor`, `credentials`, `links`, `payload`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    edited: Vec<&'static str>,
}

#[derive(Serialize)]
struct RuleOut {
    title: String,
    category: &'static str,
    severity: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    cve: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    attack: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tags: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    references: Vec<String>,
    origin: String,
}

#[derive(Serialize)]
struct BurstOut {
    dimension: String,
    key: String,
    hour: u64,
    count: u64,
    median: u64,
}

#[derive(Serialize)]
struct FeedOut {
    name: String,
    title: String,
    version: String,
    license: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    attribution: Option<&'static str>,
}

#[derive(Serialize)]
struct HealthOut<'a> {
    #[serde(flatten)]
    health: &'a Health,
    read: &'a ReadTally,
}

/// The whole of it.
#[derive(Serialize)]
struct Data<'a> {
    schema: u32,
    kind: &'a str,
    links: &'a Links,
    sensors: usize,
    title: &'a str,
    sensor: &'a str,
    version: &'a str,
    generated: u64,
    time_zone: &'a str,
    period: Period,
    totals: Totals,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous: Option<Previous>,
    series: BTreeMap<String, SeriesOut>,
    tables: BTreeMap<String, TableOut>,
    /// The names of a cube cell's fields.
    cube_fields: [&'static str; 6],
    cube: Vec<CubeOut>,
    /// Cube cells left out by the cut, as one count.
    cube_other: u64,
    sources: Vec<SourceOut>,
    samples: Vec<SampleOut>,
    rules: BTreeMap<String, RuleOut>,
    novelty: std::borrow::Cow<'a, BTreeMap<String, Vec<String>>>,
    bursts: Vec<BurstOut>,
    health: HealthOut<'a>,
    feeds: Vec<FeedOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rules_version: Option<&'a str>,
    notes: Vec<String>,
    network: super::network::NetworkOut,
}

fn ms(t: Micros) -> u64 {
    t / 1000
}

fn row_out(key: &str, row: &Row) -> RowOut {
    (
        key.to_owned(),
        row.count,
        row.bytes,
        row.sources.estimate(),
        ms(row.first),
        ms(row.last),
    )
}

fn table_out(table: &Table, rows: usize) -> TableOut {
    let sorted = table.sorted();
    let keys = sorted.len();
    let mut other = table.other().map(|r| row_out("", r));
    let mut out = Vec::with_capacity(rows.min(keys));
    for (i, (key, row)) in sorted.into_iter().enumerate() {
        if i < rows {
            out.push(row_out(key, row));
        } else {
            let o = other.get_or_insert_with(|| (String::new(), 0, 0, 0, u64::MAX, 0));
            o.1 = o.1.saturating_add(row.count);
            o.2 = o.2.saturating_add(row.bytes);
            o.4 = o.4.min(ms(row.first));
            o.5 = o.5.max(ms(row.last));
        }
    }
    TableOut {
        rows: out,
        other,
        keys,
    }
}

fn series_out(series: &Series) -> SeriesOut {
    SeriesOut {
        start: ms(series.start),
        step: ms(series.step),
        len: series.len,
        keys: series.keys.clone(),
    }
}

fn totals(summary: &Summary) -> Totals {
    let count = |name: &str| summary.dimensions.get(name).map_or(0, Table::len);
    Totals {
        connections: summary.totals.connections,
        datagrams: summary.totals.datagrams,
        packets: summary.totals.packets,
        bytes: summary.totals.bytes,
        sources: summary.totals.sources.estimate(),
        scans: summary.totals.syn_only_scans,
        countries: count("country"),
        networks: count("asn"),
    }
}

fn cube(summary: &Summary, cells: usize) -> (Vec<CubeOut>, u64) {
    let Some(table) = summary.dimensions.get("cube") else {
        return (Vec::new(), 0);
    };
    let mut out = Vec::new();
    let mut other = table.other().map_or(0, |r| r.count);
    for (key, row) in table.sorted() {
        let mut fields = key.split(CUBE_SEPARATOR).map(str::to_owned);
        let mut field = || fields.next().unwrap_or_default();
        if out.len() >= cells {
            other = other.saturating_add(row.count);
            continue;
        }
        out.push((
            field(),
            field(),
            field(),
            field(),
            field(),
            field(),
            row.count,
            row.bytes,
        ));
    }
    (out, other)
}

/// The sources as the published copy shows them: cut to their networks, which merges the rows of
/// one network (the largest row's enrichment stands for the network), or none.
fn redacted_sources(
    sources: Vec<&crate::summary::SourceRow>,
    r: &Redaction,
) -> Vec<crate::summary::SourceRow> {
    let mut merged: Vec<(String, crate::summary::SourceRow)> = Vec::new();
    let mut at: BTreeMap<String, usize> = BTreeMap::new();
    for row in sources {
        let Some(shown) = r.source(row.address) else {
            continue;
        };
        if let Some((_, m)) = at.get(&shown).and_then(|&i| merged.get_mut(i)) {
            m.count = m.count.saturating_add(row.count);
            m.bytes = m.bytes.saturating_add(row.bytes);
            m.first = m.first.min(row.first);
            m.last = m.last.max(row.last);
            for (port, n) in &row.ports {
                *m.ports.entry(port.clone()).or_default() += n;
            }
            m.other_ports = m.other_ports.saturating_add(row.other_ports);
            for (category, n) in &row.categories {
                *m.categories.entry(category.clone()).or_default() += n;
            }
        } else {
            at.insert(shown.clone(), merged.len());
            merged.push((shown, row.clone()));
        }
    }
    merged.into_iter().map(|(_, row)| row).collect()
}

/// A table with the sensor's addresses and names replaced in its keys; keys made equal by that
/// are merged.
fn redacted_table(table: TableOut, r: &Redaction) -> TableOut {
    let mut rows: Vec<RowOut> = Vec::with_capacity(table.rows.len());
    let mut at: BTreeMap<String, usize> = BTreeMap::new();
    for mut row in table.rows {
        row.0 = r.text(&row.0).into_owned();
        if let Some(m) = at.get(&row.0).and_then(|&i| rows.get_mut(i)) {
            m.1 = m.1.saturating_add(row.1);
            m.2 = m.2.saturating_add(row.2);
            m.3 = m.3.max(row.3);
            m.4 = m.4.min(row.4);
            m.5 = m.5.max(row.5);
        } else {
            at.insert(row.0.clone(), rows.len());
            rows.push(row);
        }
    }
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    TableOut {
        keys: table.keys,
        other: table.other,
        rows,
    }
}

fn redacted_novelty(
    novelty: &BTreeMap<String, Vec<String>>,
    r: &Redaction,
) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    for (dimension, keys) in novelty {
        let shown: BTreeSet<String> = if dimension == "source" {
            keys.iter()
                .filter_map(|k| k.parse::<std::net::IpAddr>().ok())
                .filter_map(|a| r.source(a))
                .collect()
        } else if r.drops_table(dimension) {
            continue;
        } else {
            keys.iter().map(|k| r.text(k).into_owned()).collect()
        };
        if !shown.is_empty() {
            out.insert(dimension.clone(), shown.into_iter().collect());
        }
    }
    out
}

pub(super) fn source_out(row: &crate::summary::SourceRow) -> SourceOut {
    let e = row.enrichment.as_ref();
    let mut ports: Vec<(String, u64)> = row.ports.iter().map(|(p, n)| (p.clone(), *n)).collect();
    ports.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    SourceOut {
        address: row.address.to_string(),
        count: row.count,
        bytes: row.bytes,
        first: ms(row.first),
        last: ms(row.last),
        ports,
        other_ports: row.other_ports,
        categories: row.categories.clone(),
        country: e.and_then(|e| e.country.clone()),
        place: e.and_then(crate::feeds::tables::Enrichment::place),
        coordinates: e
            .and_then(|e| e.coordinates)
            .map(|[lat, lon]| [f64::from(lat) / 100.0, f64::from(lon) / 100.0]),
        network: e.and_then(crate::feeds::tables::Enrichment::network),
        registered: e.and_then(|e| e.registered.clone()),
        types: e.map_or_default(|e| e.types.clone()),
        cloud_region: e.and_then(|e| e.cloud_region.clone()),
        lists: e.map_or_default(|e| e.lists.clone()),
    }
}

fn sample_out(
    keys: Vec<String>,
    sample: &crate::summary::Sample,
    bytes: usize,
    redact: Option<&Redaction>,
) -> Option<SampleOut> {
    let Some(r) = redact else {
        return plain_sample_out(keys, sample, bytes);
    };
    // The published copy: the payload edited before it is decoded, so nothing decoded from it
    // shows what the edit took out.
    let mut sample = sample.clone();
    let payload = match &mut sample.event {
        Event::Conn(c) => &mut c.rx.0,
        Event::Dgram(d) => &mut d.data.0,
        _ => return None,
    };
    let edit = r.payload(payload);
    if let Some(b) = edit.bytes {
        *payload = b;
        // The hash key no longer matches what is shown.
        sample.cut = true;
    }
    let mut out = plain_sample_out(keys, &sample, bytes)?;
    if let Event::Conn(c) = &sample.event {
        // The bytes received are what the record says, not what the edit left.
        out.length = c.rx_len;
    }
    if let Event::Dgram(d) = &sample.event {
        out.length = d.len;
    }
    out.cut = out.cut || !edit.what.is_empty();
    out.source = r.source(sample.source).unwrap_or_default();
    if !out.destination.is_empty() {
        out.destination = r.text(&out.destination).into_owned();
    }
    r.json(&mut out.decoded);
    out.edited = edit.what;
    Some(out)
}

fn plain_sample_out(
    keys: Vec<String>,
    sample: &crate::summary::Sample,
    bytes: usize,
) -> Option<SampleOut> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let (decoded, out) = match &sample.event {
        Event::Conn(c) => {
            let payload = &c.rx.0;
            let kept = payload.get(..payload.len().min(bytes)).unwrap_or(payload);
            let whole = !sample.cut && !c.rx_truncated && kept.len() == payload.len();
            (
                crate::analyze::decode_conn(c),
                SampleOut {
                    keys,
                    time: ms(c.start),
                    transport: "tcp",
                    source: c.src.to_canonical().to_string(),
                    sport: c.sport,
                    destination: c.dst.to_canonical().to_string(),
                    // Through a router's forward, the port the internet used (D-078); the
                    // network section lists the forwards.
                    port: sample.public.unwrap_or(c.dport),
                    redirected_from: if sample.public.is_some() {
                        None
                    } else {
                        c.orig_dport
                    },
                    preset: c.preset.clone(),
                    close: serde_json::to_value(c.close).ok(),
                    length: c.rx_len,
                    payload: b64.encode(kept),
                    cut: kept.len() as u64 != c.rx_len,
                    payload_key: (whole && !payload.is_empty()).then(|| payload_key(payload)),
                    decoded: serde_json::Value::Null,
                    edited: Vec::new(),
                },
            )
        }
        Event::Dgram(d) => {
            let payload = &d.data.0;
            let kept = payload.get(..payload.len().min(bytes)).unwrap_or(payload);
            let whole = !sample.cut && !d.truncated && kept.len() == payload.len();
            (
                crate::analyze::decode_dgram(d),
                SampleOut {
                    keys,
                    time: ms(d.ts),
                    transport: "udp",
                    source: d.src.to_canonical().to_string(),
                    sport: d.sport,
                    destination: d.dst.to_canonical().to_string(),
                    port: sample.public.unwrap_or(d.dport),
                    redirected_from: None,
                    preset: None,
                    close: None,
                    length: d.len,
                    payload: b64.encode(kept),
                    cut: kept.len() as u64 != d.len,
                    payload_key: (whole && !payload.is_empty()).then(|| payload_key(payload)),
                    decoded: serde_json::Value::Null,
                    edited: Vec::new(),
                },
            )
        }
        _ => return None,
    };
    Some(SampleOut {
        decoded: serde_json::to_value(&decoded).unwrap_or(serde_json::Value::Null),
        ..out
    })
}

/// The samples, each record once with every list it is in; at most `per_key` from each list.
fn samples(
    summary: &Summary,
    per_key: usize,
    bytes: usize,
    redact: Option<&Redaction>,
) -> Vec<SampleOut> {
    let mut by_record: BTreeMap<(u64, String), (Vec<String>, &crate::summary::Sample)> =
        BTreeMap::new();
    for (key, list) in &summary.samples {
        for sample in list.iter().take(per_key) {
            by_record
                .entry((sample.rank, sample.source.to_string()))
                .or_insert_with(|| (Vec::new(), sample))
                .0
                .push(key.clone());
        }
    }
    let mut out: Vec<SampleOut> = by_record
        .into_values()
        .filter_map(|(keys, sample)| sample_out(keys, sample, bytes, redact))
        .collect();
    out.sort_by_key(|s| s.time);
    out
}

fn rules_out(summary: &Summary, pack: &Pack) -> BTreeMap<String, RuleOut> {
    let mut seen: BTreeSet<&str> = summary
        .dimensions
        .get("rule")
        .map_or_default(|t| t.sorted().into_iter().map(|(k, _)| k.as_str()).collect());
    for key in summary.samples.keys() {
        if let Some(id) = key.strip_prefix("rule:") {
            seen.insert(id);
        }
    }
    pack.rules
        .iter()
        .filter(|r| seen.contains(r.id.as_str()))
        .map(|r| {
            (
                r.id.clone(),
                RuleOut {
                    title: r.title.clone(),
                    category: r.category.name(),
                    severity: r.severity.name(),
                    cve: r.cve.clone(),
                    attack: r.attack.clone(),
                    tags: r.tags.clone(),
                    references: r.references.clone(),
                    origin: r.origin.clone(),
                },
            )
        })
        .collect()
}

fn feeds_out(summary: &Summary, catalog: &[Feed]) -> Vec<FeedOut> {
    summary
        .meta
        .feeds
        .iter()
        .map(|(name, version)| {
            let feed = catalog.iter().find(|f| &f.name == name);
            FeedOut {
                name: name.clone(),
                title: feed.map_or_default(|f| f.title.clone()),
                version: version.clone(),
                license: feed.map_or_default(|f| f.license.clone()),
                attribution: feed.and_then(|f| f.attribution),
            }
        })
        .collect()
}

/// The report's data as JSON, at the fullest level that fits in `max` bytes (the last level if
/// none does), and the level used.
pub fn build(summary: &Summary, ctx: &Context<'_>, max: u64) -> (String, usize) {
    let mut last = (String::new(), 0);
    for (i, level) in LEVELS.iter().enumerate() {
        let json = at_level(summary, ctx, *level, i > 0);
        let fits = json.len() as u64 <= max;
        last = (json, i);
        if fits {
            break;
        }
    }
    last
}

fn at_level(summary: &Summary, ctx: &Context<'_>, level: Level, cut: bool) -> String {
    let (cube, cube_other) = cube(summary, level.cube);
    let mut sources: Vec<&crate::summary::SourceRow> = summary.sources.iter().collect();
    sources.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.address.cmp(&b.address))
    });
    let r = ctx.redact;
    let sources_out: Vec<SourceOut> = match r {
        None => sources
            .into_iter()
            .take(level.sources)
            .map(source_out)
            .collect(),
        Some(r) => redacted_sources(sources, r)
            .iter()
            .take(level.sources)
            .map(|row| SourceOut {
                address: r.source(row.address).unwrap_or_default(),
                ..source_out(row)
            })
            .collect(),
    };
    let (network, network_notes) = super::network::build(summary, ctx.network, &level, r);
    let mut notes = notes(ctx, cut, &level);
    // What the network says comes first: it changes how everything else reads.
    notes.splice(0..0, network_notes);
    let previous = ctx.previous.map(|p| Previous {
        period: Period {
            start: ms(p.meta.start),
            end: ms(p.meta.end),
            label: String::new(),
        },
        totals: totals(p),
        categories: p.dimensions.get("category").map_or_default(|t| {
            t.sorted()
                .into_iter()
                .map(|(k, r)| (k.clone(), r.count))
                .collect()
        }),
        countries: p
            .dimensions
            .get("country")
            .map_or_default(|t| t.sorted().into_iter().map(|(k, _)| k.clone()).collect()),
    });
    let data = Data {
        schema: SCHEMA,
        kind: ctx.kind,
        links: &ctx.links,
        sensors: ctx.sensors,
        title: &ctx.title,
        sensor: &ctx.sensor,
        version: &ctx.version,
        generated: ms(ctx.now),
        time_zone: &ctx.time_zone,
        period: Period {
            start: ms(ctx.start),
            end: ms(ctx.end),
            label: ctx.label.clone(),
        },
        totals: totals(summary),
        previous,
        series: summary
            .series
            .iter()
            .map(|(k, s)| (k.clone(), series_out(s)))
            .collect(),
        tables: tables(summary, level.rows, r),
        cube_fields: CUBE_FIELDS,
        cube,
        cube_other,
        sources: sources_out,
        samples: samples(summary, level.samples, level.sample_bytes, r),
        rules: rules_out(summary, ctx.rules),
        novelty: r.map_or(std::borrow::Cow::Borrowed(&summary.novelty), |r| {
            std::borrow::Cow::Owned(redacted_novelty(&summary.novelty, r))
        }),
        bursts: bursts(summary, r),
        health: HealthOut {
            health: &summary.health,
            read: &summary.meta.read,
        },
        feeds: feeds_out(summary, ctx.feeds),
        rules_version: summary.meta.rules_version.as_deref(),
        notes,
        network,
    };
    serde_json::to_string(&data).unwrap_or_default()
}

/// The tables a report shows, each cut to `rows`.
fn tables(summary: &Summary, rows: usize, r: Option<&Redaction>) -> BTreeMap<String, TableOut> {
    summary
        .dimensions
        .iter()
        .filter(|(k, _)| !SKIP.contains(&k.as_str()))
        .filter(|(k, _)| !r.is_some_and(|r| r.drops_table(k)))
        .map(|(k, t)| {
            let table = table_out(t, rows);
            let table = match r {
                Some(r) => redacted_table(table, r),
                None => table,
            };
            (k.clone(), table)
        })
        .collect()
}

fn bursts(summary: &Summary, r: Option<&Redaction>) -> Vec<BurstOut> {
    summary
        .bursts
        .iter()
        .filter(|b| !r.is_some_and(|r| r.drops_table(&b.dimension)))
        .map(|b| {
            let mut out = burst_out(b);
            if let Some(r) = r {
                out.key = r.text(&out.key).into_owned();
            }
            out
        })
        .collect()
}

/// The notes at the top of a report: what a published copy leaves out, the disk, the cut.
fn notes(ctx: &Context<'_>, cut: bool, level: &Level) -> Vec<String> {
    let mut notes = Vec::new();
    if let Some(r) = ctx.redact {
        notes.push(r.note());
    } else if let Some(disk) = ctx
        .disk
        .filter(|_| ctx.kind == "run" || ctx.kind == "rolling")
    {
        notes.push(format!(
            "Disk: {disk}. `driveby prune` deletes the oldest raw data once the disk passes \
             retention.hard_limit; see `driveby status`."
        ));
    }
    if cut {
        notes.push(format!(
            "This report was cut to fit its size budget: tables keep their top {} rows and \
             samples their first {} bytes. `driveby dump` or a shorter period shows more.",
            level.rows, level.sample_bytes
        ));
    }
    notes
}

fn burst_out(b: &Burst) -> BurstOut {
    BurstOut {
        dimension: b.dimension.clone(),
        key: b.key.clone(),
        hour: ms(b.hour),
        count: b.count,
        median: b.median,
    }
}
