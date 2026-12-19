//! Downloaded feeds (spec 10 §2, D-071): address lists, published ranges, geofeeds, the
//! iptoasn table, the CISA KEV catalog, the p0f fingerprints, and the IEEE OUI registry. Feeds come
//! from third parties over the network, so they are read as hostile too: every parser bounds what
//! it keeps, skips lines it can't read (and counts them), and never panics.
//!
//! Addresses are kept as 128-bit numbers, IPv4 mapped into `::ffff:0:0/96`, so one table holds both.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr};

use serde::Deserialize;

use crate::{Error, text};

/// The most entries any feed may have.
pub const MAX_ENTRIES: usize = 4_000_000;
/// The longest label kept.
pub const MAX_LABEL: usize = 200;

/// An address as a 128-bit number (IPv4 mapped).
pub fn number(address: IpAddr) -> u128 {
    let v6 = match address {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    };
    u128::from(v6)
}

/// A network: its first address and its prefix length, both in the 128-bit space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Net {
    /// The network's first address.
    pub addr: u128,
    /// The prefix length, 0 to 128 (an IPv4 /24 is 120).
    pub len: u8,
}

impl Net {
    /// The mask of a prefix length.
    pub fn mask(len: u8) -> u128 {
        u128::MAX
            .checked_shl(128u32.saturating_sub(u32::from(len)))
            .unwrap_or(0)
    }

    /// Parses `a.b.c.d/n`, `x::/n`, or a bare address (a /32 or /128). Host bits are cleared.
    pub fn parse(s: &str) -> Option<Net> {
        let s = s.trim();
        let (address, len) = match s.split_once('/') {
            Some((a, l)) => (a, Some(l.parse::<u8>().ok()?)),
            None => (s, None),
        };
        let address: IpAddr = address.parse().ok()?;
        let len = match (address, len) {
            (IpAddr::V4(_), Some(l)) if l <= 32 => l.checked_add(96)?,
            (IpAddr::V6(_), Some(l)) if l <= 128 => l,
            (_, None) => 128,
            _ => return None,
        };
        Some(Net {
            addr: number(address) & Net::mask(len),
            len,
        })
    }

    /// Whether `address` (a number from [`number`]) is in the network.
    pub fn contains(self, address: u128) -> bool {
        address & Net::mask(self.len) == self.addr
    }
}

/// A list of networks with labels, and the lines that couldn't be read.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Nets {
    /// Each network and its label (a region, a service, an id; empty when the feed has none).
    pub entries: Vec<(Net, String)>,
    /// Lines or items skipped.
    pub skipped: usize,
}

impl Nets {
    fn push(&mut self, net: Option<Net>, label: &str) -> Result<(), Error> {
        match net {
            Some(net) => {
                if self.entries.len() >= MAX_ENTRIES {
                    return Err(Error::TooLarge("entries"));
                }
                self.entries.push((net, cut(label)));
            }
            None => self.skipped = self.skipped.saturating_add(1),
        }
        Ok(())
    }
}

fn cut(label: &str) -> String {
    let mut end = label.len().min(MAX_LABEL);
    while !label.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    label.get(..end).unwrap_or_default().to_owned()
}

/// Lines without comments (`#` or `;` to the end of the line) and blank lines.
fn lines(bytes: &[u8]) -> impl Iterator<Item = String> + '_ {
    bytes.split(|&c| c == b'\n').filter_map(|line| {
        let line = text(line);
        let line = line
            .split(['#', ';'])
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned();
        (!line.is_empty()).then_some(line)
    })
}

/// One address or network per line (`netset`, Tor's exit list, blocklists).
pub fn address_list(bytes: &[u8]) -> Result<Nets, Error> {
    let mut nets = Nets::default();
    for line in lines(bytes) {
        let first = line.split_whitespace().next().unwrap_or_default();
        nets.push(Net::parse(first), "")?;
    }
    Ok(nets)
}

/// A geofeed (RFC 8805) or a CSV of the same shape: `prefix,country,region,city,postal`. The label
/// is `country,region,city`.
pub fn geofeed(bytes: &[u8]) -> Result<Nets, Error> {
    let mut nets = Nets::default();
    for line in lines(bytes) {
        let mut fields = line.split(',');
        let net = Net::parse(fields.next().unwrap_or_default());
        let place: Vec<&str> = fields.take(3).map(str::trim).collect();
        nets.push(net, &place.join(","))?;
    }
    Ok(nets)
}

#[derive(Deserialize)]
struct GooglePrefix {
    #[serde(rename = "ipv4Prefix")]
    v4: Option<String>,
    #[serde(rename = "ipv6Prefix")]
    v6: Option<String>,
    scope: Option<String>,
}

#[derive(Deserialize)]
struct GoogleFile {
    prefixes: Vec<GooglePrefix>,
}

/// The JSON shape Google, Bing, Apple, `DuckDuckGo`, `OpenAI`, and Common Crawl publish:
/// `{"prefixes": [{"ipv4Prefix": …} | {"ipv6Prefix": …}]}`. The label is the `scope`, if any.
pub fn prefix_json(bytes: &[u8]) -> Result<Nets, Error> {
    let file: GoogleFile =
        serde_json::from_slice(bytes).map_err(|_| Error::Malformed("prefix JSON"))?;
    let mut nets = Nets::default();
    for p in file.prefixes {
        let net = p.v4.or(p.v6).as_deref().and_then(Net::parse);
        nets.push(net, p.scope.as_deref().unwrap_or_default())?;
    }
    Ok(nets)
}

#[derive(Deserialize)]
struct AwsPrefix {
    ip_prefix: Option<String>,
    ipv6_prefix: Option<String>,
    region: Option<String>,
}

#[derive(Deserialize)]
struct AwsFile {
    prefixes: Vec<AwsPrefix>,
    #[serde(default)]
    ipv6_prefixes: Vec<AwsPrefix>,
}

/// AWS's `ip-ranges.json`. The label is the region.
pub fn aws_json(bytes: &[u8]) -> Result<Nets, Error> {
    let file: AwsFile = serde_json::from_slice(bytes).map_err(|_| Error::Malformed("AWS JSON"))?;
    let mut nets = Nets::default();
    for p in file.prefixes.into_iter().chain(file.ipv6_prefixes) {
        let net = p
            .ip_prefix
            .or(p.ipv6_prefix)
            .as_deref()
            .and_then(Net::parse);
        nets.push(net, p.region.as_deref().unwrap_or_default())?;
    }
    Ok(nets)
}

#[derive(Deserialize)]
struct OracleCidr {
    cidr: String,
}

#[derive(Deserialize)]
struct OracleRegion {
    region: String,
    cidrs: Vec<OracleCidr>,
}

#[derive(Deserialize)]
struct OracleFile {
    regions: Vec<OracleRegion>,
}

/// Oracle Cloud's `public_ip_ranges.json`. The label is the region.
pub fn oracle_json(bytes: &[u8]) -> Result<Nets, Error> {
    let file: OracleFile =
        serde_json::from_slice(bytes).map_err(|_| Error::Malformed("Oracle JSON"))?;
    let mut nets = Nets::default();
    for region in file.regions {
        for c in region.cidrs {
            nets.push(Net::parse(&c.cidr), &region.region)?;
        }
    }
    Ok(nets)
}

#[derive(Deserialize)]
struct FastlyFile {
    addresses: Vec<String>,
    #[serde(default)]
    ipv6_addresses: Vec<String>,
}

/// Fastly's `public-ip-list`.
pub fn fastly_json(bytes: &[u8]) -> Result<Nets, Error> {
    let file: FastlyFile =
        serde_json::from_slice(bytes).map_err(|_| Error::Malformed("Fastly JSON"))?;
    let mut nets = Nets::default();
    for a in file.addresses.iter().chain(&file.ipv6_addresses) {
        nets.push(Net::parse(a), "")?;
    }
    Ok(nets)
}

#[derive(Deserialize)]
struct SpamhausLine {
    cidr: Option<String>,
    sblid: Option<String>,
}

/// Spamhaus DROP as JSON Lines (`{"cidr": …, "sblid": …}`; a closing metadata line is skipped).
/// The label is the SBL id.
pub fn spamhaus_json(bytes: &[u8]) -> Result<Nets, Error> {
    let mut nets = Nets::default();
    for line in bytes.split(|&c| c == b'\n') {
        if line.trim_ascii().is_empty() {
            continue;
        }
        let Ok(item) = serde_json::from_slice::<SpamhausLine>(line) else {
            nets.skipped = nets.skipped.saturating_add(1);
            continue;
        };
        // The metadata line has no `cidr`.
        if let Some(cidr) = item.cidr {
            nets.push(Net::parse(&cidr), item.sblid.as_deref().unwrap_or_default())?;
        }
    }
    Ok(nets)
}

/// One row of iptoasn's table: a range of addresses, its AS number, country, and description.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsnRange {
    /// The first address.
    pub start: u128,
    /// The last address.
    pub end: u128,
    /// The AS number (0: not routed).
    pub asn: u32,
    /// The country of registration.
    pub country: String,
    /// The AS description.
    pub name: String,
}

/// iptoasn's `ip2asn-combined.tsv`: `start end asn country description`, tab-separated. Rows that
/// aren't routed (AS 0) are left out; the rest are returned sorted by start.
pub fn iptoasn(bytes: &[u8]) -> Result<(Vec<AsnRange>, usize), Error> {
    let mut rows = Vec::new();
    let skipped = iptoasn_each(bytes, |row| rows.push(row))?;
    rows.sort_by_key(|r| r.start);
    Ok((rows, skipped))
}

/// [`iptoasn`] a row at a time, in file order, without holding them; returns the rows skipped.
pub fn iptoasn_each(bytes: &[u8], mut each: impl FnMut(AsnRange)) -> Result<usize, Error> {
    let mut rows = 0usize;
    let mut skipped = 0usize;
    for line in bytes.split(|&c| c == b'\n') {
        if line.is_empty() {
            continue;
        }
        let line = text(line);
        let mut f = line.split('\t');
        let parsed = (|| {
            let start: IpAddr = f.next()?.trim().parse().ok()?;
            let end: IpAddr = f.next()?.trim().parse().ok()?;
            let asn: u32 = f.next()?.trim().parse().ok()?;
            let country = f.next()?.trim();
            let name = f.next().unwrap_or_default().trim();
            let (start, end) = (number(start), number(end));
            (start <= end).then(|| AsnRange {
                start,
                end,
                asn,
                country: cut(country),
                name: cut(name),
            })
        })();
        match parsed {
            Some(row) if row.asn != 0 => {
                if rows >= MAX_ENTRIES {
                    return Err(Error::TooLarge("entries"));
                }
                rows = rows.saturating_add(1);
                each(row);
            }
            Some(_) => {}
            None => skipped = skipped.saturating_add(1),
        }
    }
    Ok(skipped)
}

#[derive(Deserialize)]
struct KevItem {
    #[serde(rename = "cveID")]
    cve: String,
}

#[derive(Deserialize)]
struct KevFile {
    vulnerabilities: Vec<KevItem>,
}

/// CISA's Known Exploited Vulnerabilities catalog: the CVE ids (upper case), well-formed ones only.
pub fn kev(bytes: &[u8]) -> Result<(BTreeSet<String>, usize), Error> {
    let file: KevFile = serde_json::from_slice(bytes).map_err(|_| Error::Malformed("KEV JSON"))?;
    let mut ids = BTreeSet::new();
    let mut skipped = 0usize;
    for item in file.vulnerabilities {
        let id = item.cve.trim().to_ascii_uppercase();
        let well_formed = id
            .strip_prefix("CVE-")
            .and_then(|rest| rest.split_once('-'))
            .is_some_and(|(year, n)| {
                year.len() == 4
                    && year.bytes().all(|c| c.is_ascii_digit())
                    && (4..=8).contains(&n.len())
                    && n.bytes().all(|c| c.is_ascii_digit())
            });
        if well_formed && ids.len() < MAX_ENTRIES {
            ids.insert(id);
        } else {
            skipped = skipped.saturating_add(1);
        }
    }
    Ok((ids, skipped))
}

/// A window size in a p0f signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Window {
    /// Any.
    Any,
    /// Exactly this.
    Exact(u16),
    /// A multiple of the MSS.
    Mss(u16),
    /// A multiple of the MTU (MSS + 40 for IPv4, + 60 for IPv6).
    Mtu(u16),
    /// A multiple of this.
    Modulo(u16),
}

/// One p0f TCP SYN signature (`ver:ittl:olen:mss:wsize,scale:olayout:quirks:pclass`). Quirks are
/// kept as written; DriveBy matches on the rest (its packets don't carry every quirk p0f reads).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P0fSignature {
    /// The label: `Linux 3.11 and newer`.
    pub label: String,
    /// Whether p0f calls it a generic signature (`g:`).
    pub generic: bool,
    /// IP version: `Some(4)`, `Some(6)`, or any.
    pub version: Option<u8>,
    /// The initial TTL.
    pub ttl: u8,
    /// The MSS, or any.
    pub mss: Option<u16>,
    /// The window.
    pub window: Window,
    /// The window scale, or any.
    pub scale: Option<u8>,
    /// The options' layout, p0f's names (`mss,sok,ts,nop,ws`), `eol+n` written `eol`.
    pub layout: String,
    /// Whether the SYN carries a payload: `Some(true)`, `Some(false)`, or any.
    pub payload: Option<bool>,
}

/// A signature field: a value, any (`*`), or unreadable.
enum Field<T> {
    Any,
    Is(T),
}

impl<T> Field<T> {
    fn into_option(self) -> Option<T> {
        match self {
            Field::Any => None,
            Field::Is(v) => Some(v),
        }
    }
}

fn number_or_any<T: std::str::FromStr>(s: &str) -> Option<Field<T>> {
    if s == "*" {
        Some(Field::Any)
    } else {
        s.parse().ok().map(Field::Is)
    }
}

fn p0f_signature(label: &str, generic: bool, sig: &str) -> Option<P0fSignature> {
    let fields: Vec<&str> = sig.split(':').map(str::trim).collect();
    let [version, ttl, _olen, mss, window, layout, _quirks, payload] = fields.as_slice() else {
        return None;
    };
    let version = match *version {
        "*" => None,
        "4" => Some(4),
        "6" => Some(6),
        _ => return None,
    };
    // `64`, `64-` (a guess p0f marks as possibly wrong), or `ttl+distance`.
    let ttl: u8 = ttl.split(['-', '+']).next()?.parse().ok()?;
    let mss = number_or_any(mss)?.into_option();
    let (size, scale) = window.split_once(',')?;
    let window = if size == "*" {
        Window::Any
    } else if let Some(n) = size.strip_prefix("mss*") {
        Window::Mss(n.parse().ok()?)
    } else if let Some(n) = size.strip_prefix("mtu*") {
        Window::Mtu(n.parse().ok()?)
    } else if let Some(n) = size.strip_prefix('%') {
        Window::Modulo(n.parse().ok().filter(|&n: &u16| n > 0)?)
    } else {
        Window::Exact(size.parse().ok()?)
    };
    let scale = number_or_any(scale)?.into_option();
    let layout = layout
        .split(',')
        .map(|o| if o.starts_with("eol+") { "eol" } else { o })
        .collect::<Vec<_>>()
        .join(",");
    let payload = match *payload {
        "*" => None,
        "0" => Some(false),
        "+" => Some(true),
        _ => return None,
    };
    Some(P0fSignature {
        label: cut(label),
        generic,
        version,
        ttl,
        mss,
        window,
        scale,
        layout,
        payload,
    })
}

/// The `[tcp:request]` (SYN) signatures of a `p0f.fp` file, in file order.
pub fn p0f(bytes: &[u8]) -> Result<(Vec<P0fSignature>, usize), Error> {
    let mut signatures = Vec::new();
    let mut skipped = 0usize;
    let mut in_section = false;
    let mut label: Option<(bool, String)> = None;
    for line in bytes.split(|&c| c == b'\n') {
        let line = text(line);
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            in_section = line == "[tcp:request]";
            label = None;
            continue;
        }
        if !in_section {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            skipped = skipped.saturating_add(1);
            continue;
        };
        match key.trim() {
            // `s:unix:Linux:3.11 and newer` → `Linux 3.11 and newer`.
            "label" => {
                let parts: Vec<&str> = value.trim().splitn(4, ':').collect();
                label = match parts.as_slice() {
                    [kind, _, name, flavor] => Some((
                        *kind == "g",
                        if flavor.is_empty() {
                            (*name).to_owned()
                        } else {
                            format!("{name} {flavor}")
                        },
                    )),
                    _ => None,
                };
            }
            "sig" => match label
                .as_ref()
                .and_then(|(g, l)| p0f_signature(l, *g, value.trim()))
            {
                Some(s) if signatures.len() < 10_000 => signatures.push(s),
                _ => skipped = skipped.saturating_add(1),
            },
            _ => {}
        }
    }
    Ok((signatures, skipped))
}

/// What a SYN shows, to match against p0f's signatures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Syn<'a> {
    /// The IP version, 4 or 6.
    pub version: u8,
    /// The initial TTL (the TTL that arrived, rounded up to 32, 64, 128, or 255).
    pub ttl: u8,
    /// The window.
    pub window: u16,
    /// The MSS option's value.
    pub mss: Option<u16>,
    /// The window scale option's value.
    pub scale: Option<u8>,
    /// The options' layout, in p0f's names.
    pub layout: &'a str,
    /// Whether the SYN carries a payload.
    pub payload: bool,
}

impl P0fSignature {
    /// Whether a SYN matches the signature (quirks aside).
    pub fn matches(&self, syn: &Syn<'_>) -> bool {
        let window = match self.window {
            Window::Any => true,
            Window::Exact(w) => syn.window == w,
            Window::Mss(n) => syn.mss.is_some_and(|mss| {
                u32::from(mss).checked_mul(u32::from(n)) == Some(u32::from(syn.window))
            }),
            Window::Mtu(n) => syn.mss.is_some_and(|mss| {
                let overhead = if syn.version == 6 { 60 } else { 40 };
                u32::from(mss)
                    .checked_add(overhead)
                    .and_then(|mtu| mtu.checked_mul(u32::from(n)))
                    == Some(u32::from(syn.window))
            }),
            Window::Modulo(n) => syn.window.checked_rem(n) == Some(0),
        };
        self.version.is_none_or(|v| v == syn.version)
            && self.ttl == syn.ttl
            && self.mss.is_none_or(|m| syn.mss == Some(m))
            && window
            && self.scale.is_none_or(|s| syn.scale == Some(s))
            && self.layout == syn.layout
            && self.payload.is_none_or(|p| p == syn.payload)
    }
}

/// The best signature for a SYN: the first specific one that matches, else the first generic one.
pub fn p0f_match<'a>(signatures: &'a [P0fSignature], syn: &Syn<'_>) -> Option<&'a P0fSignature> {
    let mut generic = None;
    for s in signatures {
        if s.matches(syn) {
            if !s.generic {
                return Some(s);
            }
            generic = generic.or(Some(s));
        }
    }
    generic
}

/// Splits one CSV line, honoring double quotes.
fn csv_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                field.push('"');
                chars.next();
            }
            ('"', _) => quoted = !quoted,
            (',', false) => fields.push(std::mem::take(&mut field)),
            (c, _) => field.push(c),
        }
    }
    fields.push(field);
    fields
}

/// The IEEE registry's `oui.csv` (`Registry,Assignment,Organization Name,…`): each 24-bit MAC
/// prefix and its organization.
pub fn oui(bytes: &[u8]) -> Result<(Vec<(u32, String)>, usize), Error> {
    let mut out = Vec::new();
    let mut skipped = 0usize;
    for line in bytes.split(|&c| c == b'\n').skip(1) {
        let line = text(line);
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let fields = csv_fields(line);
        let parsed = match fields.as_slice() {
            [registry, assignment, name, ..] if registry == "MA-L" && assignment.len() == 6 => {
                u32::from_str_radix(assignment, 16)
                    .ok()
                    .map(|p| (p, cut(name.trim())))
            }
            _ => None,
        };
        match parsed {
            Some(entry) if out.len() < MAX_ENTRIES => out.push(entry),
            Some(_) => return Err(Error::TooLarge("entries")),
            None => skipped = skipped.saturating_add(1),
        }
    }
    Ok((out, skipped))
}

/// The address an IPv6 number maps back to (IPv4 when mapped).
pub fn address(n: u128) -> IpAddr {
    Ipv6Addr::from(n).to_canonical()
}

/// A list of networks with a label each: `network label` per line (the scanner lists DriveBy
/// derives, D-072). A label is a lower-case name of letters, digits, and `-`.
pub fn labeled_list(bytes: &[u8]) -> Result<Nets, Error> {
    let mut nets = Nets::default();
    for line in lines(bytes) {
        let mut words = line.split_whitespace();
        let net = words.next().and_then(Net::parse);
        let label = words.next().filter(|l| label_ok(l));
        match (net, label, words.next()) {
            (Some(net), Some(label), None) => nets.push(Some(net), label)?,
            _ => nets.push(None, "")?,
        }
    }
    Ok(nets)
}

/// Whether `label` is a short lower-case name.
pub fn label_ok(label: &str) -> bool {
    (1..=40).contains(&label.len())
        && label
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// One crawler from `crawler-user-agents.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Crawler {
    /// Its regular expression (to be compiled with limits by the caller).
    pub pattern: String,
    /// A short name: the pattern's letters.
    pub name: String,
}

#[derive(Deserialize)]
struct CrawlerItem {
    pattern: String,
}

/// The longest crawler or agent pattern kept.
pub const MAX_PATTERN: usize = 300;

/// `crawler-user-agents.json`: patterns, each with a name made from its letters, digits, and
/// spaces; patterns longer than [`MAX_PATTERN`] are skipped.
pub fn crawler_agents(bytes: &[u8]) -> Result<(Vec<Crawler>, usize), Error> {
    let items: Vec<CrawlerItem> =
        serde_json::from_slice(bytes).map_err(|_| Error::Malformed("crawler JSON"))?;
    let mut out = Vec::new();
    let mut skipped = 0usize;
    for item in items {
        let name: String = item
            .pattern
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
            .collect();
        let name = name.trim().to_owned();
        if item.pattern.is_empty() || item.pattern.len() > MAX_PATTERN || name.is_empty() {
            skipped = skipped.saturating_add(1);
            continue;
        }
        if out.len() >= MAX_ENTRIES {
            return Err(Error::TooLarge("crawlers"));
        }
        out.push(Crawler {
            pattern: item.pattern,
            name: cut(&name),
        });
    }
    Ok((out, skipped))
}

/// One AI agent from ai.robots.txt's `robots.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AiAgent {
    /// Its user-agent token (`GPTBot`).
    pub name: String,
    /// Who runs it.
    pub operator: String,
    /// What it does (`Scrapes data to train …`).
    pub function: String,
}

#[derive(Deserialize)]
struct AiItem {
    #[serde(default)]
    operator: String,
    #[serde(default)]
    function: String,
}

/// ai.robots.txt's `robots.json`: agent tokens (the `__usage_` notes left out). The operator is
/// kept as plain text: a Markdown link becomes its words.
pub fn ai_agents(bytes: &[u8]) -> Result<(Vec<AiAgent>, usize), Error> {
    let items: std::collections::BTreeMap<String, AiItem> =
        serde_json::from_slice(bytes).map_err(|_| Error::Malformed("robots JSON"))?;
    let mut out = Vec::new();
    let mut skipped = 0usize;
    for (name, item) in items {
        let token_ok = (2..=60).contains(&name.len())
            && !name.starts_with("__")
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_. /".contains(&c));
        if !token_ok {
            skipped = skipped.saturating_add(1);
            continue;
        }
        if out.len() >= MAX_ENTRIES {
            return Err(Error::TooLarge("agents"));
        }
        out.push(AiAgent {
            name,
            operator: cut(&plain(&item.operator)),
            function: cut(&plain(&item.function)),
        });
    }
    Ok((out, skipped))
}

/// Markdown links `[words](url)` as their words; control characters dropped.
fn plain(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(open) = rest.find('[') {
        out.push_str(rest.get(..open).unwrap_or_default());
        let after = rest.get(open.saturating_add(1)..).unwrap_or_default();
        if let Some(close) = after.find("](") {
            out.push_str(after.get(..close).unwrap_or_default());
            let link = after.get(close.saturating_add(2)..).unwrap_or_default();
            rest = link
                .find(')')
                .map_or("", |e| link.get(e.saturating_add(1)..).unwrap_or_default());
        } else {
            out.push('[');
            rest = after;
        }
    }
    out.push_str(rest);
    out.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_owned()
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use super::*;

    #[test]
    fn labeled_lists_crawlers_and_ai_agents() {
        let nets = labeled_list(
            b"192.0.2.0/24 censys\n2001:db8::/32 censys\nbad line here\n198.51.100.0/24 Bad!\n",
        )
        .unwrap();
        assert_eq!(nets.entries.len(), 2);
        assert_eq!(nets.skipped, 2);
        assert_eq!(nets.entries[0].1, "censys");
        let (c, skipped) = crawler_agents(
            br#"[{"pattern":"Googlebot\\/","url":"x"},{"pattern":""},{"pattern":"[a-z]+"}]"#,
        )
        .unwrap();
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].name, "Googlebot");
        assert_eq!(skipped, 1);
        assert!(crawler_agents(b"{}").is_err());
        let (a, skipped) = ai_agents(br#"{"GPTBot":{"operator":"[OpenAI](https://openai.com)","function":"Training"},"__usage_x":{},"bad\u0000":{}}"#).unwrap();
        assert_eq!(
            a,
            [AiAgent {
                name: "GPTBot".into(),
                operator: "OpenAI".into(),
                function: "Training".into()
            }]
        );
        assert_eq!(skipped, 2);
        assert_eq!(plain("a [b](c) [d e"), "a b [d e");
    }

    fn n(s: &str) -> u128 {
        number(s.parse().unwrap())
    }

    #[test]
    fn networks() {
        let net = Net::parse("192.0.2.77/24").unwrap();
        assert_eq!(net.len, 120);
        assert!(net.contains(n("192.0.2.1")));
        assert!(!net.contains(n("192.0.3.1")));
        assert_eq!(address(net.addr), "192.0.2.0".parse::<IpAddr>().unwrap());
        assert_eq!(Net::parse("2001:db8::1").unwrap().len, 128);
        assert_eq!(Net::parse("0.0.0.0/0").unwrap().len, 96);
        assert!(Net::parse("::/0").unwrap().contains(n("203.0.113.1")));
        assert_eq!(Net::parse("192.0.2.0/33"), None);
        assert_eq!(Net::parse("x"), None);
    }

    #[test]
    fn lists() {
        let nets = address_list(
            b"#\n# firehol\n1.2.3.4\n10.0.0.0/8 ; comment\n\nnot-an-address\n2001:db8::/32\r\n",
        )
        .unwrap();
        assert_eq!(nets.entries.len(), 3);
        assert_eq!(nets.skipped, 1);
        let geo = geofeed(b"# header\n5.101.96.0/21,NL,NL-NH,Amsterdam,1098 XH\n").unwrap();
        assert_eq!(geo.entries[0].1, "NL,NL-NH,Amsterdam");
    }

    #[test]
    fn published_json_shapes() {
        let google = prefix_json(
            br#"{"creationTime":"x","prefixes":[{"ipv4Prefix":"34.1.208.0/20","service":"Google Cloud","scope":"africa-south1"},{"ipv6Prefix":"2001:4860:4801:10::/64"},{"ipv4Prefix":"bad"}]}"#,
        )
        .unwrap();
        assert_eq!(google.entries.len(), 2);
        assert_eq!(google.entries[0].1, "africa-south1");
        assert_eq!(google.skipped, 1);
        let aws = aws_json(
            br#"{"prefixes":[{"ip_prefix":"3.5.140.0/22","region":"ap-northeast-2","service":"AMAZON"}],"ipv6_prefixes":[{"ipv6_prefix":"2600:1f00::/24","region":"us-east-1"}]}"#,
        )
        .unwrap();
        assert_eq!(aws.entries.len(), 2);
        assert_eq!(aws.entries[1].1, "us-east-1");
        let oracle = oracle_json(
            br#"{"regions":[{"region":"mx-monterrey-1","cidrs":[{"cidr":"40.233.0.0/19","tags":["OCI"]}]}]}"#,
        )
        .unwrap();
        assert_eq!(oracle.entries[0].1, "mx-monterrey-1");
        let fastly =
            fastly_json(br#"{"addresses":["23.235.32.0/20"],"ipv6_addresses":["2a04:4e40::/32"]}"#)
                .unwrap();
        assert_eq!(fastly.entries.len(), 2);
        let drop = spamhaus_json(
            b"{\"cidr\":\"1.10.16.0/20\",\"sblid\":\"SBL256894\",\"rir\":\"apnic\"}\n{\"type\":\"metadata\",\"timestamp\":1}\n",
        )
        .unwrap();
        assert_eq!(
            drop.entries,
            [(Net::parse("1.10.16.0/20").unwrap(), "SBL256894".to_owned())]
        );
        assert!(prefix_json(b"[]").is_err());
    }

    #[test]
    fn iptoasn_rows() {
        let (rows, skipped) = iptoasn(
            b"1.0.4.0\t1.0.7.255\t38803\tAU\tGTELECOM-AS-AP - Gtelecom Pty Ltd\n1.0.1.0\t1.0.3.255\t0\tNone\tNot routed\n1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET - Cloudflare, Inc.\nbad line\n",
        )
        .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].asn, 13335);
        assert_eq!(rows[1].name, "GTELECOM-AS-AP - Gtelecom Pty Ltd");
        assert_eq!(skipped, 1);
    }

    #[test]
    fn kev_ids() {
        let (ids, skipped) = kev(
            br#"{"vulnerabilities":[{"cveID":"CVE-2021-44228"},{"cveID":"cve-2017-9841"},{"cveID":"CVE-x"}]}"#,
        )
        .unwrap();
        assert!(ids.contains("CVE-2021-44228") && ids.contains("CVE-2017-9841"));
        assert_eq!(skipped, 1);
    }

    #[test]
    fn p0f_signatures() {
        let file = b"; comment\n[tcp:response]\nlabel = s:unix:Linux:3.x\nsig = *:64:0:*:*,*:mss:df:0\n\n\
            [tcp:request]\n\nlabel = s:unix:Linux:3.11 and newer\nsig   = *:64:0:*:mss*20,10:mss,sok,ts,nop,ws:df,id+:0\n\
            label = g:win:Windows:\nsig = 4:128:0:*:8192,8:mss,nop,ws,nop,nop,sok:df,id+:0\n\
            sig = bad\n[mtu]\nlabel = Ethernet\n";
        let (sigs, skipped) = p0f(file).unwrap();
        assert_eq!(sigs.len(), 2);
        assert_eq!(skipped, 1);
        assert_eq!(sigs[0].label, "Linux 3.11 and newer");
        assert_eq!(sigs[0].window, Window::Mss(20));
        assert_eq!(sigs[0].scale, Some(10));
        assert_eq!(sigs[0].layout, "mss,sok,ts,nop,ws");
        assert_eq!(sigs[1].label, "Windows");
        assert!(sigs[1].generic);
        assert_eq!(
            (sigs[1].version, sigs[1].ttl, sigs[1].window),
            (Some(4), 128, Window::Exact(8192))
        );
    }

    #[test]
    fn p0f_matching() {
        let file = b"[tcp:request]\nlabel = s:unix:Linux:3.11 and newer\nsig = *:64:0:*:mss*20,10:mss,sok,ts,nop,ws:df,id+:0\n\
            label = g:unix:Linux:\nsig = *:64:0:*:*,*:mss,sok,ts,nop,ws:df,id+:0\n\
            label = s:win:Windows:7 or 8\nsig = *:128:0:*:8192,8:mss,nop,ws,nop,nop,sok:df,id+:0\n";
        let (sigs, _) = p0f(file).unwrap();
        let mut syn = Syn {
            version: 4,
            ttl: 64,
            window: 1460 * 20,
            mss: Some(1460),
            scale: Some(10),
            layout: "mss,sok,ts,nop,ws",
            payload: false,
        };
        assert_eq!(
            p0f_match(&sigs, &syn).unwrap().label,
            "Linux 3.11 and newer"
        );
        syn.window = 65535;
        assert_eq!(p0f_match(&sigs, &syn).unwrap().label, "Linux");
        syn.ttl = 128;
        assert_eq!(p0f_match(&sigs, &syn), None);
        let windows = Syn {
            version: 4,
            ttl: 128,
            window: 8192,
            mss: Some(1460),
            scale: Some(8),
            layout: "mss,nop,ws,nop,nop,sok",
            payload: false,
        };
        assert_eq!(p0f_match(&sigs, &windows).unwrap().label, "Windows 7 or 8");
    }

    #[test]
    fn oui_rows() {
        let (rows, skipped) = oui(
            b"Registry,Assignment,Organization Name,Organization Address\r\nMA-L,286FB9,\"Nokia Shanghai Bell Co., Ltd.\",\"No.388\"\r\nMA-M,ABCDEF1,x,y\r\n",
        )
        .unwrap();
        assert_eq!(
            rows,
            [(0x28_6f_b9, "Nokia Shanghai Bell Co., Ltd.".to_owned())]
        );
        assert_eq!(skipped, 1);
    }

    proptest::proptest! {
        #[test]
        fn never_panics(bytes: Vec<u8>) {
            let _ = address_list(&bytes);
            let _ = geofeed(&bytes);
            let _ = prefix_json(&bytes);
            let _ = aws_json(&bytes);
            let _ = oracle_json(&bytes);
            let _ = fastly_json(&bytes);
            let _ = spamhaus_json(&bytes);
            let _ = iptoasn(&bytes);
            let _ = kev(&bytes);
            let _ = p0f(&bytes);
            let _ = oui(&bytes);
        }

        #[test]
        fn text_never_panics(s: String) {
            let _ = Net::parse(&s);
            let _ = p0f(format!("[tcp:request]\nlabel = s:a:b:c\nsig = {s}\n").as_bytes());
            let _ = csv_fields(&s);
        }
    }
}
