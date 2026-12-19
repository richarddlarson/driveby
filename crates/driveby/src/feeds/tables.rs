//! The downloaded feeds, loaded for a run (spec 10 §2, D-071): what an address is (location,
//! network, provider, crawler, Tor exit, list memberships) and what a SYN's OS probably is. Every
//! lookup is local; looking an address up tells nobody anything.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;

use driveby_config::file::FeedsConfig;
use driveby_parse::feed::{self, AsnRange, Net, Nets, P0fSignature, Syn};
use driveby_parse::nuclei;
use serde::{Deserialize, Serialize};

use super::agents::{Agents, AiAgents, Crawlers, Family, Uap};
use super::catalog::{self, Feed, Format, Use};
use super::store;

/// What the feeds say about one address, as of a summary's build.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Enrichment {
    /// ISO country code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// Region (state, province).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// City.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    /// Latitude and longitude in hundredths of a degree (about a kilometer).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coordinates: Option<[i32; 2]>,
    /// AS number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    /// AS organization.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    /// The AS's country of registration (iptoasn).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registered: Option<String>,
    /// Types: `tor`, `crawler:googlebot`, `scanner:<name>`, `cloud:aws`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub types: Vec<String>,
    /// The provider's region or label, for `cloud:` types (`us-east-1`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_region: Option<String>,
    /// The blocklists listing it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lists: Vec<String>,
}

impl Enrichment {
    /// The one type a Sankey diagram shows: Tor, then crawler, scanner, cloud; else `other`.
    pub fn primary_type(&self) -> &str {
        for prefix in ["tor", "crawler:", "scanner:", "cloud:"] {
            if let Some(t) = self.types.iter().find(|t| t.starts_with(prefix)) {
                return t;
            }
        }
        "other"
    }

    /// `AS13335 Cloudflare, Inc.`, or `None`.
    pub fn network(&self) -> Option<String> {
        let asn = self.asn?;
        Some(match &self.org {
            Some(org) => format!("AS{asn} {org}"),
            None => format!("AS{asn}"),
        })
    }

    /// `Richardson, Texas, US`, or `None`.
    pub fn place(&self) -> Option<String> {
        let city = self.city.as_deref()?;
        let parts: Vec<&str> = [Some(city), self.region.as_deref(), self.country.as_deref()]
            .into_iter()
            .flatten()
            .filter(|p| !p.is_empty())
            .collect();
        Some(parts.join(", "))
    }
}

/// A set of networks with labels, looked up by longest prefix.
#[derive(Default)]
struct NetTable {
    /// Per prefix length present (longest first): network address → label index.
    by_len: Vec<(u8, HashMap<u128, u32>)>,
    labels: Vec<String>,
}

impl NetTable {
    fn new(nets: &Nets) -> NetTable {
        let mut by_len: BTreeMap<u8, HashMap<u128, u32>> = BTreeMap::new();
        let mut labels: Vec<String> = Vec::new();
        let mut index: HashMap<&str, u32> = HashMap::new();
        for (net, label) in &nets.entries {
            let i = *index.entry(label.as_str()).or_insert_with(|| {
                labels.push(label.clone());
                u32::try_from(labels.len().saturating_sub(1)).unwrap_or(u32::MAX)
            });
            by_len
                .entry(net.len)
                .or_default()
                .entry(net.addr)
                .or_insert(i);
        }
        NetTable {
            by_len: by_len.into_iter().rev().collect(),
            labels,
        }
    }

    /// The label of the most specific network holding `address`.
    fn get(&self, address: u128) -> Option<&str> {
        self.by_len.iter().find_map(|(len, nets)| {
            let i = nets.get(&(address & Net::mask(*len)))?;
            self.labels
                .get(usize::try_from(*i).ok()?)
                .map(String::as_str)
        })
    }
}

/// iptoasn's rows, compacted: ranges by start, names shared per AS.
#[derive(Default)]
struct AsnTable {
    ranges: Vec<(u128, u128, u32)>,
    names: HashMap<u32, (String, String)>,
}

impl AsnTable {
    fn new(data: &[u8]) -> Result<AsnTable, String> {
        let mut t = AsnTable::default();
        feed::iptoasn_each(data, |r: AsnRange| {
            t.ranges.push((r.start, r.end, r.asn));
            t.names.entry(r.asn).or_insert((r.country, r.name));
        })
        .map_err(|e| e.to_string())?;
        t.ranges.sort_unstable();
        t.ranges.shrink_to_fit();
        Ok(t)
    }

    fn get(&self, address: u128) -> Option<(u32, &str, &str)> {
        let i = self.ranges.partition_point(|r| r.0 <= address);
        let (_, end, asn) = *self.ranges.get(i.checked_sub(1)?)?;
        if address > end {
            return None;
        }
        let (country, name) = self.names.get(&asn)?;
        Some((asn, country, name))
    }
}

/// The feeds a run uses.
#[derive(Default)]
pub struct Tables {
    /// Each feed used and its version, for the summaries' meta.
    pub versions: BTreeMap<String, String>,
    /// What went wrong loading (a feed then counts as missing).
    pub problems: Vec<String>,
    geo: Option<maxminddb::Reader<Vec<u8>>>,
    asn: Option<maxminddb::Reader<Vec<u8>>>,
    iptoasn: Option<AsnTable>,
    nets: Vec<(String, Use, NetTable)>,
    p0f: Vec<P0fSignature>,
    kev: HashSet<String>,
    nuclei: HashMap<String, Vec<nuclei::Entry>>,
    agents: Agents,
    /// MAC prefixes (24 bits) and their organizations (R-019).
    oui: HashMap<u32, String>,
}

/// Whether a feed's file could be read, and how many entries it had.
pub fn check(format: Format, data: &[u8]) -> Result<usize, String> {
    let e = |e: driveby_parse::Error| e.to_string();
    Ok(match format {
        Format::CityMmdbGz | Format::AsnMmdbGz => {
            let reader = maxminddb::Reader::from_source(data).map_err(|e| e.to_string())?;
            let kind = &reader.metadata().database_type;
            let want = if format == Format::CityMmdbGz {
                "City"
            } else {
                "ASN"
            };
            if !kind.contains(want) {
                return Err(format!(
                    "a {} database, not {want}",
                    driveby_config::escape(kind)
                ));
            }
            usize::try_from(reader.metadata().node_count).unwrap_or(usize::MAX)
        }
        Format::IptoasnGz => {
            let mut n = 0usize;
            feed::iptoasn_each(data, |_| n = n.saturating_add(1)).map_err(e)?;
            n
        }
        Format::Kev => feed::kev(data).map_err(e)?.0.len(),
        Format::P0f => feed::p0f(data).map_err(e)?.0.len(),
        Format::Oui => feed::oui(data).map_err(e)?.0.len(),
        Format::NucleiTarGz => nuclei::read_index(data).map_err(e)?.0.len(),
        Format::Uap => Uap::new(data)?.1,
        Format::CrawlerAgents => Crawlers::new(data)?.1,
        Format::AiRobots => AiAgents::new(data)?.1,
        _ => nets(format, data)?.entries.len(),
    })
}

fn nets(format: Format, data: &[u8]) -> Result<Nets, String> {
    let nets = match format {
        Format::AddressList => feed::address_list(data),
        Format::Geofeed => feed::geofeed(data),
        Format::PrefixJson => feed::prefix_json(data),
        Format::AwsJson => feed::aws_json(data),
        Format::OracleJson => feed::oracle_json(data),
        Format::FastlyJson => feed::fastly_json(data),
        Format::SpamhausJson => feed::spamhaus_json(data),
        Format::ScannersTarGz => feed::labeled_list(data),
        _ => return Err("not a network list".to_owned()),
    };
    nets.map_err(|e| e.to_string())
}

impl Tables {
    /// Loads every enabled feed's newest good version from `<data_dir>/feeds`.
    pub fn load(data_dir: &Path, config: &FeedsConfig) -> Tables {
        let (feeds, _) = catalog::all(config);
        let mut tables = Tables::default();
        for f in feeds.iter().filter(|f| f.enabled(config)) {
            // A version that can't be read falls back to the one before; only a feed with no
            // readable version is a problem.
            let mut failures = Vec::new();
            for (version, dir) in store::versions(data_dir, &f.name) {
                let added = std::fs::read(dir.join(store::DATA))
                    .map_err(|e| e.to_string())
                    .and_then(|data| tables.add(f, data));
                match added {
                    Ok(()) => {
                        tables.versions.insert(f.name.clone(), version);
                        failures.clear();
                        break;
                    }
                    Err(e) => failures.push(format!(
                        "{} {version}: {}",
                        f.name,
                        driveby_config::escape(&e)
                    )),
                }
            }
            tables.problems.extend(failures);
        }
        tables
    }

    pub(crate) fn add(&mut self, f: &Feed, data: Vec<u8>) -> Result<(), String> {
        match f.format {
            Format::CityMmdbGz | Format::AsnMmdbGz => {
                check(f.format, &data)?;
                let reader = maxminddb::Reader::from_source(data).map_err(|e| e.to_string())?;
                if f.format == Format::CityMmdbGz {
                    self.geo = Some(reader);
                } else {
                    self.asn = Some(reader);
                }
            }
            Format::IptoasnGz => self.iptoasn = Some(AsnTable::new(&data)?),
            Format::P0f => self.p0f = feed::p0f(&data).map_err(|e| e.to_string())?.0,
            Format::Kev => {
                self.kev = feed::kev(&data)
                    .map_err(|e| e.to_string())?
                    .0
                    .into_iter()
                    .collect();
            }
            Format::NucleiTarGz => {
                let (entries, _) = nuclei::read_index(&data).map_err(|e| e.to_string())?;
                let mut index: HashMap<String, Vec<nuclei::Entry>> = HashMap::new();
                for e in entries {
                    index.entry(e.path.clone()).or_default().push(e);
                }
                self.nuclei = index;
            }
            Format::Uap => self.agents.uap = Some(Uap::new(&data)?.0),
            Format::CrawlerAgents => self.agents.crawlers = Some(Crawlers::new(&data)?.0),
            Format::AiRobots => self.agents.ai = Some(AiAgents::new(&data)?.0),
            Format::Oui => {
                self.oui = feed::oui(&data)
                    .map_err(|e| e.to_string())?
                    .0
                    .into_iter()
                    .collect();
            }
            format => {
                let nets = nets(format, &data)?;
                self.nets
                    .push((f.name.clone(), f.use_, NetTable::new(&nets)));
            }
        }
        Ok(())
    }

    /// What the feeds say about `address`.
    pub fn lookup(&self, address: IpAddr) -> Enrichment {
        let address = address.to_canonical();
        let mut e = Enrichment::default();
        if let Some(city) = self.geo.as_ref().and_then(|r| {
            r.lookup(address)
                .ok()?
                .decode::<maxminddb::geoip2::City>()
                .ok()?
        }) {
            e.country = city.country.iso_code.map(clean);
            e.region = city
                .subdivisions
                .first()
                .and_then(|s| s.names.english)
                .map(clean);
            e.city = city.city.names.english.map(clean);
            #[allow(
                clippy::cast_possible_truncation,
                reason = "a latitude or longitude times 100 fits"
            )]
            if let (Some(lat), Some(lon)) = (city.location.latitude, city.location.longitude)
                && lat.is_finite()
                && lon.is_finite()
                && lat.abs() <= 90.0
                && lon.abs() <= 180.0
            {
                e.coordinates = Some([(lat * 100.0).round() as i32, (lon * 100.0).round() as i32]);
            }
        }
        if let Some(asn) = self.asn.as_ref().and_then(|r| {
            r.lookup(address)
                .ok()?
                .decode::<maxminddb::geoip2::Asn>()
                .ok()?
        }) {
            e.asn = asn.autonomous_system_number;
            e.org = asn.autonomous_system_organization.map(clean);
        }
        let n = feed::number(address);
        if let Some((asn, country, name)) = self.iptoasn.as_ref().and_then(|t| t.get(n)) {
            if e.asn.is_none() {
                e.asn = Some(asn);
                e.org = Some(clean(name));
            }
            if !country.is_empty() && country != "None" {
                e.registered = Some(clean(country));
            }
        }
        for (name, use_, table) in &self.nets {
            let Some(label) = table.get(n) else {
                continue;
            };
            let kind = match use_ {
                Use::Tor => "tor".to_owned(),
                Use::Crawler(c) => format!("crawler:{}", own(c, name)),
                Use::Scanner("") => format!("scanner:{}", clean(label)),
                Use::Scanner(s) => format!("scanner:{}", own(s, name)),
                Use::Cloud(c) => {
                    if e.cloud_region.is_none() && !label.is_empty() {
                        e.cloud_region = Some(clean(label));
                    }
                    format!("cloud:{}", own(c, name))
                }
                Use::Blocklist => {
                    e.lists.push(name.clone());
                    continue;
                }
                _ => continue,
            };
            if !e.types.contains(&kind) {
                e.types.push(kind);
            }
        }
        e
    }

    /// Whether a CVE is in CISA's catalog of known exploited vulnerabilities.
    pub fn kev(&self, cve: &str) -> bool {
        self.kev.contains(cve)
    }

    /// The Nuclei templates that request `path`.
    pub fn nuclei(&self, path: &str) -> &[nuclei::Entry] {
        self.nuclei.get(path).map_or(&[], Vec::as_slice)
    }

    /// The family a user agent claims.
    pub fn agent_family(&self, agent: &str) -> Option<Family> {
        self.agents.family(agent)
    }

    /// The organization a MAC address's prefix is registered to (LAN context, R-019).
    pub fn vendor(&self, mac: [u8; 6]) -> Option<&str> {
        let [a, b, c, ..] = mac;
        self.oui
            .get(&u32::from_be_bytes([0, a, b, c]))
            .map(String::as_str)
    }

    /// p0f's guess for a SYN.
    pub fn os_guess(&self, syn: &Syn<'_>) -> Option<&str> {
        feed::p0f_match(&self.p0f, syn).map(|s| s.label.as_str())
    }
}

/// The name a type shows: the built-in one, or a custom feed's own.
fn own<'a>(builtin: &'a str, feed: &'a str) -> &'a str {
    if builtin == "custom" { feed } else { builtin }
}

/// Text from a feed, as kept: control characters dropped, at most 200 bytes.
fn clean(text: &str) -> String {
    let kept: String = text.chars().filter(|c| !c.is_control()).collect();
    let mut end = kept.len().min(feed::MAX_LABEL);
    while !kept.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    kept.get(..end).unwrap_or_default().to_owned()
}

#[cfg(test)]
mod tests {
    use super::super::testdb;
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn table(text: &str) -> NetTable {
        NetTable::new(&feed::geofeed(text.as_bytes()).unwrap())
    }

    #[test]
    fn the_most_specific_network_wins() {
        let t = table("10.0.0.0/8,A\n10.1.0.0/16,B\n2001:db8::/32,C\n");
        assert_eq!(t.get(feed::number(ip("10.1.2.3"))), Some("B"));
        assert_eq!(t.get(feed::number(ip("10.2.2.3"))), Some("A"));
        assert_eq!(t.get(feed::number(ip("2001:db8::5"))), Some("C"));
        assert_eq!(t.get(feed::number(ip("11.0.0.1"))), None);
    }

    #[test]
    fn asn_ranges() {
        let t = AsnTable::new(
            b"8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE\n1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n",
        )
        .unwrap();
        assert_eq!(
            t.get(feed::number(ip("8.8.8.8"))),
            Some((15169, "US", "GOOGLE"))
        );
        assert_eq!(t.get(feed::number(ip("8.8.9.1"))), None);
        assert_eq!(t.get(feed::number(ip("0.0.0.1"))), None);
    }

    #[test]
    fn lookups_combine_every_feed() {
        let mut tables = Tables::default();
        let city = testdb::build(
            "DBIP-City-Lite",
            &[(
                "192.0.2.0/24",
                testdb::city("NL", "North Holland", "Amsterdam\u{7}", 52.374, 4.8897),
            )],
        );
        let asn = testdb::build(
            "DBIP-ASN-Lite",
            &[("192.0.2.0/24", testdb::asn(64500, "Example Hosting B.V."))],
        );
        let mk = |format, use_| {
            let mut f = catalog::all(&FeedsConfig::default())
                .0
                .into_iter()
                .next()
                .unwrap();
            f.format = format;
            f.use_ = use_;
            f
        };
        tables
            .add(&mk(Format::CityMmdbGz, Use::Geo), city.clone())
            .unwrap();
        tables.add(&mk(Format::AsnMmdbGz, Use::Asn), asn).unwrap();
        // A City database where an ASN one belongs is refused.
        assert!(tables.add(&mk(Format::AsnMmdbGz, Use::Asn), city).is_err());
        let mut blocklist = mk(Format::AddressList, Use::Blocklist);
        blocklist.name = "cins-army".into();
        tables.add(&blocklist, b"192.0.2.7\n".to_vec()).unwrap();
        let mut cloud = mk(Format::Geofeed, Use::Cloud("digitalocean"));
        cloud.name = "digitalocean".into();
        tables
            .add(&cloud, b"192.0.2.0/25,NL,NL-NH,Amsterdam,\n".to_vec())
            .unwrap();
        let mut tor = mk(Format::AddressList, Use::Tor);
        tor.name = "tor-exits".into();
        tables.add(&tor, b"192.0.2.7\n".to_vec()).unwrap();
        let e = tables.lookup(ip("::ffff:192.0.2.7"));
        assert_eq!(e.country.as_deref(), Some("NL"));
        assert_eq!(e.place().as_deref(), Some("Amsterdam, North Holland, NL"));
        assert_eq!(e.coordinates, Some([5237, 489]));
        assert_eq!(e.network().as_deref(), Some("AS64500 Example Hosting B.V."));
        assert_eq!(e.types, ["cloud:digitalocean", "tor"]);
        assert_eq!(e.primary_type(), "tor");
        assert_eq!(e.cloud_region.as_deref(), Some("NL,NL-NH,Amsterdam"));
        assert_eq!(e.lists, ["cins-army"]);
        let none = tables.lookup(ip("198.51.100.1"));
        assert_eq!(none, Enrichment::default());
        assert_eq!(none.primary_type(), "other");
    }
}
