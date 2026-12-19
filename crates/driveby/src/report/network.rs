//! The report's network section (spec 07 §5, spec 11 §8, R-019, D-077): what the sensor's place in
//! the network makes of its sources. On the internet, sources that can't be real; behind a
//! forwarding router, the check that the router keeps source addresses; inside a LAN, traffic from
//! outside first, then the LAN's hosts (with what they did that suggests lateral movement) and
//! their discovery chatter.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use driveby_config::Config;
use driveby_config::file::{Context, Host};
use serde::Serialize;

use super::data::{Level, SourceOut, source_out};
use super::redact::Redaction;
use crate::lan::Lan;
use crate::summary::{SourceRow, Summary};

/// A forwarded sensor's arrivals are "nearly all" from one address at this share.
const SNAT_SHARE: u64 = 90;
/// ... and when there are at least this many.
const SNAT_MIN: u64 = 20;
/// A LAN host touching this many ports is scanning.
const MANY_PORTS: usize = 10;
/// Hosts, chatter rows, and outside sources listed at most.
const MAX_ROWS: usize = 200;

/// The configuration the section needs.
#[derive(Clone, Debug, Default)]
pub struct Network {
    context: Context,
    lan: Option<Lan>,
    hosts: Vec<Host>,
}

impl Network {
    /// From `[network]`.
    pub fn from_config(config: &Config) -> Network {
        Network {
            context: config.network.context,
            lan: Lan::from_config(&config.network),
            hosts: config.network.host.clone(),
        }
    }

    /// The name `[[network.host]]` gives an address or any of its MAC addresses.
    fn name(&self, address: &str, macs: &BTreeSet<String>) -> Option<String> {
        self.hosts
            .iter()
            .find(|h| {
                h.address
                    .is_some_and(|a| a.to_canonical().to_string() == address)
                    || h.mac
                        .as_ref()
                        .is_some_and(|m| macs.contains(&m.to_ascii_lowercase()))
            })
            .map(|h| h.name.clone())
    }
}

#[derive(Serialize)]
pub(super) struct NetworkOut {
    context: &'static str,
    /// Arrivals from addresses that can't be a real source on the internet, by class.
    classes: Vec<(String, u64)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snat: Option<SnatOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lan: Option<LanOut>,
}

#[derive(Serialize)]
struct SnatOut {
    address: String,
    /// Its share of the arrivals, in percent.
    share: u64,
    count: u64,
}

#[derive(Serialize)]
struct LanOut {
    internal: u64,
    external: u64,
    /// Sources outside the LAN, busiest first.
    outside: Vec<SourceOut>,
    hosts: Vec<HostOut>,
    chatter: Vec<ChatterOut>,
    /// Whether a MAC address's organization could be looked up (the `oui` feed).
    vendors: bool,
    /// The published copy leaves the LAN's hosts out.
    left_out: bool,
}

#[derive(Serialize)]
struct HostOut {
    address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    macs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vendor: Option<String>,
    /// Arrivals at the sensor.
    count: u64,
    /// Broadcast and multicast frames.
    chatter: u64,
    /// Ports it touched, as far as the summary kept them.
    ports: usize,
    /// What it did that a LAN host shouldn't: lateral movement (spec 11 §8).
    flags: Vec<String>,
}

#[derive(Serialize)]
struct ChatterOut {
    address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    service: String,
    count: u64,
    first: u64,
    last: u64,
}

fn context_name(context: Context) -> &'static str {
    match context {
        Context::Internet => "internet",
        Context::Forwarded => "forwarded",
        Context::Lan => "lan",
    }
}

fn rows(summary: &Summary, dimension: &str) -> Vec<(String, crate::sketch::Row)> {
    summary
        .dimensions
        .get(dimension)
        .map_or_else(Vec::new, |t| {
            t.sorted()
                .into_iter()
                .map(|(k, r)| (k.clone(), r.clone()))
                .collect()
        })
}

fn count(summary: &Summary, dimension: &str, key: &str) -> u64 {
    summary
        .dimensions
        .get(dimension)
        .and_then(|t| t.get(key))
        .map_or(0, |r| r.count)
}

/// What a LAN host did that suggests lateral movement.
fn flags(row: &SourceRow) -> (usize, Vec<String>) {
    let ports = row.ports.len() + usize::from(row.other_ports > 0);
    let mut flags = Vec::new();
    if ports >= MANY_PORTS {
        let more = if row.other_ports > 0 { " or more" } else { "" };
        flags.push(format!("scanned {} ports{more}", row.ports.len()));
    }
    if row.categories.contains_key("credential") {
        flags.push("tried logins".to_owned());
    }
    if ["tcp/445", "tcp/139", "tcp/3389"]
        .iter()
        .any(|p| row.ports.contains_key(*p))
    {
        flags.push("reached for SMB or RDP".to_owned());
    }
    if row.categories.contains_key("exploit") || row.categories.contains_key("malware") {
        flags.push("sent exploits or malware".to_owned());
    }
    (ports, flags)
}

/// The behind-NAT check: nearly all arrivals from one private address.
fn snat(summary: &Summary, r: Option<&Redaction>) -> Option<SnatOut> {
    let total = summary
        .totals
        .connections
        .saturating_add(summary.totals.datagrams);
    let (key, row) = rows(summary, "source").into_iter().next()?;
    let address: IpAddr = key.parse().ok()?;
    let share = row.count.saturating_mul(100) / total.max(1);
    (total >= SNAT_MIN && share >= SNAT_SHARE && crate::lan::class(address).is_some()).then(|| {
        SnatOut {
            address: r.map_or_else(|| key.clone(), |r| r.source(address).unwrap_or_default()),
            share,
            count: row.count,
        }
    })
}

/// The LAN's hosts: every internal address that arrived, used a MAC address, or chattered.
fn hosts(summary: &Summary, network: &Network) -> Vec<HostOut> {
    #[derive(Default)]
    struct Seen {
        count: u64,
        chatter: u64,
        macs: BTreeSet<String>,
        vendor: Option<String>,
    }
    let mut seen: BTreeMap<String, Seen> = BTreeMap::new();
    for (address, row) in rows(summary, "lan_host") {
        seen.entry(address).or_default().count += row.count;
    }
    for (key, _) in rows(summary, "lan_mac") {
        let mut parts = key.splitn(3, ' ');
        let (Some(mac), Some(address)) = (parts.next(), parts.next()) else {
            continue;
        };
        let host = seen.entry(address.to_owned()).or_default();
        host.macs.insert(mac.to_owned());
        if host.vendor.is_none() {
            host.vendor = parts.next().map(str::to_owned);
        }
    }
    for (key, row) in rows(summary, "lan_chatter") {
        if let Some((address, _)) = key.split_once(' ') {
            seen.entry(address.to_owned()).or_default().chatter += row.count;
        }
    }
    let by_address: BTreeMap<String, &SourceRow> = summary
        .sources
        .iter()
        .map(|s| (s.address.to_string(), s))
        .collect();
    let mut out: Vec<HostOut> = seen
        .into_iter()
        .map(|(address, s)| {
            let (ports, flags) = by_address
                .get(&address)
                .map_or((0, Vec::new()), |r| flags(r));
            HostOut {
                name: network.name(&address, &s.macs),
                address,
                macs: s.macs.into_iter().collect(),
                vendor: s.vendor,
                count: s.count,
                chatter: s.chatter,
                ports,
                flags,
            }
        })
        .collect();
    out.sort_by(|a, b| {
        a.flags
            .is_empty()
            .cmp(&b.flags.is_empty())
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| b.chatter.cmp(&a.chatter))
            .then_with(|| a.address.cmp(&b.address))
    });
    out.truncate(MAX_ROWS);
    out
}

fn chatter(summary: &Summary, network: &Network) -> Vec<ChatterOut> {
    let macs: BTreeMap<String, BTreeSet<String>> =
        rows(summary, "lan_mac")
            .into_iter()
            .fold(BTreeMap::new(), |mut m, (key, _)| {
                let mut parts = key.splitn(3, ' ');
                if let (Some(mac), Some(address)) = (parts.next(), parts.next()) {
                    m.entry(address.to_owned())
                        .or_insert_with(BTreeSet::new)
                        .insert(mac.to_owned());
                }
                m
            });
    let none = BTreeSet::new();
    rows(summary, "lan_chatter")
        .into_iter()
        .filter_map(|(key, row)| {
            let (address, service) = key.split_once(' ')?;
            Some(ChatterOut {
                name: network.name(address, macs.get(address).unwrap_or(&none)),
                address: address.to_owned(),
                service: service.to_owned(),
                count: row.count,
                first: row.first / 1000,
                last: row.last / 1000,
            })
        })
        .take(MAX_ROWS)
        .collect()
}

/// The section's data, and the notes it puts at the top of the report.
pub(super) fn build(
    summary: &Summary,
    network: &Network,
    level: &Level,
    r: Option<&Redaction>,
) -> (NetworkOut, Vec<String>) {
    let mut notes = Vec::new();
    let classes = rows(summary, "address_class")
        .into_iter()
        .map(|(k, row)| (k, row.count))
        .collect();
    let snat = (network.context == Context::Forwarded)
        .then(|| snat(summary, r))
        .flatten();
    if let Some(s) = &snat {
        notes.push(format!(
            "{}% of the arrivals came from one private address, {}: the router in front of the \
             sensor is rewriting source addresses (SNAT or hairpin NAT), so who sent them can't \
             be known. Set up the port forward to keep the source address (spec 07 §5).",
            s.share, s.address
        ));
    }
    let lan = network.lan.as_ref().map(|lan| {
        let internal = count(summary, "scope", "internal");
        let external = count(summary, "scope", "external");
        let mut outside: Vec<&SourceRow> = summary
            .sources
            .iter()
            .filter(|s| !lan.internal(s.address))
            .collect();
        outside.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.address.cmp(&b.address)));
        let outside_count = outside.len();
        let outside: Vec<SourceOut> = outside
            .into_iter()
            .take(level.sources.min(MAX_ROWS))
            .filter_map(|row| match r {
                None => Some(source_out(row)),
                Some(r) => r.source(row.address).map(|address| SourceOut {
                    address,
                    ..source_out(row)
                }),
            })
            .collect();
        if external > 0 {
            let what = if external == 1 {
                "One record came from outside the LAN".to_owned()
            } else if outside_count == 1 {
                format!("{external} records came from outside the LAN, from one source")
            } else {
                format!("{external} records came from outside the LAN, from {outside_count} sources or more")
            };
            notes.push(format!(
                "{what}: inside a LAN that means a port forward or a hole in the perimeter. See \
                 \u{201c}The LAN\u{201d}."
            ));
        }
        let left_out = r.is_some();
        LanOut {
            internal,
            external,
            outside,
            hosts: if left_out {
                Vec::new()
            } else {
                hosts(summary, network)
            },
            chatter: if left_out {
                Vec::new()
            } else {
                chatter(summary, network)
            },
            vendors: summary.meta.feeds.contains_key("oui"),
            left_out,
        }
    });
    (
        NetworkOut {
            context: context_name(network.context),
            classes,
            snat,
            lan,
        },
        notes,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::summary::Builder;
    use crate::summary::tests::conn;

    const T0: u64 = 1_797_552_000_000_000;

    fn config(extra: &str) -> Config {
        let text = format!("[sensor]\nid = \"t\"\n{extra}");
        driveby_config::parse(text.as_bytes()).unwrap().config
    }

    /// A summary of `arrivals` (source, port), built in `config`'s network context.
    fn summary(config: &Config, arrivals: &[(&str, u16)], frames: &[Vec<u8>]) -> Summary {
        let meta = super::super::meta("t", T0, T0 + 3_600_000_000);
        let lan = Lan::from_config(&config.network).map(std::sync::Arc::new);
        let mut builder = Builder::new(meta, 60_000_000).with_lan(lan);
        for (i, (src, port)) in arrivals.iter().enumerate() {
            let at = T0 + i as u64 * 1_000_000;
            builder.add(&conn(u8::try_from(i % 250).unwrap(), src, *port, at, b""));
        }
        for frame in frames {
            builder.add_packet(&driveby_parse::pcapng::Packet {
                link_type: 1,
                micros: T0,
                data: frame.clone(),
                original_len: u32::try_from(frame.len()).unwrap(),
            });
        }
        builder.finish(T0)
    }

    fn arp(mac: [u8; 6], ip: [u8; 4]) -> Vec<u8> {
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&mac);
        f.extend_from_slice(&[0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1]);
        f.extend_from_slice(&mac);
        f.extend_from_slice(&ip);
        f.extend_from_slice(&[0; 10]);
        f
    }

    fn level() -> Level {
        super::super::data::LEVELS[0]
    }

    #[test]
    fn a_forwarded_sensor_whose_router_rewrites_sources_is_told_so() {
        let config = config("[network]\ncontext = \"forwarded\"\n");
        let network = Network::from_config(&config);
        let mut arrivals = vec![("192.168.1.1", 22); 30];
        arrivals.push(("203.0.113.5", 22));
        let s = summary(&config, &arrivals, &[]);
        let (out, notes) = build(&s, &network, &level(), None);
        let snat = out.snat.unwrap();
        assert_eq!(
            (snat.address.as_str(), snat.share, snat.count),
            ("192.168.1.1", 96, 30)
        );
        assert!(notes[0].starts_with("96% of the arrivals came from one private address"));
        // Real sources: nothing to say.
        let s = summary(&config, &[("203.0.113.5", 22); 30], &[]);
        assert!(build(&s, &network, &level(), None).0.snat.is_none());
    }

    #[test]
    fn on_the_internet_private_sources_are_counted() {
        let config = config("");
        let s = summary(&config, &[("10.0.0.9", 23), ("203.0.113.5", 23)], &[]);
        let (out, notes) = build(&s, &Network::from_config(&config), &level(), None);
        assert_eq!(out.classes, vec![("private".to_owned(), 1)]);
        assert!(out.lan.is_none() && notes.is_empty());
        assert!(
            !s.dimensions.contains_key("scope"),
            "no LAN counts outside LAN context"
        );
    }

    #[test]
    fn inside_a_lan_hosts_are_named_and_lateral_movement_raised() {
        let config = config(
            "[network]\ncontext = \"lan\"\n[[network.host]]\nname = \"nas\"\n\
             mac = \"02:00:00:00:00:07\"\n",
        );
        let network = Network::from_config(&config);
        let mut arrivals: Vec<(&str, u16)> = (1..=12).map(|p| ("192.168.1.5", p)).collect();
        arrivals.push(("192.168.1.7", 445));
        arrivals.push(("203.0.113.5", 22));
        let frames = [arp([2, 0, 0, 0, 0, 7], [192, 168, 1, 7])];
        let s = summary(&config, &arrivals, &frames);
        let (out, notes) = build(&s, &network, &level(), None);
        let lan = out.lan.unwrap();
        assert_eq!((lan.internal, lan.external), (13, 1));
        assert_eq!(lan.outside.len(), 1);
        assert!(notes[0].starts_with("One record came from outside the LAN"));
        let scanner = &lan.hosts[0];
        assert_eq!(scanner.address, "192.168.1.5");
        assert_eq!(scanner.flags, vec!["scanned 12 ports"]);
        let nas = lan
            .hosts
            .iter()
            .find(|h| h.address == "192.168.1.7")
            .unwrap();
        assert_eq!(nas.name.as_deref(), Some("nas"), "named by its MAC address");
        assert_eq!(nas.macs, vec!["02:00:00:00:00:07"]);
        assert_eq!(nas.flags, vec!["reached for SMB or RDP"]);
        assert_eq!(nas.chatter, 1);
        assert_eq!(lan.chatter[0].service, "ARP");
        assert!(!lan.left_out);

        // The published copy keeps the counts and leaves the hosts out.
        let publish = driveby_config::file::PublishConfig::default();
        let r = Redaction::new(&publish, &[], &s.samples);
        let (out, _) = build(&s, &network, &level(), Some(&r));
        let lan = out.lan.unwrap();
        assert!(lan.left_out && lan.hosts.is_empty() && lan.chatter.is_empty());
        assert_eq!(lan.outside[0].address, "203.0.113.0/24");
        for table in ["lan_host", "lan_mac", "lan_chatter"] {
            assert!(r.drops_table(table));
        }
    }
}
