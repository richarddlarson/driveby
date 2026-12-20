//! Network context (spec 07 §5, spec 11 §8, D-077): where the sensor sits, and what that makes of
//! a source. Summaries count the address classes that can't be a real source on the internet (in
//! every context); in LAN context they also count arrivals as internal or external, internal
//! sources by address, the MAC addresses the capture saw them use, and the discovery traffic
//! ("chatter") they broadcast. Everything read here is traffic data: it is counted, never trusted.

use std::net::IpAddr;

use driveby_config::file::{Context, Forward, NetworkConfig};
use driveby_config::units::IpRange;
use driveby_parse::packet::Transport;

/// The internal ranges when `[network] lan_ranges` isn't set: RFC 1918, RFC 4193, link-local.
pub const DEFAULT_RANGES: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
];

/// LAN context's view of addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lan {
    ranges: Vec<IpRange>,
}

impl Lan {
    /// The LAN, if `[network] context = "lan"`.
    pub fn from_config(network: &NetworkConfig) -> Option<Lan> {
        (network.context == Context::Lan).then(|| Lan {
            ranges: network.lan_ranges.clone().unwrap_or_else(|| {
                DEFAULT_RANGES
                    .iter()
                    .filter_map(|r| IpRange::try_from((*r).to_owned()).ok())
                    .collect()
            }),
        })
    }

    /// Whether `address` is inside the LAN.
    pub fn internal(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        self.ranges.iter().any(|r| r.contains(address))
    }
}

/// The router's port forwards as the reporter applies them (D-078): an arrival at a forwarded local
/// port is counted at the public port it was sent to. In LAN context only arrivals from outside the
/// LAN are, since a LAN host reaches the local port directly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forwards {
    table: Vec<Forward>,
    lan: Option<Lan>,
}

impl Forwards {
    /// The forwards of `[[network.forward]]`, if there are any.
    pub fn from_config(network: &NetworkConfig) -> Option<Forwards> {
        (!network.forward.is_empty()).then(|| Forwards {
            table: network.forward.clone(),
            lan: Lan::from_config(network),
        })
    }

    /// The public port an arrival from `src` at `local` was sent to, if it came through a forward.
    pub fn public(&self, udp: bool, src: IpAddr, local: u16) -> Option<u16> {
        if self.lan.as_ref().is_some_and(|l| l.internal(src)) {
            return None;
        }
        driveby_config::file::public_port(&self.table, udp, local)
    }
}

/// The destination port of an arrival as the internet addressed it: the public port when it came
/// through one of `forwards`, else the local one (behind the catch-all, the original one).
pub fn port_of(forwards: Option<&Forwards>, event: &driveby_record::Event) -> Option<u16> {
    let (udp, src, local) = match event {
        driveby_record::Event::Conn(c) => (false, c.src, c.orig_dport.unwrap_or(c.dport)),
        driveby_record::Event::Dgram(d) => (true, d.src, d.dport),
        _ => return None,
    };
    Some(
        forwards
            .and_then(|f| f.public(udp, src, local))
            .unwrap_or(local),
    )
}

/// The class of a source address that can't come from the internet as itself, or `None` for an
/// ordinary address. Documentation ranges (RFC 5737, RFC 3849) aren't flagged: they are what test
/// data and examples use, and a real one is as harmless as any other spoofed address.
pub fn class(address: IpAddr) -> Option<&'static str> {
    match address.to_canonical() {
        IpAddr::V4(a) => {
            let [o1, o2, ..] = a.octets();
            Some(match (o1, o2) {
                (0, _) => "unspecified",
                (10, _) | (172, 16..=31) | (192, 168) => "private",
                (100, 64..=127) => "shared (CGNAT)",
                (127, _) => "loopback",
                (169, 254) => "link-local",
                (198, 18 | 19) => "benchmarking",
                (224..=239, _) => "multicast",
                (240..=255, _) => "reserved",
                _ => return None,
            })
        }
        IpAddr::V6(a) => {
            let first = a.segments()[0];
            Some(if a.is_unspecified() {
                "unspecified"
            } else if a.is_loopback() {
                "loopback"
            } else if first & 0xfe00 == 0xfc00 {
                "private"
            } else if first & 0xffc0 == 0xfe80 {
                "link-local"
            } else if first & 0xff00 == 0xff00 {
                "multicast"
            } else {
                return None;
            })
        }
    }
}

/// What an Ethernet frame's header says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ethernet {
    /// The sender's MAC address.
    pub source: [u8; 6],
    /// Sent to a group (broadcast or multicast).
    pub group: bool,
    /// For ARP over Ethernet and IPv4: the sender's IPv4 address.
    pub arp_sender: Option<IpAddr>,
}

/// Reads an Ethernet frame's header (pcapng link type 1).
pub fn ethernet(frame: &[u8]) -> Option<Ethernet> {
    let destination = frame.get(0..6)?;
    let source: [u8; 6] = frame.get(6..12)?.try_into().ok()?;
    let ethertype = u16::from_be_bytes(frame.get(12..14)?.try_into().ok()?);
    // ARP: hardware type 1, protocol IPv4, lengths 6 and 4; the sender's IPv4 address follows
    // its MAC address.
    let arp_sender = (ethertype == 0x0806 && frame.get(14..20) == Some(&[0, 1, 8, 0, 6, 4]))
        .then(|| frame.get(28..32))
        .flatten()
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(IpAddr::from);
    Some(Ethernet {
        source,
        group: destination.first().is_some_and(|b| b & 1 == 1),
        arp_sender,
    })
}

/// A MAC address as `aa:bb:cc:dd:ee:ff`.
pub fn mac_text(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Whether an IP destination is a group: multicast, or the IPv4 broadcast address (for links
/// without Ethernet headers, where the frame can't say).
pub fn group_address(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(a) => a.is_multicast() || a.is_broadcast(),
        IpAddr::V6(a) => a.is_multicast(),
    }
}

/// The discovery protocol a broadcast or multicast packet speaks, by its port or type.
pub fn service(transport: &Transport) -> String {
    match transport {
        Transport::Udp { sport, dport, .. } => match (*sport, *dport) {
            (_, 5353) | (5353, _) => "mDNS".to_owned(),
            (_, 1900) | (1900, _) => "SSDP".to_owned(),
            (_, 137 | 138) => "NetBIOS".to_owned(),
            (_, 67 | 68) => "DHCP".to_owned(),
            (_, 546 | 547) => "DHCPv6".to_owned(),
            (_, 5355) => "LLMNR".to_owned(),
            (_, 3702) => "WS-Discovery".to_owned(),
            (_, 10001) => "Ubiquiti discovery".to_owned(),
            (_, 6666 | 6667) => "Tuya discovery".to_owned(),
            (_, port) => format!("UDP {port}"),
        },
        Transport::Icmp {
            kind: 133..=137, ..
        } => "IPv6 neighbor discovery".to_owned(),
        Transport::Icmp {
            kind: 130..=132 | 143,
            ..
        } => "multicast listener".to_owned(),
        Transport::Icmp { .. } => "ICMP".to_owned(),
        Transport::Tcp(_) => "TCP".to_owned(),
        Transport::Other(2) => "IGMP".to_owned(),
        Transport::Other(p) => format!("IP protocol {p}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn addresses_are_classed() {
        assert_eq!(class(ip("10.1.2.3")), Some("private"));
        assert_eq!(class(ip("172.31.0.1")), Some("private"));
        assert_eq!(class(ip("172.32.0.1")), None);
        assert_eq!(class(ip("100.100.1.1")), Some("shared (CGNAT)"));
        assert_eq!(class(ip("::ffff:127.0.0.1")), Some("loopback"));
        assert_eq!(class(ip("fd00::1")), Some("private"));
        assert_eq!(class(ip("fe80::1")), Some("link-local"));
        assert_eq!(class(ip("255.255.255.255")), Some("reserved"));
        assert_eq!(
            class(ip("203.0.113.7")),
            None,
            "documentation ranges aren't flagged"
        );
        assert_eq!(class(ip("8.8.8.8")), None);
    }

    #[test]
    fn the_lan_is_its_ranges() {
        let mut network = NetworkConfig::default();
        assert!(Lan::from_config(&network).is_none(), "only in LAN context");
        network.context = Context::Lan;
        let lan = Lan::from_config(&network).unwrap();
        assert!(lan.internal(ip("192.168.1.20")));
        assert!(lan.internal(ip("::ffff:10.0.0.1")));
        assert!(!lan.internal(ip("203.0.113.7")));
        network.lan_ranges = Some(vec![
            IpRange::try_from("203.0.113.0/24".to_owned()).unwrap(),
        ]);
        let lan = Lan::from_config(&network).unwrap();
        assert!(lan.internal(ip("203.0.113.7")) && !lan.internal(ip("192.168.1.20")));
    }

    #[test]
    fn ethernet_headers_are_read() {
        // An ARP request from 192.168.1.20, broadcast.
        let mut arp = vec![0xff; 6];
        arp.extend_from_slice(&[0xb8, 0x27, 0xeb, 1, 2, 3, 0x08, 0x06]);
        arp.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
        arp.extend_from_slice(&[0xb8, 0x27, 0xeb, 1, 2, 3, 192, 168, 1, 20]);
        arp.extend_from_slice(&[0; 6]);
        arp.extend_from_slice(&[192, 168, 1, 1]);
        let e = ethernet(&arp).unwrap();
        assert!(e.group);
        assert_eq!(mac_text(e.source), "b8:27:eb:01:02:03");
        assert_eq!(e.arp_sender, Some(ip("192.168.1.20")));
        // Cut short: no ARP sender; too short for a header: nothing.
        assert_eq!(ethernet(&arp[..20]).unwrap().arp_sender, None);
        assert_eq!(ethernet(&arp[..10]), None);
    }
}
