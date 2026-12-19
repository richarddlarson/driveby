//! Packet headers (spec 11 §3): Ethernet (with VLAN tags), IPv4, IPv6, TCP, UDP, and ICMP, read
//! leniently with `etherparse` so a packet cut at `snaplen` still gives its headers. TCP options
//! are read here, in order, for fingerprints; [`tells`] names scanners from fields they set.

use std::net::IpAddr;

use etherparse::{LaxNetSlice, LaxSlicedPacket, TransportSlice};
use serde::Serialize;

use crate::Error;

/// pcapng link type: Ethernet.
pub const LINK_ETHERNET: u16 = 1;
/// pcapng link type: raw IP.
pub const LINK_RAW: u16 = 101;

/// A TCP option, in the order sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpOption {
    /// End of options.
    Eol,
    /// No operation (padding).
    Nop,
    /// Maximum segment size.
    Mss(u16),
    /// Window scale.
    Ws(u8),
    /// Selective acknowledgment permitted.
    Sok,
    /// Selective acknowledgment blocks.
    Sack,
    /// Timestamps.
    Ts,
    /// Another kind.
    Other(u8),
}

impl TcpOption {
    /// Its short name in a layout (`mss`, `nop`, `ws`, `sok`, `sack`, `ts`, `eol`, `?<kind>`).
    pub fn name(self) -> String {
        match self {
            TcpOption::Eol => "eol".to_owned(),
            TcpOption::Nop => "nop".to_owned(),
            TcpOption::Mss(_) => "mss".to_owned(),
            TcpOption::Ws(_) => "ws".to_owned(),
            TcpOption::Sok => "sok".to_owned(),
            TcpOption::Sack => "sack".to_owned(),
            TcpOption::Ts => "ts".to_owned(),
            TcpOption::Other(kind) => format!("?{kind}"),
        }
    }
}

/// A TCP header.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "the header's flags, each a bit on the wire"
)]
pub struct Tcp {
    /// Source port.
    pub sport: u16,
    /// Destination port.
    pub dport: u16,
    /// Sequence number.
    pub seq: u32,
    /// Acknowledgment number.
    pub ack_number: u32,
    /// SYN.
    pub syn: bool,
    /// ACK.
    pub ack: bool,
    /// FIN.
    pub fin: bool,
    /// RST.
    pub rst: bool,
    /// PSH.
    pub psh: bool,
    /// The window.
    pub window: u16,
    /// Options in order.
    pub options: Vec<TcpOption>,
    /// Payload bytes kept.
    pub payload_len: usize,
}

impl Tcp {
    /// The options' layout, `mss,nop,ws,…`.
    pub fn layout(&self) -> String {
        self.options
            .iter()
            .map(|o| o.name())
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// What the IP packet carries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    /// TCP.
    Tcp(Tcp),
    /// UDP.
    Udp {
        /// Source port.
        sport: u16,
        /// Destination port.
        dport: u16,
        /// Payload bytes kept.
        payload_len: usize,
    },
    /// ICMP or `ICMPv6`.
    Icmp {
        /// The type.
        kind: u8,
        /// The code.
        code: u8,
    },
    /// Another protocol, or a header the bytes cut short.
    Other(u8),
}

/// An IP packet's headers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Headers {
    /// Source address.
    pub src: IpAddr,
    /// Destination address.
    pub dst: IpAddr,
    /// TTL or hop limit.
    pub ttl: u8,
    /// The IPv4 identification field.
    pub ip_id: Option<u16>,
    /// Whether this is a fragment.
    pub fragment: bool,
    /// What it carries.
    pub transport: Transport,
}

/// A frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Frame {
    /// An IP packet.
    Ip(Headers),
    /// An ARP packet.
    Arp,
}

/// Reads a frame of `link_type` (1 Ethernet, 101 raw IP).
pub fn parse(link_type: u16, frame: &[u8]) -> Result<Frame, Error> {
    let sliced = match link_type {
        LINK_ETHERNET => LaxSlicedPacket::from_ethernet(frame).map_err(|_| Error::Truncated)?,
        LINK_RAW => LaxSlicedPacket::from_ip(frame).map_err(|_| Error::Malformed("IP header"))?,
        _ => return Err(Error::Malformed("link type")),
    };
    let (src, dst, ttl, ip_id, fragment, protocol) = match &sliced.net {
        Some(LaxNetSlice::Ipv4(v4)) => {
            let h = v4.header();
            (
                IpAddr::V4(h.source_addr()),
                IpAddr::V4(h.destination_addr()),
                h.ttl(),
                Some(h.identification()),
                v4.is_payload_fragmented(),
                h.protocol().0,
            )
        }
        Some(LaxNetSlice::Ipv6(v6)) => {
            let h = v6.header();
            (
                IpAddr::V6(h.source_addr()),
                IpAddr::V6(h.destination_addr()),
                h.hop_limit(),
                None,
                v6.payload().fragmented,
                v6.payload().ip_number.0,
            )
        }
        Some(LaxNetSlice::Arp(_)) => return Ok(Frame::Arp),
        None => return Err(Error::Malformed("not IP")),
    };
    let transport = match &sliced.transport {
        Some(TransportSlice::Tcp(t)) => Transport::Tcp(Tcp {
            sport: t.source_port(),
            dport: t.destination_port(),
            seq: t.sequence_number(),
            ack_number: t.acknowledgment_number(),
            syn: t.syn(),
            ack: t.ack(),
            fin: t.fin(),
            rst: t.rst(),
            psh: t.psh(),
            window: t.window_size(),
            options: options(t.options()),
            payload_len: t.payload().len(),
        }),
        Some(TransportSlice::Udp(u)) => Transport::Udp {
            sport: u.source_port(),
            dport: u.destination_port(),
            payload_len: u.payload().len(),
        },
        Some(TransportSlice::Icmpv4(i)) => Transport::Icmp {
            kind: i.type_u8(),
            code: i.code_u8(),
        },
        Some(TransportSlice::Icmpv6(i)) => Transport::Icmp {
            kind: i.type_u8(),
            code: i.code_u8(),
        },
        _ => Transport::Other(protocol),
    };
    Ok(Frame::Ip(Headers {
        src,
        dst,
        ttl,
        ip_id,
        fragment,
        transport,
    }))
}

/// TCP options in order; a malformed option ends the list.
pub fn options(mut bytes: &[u8]) -> Vec<TcpOption> {
    let mut out = Vec::new();
    while let Some((&kind, rest)) = bytes.split_first() {
        let option = match kind {
            0 => {
                out.push(TcpOption::Eol);
                break;
            }
            1 => {
                out.push(TcpOption::Nop);
                bytes = rest;
                continue;
            }
            _ => kind,
        };
        let Some(length) = rest.first().map(|&l| usize::from(l)) else {
            break;
        };
        let Some(value) = (length >= 2).then(|| bytes.get(2..length)).flatten() else {
            break;
        };
        out.push(match (option, value) {
            (2, [a, b]) => TcpOption::Mss(u16::from_be_bytes([*a, *b])),
            (3, [shift]) => TcpOption::Ws(*shift),
            (4, []) => TcpOption::Sok,
            (5, _) => TcpOption::Sack,
            (8, [_, _, _, _, _, _, _, _]) => TcpOption::Ts,
            (other, _) => TcpOption::Other(other),
        });
        bytes = bytes.get(length..).unwrap_or_default();
    }
    out
}

/// Scanner tells in a TCP SYN: `zmap` (its fixed IP id 54321), `masscan` (an IP id equal to the
/// low 16 bits of destination address XOR destination port XOR sequence number), and
/// `no-tcp-options`.
pub fn tells(headers: &Headers) -> Vec<&'static str> {
    let mut out = Vec::new();
    let Transport::Tcp(tcp) = &headers.transport else {
        return out;
    };
    if !tcp.syn || tcp.ack {
        return out;
    }
    if let (Some(id), IpAddr::V4(dst)) = (headers.ip_id, headers.dst) {
        let masscan = u32::from(dst) ^ u32::from(tcp.dport) ^ tcp.seq;
        if id == 54321 {
            out.push("zmap");
        } else if u32::from(id) == masscan & 0xffff {
            out.push("masscan");
        }
    }
    if tcp.options.is_empty() {
        out.push("no-tcp-options");
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use std::net::Ipv4Addr;

    use super::*;

    /// An Ethernet frame with an IPv4 TCP SYN.
    pub(crate) fn syn(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
        ip_id: u16,
        seq: u32,
        options: &[u8],
    ) -> Vec<u8> {
        let mut tcp = Vec::new();
        tcp.extend_from_slice(&sport.to_be_bytes());
        tcp.extend_from_slice(&dport.to_be_bytes());
        tcp.extend_from_slice(&seq.to_be_bytes());
        tcp.extend_from_slice(&0u32.to_be_bytes());
        let header_words = u8::try_from((20 + options.len()) / 4).unwrap();
        tcp.push(header_words << 4);
        tcp.push(0x02);
        tcp.extend_from_slice(&1024u16.to_be_bytes());
        tcp.extend_from_slice(&[0, 0, 0, 0]);
        tcp.extend_from_slice(options);
        let mut ip = vec![0x45, 0];
        ip.extend_from_slice(&u16::try_from(20 + tcp.len()).unwrap().to_be_bytes());
        ip.extend_from_slice(&ip_id.to_be_bytes());
        ip.extend_from_slice(&[0, 0, 64, 6, 0, 0]);
        ip.extend_from_slice(&src.octets());
        ip.extend_from_slice(&dst.octets());
        ip.extend(tcp);
        let mut frame = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x08, 0x00];
        frame.extend(ip);
        frame
    }

    const SRC: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
    const DST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

    #[test]
    fn a_syn_with_options() {
        let options = [
            2, 4, 0x05, 0xb4, 1, 3, 3, 7, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let frame = syn(SRC, DST, 40000, 22, 7, 1000, &options);
        let Frame::Ip(h) = parse(LINK_ETHERNET, &frame).unwrap() else {
            panic!()
        };
        assert_eq!(
            (h.src, h.dst, h.ttl, h.ip_id),
            (SRC.into(), DST.into(), 64, Some(7))
        );
        let Transport::Tcp(t) = &h.transport else {
            panic!()
        };
        assert!(t.syn && !t.ack);
        assert_eq!((t.sport, t.dport, t.window), (40000, 22, 1024));
        assert_eq!(t.layout(), "mss,nop,ws,sok,ts,eol");
        assert_eq!(t.options[0], TcpOption::Mss(1460));
        assert_eq!(t.options[2], TcpOption::Ws(7));
        assert_eq!(tells(&h), Vec::<&str>::new());
    }

    #[test]
    fn raw_ip_and_scanner_tells() {
        let frame = syn(SRC, DST, 40000, 23, 54321, 5, &[]);
        let Frame::Ip(h) = parse(LINK_RAW, &frame[14..]).unwrap() else {
            panic!()
        };
        assert_eq!(tells(&h), ["zmap", "no-tcp-options"]);
        let seq = 0x1234_5678u32;
        let id = u16::try_from((u32::from(DST) ^ 0x01bd ^ seq) & 0xffff).unwrap();
        let frame = syn(SRC, DST, 61000, 445, id, seq, &[]);
        let Frame::Ip(h) = parse(LINK_ETHERNET, &frame).unwrap() else {
            panic!()
        };
        assert_eq!(tells(&h), ["masscan", "no-tcp-options"]);
    }

    #[test]
    fn a_packet_cut_at_snaplen_still_gives_its_headers() {
        let mut frame = syn(SRC, DST, 1, 80, 1, 1, &[]);
        // Claim a longer packet than was kept.
        frame[16..18].copy_from_slice(&1500u16.to_be_bytes());
        assert!(matches!(parse(LINK_ETHERNET, &frame), Ok(Frame::Ip(_))));
    }

    #[test]
    fn malformed_options_end_the_list() {
        assert_eq!(options(&[1, 2, 4]), [TcpOption::Nop]);
        assert_eq!(options(&[2, 0, 1, 1]), []);
        assert_eq!(options(&[9, 2, 1]), [TcpOption::Other(9), TcpOption::Nop]);
    }

    #[test]
    fn not_ip() {
        assert!(parse(LINK_ETHERNET, &[0; 10]).is_err());
        assert!(parse(7, &[0; 40]).is_err());
    }

    proptest::proptest! {
        #[test]
        fn never_panics(bytes: Vec<u8>) {
            let _ = parse(LINK_ETHERNET, &bytes);
            if let Ok(Frame::Ip(h)) = parse(LINK_RAW, &bytes) {
                let _ = tells(&h);
            }
            let _ = options(&bytes);
        }
    }
}
