//! The kernel filter (spec 07 §2, D-024): a classic BPF program, built here from the configuration
//! and attached to each packet socket, that decides which inbound packets are kept and truncates
//! them to `snaplen`. Userspace never looks inside a packet; every rule lives here.
//!
//! A packet is kept when the kernel marks it as arriving for this host (`PACKET_HOST`; also
//! broadcast and multicast in LAN context), and it is IPv4, IPv6, or (LAN context) ARP, and:
//! - its source isn't in `exclude_sources`;
//! - for TCP and UDP, neither port is in `exclude_ports`, and it isn't a fragment after the first
//!   (whose ports can't be checked), nor behind an IPv6 extension header that hides them;
//! - for TCP to a port in this host's ephemeral range, it opens a connection (SYN without ACK):
//!   anything else there answers a connection this host opened;
//! - for UDP to the ephemeral range, it doesn't come from port 53 or 123 (answers to this host's
//!   own DNS and NTP queries).
//!
//! Every conditional jump in the program goes at most a few instructions forward, to the next
//! check or to an inline `ret`; the only long jumps are `ja` (32-bit offsets) between sections, so
//! the 255-instruction limit of conditional jumps can't be reached however long the lists are.

use std::net::IpAddr;

use driveby_config::units::IpRange;

/// The most instructions a classic BPF program may have (`BPF_MAXINSNS`).
pub const MAX_INSTRUCTIONS: usize = 4096;

/// One classic BPF instruction (`struct sock_filter`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Insn {
    /// The operation.
    pub code: u16,
    /// Instructions skipped when a condition holds.
    pub jt: u8,
    /// Instructions skipped when it doesn't.
    pub jf: u8,
    /// The constant.
    pub k: u32,
}

// Operation codes (linux/filter.h).
const LD_W_ABS: u16 = 0x20;
const LD_H_ABS: u16 = 0x28;
const LD_B_ABS: u16 = 0x30;
const LD_H_IND: u16 = 0x48;
const LD_B_IND: u16 = 0x50;
const LDX_B_MSH: u16 = 0xb1;
const ALU_AND_K: u16 = 0x54;
const JMP_JA: u16 = 0x05;
const JMP_JEQ_K: u16 = 0x15;
const JMP_JGT_K: u16 = 0x25;
const JMP_JGE_K: u16 = 0x35;
const JMP_JSET_K: u16 = 0x45;
const RET_K: u16 = 0x06;

/// The kernel's packet type, read as ancillary data (`SKF_AD_OFF + SKF_AD_PKTTYPE`).
const PKTTYPE: u32 = 0xffff_f000 + 4;
/// `PACKET_HOST`, `PACKET_BROADCAST`, `PACKET_MULTICAST`.
pub const HOST: u32 = 0;
/// See [`HOST`].
pub const BROADCAST: u32 = 1;
/// See [`HOST`].
pub const MULTICAST: u32 = 2;

const ETHERTYPE_IPV4: u32 = 0x0800;
const ETHERTYPE_IPV6: u32 = 0x86dd;
const ETHERTYPE_ARP: u32 = 0x0806;
const TCP: u32 = 6;
const UDP: u32 = 17;
/// IPv6 extension headers that hide the transport header from a fixed offset.
const IPV6_EXTENSIONS: [u32; 4] = [0, 43, 44, 60];
const SYN: u32 = 0x02;
const ACK: u32 = 0x10;

/// What the frames on an interface start with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    /// An Ethernet header (Ethernet interfaces and loopback): pcapng link type 1.
    Ethernet,
    /// The IP header itself (`tun` and WireGuard interfaces): pcapng link type 101.
    RawIp,
}

impl Link {
    /// Where the IP header starts.
    const fn offset(self) -> u32 {
        match self {
            Link::Ethernet => 14,
            Link::RawIp => 0,
        }
    }

    /// The pcapng link type.
    pub const fn link_type(self) -> u16 {
        match self {
            Link::Ethernet => 1,
            Link::RawIp => 101,
        }
    }
}

/// The configuration the program is built from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rules {
    /// The interface's frames.
    pub link: Link,
    /// LAN context: also keep broadcast, multicast, and ARP.
    pub lan: bool,
    /// `[sensor] exclude_ports`.
    pub exclude_ports: Vec<u16>,
    /// `[sensor] exclude_sources`.
    pub exclude_sources: Vec<IpRange>,
    /// This host's ephemeral port range (`ip_local_port_range`).
    pub ephemeral: (u16, u16),
    /// Bytes kept per packet.
    pub snaplen: u32,
}

/// The program would pass the kernel's size limit.
#[derive(Debug, PartialEq, Eq)]
pub struct TooLong(pub usize);

impl std::fmt::Display for TooLong {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the capture filter needs {} instructions; the kernel allows {MAX_INSTRUCTIONS} \
             (fewer exclude_ports or exclude_sources)",
            self.0
        )
    }
}

/// A place a `ja` jumps to, resolved when the program is finished.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Label {
    Ipv4,
    Ipv6,
    Tcp4,
    Udp4,
    Tcp6,
    Udp6,
}

#[derive(Default)]
struct Builder {
    code: Vec<Insn>,
    labels: Vec<(Label, usize)>,
    jumps: Vec<(usize, Label)>,
}

impl Builder {
    fn op(&mut self, code: u16, k: u32) {
        self.code.push(Insn {
            code,
            jt: 0,
            jf: 0,
            k,
        });
    }

    fn jump(&mut self, code: u16, k: u32, jt: u8, jf: u8) {
        self.code.push(Insn { code, jt, jf, k });
    }

    fn ret(&mut self, k: u32) {
        self.op(RET_K, k);
    }

    /// If the accumulator equals `k`, return `value`; otherwise go on.
    fn return_if(&mut self, k: u32, value: u32) {
        self.jump(JMP_JEQ_K, k, 0, 1);
        self.ret(value);
    }

    /// If the accumulator equals `k`, jump to `label`; otherwise go on.
    fn goto_if(&mut self, k: u32, label: Label) {
        self.jump(JMP_JEQ_K, k, 0, 1);
        self.jumps.push((self.code.len(), label));
        self.op(JMP_JA, 0);
    }

    fn label(&mut self, label: Label) {
        self.labels.push((label, self.code.len()));
    }

    fn finish(mut self) -> Result<Vec<Insn>, TooLong> {
        if self.code.len() > MAX_INSTRUCTIONS {
            return Err(TooLong(self.code.len()));
        }
        for (at, label) in self.jumps {
            let target = self
                .labels
                .iter()
                .find(|(l, _)| *l == label)
                .map_or(at + 1, |(_, t)| *t);
            // `ja` jumps forward from the next instruction; every label follows its jumps.
            let offset = u32::try_from(target.saturating_sub(at + 1)).unwrap_or(u32::MAX);
            if let Some(insn) = self.code.get_mut(at) {
                insn.k = offset;
            }
        }
        Ok(self.code)
    }
}

/// Drops the packet if the accumulator (a 16-bit port) is an excluded port.
fn exclude_ports(b: &mut Builder, ports: &[u16]) {
    for port in ports {
        b.return_if(u32::from(*port), 0);
    }
}

/// The TCP and UDP checks, with ports and flags at `transport` (plus `X` when `indexed`, for
/// IPv4's variable header length).
fn transport(b: &mut Builder, rules: &Rules, tcp: bool, transport: u32, indexed: bool) {
    let (half, byte) = if indexed {
        (LD_H_IND, LD_B_IND)
    } else {
        (LD_H_ABS, LD_B_ABS)
    };
    let keep = rules.snaplen;
    let (low, high) = rules.ephemeral;
    b.op(half, transport);
    exclude_ports(b, &rules.exclude_ports);
    b.op(half, transport + 2);
    exclude_ports(b, &rules.exclude_ports);
    // Below or above the ephemeral range: keep.
    b.jump(JMP_JGE_K, u32::from(low), 1, 0);
    b.ret(keep);
    b.jump(JMP_JGT_K, u32::from(high), 0, 1);
    b.ret(keep);
    if tcp {
        // To an ephemeral port: only a connection attempt (SYN without ACK).
        b.op(byte, transport + 13);
        b.op(ALU_AND_K, SYN | ACK);
        b.return_if(SYN, keep);
        b.ret(0);
    } else {
        // To an ephemeral port: not an answer from DNS or NTP.
        b.op(half, transport);
        b.return_if(53, 0);
        b.return_if(123, 0);
        b.ret(keep);
    }
}

/// Drops the packet if its source is in an excluded range of the same family. `source` is the
/// offset of the source address.
fn exclude_sources(b: &mut Builder, ranges: &[IpRange], v6: bool, source: u32) {
    for range in ranges {
        let words: Vec<u32> = match range.address {
            IpAddr::V4(a) if !v6 => vec![u32::from(a)],
            IpAddr::V6(a) if v6 => a
                .segments()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|[h, l]| (u32::from(*h) << 16) | u32::from(*l))
                .collect(),
            _ => continue,
        };
        let prefix = u32::from(range.prefix);
        // Only the words the prefix covers are compared.
        let checks: Vec<(u32, u32, u32)> = words
            .iter()
            .zip(0u32..)
            .filter_map(|(word, i)| {
                let bits = prefix.saturating_sub(32 * i).min(32);
                (bits > 0).then(|| {
                    let mask = if bits == 32 {
                        u32::MAX
                    } else {
                        !(u32::MAX >> bits)
                    };
                    (source + 4 * i, mask, word & mask)
                })
            })
            .collect();
        if checks.is_empty() {
            // A /0 range: every source of the family is excluded.
            b.ret(0);
            return;
        }
        let n = checks.len();
        for (i, (at, mask, value)) in checks.into_iter().enumerate() {
            b.op(LD_W_ABS, at);
            b.op(ALU_AND_K, mask);
            // On a mismatch, skip the rest of this range's checks and its `ret`.
            let rest = (n - 1 - i) * 3 + 1;
            b.jump(JMP_JEQ_K, value, 0, u8::try_from(rest).unwrap_or(u8::MAX));
        }
        b.ret(0);
    }
}

/// Builds the program for one interface.
pub fn build(rules: &Rules) -> Result<Vec<Insn>, TooLong> {
    let mut b = Builder::default();
    let keep = rules.snaplen;
    let ip = rules.link.offset();

    // Only packets arriving for this host (and LAN broadcast and multicast).
    b.op(LD_W_ABS, PKTTYPE);
    if rules.lan {
        b.jump(JMP_JEQ_K, HOST, 3, 0);
        b.jump(JMP_JEQ_K, BROADCAST, 2, 0);
        b.jump(JMP_JEQ_K, MULTICAST, 1, 0);
    } else {
        b.jump(JMP_JEQ_K, HOST, 1, 0);
    }
    b.ret(0);

    match rules.link {
        Link::Ethernet => {
            b.op(LD_H_ABS, 12);
            b.goto_if(ETHERTYPE_IPV4, Label::Ipv4);
            b.goto_if(ETHERTYPE_IPV6, Label::Ipv6);
            if rules.lan {
                b.return_if(ETHERTYPE_ARP, keep);
            }
            b.ret(0);
        }
        Link::RawIp => {
            b.op(LD_B_ABS, 0);
            b.op(ALU_AND_K, 0xf0);
            b.goto_if(0x40, Label::Ipv4);
            b.goto_if(0x60, Label::Ipv6);
            b.ret(0);
        }
    }

    // IPv4: source, then protocol; ICMP and the rest are kept.
    b.label(Label::Ipv4);
    exclude_sources(&mut b, &rules.exclude_sources, false, ip + 12);
    b.op(LD_B_ABS, ip + 9);
    b.goto_if(TCP, Label::Tcp4);
    b.goto_if(UDP, Label::Udp4);
    b.ret(keep);
    for (label, tcp) in [(Label::Tcp4, true), (Label::Udp4, false)] {
        b.label(label);
        // A fragment after the first has no ports to check.
        b.op(LD_H_ABS, ip + 6);
        b.jump(JMP_JSET_K, 0x1fff, 0, 1);
        b.ret(0);
        b.op(LDX_B_MSH, ip);
        transport(&mut b, rules, tcp, ip, true);
    }

    // IPv6: a fixed 40-byte header; extension headers that would hide the ports are dropped.
    b.label(Label::Ipv6);
    exclude_sources(&mut b, &rules.exclude_sources, true, ip + 8);
    b.op(LD_B_ABS, ip + 6);
    b.goto_if(TCP, Label::Tcp6);
    b.goto_if(UDP, Label::Udp6);
    for next in IPV6_EXTENSIONS {
        b.return_if(next, 0);
    }
    b.ret(keep);
    b.label(Label::Tcp6);
    transport(&mut b, rules, true, ip + 40, false);
    b.label(Label::Udp6);
    transport(&mut b, rules, false, ip + 40, false);

    b.finish()
}

/// Runs a program over one packet the way the kernel does: loads past the end of the packet end
/// the program with 0 (drop). Returns the number of bytes kept (0 drops the packet).
#[cfg(test)]
pub fn run(program: &[Insn], packet: &[u8], pkttype: u32) -> u32 {
    let (mut a, mut x, mut pc) = (0u32, 0u32, 0usize);
    let load = |at: u32, len: usize| -> Option<u32> {
        let at = at as usize;
        let bytes = packet.get(at..at + len)?;
        Some(bytes.iter().fold(0u32, |v, b| (v << 8) | u32::from(*b)))
    };
    loop {
        let Some(i) = program.get(pc) else {
            panic!("ran off the end of the program");
        };
        pc += 1;
        let k = i.k;
        let loaded = match i.code {
            LD_W_ABS if k == PKTTYPE => Some(pkttype),
            LD_W_ABS => load(k, 4),
            LD_H_ABS => load(k, 2),
            LD_B_ABS => load(k, 1),
            LD_H_IND => load(x.wrapping_add(k), 2),
            LD_B_IND => load(x.wrapping_add(k), 1),
            LDX_B_MSH => {
                let Some(byte) = load(k, 1) else { return 0 };
                x = (byte & 0xf) * 4;
                continue;
            }
            ALU_AND_K => {
                a &= k;
                continue;
            }
            JMP_JA => {
                pc += k as usize;
                continue;
            }
            JMP_JEQ_K | JMP_JGT_K | JMP_JGE_K | JMP_JSET_K => {
                let taken = match i.code {
                    JMP_JEQ_K => a == k,
                    JMP_JGT_K => a > k,
                    JMP_JGE_K => a >= k,
                    _ => a & k != 0,
                };
                pc += usize::from(if taken { i.jt } else { i.jf });
                continue;
            }
            RET_K => return k,
            code => panic!("instruction {code:#x} isn't interpreted"),
        };
        match loaded {
            Some(value) => a = value,
            None => return 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use proptest::prelude::*;

    use super::*;

    const OUTGOING: u32 = 4;
    const SNAP: u32 = 256;
    const EPHEMERAL: (u16, u16) = (32768, 60999);

    fn rules(link: Link, lan: bool) -> Rules {
        Rules {
            link,
            lan,
            exclude_ports: vec![22, 2222],
            exclude_sources: vec![
                IpRange {
                    address: "10.0.0.0".parse().unwrap(),
                    prefix: 8,
                },
                IpRange {
                    address: "192.0.2.7".parse().unwrap(),
                    prefix: 32,
                },
                IpRange {
                    address: "2001:db8::".parse().unwrap(),
                    prefix: 32,
                },
                IpRange {
                    address: "2001:db9:8000::".parse().unwrap(),
                    prefix: 33,
                },
            ],
            ephemeral: EPHEMERAL,
            snaplen: SNAP,
        }
    }

    /// A packet's parts, built into bytes by [`Spec::bytes`].
    #[derive(Clone, Debug)]
    struct Spec {
        ethertype: u16,
        v6: bool,
        source: IpAddr,
        protocol: u8,
        options: u8,
        fragment: u16,
        sport: u16,
        dport: u16,
        flags: u8,
        cut: Option<usize>,
    }

    impl Spec {
        fn tcp(source: &str, sport: u16, dport: u16, flags: u8) -> Spec {
            let source: IpAddr = source.parse().unwrap();
            Spec {
                ethertype: if source.is_ipv6() { 0x86dd } else { 0x0800 },
                v6: source.is_ipv6(),
                source,
                protocol: 6,
                options: 0,
                fragment: 0,
                sport,
                dport,
                flags,
                cut: None,
            }
        }

        fn udp(source: &str, sport: u16, dport: u16) -> Spec {
            Spec {
                protocol: 17,
                ..Spec::tcp(source, sport, dport, 0)
            }
        }

        fn ip(&self) -> Vec<u8> {
            let mut transport = Vec::new();
            transport.extend_from_slice(&self.sport.to_be_bytes());
            transport.extend_from_slice(&self.dport.to_be_bytes());
            transport.extend_from_slice(&[0; 9]);
            transport.push(self.flags);
            transport.extend_from_slice(&[0; 6]);
            let mut out = Vec::new();
            match self.source {
                IpAddr::V4(source) if !self.v6 => {
                    out.push(0x45 + self.options);
                    out.extend_from_slice(&[0, 0, 60, 0, 0]);
                    out.extend_from_slice(&self.fragment.to_be_bytes());
                    out.extend_from_slice(&[64, self.protocol, 0, 0]);
                    out.extend_from_slice(&source.octets());
                    out.extend_from_slice(&[203, 0, 113, 1]);
                    out.extend(std::iter::repeat_n(1u8, usize::from(self.options) * 4));
                }
                IpAddr::V6(source) => {
                    out.extend_from_slice(&[0x60, 0, 0, 0, 0, 20, self.protocol, 64]);
                    out.extend_from_slice(&source.octets());
                    out.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
                }
                IpAddr::V4(source) => {
                    // An IPv4 source in an IPv6 header: the mapped form.
                    out.extend_from_slice(&[0x60, 0, 0, 0, 0, 20, self.protocol, 64]);
                    out.extend_from_slice(&source.to_ipv6_mapped().octets());
                    out.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
                }
            }
            out.extend_from_slice(&transport);
            out
        }

        fn bytes(&self, link: Link) -> Vec<u8> {
            let mut out = Vec::new();
            if link == Link::Ethernet {
                out.extend_from_slice(&[0xff; 6]);
                out.extend_from_slice(&[2, 0, 0, 0, 0, 1]);
                out.extend_from_slice(&self.ethertype.to_be_bytes());
            }
            out.extend_from_slice(&self.ip());
            if let Some(cut) = self.cut {
                out.truncate(cut);
            }
            out
        }
    }

    /// The rules of spec 07 §2 in plain Rust, to check the program against.
    fn reference(rules: &Rules, spec: &Spec, pkttype: u32) -> bool {
        let lan = rules.lan;
        if !(pkttype == HOST || lan && (pkttype == BROADCAST || pkttype == MULTICAST)) {
            return false;
        }
        let ip_ok = match rules.link {
            Link::Ethernet => match u32::from(spec.ethertype) {
                ETHERTYPE_IPV4 => !spec.v6,
                ETHERTYPE_IPV6 => spec.v6,
                ETHERTYPE_ARP => return lan,
                _ => return false,
            },
            Link::RawIp => true,
        };
        if !ip_ok {
            // The header doesn't match the ethertype: the program reads it as what the
            // ethertype says; the generator doesn't make these.
            return false;
        }
        let source = match spec.source {
            IpAddr::V4(a) if spec.v6 => IpAddr::V6(a.to_ipv6_mapped()),
            other => other,
        };
        if rules.exclude_sources.iter().any(|r| r.contains(source)) {
            return false;
        }
        if spec.v6 && IPV6_EXTENSIONS.contains(&u32::from(spec.protocol)) {
            return false;
        }
        let (tcp, udp) = (spec.protocol == 6, spec.protocol == 17);
        if !(tcp || udp) {
            return true;
        }
        if !spec.v6 && spec.fragment & 0x1fff != 0 {
            return false;
        }
        if rules.exclude_ports.contains(&spec.sport) || rules.exclude_ports.contains(&spec.dport) {
            return false;
        }
        let (low, high) = rules.ephemeral;
        if spec.dport < low || spec.dport > high {
            return true;
        }
        if tcp {
            spec.flags & 0x12 == 0x02
        } else {
            spec.sport != 53 && spec.sport != 123
        }
    }

    fn verdict(rules: &Rules, spec: &Spec, pkttype: u32) -> u32 {
        run(&build(rules).unwrap(), &spec.bytes(rules.link), pkttype)
    }

    #[test]
    fn rules_as_specified() {
        let r = rules(Link::Ethernet, false);
        let keep = |s: &Spec| verdict(&r, s, HOST) == SNAP;
        let syn = 0x02;
        assert!(keep(&Spec::tcp("198.51.100.9", 51234, 80, syn)));
        assert_eq!(
            verdict(&r, &Spec::tcp("198.51.100.9", 51234, 80, syn), OUTGOING),
            0
        );
        assert_eq!(
            verdict(&r, &Spec::tcp("198.51.100.9", 51234, 80, syn), BROADCAST),
            0
        );
        // The administration port, either way.
        assert!(!keep(&Spec::tcp("198.51.100.9", 51234, 22, syn)));
        assert!(!keep(&Spec::tcp("198.51.100.9", 22, 51234, 0x12)));
        // The ephemeral range: only connection attempts.
        assert!(keep(&Spec::tcp("198.51.100.9", 1234, 40000, syn)));
        assert!(!keep(&Spec::tcp("198.51.100.9", 443, 40000, 0x12)));
        assert!(!keep(&Spec::tcp("198.51.100.9", 443, 40000, 0x10)));
        assert!(keep(&Spec::tcp("198.51.100.9", 443, 32767, 0x10)));
        assert!(keep(&Spec::tcp("198.51.100.9", 443, 61000, 0x10)));
        // DNS and NTP answers to this host.
        assert!(!keep(&Spec::udp("198.51.100.9", 53, 40000)));
        assert!(!keep(&Spec::udp("198.51.100.9", 123, 40000)));
        assert!(keep(&Spec::udp("198.51.100.9", 53, 5353)));
        assert!(keep(&Spec::udp("198.51.100.9", 1900, 40000)));
        assert!(!keep(&Spec::udp("198.51.100.9", 4000, 2222)));
        // Excluded sources.
        assert!(!keep(&Spec::udp("10.200.0.1", 4000, 161)));
        assert!(keep(&Spec::udp("11.0.0.1", 4000, 161)));
        assert!(!keep(&Spec::udp("192.0.2.7", 4000, 161)));
        assert!(keep(&Spec::udp("192.0.2.8", 4000, 161)));
        assert!(!keep(&Spec::tcp("2001:db8:ffff::1", 1234, 80, syn)));
        assert!(keep(&Spec::tcp("2001:db9::1", 1234, 80, syn)));
        assert!(!keep(&Spec::tcp("2001:db9:8000::1", 1234, 80, syn)));
        assert!(keep(&Spec::tcp("2001:db9:7fff::1", 1234, 80, syn)));
        // IPv6 ports, and extension headers that hide them.
        assert!(!keep(&Spec::tcp("2001:db7::1", 1234, 22, syn)));
        assert!(!keep(&Spec {
            protocol: 44,
            ..Spec::udp("2001:db7::1", 1, 2)
        }));
        assert!(keep(&Spec {
            protocol: 58,
            ..Spec::udp("2001:db7::1", 1, 2)
        }));
        // IPv4 options move the ports.
        assert!(!keep(&Spec {
            options: 3,
            ..Spec::tcp("198.51.100.9", 51234, 22, syn)
        }));
        assert!(keep(&Spec {
            options: 3,
            ..Spec::tcp("198.51.100.9", 51234, 23, syn)
        }));
        // Fragments: the first is checked; the rest are dropped.
        assert!(keep(&Spec {
            fragment: 0x2000,
            ..Spec::udp("198.51.100.9", 4000, 161)
        }));
        assert!(!keep(&Spec {
            fragment: 0x0010,
            ..Spec::udp("198.51.100.9", 4000, 161)
        }));
        // ICMP is kept; ARP and other ethertypes only in LAN context or never.
        assert!(keep(&Spec {
            protocol: 1,
            ..Spec::udp("198.51.100.9", 0, 0)
        }));
        let arp = Spec {
            ethertype: 0x0806,
            ..Spec::udp("198.51.100.9", 0, 0)
        };
        assert!(!keep(&arp));
        assert_eq!(verdict(&rules(Link::Ethernet, true), &arp, BROADCAST), SNAP);
        assert!(!keep(&Spec {
            ethertype: 0x88cc,
            ..Spec::udp("198.51.100.9", 0, 0)
        }));
        // A packet cut short is dropped, not misread.
        assert!(!keep(&Spec {
            cut: Some(30),
            ..Spec::tcp("198.51.100.9", 51234, 80, syn)
        }));
        // Raw IP interfaces (tun, WireGuard).
        let raw = rules(Link::RawIp, false);
        assert_eq!(
            verdict(&raw, &Spec::tcp("198.51.100.9", 1, 80, syn), HOST),
            SNAP
        );
        assert_eq!(
            verdict(&raw, &Spec::tcp("2001:db7::1", 1, 22, syn), HOST),
            0
        );
    }

    #[test]
    fn long_lists_fit_and_short_jumps_stay_short() {
        let mut r = rules(Link::Ethernet, true);
        r.exclude_ports = (1..=64).collect();
        r.exclude_sources = (0..64u16)
            .map(|i| IpRange {
                address: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, i, 0, 0, 0, 0, 0)),
                prefix: 48,
            })
            .chain((0..64u8).map(|i| IpRange {
                address: IpAddr::V4(Ipv4Addr::new(10, i, 0, 0)),
                prefix: 16,
            }))
            .collect();
        let program = build(&r).unwrap();
        assert!(program.len() < MAX_INSTRUCTIONS, "{}", program.len());
        assert!(program.iter().all(|i| i.jt < 16 && i.jf < 16));
        assert_eq!(
            verdict(&r, &Spec::tcp("2001:db8:3f::1", 1000, 80, 2), HOST),
            0
        );
        assert_eq!(
            verdict(&r, &Spec::tcp("2001:db8:40::1", 1000, 80, 2), HOST),
            SNAP
        );
        assert_eq!(verdict(&r, &Spec::tcp("10.63.1.1", 1000, 80, 2), HOST), 0);
        assert_eq!(
            verdict(&r, &Spec::tcp("10.64.1.1", 1000, 80, 2), HOST),
            SNAP
        );
        assert_eq!(verdict(&r, &Spec::tcp("10.64.1.1", 1000, 64, 2), HOST), 0);
        r.exclude_sources.push(IpRange {
            address: "::".parse().unwrap(),
            prefix: 0,
        });
        assert_eq!(verdict(&r, &Spec::tcp("2001:db7::1", 1000, 80, 2), HOST), 0);
        assert_eq!(
            verdict(&r, &Spec::tcp("198.51.100.1", 1000, 80, 2), HOST),
            SNAP
        );
    }

    fn source() -> impl Strategy<Value = IpAddr> {
        prop_oneof![
            any::<[u8; 4]>().prop_map(|o| IpAddr::V4(Ipv4Addr::from(o))),
            prop_oneof![
                Just([10u8, 0, 0, 1]),
                Just([192, 0, 2, 7]),
                Just([192, 0, 2, 8])
            ]
            .prop_map(|o| IpAddr::V4(Ipv4Addr::from(o))),
            any::<[u8; 16]>().prop_map(|o| IpAddr::V6(Ipv6Addr::from(o))),
            (any::<u16>(), any::<u16>()).prop_map(|(a, b)| {
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8 + (a % 3), b, 0, 0, 0, 0, 1))
            }),
        ]
    }

    fn port() -> impl Strategy<Value = u16> {
        prop_oneof![
            any::<u16>(),
            Just(22),
            Just(53),
            Just(123),
            32760u16..32780,
            60990u16..61010
        ]
    }

    prop_compose! {
        fn spec()(source in source(), protocol in prop_oneof![Just(6u8), Just(17), Just(1), Just(58), Just(0), Just(44), any::<u8>()],
                  options in 0u8..4, fragment in prop_oneof![Just(0u16), Just(0x2000), Just(0x4000), any::<u16>()],
                  sport in port(), dport in port(), flags in any::<u8>(),
                  odd in prop_oneof![9 => Just(None), 1 => Just(Some(0x0806u16)), 1 => Just(Some(0x88cc))]) -> Spec {
            let v6 = source.is_ipv6();
            Spec {
                ethertype: odd.unwrap_or(if v6 { 0x86dd } else { 0x0800 }),
                v6,
                source,
                protocol,
                options: if v6 { 0 } else { options },
                fragment,
                sport,
                dport,
                flags,
                cut: None,
            }
        }
    }

    proptest! {
        #[test]
        fn the_program_matches_the_rules(spec in spec(), lan in any::<bool>(), raw in any::<bool>(),
                                         pkttype in 0u32..5, cut in proptest::option::of(0usize..120)) {
            let link = if raw { Link::RawIp } else { Link::Ethernet };
            let r = rules(link, lan);
            let spec = if raw && spec.ethertype != 0x0800 && spec.ethertype != 0x86dd {
                Spec { ethertype: if spec.v6 { 0x86dd } else { 0x0800 }, ..spec }
            } else {
                spec
            };
            let full = verdict(&r, &spec, pkttype);
            prop_assert!(full == 0 || full == SNAP);
            prop_assert_eq!(full == SNAP, reference(&r, &spec, pkttype), "{:?}", spec);
            // Any truncation either drops the packet or keeps what a full read would.
            let short = run(&build(&r).unwrap(), &Spec { cut, ..spec.clone() }.bytes(link), pkttype);
            prop_assert!(short == 0 || short == full);
        }
    }
}
