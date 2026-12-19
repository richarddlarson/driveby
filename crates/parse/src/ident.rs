//! Which protocol a client spoke, from its first bytes and never from the port (spec 11 §4), so
//! HTTP on port 22 or TLS on port 8080 are recognized. Each identifier is an ordered byte-pattern
//! test; anything none of them matches is [`Protocol::Unknown`]. [`expected`] gives a port's usual
//! protocol, so a report can show where they differ.

use serde::Serialize;

use crate::cursor::Cursor;

/// A protocol the identifiers recognize.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    /// Nothing was sent.
    Empty,
    /// None of the identifiers matched.
    Unknown,
    /// A TLS handshake record.
    Tls,
    /// An SSL 2.0-format `ClientHello`.
    Sslv2,
    /// An HTTP/1.x request.
    Http,
    /// The HTTP/2 connection preface.
    Http2,
    /// An HTTP `CONNECT` request (proxy use).
    HttpConnect,
    /// An RTSP request.
    Rtsp,
    /// An SSDP (`UPnP` discovery) request.
    Ssdp,
    /// A SIP request.
    Sip,
    /// An SSH identification string.
    Ssh,
    /// An RDP connection request (TPKT and X.224).
    Rdp,
    /// Siemens S7 (TPKT and COTP with S7 parameters).
    S7comm,
    /// SMB 1.
    Smb1,
    /// SMB 2 or 3.
    Smb2,
    /// Telnet option negotiation.
    Telnet,
    /// Redis (RESP or an inline command).
    Redis,
    /// A memcached text command.
    Memcached,
    /// A `MySQL` client handshake response.
    Mysql,
    /// A `PostgreSQL` startup, SSL, GSS, or cancel request.
    Postgresql,
    /// Microsoft SQL Server (TDS pre-login or login).
    Mssql,
    /// A `MongoDB` wire-protocol message.
    Mongodb,
    /// A VNC (RFB) client version.
    Vnc,
    /// A DNS query.
    Dns,
    /// An NTP client or control request (including mode 7, used for amplification).
    Ntp,
    /// An SNMP message.
    Snmp,
    /// A `CoAP` request.
    Coap,
    /// An MQTT `CONNECT`.
    Mqtt,
    /// An AMQP protocol header.
    Amqp,
    /// Modbus/TCP.
    Modbus,
    /// A `BACnet`/IP message.
    Bacnet,
    /// DNP3.
    Dnp3,
    /// Android Debug Bridge.
    Adb,
    /// A SOCKS 4 request.
    Socks4,
    /// A SOCKS 5 greeting.
    Socks5,
    /// The Java Debug Wire Protocol handshake.
    Jdwp,
    /// An SMTP greeting (`EHLO`, `HELO`).
    Smtp,
}

impl Protocol {
    /// Its name in summaries and reports.
    pub fn name(self) -> &'static str {
        match self {
            Protocol::Empty => "none",
            Protocol::Unknown => "unknown",
            Protocol::Tls => "tls",
            Protocol::Sslv2 => "sslv2",
            Protocol::Http => "http",
            Protocol::Http2 => "http2",
            Protocol::HttpConnect => "http-connect",
            Protocol::Rtsp => "rtsp",
            Protocol::Ssdp => "ssdp",
            Protocol::Sip => "sip",
            Protocol::Ssh => "ssh",
            Protocol::Rdp => "rdp",
            Protocol::S7comm => "s7comm",
            Protocol::Smb1 => "smb1",
            Protocol::Smb2 => "smb2",
            Protocol::Telnet => "telnet",
            Protocol::Redis => "redis",
            Protocol::Memcached => "memcached",
            Protocol::Mysql => "mysql",
            Protocol::Postgresql => "postgresql",
            Protocol::Mssql => "mssql",
            Protocol::Mongodb => "mongodb",
            Protocol::Vnc => "vnc",
            Protocol::Dns => "dns",
            Protocol::Ntp => "ntp",
            Protocol::Snmp => "snmp",
            Protocol::Coap => "coap",
            Protocol::Mqtt => "mqtt",
            Protocol::Amqp => "amqp",
            Protocol::Modbus => "modbus",
            Protocol::Bacnet => "bacnet",
            Protocol::Dnp3 => "dnp3",
            Protocol::Adb => "adb",
            Protocol::Socks4 => "socks4",
            Protocol::Socks5 => "socks5",
            Protocol::Jdwp => "jdwp",
            Protocol::Smtp => "smtp",
        }
    }

    /// Whether this is a protocol (not [`Protocol::Empty`] or [`Protocol::Unknown`]).
    pub fn is_known(self) -> bool {
        !matches!(self, Protocol::Empty | Protocol::Unknown)
    }
}

/// TCP or UDP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    /// A TCP connection's received bytes.
    Tcp,
    /// One UDP datagram.
    Udp,
}

/// One identifier: the protocol, if the bytes are it.
type Identifier = fn(&[u8]) -> Option<Protocol>;

/// How far into the bytes a request line is looked for.
const LINE_LIMIT: usize = 16 << 10;

/// The protocol `bytes` begin with.
pub fn identify(transport: Transport, bytes: &[u8]) -> Protocol {
    if bytes.is_empty() {
        return Protocol::Empty;
    }
    let tests: &[Identifier] = match transport {
        Transport::Tcp => &[
            tls,
            http2,
            request_line,
            fixed_prefixes,
            tpkt,
            smb,
            telnet,
            mqtt,
            postgresql,
            mssql,
            mongodb,
            mysql,
            memcached_text,
            redis,
            socks,
            modbus,
            dnp3,
            dns_tcp,
        ],
        Transport::Udp => &[
            dns,
            request_line,
            memcached_udp,
            memcached_text,
            ntp,
            snmp,
            bacnet,
            coap,
        ],
    };
    tests
        .iter()
        .find_map(|test| test(bytes))
        .unwrap_or(Protocol::Unknown)
}

/// A port's usual protocol, where one is well known (IANA registrations and common use).
pub fn expected(transport: Transport, port: u16) -> Option<Protocol> {
    let protocol = match (transport, port) {
        (Transport::Tcp, 22 | 2222) => Protocol::Ssh,
        (Transport::Tcp, 23 | 2323) => Protocol::Telnet,
        (Transport::Tcp, 25 | 587) => Protocol::Smtp,
        (Transport::Tcp, 80 | 81 | 8000 | 8008 | 8080 | 8081 | 8888) => Protocol::Http,
        (Transport::Tcp, 443 | 8443) => Protocol::Tls,
        (Transport::Tcp, 102) => Protocol::S7comm,
        (Transport::Tcp, 139 | 445) => Protocol::Smb2,
        (Transport::Tcp, 502) => Protocol::Modbus,
        (Transport::Tcp, 554) => Protocol::Rtsp,
        (Transport::Tcp, 1080) => Protocol::Socks5,
        (Transport::Tcp, 1433) => Protocol::Mssql,
        (Transport::Tcp, 1883) => Protocol::Mqtt,
        (Transport::Tcp, 3306) => Protocol::Mysql,
        (Transport::Tcp, 3389) => Protocol::Rdp,
        (Transport::Tcp, 5432) => Protocol::Postgresql,
        (Transport::Tcp, 5555) => Protocol::Adb,
        (Transport::Tcp, 5672) => Protocol::Amqp,
        (Transport::Tcp, 5900) => Protocol::Vnc,
        (Transport::Tcp, 6379) => Protocol::Redis,
        (Transport::Tcp | Transport::Udp, 11211) => Protocol::Memcached,
        (Transport::Tcp, 20000) => Protocol::Dnp3,
        (Transport::Tcp, 27017) => Protocol::Mongodb,
        (Transport::Tcp | Transport::Udp, 53 | 5353) => Protocol::Dns,
        (Transport::Tcp | Transport::Udp, 5060) => Protocol::Sip,
        (Transport::Udp, 123) => Protocol::Ntp,
        (Transport::Udp, 161) => Protocol::Snmp,
        (Transport::Udp, 1900) => Protocol::Ssdp,
        (Transport::Udp, 5683) => Protocol::Coap,
        (Transport::Udp, 47808) => Protocol::Bacnet,
        _ => return None,
    };
    Some(protocol)
}

fn starts_with_ignore_case(bytes: &[u8], prefix: &[u8]) -> bool {
    bytes
        .get(..prefix.len())
        .is_some_and(|b| b.eq_ignore_ascii_case(prefix))
}

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    let mut c = Cursor::new(bytes.get(at..)?);
    c.u16()
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    let b: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

/// A TLS handshake record, or an SSL 2.0 `ClientHello`.
fn tls(b: &[u8]) -> Option<Protocol> {
    match b {
        [0x16, 0x03, 0x00..=0x04, ..] => Some(Protocol::Tls),
        // SSL 2.0: a two-byte length with the high bit set, then CLIENT-HELLO (1) and a version.
        [l, _, 0x01, 0x00 | 0x03, 0x00..=0x04, ..] if l & 0x80 != 0 => Some(Protocol::Sslv2),
        _ => None,
    }
}

fn http2(b: &[u8]) -> Option<Protocol> {
    b.starts_with(b"PRI * HTTP/2.0\r\n")
        .then_some(Protocol::Http2)
}

fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// `METHOD target VERSION`: HTTP, RTSP, SIP, and SSDP share it.
fn request_line(b: &[u8]) -> Option<Protocol> {
    let head = b.get(..b.len().min(LINE_LIMIT))?;
    let line = head.split(|&c| c == b'\n').next()?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let mut parts = line.splitn(3, |&c| c == b' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next();
    if method.is_empty() || method.len() > 24 || !method.iter().all(|&c| is_token(c)) {
        return None;
    }
    // Hostile targets carry control bytes too; the line's shape is the evidence.
    if target.is_empty() {
        return None;
    }
    let protocol = match version {
        Some(v) if v.starts_with(b"HTTP/") => {
            if (method == b"M-SEARCH" || method == b"NOTIFY") && target == b"*" {
                Protocol::Ssdp
            } else if method.eq_ignore_ascii_case(b"CONNECT") {
                Protocol::HttpConnect
            } else {
                Protocol::Http
            }
        }
        Some(v) if v.starts_with(b"RTSP/") => Protocol::Rtsp,
        Some(v) if v.starts_with(b"SIP/") => Protocol::Sip,
        // HTTP/0.9: `GET /path` and the end of the line.
        None if method == b"GET" && target.starts_with(b"/") && head.contains(&b'\n') => {
            Protocol::Http
        }
        _ => return None,
    };
    Some(protocol)
}

/// Protocols a fixed prefix identifies.
fn fixed_prefixes(b: &[u8]) -> Option<Protocol> {
    const PREFIXES: &[(&[u8], Protocol)] = &[
        (b"SSH-", Protocol::Ssh),
        (b"JDWP-Handshake", Protocol::Jdwp),
        (b"RFB 00", Protocol::Vnc),
        (b"CNXN", Protocol::Adb),
        (b"AMQP", Protocol::Amqp),
    ];
    if let Some((_, protocol)) = PREFIXES.iter().find(|(p, _)| b.starts_with(p)) {
        return Some(*protocol);
    }
    (starts_with_ignore_case(b, b"EHLO ") || starts_with_ignore_case(b, b"HELO "))
        .then_some(Protocol::Smtp)
}

/// TPKT (RFC 1006) carrying an X.224 (COTP) PDU: RDP or S7.
fn tpkt(b: &[u8]) -> Option<Protocol> {
    let [0x03, 0x00, _, _, li, pdu, ..] = *b else {
        return None;
    };
    let length = usize::from(be16(b, 2)?);
    if length < 7 || li < 2 {
        return None;
    }
    match pdu {
        // A connection request: RDP sends a cookie or a negotiation request, S7 sends TSAPs.
        0xe0 => {
            let params = b.get(11..)?;
            let has = |needle: &[u8]| params.windows(needle.len()).any(|w| w == needle);
            if has(b"Cookie:") || has(b"mstshash") {
                Some(Protocol::Rdp)
            } else if matches!(params.first(), Some(0xc0..=0xc2)) {
                Some(Protocol::S7comm)
            } else {
                Some(Protocol::Rdp)
            }
        }
        // Data carrying the S7 protocol id.
        0xf0 if b.get(7) == Some(&0x32) => Some(Protocol::S7comm),
        _ => None,
    }
}

/// A `NetBIOS` session message carrying SMB 1, 2, or 3.
fn smb(b: &[u8]) -> Option<Protocol> {
    match b {
        [0x00, _, _, _, 0xff, b'S', b'M', b'B', ..] => Some(Protocol::Smb1),
        [0x00, _, _, _, 0xfe | 0xfd, b'S', b'M', b'B', ..] => Some(Protocol::Smb2),
        _ => None,
    }
}

/// IAC followed by WILL, WONT, DO, or DONT.
fn telnet(b: &[u8]) -> Option<Protocol> {
    matches!(b, [0xff, 0xfb..=0xfe, ..]).then_some(Protocol::Telnet)
}

/// An MQTT `CONNECT`: its protocol name follows the remaining length.
fn mqtt(b: &[u8]) -> Option<Protocol> {
    if b.first() != Some(&0x10) {
        return None;
    }
    // The remaining length is one to four bytes, each with the high bit set but the last.
    let length_bytes = b
        .get(1..5)?
        .iter()
        .position(|&c| c & 0x80 == 0)?
        .checked_add(1)?;
    let name = b.get(length_bytes.checked_add(1)?..)?;
    (name.starts_with(b"\x00\x04MQTT") || name.starts_with(b"\x00\x06MQIsdp"))
        .then_some(Protocol::Mqtt)
}

fn postgresql(b: &[u8]) -> Option<Protocol> {
    let length = u32::from_be_bytes(b.get(..4)?.try_into().ok()?);
    let code = u32::from_be_bytes(b.get(4..8)?.try_into().ok()?);
    let known = matches!(code, 0x0003_0000 | 0x04d2_162f | 0x04d2_1630 | 0x04d2_162e);
    (known && (8..=10_000).contains(&length)).then_some(Protocol::Postgresql)
}

/// TDS: pre-login (0x12) or login (0x10), with a plausible length and window.
fn mssql(b: &[u8]) -> Option<Protocol> {
    let [0x10 | 0x12, status, _, _, _, _, _, 0x00, ..] = *b else {
        return None;
    };
    let length = usize::from(be16(b, 2)?);
    (status <= 0x1f && length >= 8).then_some(Protocol::Mssql)
}

/// A `MongoDB` message header: a length that fits, no `responseTo`, a client op code.
fn mongodb(b: &[u8]) -> Option<Protocol> {
    let length = usize::try_from(le32(b, 0)?).ok()?;
    let response_to = le32(b, 8)?;
    let op = le32(b, 12)?;
    ((16..=48 << 20).contains(&length)
        && response_to == 0
        && matches!(op, 2004 | 2010 | 2012 | 2013))
    .then_some(Protocol::Mongodb)
}

/// A `MySQL` handshake response: sequence 1, a length that fits, and the 4.1 protocol flag.
fn mysql(b: &[u8]) -> Option<Protocol> {
    let [l0, l1, l2, 1, ..] = *b else {
        return None;
    };
    let length = usize::try_from(u32::from_le_bytes([l0, l1, l2, 0])).ok()?;
    let capabilities = le32(b, 4)?;
    (length >= 32 && length <= b.len() && capabilities & 0x0200 != 0).then_some(Protocol::Mysql)
}

fn memcached_command(b: &[u8]) -> bool {
    const COMMANDS: &[&[u8]] = &[
        b"stats",
        b"version",
        b"get ",
        b"gets ",
        b"flush_all",
        b"verbosity ",
        b"lru_crawler ",
        b"slabs ",
        b"watch",
    ];
    COMMANDS.iter().any(|c| b.starts_with(c))
}

fn memcached_text(b: &[u8]) -> Option<Protocol> {
    memcached_command(b).then_some(Protocol::Memcached)
}

/// Memcached over UDP: an eight-byte frame header (sequence 0 of 1) and a text command. Used for
/// amplification.
fn memcached_udp(b: &[u8]) -> Option<Protocol> {
    let [_, _, 0, 0, 0, 1, 0, 0, ..] = *b else {
        return None;
    };
    memcached_command(b.get(8..)?).then_some(Protocol::Memcached)
}

/// Redis inline commands: the first word, then a space or the end of the line.
const INLINE: &[&[u8]] = &[
    b"PING",
    b"INFO",
    b"AUTH",
    b"CONFIG",
    b"SLAVEOF",
    b"REPLICAOF",
    b"MODULE",
    b"FLUSHALL",
    b"EVAL",
    b"KEYS",
    b"CLIENT",
    b"COMMAND",
];

fn redis(b: &[u8]) -> Option<Protocol> {
    // RESP: an array of bulk strings, `*<n>\r\n$`.
    if let Some(rest) = b.strip_prefix(b"*") {
        let digits = rest.iter().take_while(|c| c.is_ascii_digit()).count();
        if (1..=6).contains(&digits) && rest.get(digits..)?.starts_with(b"\r\n$") {
            return Some(Protocol::Redis);
        }
    }
    let word_end = b
        .iter()
        .position(|&c| c == b' ' || c == b'\r' || c == b'\n')?;
    let word = b.get(..word_end)?;
    let next = *b.get(word_end)?;
    let known = INLINE.iter().any(|c| word.eq_ignore_ascii_case(c));
    // `HELLO` (RESP3's handshake) is followed by a protocol version.
    let hello = word.eq_ignore_ascii_case(b"HELLO")
        && (next != b' '
            || b.get(word_end.checked_add(1)?)
                .is_some_and(u8::is_ascii_digit));
    (known || hello).then_some(Protocol::Redis)
}

fn socks(b: &[u8]) -> Option<Protocol> {
    match *b {
        // SOCKS 4: version, CONNECT or BIND, port, address, then a user id ending in NUL.
        [0x04, 0x01 | 0x02, ..] if b.len() >= 9 && b.last() == Some(&0) => Some(Protocol::Socks4),
        // SOCKS 5: version, the number of methods, and exactly that many methods.
        [0x05, n, ..] if n > 0 && b.len() == usize::from(n).checked_add(2)? => {
            Some(Protocol::Socks5)
        }
        _ => None,
    }
}

/// Modbus/TCP: protocol id 0, a length that matches exactly, and a function code.
fn modbus(b: &[u8]) -> Option<Protocol> {
    let protocol_id = be16(b, 2)?;
    let length = usize::from(be16(b, 4)?);
    let function = *b.get(7)?;
    (protocol_id == 0 && length == b.len().checked_sub(6)? && (1..0x80).contains(&function))
        .then_some(Protocol::Modbus)
}

fn dnp3(b: &[u8]) -> Option<Protocol> {
    matches!(b, [0x05, 0x64, l, ..] if *l >= 5 && b.len() >= 10).then_some(Protocol::Dnp3)
}

/// A DNS query: a header with one to sixteen questions and no answers, then a well-formed name.
fn dns(b: &[u8]) -> Option<Protocol> {
    let mut c = Cursor::new(b);
    let _id = c.u16()?;
    let flags = c.u16()?;
    let questions = c.u16()?;
    let answers = c.u16()?;
    let _authority = c.u16()?;
    let additional = c.u16()?;
    let is_query = flags & 0x8000 == 0;
    let opcode = (flags >> 11) & 0xf;
    if !is_query || !matches!(opcode, 0 | 1 | 2 | 4 | 5) || !(1..=16).contains(&questions) {
        return None;
    }
    if answers != 0 || additional > 8 {
        return None;
    }
    // The first question's name: labels of 1 to 63 bytes, at most 255 in all, then type and class.
    let mut total = 0usize;
    loop {
        let label = c.u8()?;
        if label == 0 {
            break;
        }
        if label > 63 {
            return None;
        }
        c.take(usize::from(label))?;
        total = total.checked_add(usize::from(label).checked_add(1)?)?;
        if total > 255 {
            return None;
        }
    }
    c.take(4)?;
    Some(Protocol::Dns)
}

/// DNS over TCP: a two-byte length that matches, then a query.
fn dns_tcp(b: &[u8]) -> Option<Protocol> {
    let length = usize::from(be16(b, 0)?);
    if length != b.len().checked_sub(2)? {
        return None;
    }
    dns(b.get(2..)?)
}

/// NTP: a client request (mode 3) of at least 48 bytes, or a control (6) or private (7) request.
/// Mode 7's `monlist` is the classic amplification probe.
fn ntp(b: &[u8]) -> Option<Protocol> {
    let first = *b.first()?;
    let version = (first >> 3) & 0x7;
    let mode = first & 0x7;
    let ok = match mode {
        3 => (1..=4).contains(&version) && b.len() >= 48,
        6 => (1..=4).contains(&version) && b.len() >= 12,
        7 => (1..=4).contains(&version) && b.len() >= 8,
        _ => false,
    };
    ok.then_some(Protocol::Ntp)
}

/// An SNMP message: a BER sequence whose first element is the version, 0, 1, or 3.
fn snmp(b: &[u8]) -> Option<Protocol> {
    let mut c = Cursor::new(b);
    if c.u8()? != 0x30 {
        return None;
    }
    let length = c.u8()?;
    if length & 0x80 != 0 {
        // A long-form length: skip its bytes.
        c.take(usize::from(length & 0x7f))?;
    }
    let version = c.take(3)?;
    matches!(version, [0x02, 0x01, 0 | 1 | 3]).then_some(Protocol::Snmp)
}

/// `BACnet`/IP: the BVLC type 0x81, a known function, and a length that matches.
fn bacnet(b: &[u8]) -> Option<Protocol> {
    let [0x81, function, ..] = *b else {
        return None;
    };
    let length = usize::from(be16(b, 2)?);
    (function <= 0x0b && length == b.len()).then_some(Protocol::Bacnet)
}

/// `CoAP`: version 1, a token of up to 8 bytes, and an empty message or a request code.
fn coap(b: &[u8]) -> Option<Protocol> {
    let [first, code, _, _, ..] = *b else {
        return None;
    };
    let token = usize::from(first & 0x0f);
    (first >> 6 == 1 && token <= 8 && code <= 4 && b.len() >= token.checked_add(4)?)
        .then_some(Protocol::Coap)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use super::*;

    fn tcp(b: &[u8]) -> &'static str {
        identify(Transport::Tcp, b).name()
    }

    fn udp(b: &[u8]) -> &'static str {
        identify(Transport::Udp, b).name()
    }

    #[test]
    fn tcp_fixtures() {
        let cases: &[(&[u8], &str)] = &[
            (b"", "none"),
            (b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03", "tls"),
            (b"\x80\x2e\x01\x00\x02\x00\x15", "sslv2"),
            (b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", "http"),
            (b"POST /cgi-bin/luci HTTP/1.0\r\n", "http"),
            (b"GET /\r\n", "http"),
            (b"GET /\x1b[2J\xff HTTP/1.1\r\n", "http"),
            (b"CONNECT example.com:443 HTTP/1.1\r\n\r\n", "http-connect"),
            (b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "http2"),
            (b"OPTIONS rtsp://192.0.2.1/ RTSP/1.0\r\nCSeq: 1\r\n", "rtsp"),
            (b"OPTIONS sip:nm SIP/2.0\r\n", "sip"),
            (b"SSH-2.0-Go\r\n", "ssh"),
            (b"JDWP-Handshake", "jdwp"),
            (b"RFB 003.008\n", "vnc"),
            (b"CNXN\x00\x00\x00\x01\x00\x10\x00\x00", "adb"),
            (b"AMQP\x00\x00\x09\x01", "amqp"),
            (b"EHLO scanner\r\n", "smtp"),
            (
                b"\x03\x00\x00\x2b\x26\xe0\x00\x00\x00\x00\x00Cookie: mstshash=hello\r\n\x01\x00\x08\x00\x03\x00\x00\x00",
                "rdp",
            ),
            (b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00", "rdp"),
            (
                b"\x03\x00\x00\x16\x11\xe0\x00\x00\x00\x01\x00\xc0\x01\x0a\xc1\x02\x01\x00\xc2\x02\x01\x02",
                "s7comm",
            ),
            (b"\x03\x00\x00\x19\x02\xf0\x80\x32\x01\x00\x00", "s7comm"),
            (b"\x00\x00\x00\x85\xffSMBr\x00\x00\x00\x00", "smb1"),
            (b"\x00\x00\x00\xb4\xfeSMB\x40\x00", "smb2"),
            (b"\xff\xfd\x01\xff\xfb\x1f", "telnet"),
            (b"\x10\x10\x00\x04MQTT\x04\x02\x00\x3c\x00\x04abcd", "mqtt"),
            (b"\x00\x00\x00\x08\x04\xd2\x16\x2f", "postgresql"),
            (b"\x00\x00\x00\x29\x00\x03\x00\x00user\x00postgres\x00", "postgresql"),
            (b"\x12\x01\x00\x2f\x00\x00\x01\x00\x00\x00\x1a\x00\x06", "mssql"),
            (
                b"\x3a\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\xd4\x07\x00\x00\x00\x00\x00\x00admin.$cmd\x00",
                "mongodb",
            ),
            (b"*1\r\n$4\r\nPING\r\n", "redis"),
            (b"INFO\r\n", "redis"),
            (b"config set dir /tmp\r\n", "redis"),
            (b"HELLO 3\r\n", "redis"),
            (b"PINGS\r\n", "unknown"),
            (b"stats\r\n", "memcached"),
            (b"\x04\x01\x00\x50\xc0\x00\x02\x01root\x00", "socks4"),
            (b"\x05\x02\x00\x02", "socks5"),
            (b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x01", "modbus"),
            (b"\x05\x64\x05\xc9\x01\x00\x00\x04\xe9\x21", "dnp3"),
            (
                b"\x00\x1d\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01",
                "dns",
            ),
            (b"hello there", "unknown"),
            (b"\x00", "unknown"),
        ];
        for (bytes, want) in cases {
            assert_eq!(tcp(bytes), *want, "{bytes:?}");
        }
    }

    #[test]
    fn mysql_needs_the_41_flag_and_a_fitting_length() {
        let mut packet = vec![0x20, 0, 0, 1, 0x85, 0xa2, 0, 0];
        packet.resize(36, 0);
        assert_eq!(tcp(&packet), "mysql");
        packet[4] = 0x05;
        packet[5] = 0x00;
        assert_eq!(tcp(&packet), "unknown");
    }

    #[test]
    fn udp_fixtures() {
        let mut ntp_client = vec![0x23];
        ntp_client.resize(48, 0);
        let cases: &[(&[u8], &str)] = &[
            (
                b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x01\x03www\x07example\x03com\x00\x00\xff\x00\x01",
                "dns",
            ),
            (&ntp_client, "ntp"),
            (b"\x17\x00\x03\x2a\x00\x00\x00\x00", "ntp"),
            (b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19", "snmp"),
            (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n", "ssdp"),
            (b"OPTIONS sip:100@192.0.2.1 SIP/2.0\r\n", "sip"),
            (b"\x00\x01\x00\x00\x00\x01\x00\x00stats\r\n", "memcached"),
            (b"\x81\x0b\x00\x0c\x01\x20\xff\xff\x00\xff\x10\x08", "bacnet"),
            (b"\x40\x01\x12\x34\xbb.well-known\x04core", "coap"),
            (b"\x00\x00", "unknown"),
        ];
        for (bytes, want) in cases {
            assert_eq!(udp(bytes), *want, "{bytes:?}");
        }
    }

    #[test]
    fn a_dns_response_is_not_a_query() {
        let response =
            b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x03www\x00\x00\x01\x00\x01";
        assert_eq!(udp(response), "unknown");
    }

    #[test]
    fn expected_ports() {
        assert_eq!(expected(Transport::Tcp, 22), Some(Protocol::Ssh));
        assert_eq!(expected(Transport::Udp, 123), Some(Protocol::Ntp));
        assert_eq!(expected(Transport::Tcp, 123), None);
        assert_eq!(expected(Transport::Tcp, 40000), None);
    }

    proptest::proptest! {
        #[test]
        fn never_panics(bytes: Vec<u8>) {
            let _ = identify(Transport::Tcp, &bytes);
            let _ = identify(Transport::Udp, &bytes);
        }
    }
}
