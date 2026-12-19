//! Showing records to people (D-039): every byte and string from traffic goes through one escaper,
//! so nothing a sender chose reaches the terminal as a control character, a bidirectional
//! override, or invalid UTF-8; JSON output is plain ASCII.

use std::fmt::Write as _;

use driveby_config::escape;
use driveby_record::event::{Conn, Dgram, Limits, SensorEvent, SensorKind, Stats};
use driveby_record::{Event, Micros};
use jiff::Timestamp;
use jiff::tz::TimeZone;
use serde::Serialize;

/// Payload bytes shown per event in text output (`--json` has them all).
pub const PREVIEW: usize = 512;

/// Bytes as text: printable ASCII as itself, `\\`, `\r`, `\n`, `\t`, and `\xNN` for the rest. A
/// `\n` also ends the line, so line-based protocols read naturally. At most `limit` bytes.
pub fn escape_bytes(bytes: &[u8], limit: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for &b in bytes.iter().take(limit) {
        match b {
            b'\\' => line.push_str("\\\\"),
            b'\r' => line.push_str("\\r"),
            b'\t' => line.push_str("\\t"),
            b'\n' => {
                line.push_str("\\n");
                lines.push(std::mem::take(&mut line));
            }
            0x20..=0x7e => line.push(char::from(b)),
            _ => {
                let _ = write!(line, "\\x{b:02x}");
            }
        }
    }
    if !line.is_empty() {
        lines.push(line);
    }
    if bytes.len() > limit {
        lines.push(format!(
            "… {} more bytes (--json shows them all)",
            bytes.len() - limit
        ));
    }
    lines
}

/// An event as one line of JSON, every character outside ASCII written as `\uXXXX`.
pub fn json_line(event: &Event) -> String {
    ascii_json(event)
}

/// A value as one line of JSON, every character outside ASCII written as `\uXXXX`.
pub fn ascii_json<T: Serialize + ?Sized>(value: &T) -> String {
    let json = serde_json::to_string(value).unwrap_or_default();
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if c.is_ascii() && !c.is_ascii_control() {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        }
    }
    out
}

/// The name a value serializes as (`peer_closed`, `banner`).
fn word<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(s)) => s,
        _ => String::from("?"),
    }
}

fn time(ts: Micros, tz: &TimeZone) -> String {
    i64::try_from(ts)
        .ok()
        .and_then(|m| Timestamp::from_microsecond(m).ok())
        .map_or_else(
            || ts.to_string(),
            |t| {
                t.to_zoned_datetime(tz.clone())
                    .strftime("%Y-%m-%d %H:%M:%S%.3f %Z")
                    .to_string()
            },
        )
}

fn conn(c: &Conn, tz: &TimeZone) -> String {
    let mut line = format!(
        "{}  conn   {}:{} -> {}:{}",
        time(c.ts, tz),
        c.src,
        c.sport,
        c.dst,
        c.dport
    );
    if let Some(orig) = c.orig_dport {
        let _ = write!(line, " (sent to {orig})");
    }
    let _ = write!(line, "  {}", word(&c.mode));
    if let Some(preset) = &c.preset {
        let _ = write!(line, "/{}", escape(preset));
    }
    let tenths = c.end.saturating_sub(c.start) / 100_000;
    let _ = write!(
        line,
        "  {}.{}s  rx {} B",
        tenths / 10,
        tenths % 10,
        c.rx_len
    );
    if c.rx_truncated {
        line.push_str(" (truncated)");
    }
    if c.rx_omitted.is_some() {
        line.push_str(" (not kept: low disk)");
    }
    let _ = write!(line, "  tx {} B  close {}", c.tx_len, word(&c.close));
    if let Some(tls) = &c.tls {
        line.push_str("  tls");
        for part in [&tls.version, &tls.cipher, &tls.sni].into_iter().flatten() {
            let _ = write!(line, " {}", escape(part));
        }
        if let Some(error) = &tls.error {
            let _ = write!(line, " error {}", word(error));
        }
    }
    line
}

fn dgram(d: &Dgram, tz: &TimeZone) -> String {
    let mut line = format!(
        "{}  dgram  {}:{} -> {}:{}  {} B",
        time(d.ts, tz),
        d.src,
        d.sport,
        d.dst,
        d.dport,
        d.len
    );
    if d.truncated {
        line.push_str(" (truncated)");
    }
    if d.omitted.is_some() {
        line.push_str(" (not kept: low disk)");
    }
    line
}

fn sensor(s: &SensorEvent, tz: &TimeZone) -> String {
    let kind = match s.kind {
        SensorKind::Start => "started",
        SensorKind::Stop => "stopped",
    };
    let mut line = format!(
        "{}  sensor {} {} {}  {}",
        time(s.ts, tz),
        escape(&s.program),
        escape(&s.version),
        kind,
        escape(&s.capture_level)
    );
    if !s.ports.is_empty() {
        let _ = write!(line, "  {} ports", s.ports.len());
    }
    if !s.interfaces.is_empty() {
        let names: Vec<String> = s.interfaces.iter().map(|i| escape(i)).collect();
        let _ = write!(line, "  on {}", names.join(", "));
    }
    line
}

/// The counters that aren't zero, as `name=value`.
fn nonzero<T: Serialize>(prefix: &str, value: &T, out: &mut Vec<String>) {
    fn walk(prefix: &str, value: &serde_json::Value, out: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, inner) in map {
                    let name = if prefix.is_empty() {
                        key.clone()
                    } else {
                        format!("{prefix}.{key}")
                    };
                    walk(&name, inner, out);
                }
            }
            serde_json::Value::Number(n) if n.as_u64() != Some(0) => {
                out.push(format!("{}={n}", escape(prefix)));
            }
            _ => {}
        }
    }
    if let Ok(value) = serde_json::to_value(value) {
        walk(prefix, &value, out);
    }
}

fn stats(s: &Stats, tz: &TimeZone) -> String {
    let mut counters = Vec::new();
    if let Some(listen) = &s.listen {
        nonzero("", listen, &mut counters);
    }
    if let Some(capture) = &s.capture {
        nonzero("", capture, &mut counters);
    }
    let what = if s.capture.is_some() {
        "capture"
    } else {
        "listen"
    };
    format!(
        "{}  stats  {what} over {}s  {}",
        time(s.ts, tz),
        s.period / 1_000_000,
        if counters.is_empty() {
            String::from("(all zero)")
        } else {
            counters.join(" ")
        }
    )
}

fn limits(l: &Limits, tz: &TimeZone) -> String {
    let mut counters = Vec::new();
    for (name, n) in [
        ("max_connections", l.max_connections),
        ("per_source", l.per_source),
        ("accept_rate", l.accept_rate),
        ("udp_rate", l.udp_rate),
    ] {
        if n > 0 {
            counters.push(format!("{name}={n}"));
        }
    }
    format!(
        "{}  limits {}  {}",
        time(l.ts, tz),
        escape(&l.src),
        counters.join(" ")
    )
}

/// An event as text: a header line, then its payload, indented, if it has one.
pub fn text(event: &Event, tz: &TimeZone) -> Vec<String> {
    let (header, payload): (String, &[u8]) = match event {
        Event::Conn(c) => (conn(c, tz), &c.rx.0),
        Event::Dgram(d) => (dgram(d, tz), &d.data.0),
        Event::Sensor(s) => (sensor(s, tz), &[]),
        Event::Stats(s) => (stats(s, tz), &[]),
        Event::Limits(l) => (limits(l, tz), &[]),
    };
    let mut lines = vec![header];
    if let Event::Conn(c) = event
        && let Some(tls) = &c.tls
        && !tls.hello.0.is_empty()
    {
        lines.push(format!(
            "    tls hello: {} bytes (--json has them)",
            tls.hello_len
        ));
    }
    lines.extend(
        escape_bytes(payload, PREVIEW)
            .into_iter()
            .map(|l| format!("    | {l}")),
    );
    lines
}

/// What the parsers found in a record, as indented lines (`dump --decode`).
pub fn decoded(d: &crate::analyze::Decoded) -> Vec<String> {
    let mut lines = vec![format!("    protocol {}", escape(&d.protocol))];
    if let Some(h) = &d.tls {
        let mut line = format!("    tls ja4 {}", escape(&h.ja4));
        if let Some(sni) = &h.sni {
            let _ = write!(line, "  sni {}", escape(sni));
        }
        if !h.alpn.is_empty() {
            let alpn: Vec<String> = h.alpn.iter().map(|a| escape(a)).collect();
            let _ = write!(line, "  alpn {}", alpn.join(","));
        }
        lines.push(line);
    }
    if let Some(r) = &d.http {
        let mut line = format!(
            "    http {} {} {}",
            escape(&r.method),
            escape(&r.target),
            escape(&r.version)
        );
        for (name, value) in [("host", &r.host), ("user-agent", &r.user_agent)] {
            if let Some(value) = value {
                let _ = write!(line, "  {name} {}", escape(value));
            }
        }
        let _ = write!(line, "  headers {} ({})", r.headers.len(), r.header_order);
        lines.push(line);
        if let Some(c) = &r.basic {
            lines.push(format!(
                "    basic auth user {} password {}",
                escape(&c.user),
                escape(&c.password)
            ));
        }
    }
    if let Some(s) = &d.ssh {
        let mut line = format!("    ssh {}", escape(&s.client.identification));
        if let Some(hassh) = &s.hassh {
            let _ = write!(line, "  hassh {hassh}");
        }
        lines.push(line);
    }
    let f = &d.found;
    for url in &f.urls {
        lines.push(format!("    url {}", escape(url)));
    }
    for command in &f.commands {
        lines.push(format!("    command {}", escape(command)));
    }
    if !f.addresses.is_empty() {
        let addresses: Vec<String> = f.addresses.iter().map(ToString::to_string).collect();
        lines.push(format!("    addresses {}", addresses.join(" ")));
    }
    if !f.markers.is_empty() {
        lines.push(format!("    markers {}", f.markers.join(" ")));
    }
    lines
}

/// A captured packet as one line (`dump --decode`).
pub fn packet(p: &driveby_parse::pcapng::Packet, tz: &TimeZone) -> String {
    use driveby_parse::packet::{self, Frame, Transport};
    let at = time(p.micros, tz);
    let frame = match packet::parse(p.link_type, &p.data) {
        Ok(Frame::Ip(h)) => h,
        Ok(Frame::Arp) => return format!("{at}  packet arp  {} B", p.original_len),
        Err(e) => return format!("{at}  packet ({e})  {} B", p.original_len),
    };
    let ends = |port: Option<(u16, u16)>| match port {
        Some((s, d)) => format!("{}:{s} -> {}:{d}", frame.src, frame.dst),
        None => format!("{} -> {}", frame.src, frame.dst),
    };
    let mut line = match &frame.transport {
        Transport::Tcp(t) => {
            let mut flags = String::new();
            for (set, c) in [
                (t.syn, 'S'),
                (t.ack, '.'),
                (t.fin, 'F'),
                (t.rst, 'R'),
                (t.psh, 'P'),
            ] {
                if set {
                    flags.push(c);
                }
            }
            let mut line = format!(
                "{at}  packet tcp  {} [{flags}] win {}",
                ends(Some((t.sport, t.dport))),
                t.window
            );
            if !t.options.is_empty() {
                let _ = write!(line, " opts {}", t.layout());
            }
            line
        }
        Transport::Udp { sport, dport, .. } => {
            format!("{at}  packet udp  {}", ends(Some((*sport, *dport))))
        }
        Transport::Icmp { kind, code } => {
            format!("{at}  packet icmp {}  type {kind} code {code}", ends(None))
        }
        Transport::Other(n) => format!("{at}  packet ip/{n}  {}", ends(None)),
    };
    let _ = write!(line, "  ttl {}", frame.ttl);
    if let Some(id) = frame.ip_id {
        let _ = write!(line, " id {id}");
    }
    if frame.fragment {
        line.push_str(" fragment");
    }
    let tells = packet::tells(&frame);
    if !tells.is_empty() {
        let _ = write!(line, "  tells {}", tells.join(","));
    }
    let _ = write!(line, "  {} B", p.original_len);
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use driveby_record::event::{Bytes, Close, ConnId, Mode, Tls};

    #[test]
    fn hostile_bytes_are_escaped() {
        let lines = escape_bytes(b"GET / HTTP/1.1\r\nX: \x1b[31m\\\xff\xe2\x80\xae\n", 100);
        assert_eq!(
            lines,
            [
                "GET / HTTP/1.1\\r\\n",
                "X: \\x1b[31m\\\\\\xff\\xe2\\x80\\xae\\n",
            ]
        );
        let long = escape_bytes(&[b'a'; 10], 4);
        assert_eq!(long, ["aaaa", "… 6 more bytes (--json shows them all)"]);
        for line in lines {
            assert!(line.chars().all(|c| (' '..='~').contains(&c)), "{line}");
        }
    }

    fn conn_event() -> Event {
        Event::Conn(Conn {
            v: 1,
            ts: 1_797_603_312_480_113,
            seq: 0,
            id: ConnId([7; 16]),
            start: 1_797_603_311_280_113,
            end: 1_797_603_312_480_113,
            src: "203.0.113.9".parse().unwrap(),
            sport: 51234,
            dst: "198.51.100.2".parse().unwrap(),
            dport: 65000,
            orig_dport: Some(21),
            mode: Mode::Banner,
            preset: Some("ftp".to_owned()),
            tls: Some(Tls {
                sni: Some("evil\u{202e}.example\x1b".to_owned()),
                error: Some(driveby_record::event::TlsError::BadHello),
                ..Tls::default()
            }),
            rx: Bytes(b"USER root\r\n".to_vec()),
            rx_len: 11,
            rx_truncated: false,
            rx_omitted: None,
            chunks: Vec::new(),
            tx_len: 20,
            replies: 1,
            greeted: true,
            close: Close::PeerClosed,
        })
    }

    #[test]
    fn events_read_as_text() {
        let lines = text(&conn_event(), &TimeZone::UTC);
        assert_eq!(
            lines,
            [
                "2026-12-18 14:15:12.480 UTC  conn   203.0.113.9:51234 -> 198.51.100.2:65000 \
                 (sent to 21)  banner/ftp  1.2s  rx 11 B  tx 20 B  close peer_closed  tls \
                 evil\\u{202e}.example\\u{1b} error bad_hello",
                "    | USER root\\r\\n",
            ]
        );
    }

    #[test]
    fn json_is_ascii() {
        let line = json_line(&conn_event());
        assert!(line.is_ascii(), "{line}");
        assert!(line.contains("evil\\u202e.example\\u001b"), "{line}");
        let back: Event = serde_json::from_str(&line).unwrap();
        assert_eq!(back, conn_event());
    }
}
