//! What a published report leaves out (spec 12 §7, D-066, D-075). Local reports show everything;
//! the copy built for publishing is built from the same summary with these changes, so what it
//! hides is never in the published file:
//!
//! - the sensor's own addresses, and any host names that lead to it, become `sensor`, in every
//!   table key, payload, and decoded field (`redact_sensor`);
//! - source addresses are cut to their /24 or /48, or left out (`source_addresses`);
//! - credentials are left out: the user name, password, and credential tables, and in payloads
//!   the `Authorization` headers, `PASS` lines, IMAP `LOGIN` arguments, `AUTH PLAIN` tokens, and
//!   passwords in URLs (`credentials`);
//! - payloads are shown with their URLs defanged, or left out (`payloads`).
//!
//! Every edit to a sample is listed in it, so the reader knows the bytes shown aren't the bytes
//! sent.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use driveby_config::file::{AddressDetail, Detail, PublishConfig};
use driveby_record::Event;

use crate::summary::Sample;

/// The LAN's hosts, their MAC addresses, and their chatter: never in a published copy (R-019).
const LAN_TABLES: [&str; 3] = ["lan_host", "lan_mac", "lan_chatter"];

/// The tables a report leaves out when credentials are hidden.
pub const CREDENTIAL_TABLES: [&str; 3] = ["username", "password", "credential"];

/// What stands in for the sensor's address.
pub const SENSOR: &str = "sensor";

/// What stands in for a credential.
pub const HIDDEN: &str = "[hidden]";

/// One text form of the sensor's address or name, and how its ends are checked.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Needle {
    /// Lower case.
    text: Vec<u8>,
    kind: NeedleKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NeedleKind {
    V4,
    V6,
    Name,
}

impl Needle {
    /// Whether the bytes around a match at `at..end` in `hay` leave it a whole address or name.
    fn whole(&self, hay: &[u8], at: usize, end: usize) -> bool {
        let before = at.checked_sub(1).and_then(|i| hay.get(i)).copied();
        let after = hay.get(end).copied();
        let after2 = hay.get(end + 1).copied();
        match self.kind {
            NeedleKind::V4 => {
                !before.is_some_and(|b| b.is_ascii_digit() || b == b'.')
                    && !after.is_some_and(|b| b.is_ascii_digit())
                    && (after != Some(b'.') || !after2.is_some_and(|b| b.is_ascii_digit()))
            }
            NeedleKind::V6 => {
                !before.is_some_and(|b| b.is_ascii_hexdigit() || b == b':')
                    && !after.is_some_and(|b| b.is_ascii_hexdigit() || b == b':')
            }
            // A subdomain still leads to the sensor, so a dot before is allowed.
            NeedleKind::Name => {
                !before.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && !after.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'-')
            }
        }
    }
}

/// A published report's settings, for one report.
#[derive(Clone, Debug)]
pub struct Redaction {
    needles: Vec<Needle>,
    sources: AddressDetail,
    hide_credentials: bool,
    hide_payloads: bool,
}

/// What a sample's payload went through.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Edited {
    /// The bytes, if any edit changed them.
    pub bytes: Option<Vec<u8>>,
    /// What was edited: `sensor`, `credentials`, `links`, `payload`.
    pub what: Vec<&'static str>,
}

fn defanged(text: &str) -> String {
    text.replace('.', "[.]")
}

impl Redaction {
    /// The settings of `[publish]` for a report with `samples`: the sensor's addresses are those
    /// the samples' connections arrived at, those the listener binds, and those the owner named.
    pub fn new(
        publish: &PublishConfig,
        listen: &[IpAddr],
        samples: &BTreeMap<String, Vec<Sample>>,
    ) -> Redaction {
        let mut addresses: BTreeSet<IpAddr> = BTreeSet::new();
        let mut names: BTreeSet<String> = BTreeSet::new();
        if publish.redact_sensor {
            addresses.extend(publish.sensor_addresses.iter().map(IpAddr::to_canonical));
            addresses.extend(listen.iter().map(IpAddr::to_canonical));
            for list in samples.values() {
                for sample in list {
                    let to = match &sample.event {
                        Event::Conn(c) => Some(c.dst),
                        // A datagram may be broadcast or multicast, which isn't the sensor's.
                        Event::Dgram(d) => Some(d.dst).filter(|a| unicast(*a)),
                        _ => None,
                    };
                    addresses.extend(to.map(|a| a.to_canonical()));
                }
            }
            addresses.retain(|a| !a.is_unspecified());
            names.extend(publish.sensor_names.iter().map(|n| n.to_ascii_lowercase()));
        }
        let mut needles = Vec::new();
        for address in addresses {
            let (text, kind) = match address {
                IpAddr::V4(v4) => (v4.to_string(), NeedleKind::V4),
                IpAddr::V6(v6) => (v6.to_string(), NeedleKind::V6),
            };
            if kind == NeedleKind::V4 {
                needles.push(Needle {
                    text: defanged(&text).into_bytes(),
                    kind,
                });
            }
            needles.push(Needle {
                text: text.into_bytes(),
                kind,
            });
        }
        for name in names {
            needles.push(Needle {
                text: defanged(&name).into_bytes(),
                kind: NeedleKind::Name,
            });
            needles.push(Needle {
                text: name.into_bytes(),
                kind: NeedleKind::Name,
            });
        }
        // Longest first, so a defanged form is replaced before the plain one inside it could be.
        needles.sort_by(|a, b| b.text.len().cmp(&a.text.len()).then(a.text.cmp(&b.text)));
        Redaction {
            needles,
            sources: publish.source_addresses,
            hide_credentials: publish.credentials == Detail::Hide,
            hide_payloads: publish.payloads == Detail::Hide,
        }
    }

    /// A table the report leaves out.
    pub fn drops_table(&self, name: &str) -> bool {
        name == "source"
            || LAN_TABLES.contains(&name)
            || (self.hide_credentials && CREDENTIAL_TABLES.contains(&name))
    }

    /// How a source address is shown: whole, cut to its network, or not at all.
    pub fn source(&self, address: IpAddr) -> Option<String> {
        let address = address.to_canonical();
        match self.sources {
            AddressDetail::Full => Some(address.to_string()),
            AddressDetail::Hide => None,
            AddressDetail::Truncate => Some(match address {
                IpAddr::V4(v4) => {
                    let [a, b, c, _] = v4.octets();
                    format!("{a}.{b}.{c}.0/24")
                }
                IpAddr::V6(v6) => {
                    let s = v6.segments();
                    let net = std::net::Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0);
                    format!("{net}/48")
                }
            }),
        }
    }

    /// `text` with the sensor's addresses and names replaced.
    pub fn text<'a>(&self, text: &'a str) -> Cow<'a, str> {
        match self.sensor_bytes(text.as_bytes()) {
            Some(bytes) => Cow::Owned(String::from_utf8_lossy(&bytes).into_owned()),
            None => Cow::Borrowed(text),
        }
    }

    /// `bytes` with the sensor's addresses and names replaced, or `None` if none was there.
    fn sensor_bytes(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        if self.needles.is_empty() {
            return None;
        }
        let lower = bytes.to_ascii_lowercase();
        let mut out = Vec::with_capacity(bytes.len());
        let mut changed = false;
        let mut i = 0;
        'scan: while i < bytes.len() {
            for needle in &self.needles {
                let end = i + needle.text.len();
                if lower.get(i..end) == Some(needle.text.as_slice()) && needle.whole(&lower, i, end)
                {
                    out.extend_from_slice(SENSOR.as_bytes());
                    changed = true;
                    i = end;
                    continue 'scan;
                }
            }
            out.extend_from_slice(bytes.get(i..=i).unwrap_or_default());
            i += 1;
        }
        changed.then_some(out)
    }

    /// A payload as the published report shows it.
    pub fn payload(&self, bytes: &[u8]) -> Edited {
        let mut edited = Edited::default();
        if bytes.is_empty() {
            return edited;
        }
        if self.hide_payloads {
            edited.bytes = Some(Vec::new());
            edited.what.push("payload");
            return edited;
        }
        let mut current = Cow::Borrowed(bytes);
        if let Some(b) = self.sensor_bytes(&current) {
            current = Cow::Owned(b);
            edited.what.push("sensor");
        }
        if self.hide_credentials
            && let Some(b) = mask_credentials(&current)
        {
            current = Cow::Owned(b);
            edited.what.push("credentials");
        }
        if let Some(b) = defang_links(&current) {
            current = Cow::Owned(b);
            edited.what.push("links");
        }
        if let Cow::Owned(b) = current {
            edited.bytes = Some(b);
        }
        edited
    }

    /// Every string in `value` with the sensor's addresses and names replaced.
    pub fn json(&self, value: &mut serde_json::Value) {
        match value {
            serde_json::Value::String(s) => {
                if let Cow::Owned(t) = self.text(s) {
                    *s = t;
                }
            }
            serde_json::Value::Array(items) => items.iter_mut().for_each(|v| self.json(v)),
            serde_json::Value::Object(map) => map.values_mut().for_each(|v| self.json(v)),
            _ => {}
        }
    }

    /// The note a published report carries, saying what it leaves out.
    pub fn note(&self) -> String {
        let mut parts = Vec::new();
        if !self.needles.is_empty() {
            parts.push("the sensor's own addresses are shown as \u{201c}sensor\u{201d}".to_owned());
        }
        match self.sources {
            AddressDetail::Full => {}
            AddressDetail::Truncate => {
                parts.push("source addresses are cut to their /24 (IPv6: /48)".to_owned());
            }
            AddressDetail::Hide => parts.push("source addresses are left out".to_owned()),
        }
        if self.hide_credentials {
            parts.push("credentials are left out".to_owned());
        }
        if self.hide_payloads {
            parts.push("payloads are left out".to_owned());
        } else {
            parts.push("links in payloads are defanged".to_owned());
        }
        format!("This is the published copy: {}.", parts.join("; "))
    }
}

/// Whether `address` is one host's: not broadcast or multicast.
fn unicast(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(v4) => !v4.is_broadcast() && !v4.is_multicast() && v4.octets()[3] != 255,
        IpAddr::V6(v6) => !v6.is_multicast(),
    }
}

/// Where each line of `bytes` starts and ends (without its `\n`).
fn lines(bytes: &[u8]) -> impl Iterator<Item = (usize, usize)> + '_ {
    let mut start = 0;
    std::iter::from_fn(move || {
        if start > bytes.len() {
            return None;
        }
        let end = bytes
            .get(start..)
            .and_then(|rest| rest.iter().position(|b| *b == b'\n'))
            .map_or(bytes.len(), |p| start + p);
        let line = (start, end);
        start = end + 1;
        Some(line)
    })
}

fn starts_with_ignore_case(bytes: &[u8], prefix: &[u8]) -> bool {
    bytes
        .get(..prefix.len())
        .is_some_and(|b| b.eq_ignore_ascii_case(prefix))
}

/// Where the secret in one line starts, if the line carries one.
fn secret_at(line: &[u8]) -> Option<usize> {
    let indent = line
        .iter()
        .take_while(|b| **b == b' ' || **b == b'\t')
        .count();
    let text = line.get(indent..)?;
    for header in [&b"authorization:"[..], b"proxy-authorization:"] {
        if starts_with_ignore_case(text, header) {
            return Some(indent + header.len());
        }
    }
    // FTP and POP3.
    if starts_with_ignore_case(text, b"pass ") {
        return Some(indent + 5);
    }
    // SMTP, POP3, and IMAP `AUTH PLAIN <token>`.
    if let Some(p) = text
        .windows(11)
        .position(|w| w.eq_ignore_ascii_case(b"auth plain "))
    {
        return Some(indent + p + 11);
    }
    // IMAP: `<tag> LOGIN user password`.
    let mut words = text.split(|b| *b == b' ');
    let _tag = words.next()?;
    if words
        .next()
        .is_some_and(|w| w.eq_ignore_ascii_case(b"login"))
    {
        let tag_len = text.iter().position(|b| *b == b' ')?;
        return Some(indent + tag_len + 7);
    }
    None
}

/// `bytes` with credentials replaced by [`HIDDEN`], or `None` if it has none this finds.
pub fn mask_credentials(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut changed = false;
    for (start, end) in lines(bytes) {
        let line = bytes.get(start..end).unwrap_or_default();
        let cr = line.last() == Some(&b'\r');
        let body = if cr {
            line.get(..line.len() - 1).unwrap_or_default()
        } else {
            line
        };
        let masked = secret_at(body).and_then(|at| {
            let secret = body.get(at..)?;
            if secret.iter().all(|b| *b == b' ') {
                return None;
            }
            let mut m = body.get(..at)?.to_vec();
            if !m.ends_with(b" ") {
                m.push(b' ');
            }
            m.extend_from_slice(HIDDEN.as_bytes());
            Some(m)
        });
        match masked {
            Some(m) => {
                out.extend_from_slice(&m);
                changed = true;
            }
            None => out.extend_from_slice(body),
        }
        if cr {
            out.push(b'\r');
        }
        if end < bytes.len() {
            out.push(b'\n');
        }
    }
    let (out, in_urls) = mask_url_passwords(&out);
    (changed || in_urls).then_some(out)
}

/// `scheme://user:password@host` with the user and password replaced.
fn mask_url_passwords(bytes: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(bytes.len());
    let mut changed = false;
    let mut i = 0;
    while i < bytes.len() {
        let rest = bytes.get(i..).unwrap_or_default();
        if rest.starts_with(b"://") {
            out.extend_from_slice(b"://");
            i += 3;
            let tail = bytes.get(i..).unwrap_or_default();
            let authority_end = tail
                .iter()
                .position(|b| b"/?# \t\r\n\"'<>".contains(b))
                .unwrap_or(tail.len());
            let authority = tail.get(..authority_end).unwrap_or_default();
            if let Some(at) = authority.iter().rposition(|b| *b == b'@')
                && authority.get(..at).is_some_and(|u| u.contains(&b':'))
            {
                out.extend_from_slice(HIDDEN.as_bytes());
                out.push(b'@');
                i += at + 1;
                changed = true;
            }
            continue;
        }
        out.extend_from_slice(bytes.get(i..=i).unwrap_or_default());
        i += 1;
    }
    (out, changed)
}

/// `bytes` with every URL the extractor finds written defanged, or `None` if it has none.
pub fn defang_links(bytes: &[u8]) -> Option<Vec<u8>> {
    let found = driveby_parse::extract::find(bytes);
    let mut out = bytes.to_vec();
    let mut changed = false;
    let mut urls = found.urls;
    // Longest first, so a URL inside another is handled by the longer one.
    urls.sort_by_key(|u| std::cmp::Reverse(u.len()));
    for url in urls {
        let safe = driveby_parse::extract::defang(&url);
        if safe == url || url.is_empty() {
            continue;
        }
        let mut next = Vec::with_capacity(out.len());
        let mut i = 0;
        let needle = url.as_bytes();
        while i < out.len() {
            if out.get(i..i + needle.len()) == Some(needle) {
                next.extend_from_slice(safe.as_bytes());
                i += needle.len();
                changed = true;
            } else {
                next.extend_from_slice(out.get(i..=i).unwrap_or_default());
                i += 1;
            }
        }
        out = next;
    }
    changed.then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn publish(text: &str) -> PublishConfig {
        let config: driveby_config::Config = toml::from_str(text).unwrap();
        config.publish
    }

    fn redaction(text: &str) -> Redaction {
        Redaction::new(
            &publish(text),
            &["0.0.0.0".parse().unwrap(), "203.0.113.5".parse().unwrap()],
            &BTreeMap::new(),
        )
    }

    #[test]
    fn the_sensor_becomes_sensor() {
        let r = redaction(
            "[publish]\nsensor_addresses = [\"2001:db8::5\"]\nsensor_names = [\"Honey.Example.org\"]\n",
        );
        assert_eq!(
            r.text("Host: 203.0.113.5:8080 and 203.0.113.50 and 1203.0.113.5"),
            "Host: sensor:8080 and 203.0.113.50 and 1203.0.113.5"
        );
        assert_eq!(r.text("hxxp[://]203[.]0[.]113[.]5/x"), "hxxp[://]sensor/x");
        assert_eq!(r.text("[2001:DB8::5]:443"), "[sensor]:443");
        assert_eq!(r.text("2001:db8::50"), "2001:db8::50");
        assert_eq!(
            r.text("www.honey.example.org, honey[.]example[.]org, nothoney.example.org"),
            "www.sensor, sensor, nothoney.example.org"
        );
        assert_eq!(r.text("203.0.113.5.6"), "203.0.113.5.6");
        let off = redaction("[publish]\nredact_sensor = false\n");
        assert_eq!(off.text("203.0.113.5"), "203.0.113.5");
    }

    #[test]
    fn sources_are_cut_or_left_out() {
        let a: IpAddr = "198.51.100.77".parse().unwrap();
        let b: IpAddr = "2001:db8:1234:5678::1".parse().unwrap();
        let mapped: IpAddr = "::ffff:198.51.100.77".parse().unwrap();
        let r = redaction("");
        assert_eq!(r.source(a).as_deref(), Some("198.51.100.0/24"));
        assert_eq!(r.source(mapped).as_deref(), Some("198.51.100.0/24"));
        assert_eq!(r.source(b).as_deref(), Some("2001:db8:1234::/48"));
        let full = redaction("[publish]\nsource_addresses = \"full\"\n");
        assert_eq!(full.source(a).as_deref(), Some("198.51.100.77"));
        let hidden = redaction("[publish]\nsource_addresses = \"hide\"\n");
        assert_eq!(hidden.source(a), None);
        assert!(r.drops_table("password") && r.drops_table("source") && !r.drops_table("port"));
        let shown = redaction("[publish]\ncredentials = \"show\"\n");
        assert!(!shown.drops_table("password"));
    }

    #[test]
    fn credentials_are_masked() {
        let http = b"GET /x HTTP/1.1\r\nHost: a\r\nAuthorization: Basic cm9vdDphZG1pbg==\r\n\r\n";
        assert_eq!(
            mask_credentials(http).unwrap(),
            b"GET /x HTTP/1.1\r\nHost: a\r\nAuthorization: [hidden]\r\n\r\n"
        );
        assert_eq!(
            mask_credentials(b"USER root\r\nPASS hunter2\r\n").unwrap(),
            b"USER root\r\nPASS [hidden]\r\n"
        );
        assert_eq!(
            mask_credentials(b"a1 LOGIN bob secret\r\n").unwrap(),
            b"a1 LOGIN [hidden]\r\n"
        );
        assert_eq!(
            mask_credentials(b"AUTH PLAIN AGJvYgBzZWNyZXQ=\r\n").unwrap(),
            b"AUTH PLAIN [hidden]\r\n"
        );
        assert_eq!(
            mask_credentials(b"wget ftp://anon:pw@198.51.100.2/x").unwrap(),
            b"wget ftp://[hidden]@198.51.100.2/x"
        );
        assert_eq!(mask_credentials(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"), None);
        assert_eq!(mask_credentials(b"wget http://user@host/x"), None);
    }

    #[test]
    fn payloads_say_what_was_edited() {
        let r = redaction("");
        let e = r.payload(
            b"GET /a;wget http://198.51.100.2/x HTTP/1.1\r\nHost: 203.0.113.5\r\nAuthorization: Basic eDp5\r\n\r\n",
        );
        assert_eq!(e.what, ["sensor", "credentials", "links"]);
        let text = String::from_utf8(e.bytes.unwrap()).unwrap();
        assert!(text.contains("Host: sensor\r\n"), "{text}");
        assert!(text.contains("Authorization: [hidden]"), "{text}");
        assert!(text.contains("hxxp[://]198[.]51[.]100[.]2/x"), "{text}");
        assert_eq!(r.payload(b"SSH-2.0-x\r\n"), Edited::default());
        let hidden = redaction("[publish]\npayloads = \"hide\"\n");
        let e = hidden.payload(b"anything");
        assert_eq!((e.bytes, e.what), (Some(Vec::new()), vec!["payload"]));
        assert!(hidden.note().contains("payloads are left out"));
        let mut v =
            serde_json::json!({"http": {"host": "203.0.113.5"}, "n": [1, "203.0.113.5:80"]});
        r.json(&mut v);
        assert_eq!(
            v,
            serde_json::json!({"http": {"host": "sensor"}, "n": [1, "sensor:80"]})
        );
    }
}
