//! The TLS `ClientHello` (spec 11 §5) and its JA4 fingerprint, computed by DriveBy's own code
//! from `FoxIO`'s published method (BSD-3-Clause, spec 15 §3).
//!
//! The hello may span several handshake records; they are joined up to [`MAX_HANDSHAKE`] bytes.

use serde::Serialize;
use sha2::{Digest as _, Sha256};

use crate::cursor::Cursor;
use crate::{Error, hex, text};

/// The most handshake bytes joined from records.
pub const MAX_HANDSHAKE: usize = 64 << 10;

const HANDSHAKE: u8 = 0x16;
const CLIENT_HELLO: u8 = 1;
const EXT_SNI: u16 = 0x0000;
const EXT_ALPN: u16 = 0x0010;
const EXT_GROUPS: u16 = 0x000a;
const EXT_SIGNATURES: u16 = 0x000d;
const EXT_VERSIONS: u16 = 0x002b;

/// A parsed `ClientHello`. Lists keep GREASE values, as sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ClientHello {
    /// The record layer's version.
    pub record_version: u16,
    /// The hello's own (legacy) version.
    pub version: u16,
    /// Cipher suites in order.
    pub ciphers: Vec<u16>,
    /// Extension types in order.
    pub extensions: Vec<u16>,
    /// The server name (hostile text).
    pub sni: Option<String>,
    /// ALPN protocols in order, as sent.
    pub alpn: Vec<Vec<u8>>,
    /// `supported_versions`.
    pub supported_versions: Vec<u16>,
    /// `supported_groups`.
    pub groups: Vec<u16>,
    /// `signature_algorithms`.
    pub signature_algorithms: Vec<u16>,
}

/// Whether a value is GREASE (RFC 8701): `0x?a?a` with both bytes equal.
pub fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}

/// Parses the `ClientHello` in the TLS records at the start of `bytes`.
pub fn parse(bytes: &[u8]) -> Result<ClientHello, Error> {
    let mut records = Cursor::new(bytes);
    let mut handshake = Vec::new();
    let mut record_version = None;
    // Join handshake records until the hello's length is known and reached.
    while let Some(kind) = records.u8() {
        if kind != HANDSHAKE {
            if record_version.is_none() {
                return Err(Error::Malformed("not a handshake record"));
            }
            break;
        }
        let version = records.u16().ok_or(Error::Truncated)?;
        record_version.get_or_insert(version);
        let fragment = records.vec16();
        let fragment = match fragment {
            Some(f) => f,
            // A record cut short by the capture: use what there is.
            None => records.rest(),
        };
        if handshake.len().saturating_add(fragment.len()) > MAX_HANDSHAKE {
            return Err(Error::TooLarge("handshake"));
        }
        handshake.extend_from_slice(fragment);
        if records.is_empty() || hello_is_complete(&handshake) {
            break;
        }
    }
    let record_version = record_version.ok_or(Error::Truncated)?;
    let mut h = Cursor::new(&handshake);
    if h.u8().ok_or(Error::Truncated)? != CLIENT_HELLO {
        return Err(Error::Malformed("not a ClientHello"));
    }
    let body = h.vec24().ok_or(Error::Truncated)?;
    let mut hello = parse_body(body)?;
    hello.record_version = record_version;
    Ok(hello)
}

fn hello_is_complete(handshake: &[u8]) -> bool {
    let mut c = Cursor::new(handshake);
    let _ = c.u8();
    c.u24()
        .and_then(|n| usize::try_from(n).ok())
        .is_some_and(|n| c.rest().len() >= n)
}

fn parse_body(body: &[u8]) -> Result<ClientHello, Error> {
    let mut c = Cursor::new(body);
    let version = c.u16().ok_or(Error::Truncated)?;
    c.take(32).ok_or(Error::Truncated)?;
    let session = c.vec8().ok_or(Error::Truncated)?;
    if session.len() > 32 {
        return Err(Error::Malformed("session id"));
    }
    let ciphers = c.vec16().ok_or(Error::Truncated)?;
    let ciphers = Cursor::u16s(ciphers).ok_or(Error::Malformed("cipher suites"))?;
    c.vec8().ok_or(Error::Truncated)?;
    let mut hello = ClientHello {
        record_version: 0,
        version,
        ciphers,
        extensions: Vec::new(),
        sni: None,
        alpn: Vec::new(),
        supported_versions: Vec::new(),
        groups: Vec::new(),
        signature_algorithms: Vec::new(),
    };
    // Extensions are optional (an SSL 3.0 or early TLS hello has none).
    if c.is_empty() {
        return Ok(hello);
    }
    let mut extensions = Cursor::new(c.vec16().ok_or(Error::Truncated)?);
    while !extensions.is_empty() {
        let kind = extensions.u16().ok_or(Error::Truncated)?;
        let data = extensions.vec16().ok_or(Error::Truncated)?;
        hello.extensions.push(kind);
        hello.extension(kind, data)?;
    }
    Ok(hello)
}

impl ClientHello {
    fn extension(&mut self, kind: u16, data: &[u8]) -> Result<(), Error> {
        let mut c = Cursor::new(data);
        match kind {
            EXT_SNI => {
                let mut list = Cursor::new(c.vec16().ok_or(Error::Truncated)?);
                while !list.is_empty() {
                    let name_type = list.u8().ok_or(Error::Truncated)?;
                    let name = list.vec16().ok_or(Error::Truncated)?;
                    if name_type == 0 && self.sni.is_none() {
                        self.sni = Some(text(name));
                    }
                }
            }
            EXT_ALPN => {
                let mut list = Cursor::new(c.vec16().ok_or(Error::Truncated)?);
                while !list.is_empty() {
                    self.alpn
                        .push(list.vec8().ok_or(Error::Truncated)?.to_vec());
                }
            }
            EXT_VERSIONS => {
                let list = c.vec8().ok_or(Error::Truncated)?;
                self.supported_versions =
                    Cursor::u16s(list).ok_or(Error::Malformed("supported versions"))?;
            }
            EXT_GROUPS => {
                let list = c.vec16().ok_or(Error::Truncated)?;
                self.groups = Cursor::u16s(list).ok_or(Error::Malformed("supported groups"))?;
            }
            EXT_SIGNATURES => {
                let list = c.vec16().ok_or(Error::Truncated)?;
                self.signature_algorithms =
                    Cursor::u16s(list).ok_or(Error::Malformed("signature algorithms"))?;
            }
            _ => {}
        }
        Ok(())
    }

    /// The JA4 fingerprint, for TLS over TCP (`t`).
    pub fn ja4(&self) -> String {
        let (a, ciphers, extensions) = self.ja4_parts();
        format!("{a}_{}_{}", hash12(&ciphers), hash12(&extensions))
    }

    /// JA4's raw form (`JA4_r`): the lists the hashes are taken of.
    pub fn ja4_raw(&self) -> String {
        let (a, ciphers, extensions) = self.ja4_parts();
        format!("{a}_{ciphers}_{extensions}")
    }

    fn ja4_parts(&self) -> (String, String, String) {
        let version = self
            .supported_versions
            .iter()
            .copied()
            .filter(|v| !is_grease(*v))
            .max()
            .unwrap_or(self.version);
        let version = match version {
            0x0304 => "13",
            0x0303 => "12",
            0x0302 => "11",
            0x0301 => "10",
            0x0300 => "s3",
            0x0002 => "s2",
            0xfeff => "d1",
            0xfefd => "d2",
            0xfefc => "d3",
            _ => "00",
        };
        let destination = if self.extensions.contains(&EXT_SNI) {
            'd'
        } else {
            'i'
        };
        let mut ciphers: Vec<u16> = self
            .ciphers
            .iter()
            .copied()
            .filter(|c| !is_grease(*c))
            .collect();
        let extensions: Vec<u16> = self
            .extensions
            .iter()
            .copied()
            .filter(|e| !is_grease(*e))
            .collect();
        let a = format!(
            "t{version}{destination}{:02}{:02}{}",
            ciphers.len().min(99),
            extensions.len().min(99),
            alpn_chars(self.alpn.first().map(Vec::as_slice))
        );
        ciphers.sort_unstable();
        let mut sorted: Vec<u16> = extensions
            .into_iter()
            .filter(|e| *e != EXT_SNI && *e != EXT_ALPN)
            .collect();
        sorted.sort_unstable();
        let mut extensions = list(&sorted);
        let signatures: Vec<u16> = self
            .signature_algorithms
            .iter()
            .copied()
            .filter(|s| !is_grease(*s))
            .collect();
        if !sorted.is_empty() && !signatures.is_empty() {
            extensions.push('_');
            extensions.push_str(&list(&signatures));
        }
        (a, list(&ciphers), extensions)
    }
}

fn list(values: &[u16]) -> String {
    values
        .iter()
        .map(|v| format!("{v:04x}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// The first 12 hex digits of the list's SHA-256, or twelve zeros for an empty list.
fn hash12(list: &str) -> String {
    if list.is_empty() {
        return "000000000000".to_owned();
    }
    hex(Sha256::digest(list.as_bytes()).get(..6).unwrap_or_default())
}

/// JA4's two ALPN characters: the first value's first and last characters if both are ASCII
/// letters or digits, otherwise the first and last hex digits of the value; `00` without one.
fn alpn_chars(first: Option<&[u8]>) -> String {
    let Some(value) = first.filter(|v| !v.is_empty()) else {
        return "00".to_owned();
    };
    let (Some(&a), Some(&z)) = (value.first(), value.last()) else {
        return "00".to_owned();
    };
    if a.is_ascii_alphanumeric() && z.is_ascii_alphanumeric() {
        return format!("{}{}", char::from(a), char::from(z));
    }
    let digits = hex(value);
    let first = digits.chars().next().unwrap_or('0');
    let last = digits.chars().last().unwrap_or('0');
    format!("{first}{last}")
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use super::*;

    fn u16s(values: &[u16]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_be_bytes()).collect()
    }

    fn vec16(body: &[u8]) -> Vec<u8> {
        let mut out = u16::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        out.extend_from_slice(body);
        out
    }

    /// A `ClientHello` record with the given lists, GREASE included where a client would put it.
    pub(crate) fn hello(
        ciphers: &[u16],
        extensions: &[u16],
        sni: &str,
        alpn: &[&str],
        signatures: &[u16],
    ) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[7; 32]);
        body.push(32);
        body.extend_from_slice(&[9; 32]);
        body.extend(vec16(&u16s(ciphers)));
        body.extend_from_slice(&[1, 0]);
        let mut exts = Vec::new();
        for &kind in extensions {
            let data = match kind {
                EXT_SNI => {
                    let mut entry = vec![0];
                    entry.extend(vec16(sni.as_bytes()));
                    vec16(&entry)
                }
                EXT_ALPN => {
                    let mut list = Vec::new();
                    for p in alpn {
                        list.push(u8::try_from(p.len()).unwrap());
                        list.extend_from_slice(p.as_bytes());
                    }
                    vec16(&list)
                }
                EXT_VERSIONS => {
                    let mut list = vec![6];
                    list.extend(u16s(&[0x3a3a, 0x0304, 0x0303]));
                    list
                }
                EXT_SIGNATURES => vec16(&u16s(signatures)),
                EXT_GROUPS => vec16(&u16s(&[0x4a4a, 0x001d, 0x0017])),
                _ => Vec::new(),
            };
            exts.extend(kind.to_be_bytes());
            exts.extend(vec16(&data));
        }
        body.extend(vec16(&exts));
        let mut handshake = vec![CLIENT_HELLO];
        handshake.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
        handshake.extend(body);
        let mut record = vec![HANDSHAKE, 0x03, 0x01];
        record.extend(vec16(&handshake));
        record
    }

    /// `FoxIO`'s worked example (`technical_details/JA4.md`), with GREASE added, which JA4 ignores.
    pub(crate) fn foxio_example() -> Vec<u8> {
        let ciphers = [
            0x2a2a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
            0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ];
        let extensions = [
            0x0a0a, 0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023,
            0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015, 0xfafa,
        ];
        let signatures = [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ];
        hello(
            &ciphers,
            &extensions,
            "example.com",
            &["h2", "http/1.1"],
            &signatures,
        )
    }

    #[test]
    fn foxio_published_example() {
        let h = parse(&foxio_example()).unwrap();
        assert_eq!(h.sni.as_deref(), Some("example.com"));
        assert_eq!(h.alpn[0], b"h2");
        assert_eq!(h.ja4(), "t13d1516h2_8daaf6152771_e5627efa2ab1");
        assert_eq!(
            h.ja4_raw(),
            "t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,\
             cca9_0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_0403,0804,\
             0401,0503,0805,0501,0806,0601"
        );
    }

    #[test]
    fn without_signature_algorithms_the_list_ends_without_an_underscore() {
        let extensions = [
            0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x0005, 0x0023, 0x0012, 0x002b,
            0xff01, 0x000b, 0x000a, 0x0015, 0x000d,
        ];
        let h = parse(&hello(&[0x1301], &extensions, "a", &["h2"], &[])).unwrap();
        // FoxIO's example of the extension list hashed alone.
        assert!(h.ja4().ends_with("_6d807ffa2a79"), "{}", h.ja4());
    }

    #[test]
    fn no_sni_no_alpn_no_extensions() {
        let h = parse(&hello(&[0x002f], &[], "", &[], &[])).unwrap();
        assert_eq!(&h.ja4()[..10], "t12i010000");
        assert!(h.ja4().ends_with("_000000000000"));
    }

    #[test]
    fn alpn_characters() {
        assert_eq!(alpn_chars(Some(b"http/1.1")), "h1");
        assert_eq!(alpn_chars(Some(b"h")), "hh");
        assert_eq!(alpn_chars(None), "00");
        assert_eq!(alpn_chars(Some(b"")), "00");
        assert_eq!(alpn_chars(Some(&[0xab])), "ab");
        assert_eq!(alpn_chars(Some(&[0x20])), "20");
        assert_eq!(alpn_chars(Some(&[0xab, 0xcd])), "ad");
        assert_eq!(alpn_chars(Some(&[0x20, 0x61])), "21");
        assert_eq!(alpn_chars(Some(&[0x30, 0xab])), "3b");
        assert_eq!(alpn_chars(Some(&[0x61, 0x20])), "60");
        assert_eq!(alpn_chars(Some(&[0x30, 0x31, 0xab, 0xcd])), "3d");
        assert_eq!(alpn_chars(Some(&[0x30, 0xab, 0xcd, 0x31])), "01");
    }

    #[test]
    fn a_hello_split_across_records() {
        let whole = foxio_example();
        let handshake = &whole[5..];
        let (a, b) = handshake.split_at(40);
        let mut split = vec![HANDSHAKE, 3, 1];
        split.extend(vec16(a));
        split.extend_from_slice(&[HANDSHAKE, 3, 1]);
        split.extend(vec16(b));
        assert_eq!(parse(&split).unwrap().ja4(), parse(&whole).unwrap().ja4());
    }

    #[test]
    fn grease() {
        assert!(is_grease(0x0a0a));
        assert!(is_grease(0xfafa));
        assert!(!is_grease(0x0a1a));
        assert!(!is_grease(0x1301));
    }

    #[test]
    fn rejects_what_isnt_a_hello() {
        assert!(parse(b"GET / HTTP/1.1\r\n").is_err());
        assert_eq!(parse(b""), Err(Error::Truncated));
        assert!(parse(&[0x16, 3, 1, 0, 4, 2, 0, 0, 0]).is_err());
    }

    proptest::proptest! {
        #[test]
        fn never_panics(bytes: Vec<u8>) {
            if let Ok(h) = parse(&bytes) {
                let _ = h.ja4();
            }
        }

        #[test]
        fn truncations_never_panic(cut in 0usize..400) {
            let whole = foxio_example();
            let _ = parse(&whole[..cut.min(whole.len())]);
        }
    }
}
