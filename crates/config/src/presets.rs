//! Response presets for banner mode (spec 06 §3–4): named, fixed scripts of bytes. Nothing here is
//! ever taken from traffic; replies are chosen only by the *framing* of what arrives, never its
//! content (D-010).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::units::Duration;

/// Where one client message ends, so the listener knows when to send the next reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Framing {
    /// An HTTP head: up to and including `\r\n\r\n`.
    HttpHead,
    /// A line: up to and including `\n`.
    Line,
    /// Whatever one read returns.
    Chunk,
}

/// Whether a port terminates TLS when the client starts a handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    /// If the first byte is `0x16`, complete the handshake with the instance's certificate.
    Auto,
    /// Never: the handshake's bytes are recorded like any others and no reply is sent.
    Off,
}

/// A preset, ready to use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preset {
    /// The preset's name.
    pub name: String,
    /// Bytes sent once the client has been silent for `greet_after`.
    pub greeting: Option<Vec<u8>>,
    /// How long to wait for the client before greeting (0: at once).
    pub greet_after: Duration,
    /// Where client messages end.
    pub framing: Framing,
    /// Reply *n* answers the client's *n*-th message; the last repeats.
    pub replies: Vec<Vec<u8>>,
    /// The most replies sent on one connection.
    pub max_replies: u32,
    /// Whether to close the connection after sending a reply.
    pub close_after_reply: bool,
    /// TLS termination.
    pub tls: TlsMode,
}

/// A preset as written in the configuration (`[listen.preset.<name>]`). Byte strings are text
/// with the escapes `\r`, `\n`, `\t`, `\0`, `\\`, and `\xNN` (write them in single-quoted TOML
/// strings, which leave backslashes alone).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PresetConfig {
    /// The greeting.
    pub greeting: Option<String>,
    /// How long to wait before greeting.
    #[serde(default = "zero")]
    pub greet_after: Duration,
    /// Where client messages end.
    pub framing: Framing,
    /// The replies.
    #[serde(default)]
    pub replies: Vec<String>,
    /// The most replies sent on one connection.
    #[serde(default = "default_max_replies")]
    pub max_replies: u32,
    /// Whether to close after a reply.
    #[serde(default)]
    pub close_after_reply: bool,
    /// TLS termination.
    #[serde(default = "auto")]
    pub tls: TlsMode,
}

fn zero() -> Duration {
    Duration(0)
}
fn default_max_replies() -> u32 {
    5
}
fn auto() -> TlsMode {
    TlsMode::Auto
}

/// The longest greeting or reply (bytes).
pub const MAX_PRESET_BYTES: usize = 64 * 1024;

/// The most replies a preset may list.
pub const MAX_PRESET_REPLIES: usize = 32;

/// The longest wait before a greeting.
pub const MAX_GREET_AFTER: Duration = Duration(30_000);

impl PresetConfig {
    /// The preset, or what is wrong with it.
    pub fn resolve(&self, name: &str) -> Result<Preset, String> {
        let greeting = self
            .greeting
            .as_deref()
            .map(|g| unescape(g).map_err(|e| format!("greeting: {e}")))
            .transpose()?;
        let replies = self
            .replies
            .iter()
            .enumerate()
            .map(|(i, r)| unescape(r).map_err(|e| format!("reply {}: {e}", i + 1)))
            .collect::<Result<Vec<_>, _>>()?;
        if replies.len() > MAX_PRESET_REPLIES {
            return Err(format!("more than {MAX_PRESET_REPLIES} replies"));
        }
        if greeting
            .iter()
            .chain(&replies)
            .any(|b| b.len() > MAX_PRESET_BYTES)
        {
            return Err(format!(
                "a greeting or reply is longer than {MAX_PRESET_BYTES} bytes"
            ));
        }
        if self.greet_after > MAX_GREET_AFTER {
            return Err(format!("greet_after is longer than {MAX_GREET_AFTER}"));
        }
        if self.max_replies > 1000 {
            return Err("max_replies is more than 1000".to_owned());
        }
        Ok(Preset {
            name: name.to_owned(),
            greeting,
            greet_after: self.greet_after,
            framing: self.framing,
            replies,
            max_replies: self.max_replies,
            close_after_reply: self.close_after_reply,
            tls: self.tls,
        })
    }
}

/// Turns the escapes `\r`, `\n`, `\t`, `\0`, `\\`, and `\xNN` into bytes; any other backslash is
/// an error.
pub fn unescape(text: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        if b != b'\\' {
            out.push(b);
            continue;
        }
        match bytes.next() {
            Some(b'r') => out.push(b'\r'),
            Some(b'n') => out.push(b'\n'),
            Some(b't') => out.push(b'\t'),
            Some(b'0') => out.push(0),
            Some(b'\\') => out.push(b'\\'),
            Some(b'x') => {
                let hex = [bytes.next(), bytes.next()];
                let [Some(h), Some(l)] = hex else {
                    return Err("\\x needs two hex digits".to_owned());
                };
                let pair = [h, l];
                let digits = std::str::from_utf8(&pair).map_err(|_| "\\x needs two hex digits")?;
                out.push(u8::from_str_radix(digits, 16).map_err(|_| "\\x needs two hex digits")?);
            }
            _ => return Err("unknown escape (use \\r, \\n, \\t, \\0, \\\\, or \\xNN)".to_owned()),
        }
    }
    Ok(out)
}

/// The built-in presets' names.
pub const BUILT_IN: [&str; 14] = [
    "http", "https", "ssh", "telnet", "ftp", "smtp", "mysql", "redis", "vnc", "rdp", "smb",
    "mssql", "postgres", "generic",
];

/// The built-in preset for a port number (spec 06 §4): `generic` for ports not in the table.
pub fn for_port(port: u16) -> &'static str {
    match port {
        80 | 8080 | 8000 | 8888 | 9200 => "http",
        443 | 8443 => "https",
        22 | 2222 => "ssh",
        23 | 2323 => "telnet",
        21 => "ftp",
        25 | 587 => "smtp",
        3306 => "mysql",
        6379 => "redis",
        5900 => "vnc",
        3389 => "rdp",
        445 => "smb",
        1433 => "mssql",
        5432 => "postgres",
        _ => "generic",
    }
}

fn preset(
    name: &str,
    greeting: Option<&[u8]>,
    greet_after_ms: u64,
    framing: Framing,
    replies: &[&[u8]],
    close_after_reply: bool,
) -> Preset {
    Preset {
        name: name.to_owned(),
        greeting: greeting.map(<[u8]>::to_vec),
        greet_after: Duration(greet_after_ms),
        framing,
        replies: replies.iter().map(|r| r.to_vec()).collect(),
        max_replies: 5,
        close_after_reply,
        tls: TlsMode::Auto,
    }
}

const HTTP_404: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// A MySQL 8 protocol-10 handshake packet, fixed (its "random" salt is a constant).
fn mysql_greeting() -> Vec<u8> {
    let mut payload = vec![0x0a];
    payload.extend_from_slice(b"8.0.36\0");
    payload.extend_from_slice(&[0x08, 0, 0, 0]); // connection id
    payload.extend_from_slice(b"\x15\x1d\x2a\x4b\x0c\x6e\x37\x51"); // salt, part 1
    payload.push(0); // filler
    payload.extend_from_slice(&[0xff, 0xff]); // capabilities, low
    payload.push(0xff); // utf8mb4_0900_ai_ci
    payload.extend_from_slice(&[0x02, 0x00]); // status: autocommit
    payload.extend_from_slice(&[0xff, 0xdf]); // capabilities, high
    payload.push(21); // auth data length
    payload.extend_from_slice(&[0; 10]);
    payload.extend_from_slice(b"\x63\x24\x7a\x19\x5e\x40\x0b\x73\x31\x2d\x66\x58\0"); // salt, part 2
    payload.extend_from_slice(b"caching_sha2_password\0");
    packet(0, &payload)
}

/// MySQL's "access denied" error, as the answer to the client's login packet.
fn mysql_denied() -> Vec<u8> {
    let mut payload = vec![0xff, 0x15, 0x04, b'#'];
    payload.extend_from_slice(b"28000Access denied for user");
    packet(2, &payload)
}

fn packet(seq: u8, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).unwrap_or(0).to_le_bytes();
    let mut out = vec![len[0], len[1], len[2], seq];
    out.extend_from_slice(payload);
    out
}

/// The built-in presets by name (spec 06 §4).
pub fn built_in() -> BTreeMap<String, Preset> {
    let mysql_greeting = mysql_greeting();
    let mysql_denied = mysql_denied();
    let list = [
        preset("http", None, 0, Framing::HttpHead, &[HTTP_404], true),
        preset("https", None, 0, Framing::HttpHead, &[HTTP_404], true),
        preset(
            "ssh",
            Some(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"),
            0,
            Framing::Chunk,
            &[],
            false,
        ),
        preset(
            "telnet",
            Some(b"\r\nlogin: "),
            0,
            Framing::Line,
            &[b"Password: ", b"\r\nLogin incorrect\r\n\r\nlogin: "],
            false,
        ),
        preset(
            "ftp",
            Some(b"220 (vsFTPd 3.0.5)\r\n"),
            0,
            Framing::Line,
            &[
                b"331 Please specify the password.\r\n",
                b"530 Login incorrect.\r\n",
            ],
            false,
        ),
        preset(
            "smtp",
            Some(b"220 mail.example.net ESMTP Postfix\r\n"),
            0,
            Framing::Line,
            &[b"250 mail.example.net\r\n", b"250 2.0.0 Ok\r\n"],
            false,
        ),
        preset(
            "mysql",
            Some(&mysql_greeting),
            0,
            Framing::Chunk,
            &[&mysql_denied],
            true,
        ),
        preset(
            "redis",
            None,
            0,
            Framing::Line,
            &[b"-NOAUTH Authentication required.\r\n"],
            false,
        ),
        preset("vnc", Some(b"RFB 003.008\n"), 0, Framing::Chunk, &[], false),
        preset("rdp", None, 0, Framing::Chunk, &[], false),
        preset("smb", None, 0, Framing::Chunk, &[], false),
        preset("mssql", None, 0, Framing::Chunk, &[], false),
        preset("postgres", None, 0, Framing::Chunk, &[], false),
        preset("generic", None, 5_000, Framing::Chunk, &[], false),
    ];
    list.into_iter().map(|p| (p.name.clone(), p)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes() {
        assert_eq!(
            unescape(r"a\r\n\x16\x03\\\0").unwrap(),
            b"a\r\n\x16\x03\\\0"
        );
        assert_eq!(unescape("plain é").unwrap(), "plain é".as_bytes());
        for bad in [r"\q", r"\x1", r"\xZZ", "\\"] {
            assert!(unescape(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn built_ins_are_listed_and_assigned() {
        let presets = built_in();
        let names: Vec<&str> = presets.keys().map(String::as_str).collect();
        let mut expected = BUILT_IN.to_vec();
        expected.sort_unstable();
        assert_eq!(names, expected);
        for port in [
            80, 443, 22, 23, 21, 25, 3306, 6379, 5900, 3389, 445, 1433, 5432, 9999,
        ] {
            assert!(presets.contains_key(for_port(port)), "{port}");
        }
        assert_eq!(for_port(9999), "generic");
        assert_eq!(presets["generic"].greet_after, Duration(5_000));
    }

    #[test]
    fn the_mysql_packets_are_well_formed() {
        let greeting = mysql_greeting();
        let len = usize::from(greeting[0]) | usize::from(greeting[1]) << 8;
        assert_eq!(len + 4, greeting.len());
        assert_eq!(greeting[4], 0x0a);
        assert!(greeting.ends_with(b"caching_sha2_password\0"));
        let denied = mysql_denied();
        assert_eq!(usize::from(denied[0]) + 4, denied.len());
        assert_eq!(denied[4], 0xff);
    }

    #[test]
    fn configured_presets_resolve_or_explain() {
        let config: PresetConfig = toml::from_str(
            r#"greeting = '220 hello\r\n'
               framing = "line"
               replies = ['a\r\n', 'b\r\n']"#,
        )
        .unwrap();
        let preset = config.resolve("mine").unwrap();
        assert_eq!(preset.greeting.as_deref(), Some(&b"220 hello\r\n"[..]));
        assert_eq!(preset.max_replies, 5);
        let bad: PresetConfig = toml::from_str("framing = \"chunk\"\nreplies = ['\\q']").unwrap();
        assert!(bad.resolve("bad").unwrap_err().contains("reply 1"));
        assert!(toml::from_str::<PresetConfig>("framing = \"chunk\"\nsurprise = 1").is_err());
    }
}
