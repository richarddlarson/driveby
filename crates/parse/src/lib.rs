//! Every parser of traffic bytes in DriveBy (spec 11 §2–5, spec 05 §5): the protocol identifiers,
//! HTTP/1.x request heads, the TLS `ClientHello` and JA4, SSH identification and HASSH, pcapng
//! blocks and packet headers, and what payloads contain (URLs, addresses, commands); and the
//! formats of the feeds the reporter downloads (D-071), which come from outside too.
//!
//! Each parser is a pure function over a byte slice: it returns a typed result or a typed error,
//! never panics, bounds every loop and allocation by the input's length and a fixed maximum, and has
//! a fuzz target (spec 18 §3). Traffic is hostile (D-039): what these parsers return is data to be
//! counted and shown escaped, never used as a path, a command, a pattern, or a destination.

#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod cursor;
pub mod extract;
pub mod feed;
pub mod http;
pub mod ident;
pub mod nuclei;
pub mod packet;
pub mod pcapng;
pub mod ssh;
pub mod tar;
pub mod tls;

use std::fmt;

/// Why bytes couldn't be parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The bytes end before the structure does.
    Truncated,
    /// The bytes aren't this structure; the reason names what was wrong.
    Malformed(&'static str),
    /// A length or count is over the parser's fixed maximum.
    TooLarge(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated => f.write_str("truncated"),
            Error::Malformed(what) => write!(f, "malformed: {what}"),
            Error::TooLarge(what) => write!(f, "too large: {what}"),
        }
    }
}

impl std::error::Error for Error {}

/// Lower-case hex.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        for nibble in [b >> 4, b & 0xf] {
            out.push(char::from(
                *DIGITS.get(usize::from(nibble)).unwrap_or(&b'0'),
            ));
        }
    }
    out
}

/// Text from traffic bytes, invalid UTF-8 replaced (still hostile: escape it when shown).
pub(crate) fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
