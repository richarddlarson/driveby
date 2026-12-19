//! Every parser of traffic bytes in DriveBy (spec 11 §2–5, spec 05 §5): HTTP/1.x request heads,
//! the TLS ClientHello and JA4, SSH identification and HASSH, pcapng blocks and packet headers,
//! and the protocol identifiers.
//!
//! Each parser is a pure function over a byte slice with explicit limits, never panics, and has a
//! fuzz target (spec 18 §3). Built with R-012.

#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
