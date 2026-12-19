//! pcapng (spec 09 §2): the Section Header, Interface Description, and Enhanced Packet blocks the
//! capture writes, read from any source as hostile bytes. Either byte order is read; other block
//! types are skipped. [`parse_block`] reads one block from a slice; [`Reader`] reads a stream block
//! by block, so a file is never held in memory whole.

use std::io::{self, Read};

use serde::Serialize;

use crate::Error;
use crate::text;

/// The largest block read (the capture's are at most `snaplen` (≤ 65,535) plus 32 bytes).
pub const MAX_BLOCK: usize = 1 << 20;
/// The most interfaces a section may describe.
pub const MAX_INTERFACES: usize = 256;

const SECTION_HEADER: u32 = 0x0A0D_0D0A;
const INTERFACE_DESCRIPTION: u32 = 1;
const ENHANCED_PACKET: u32 = 6;
const BYTE_ORDER_MAGIC: u32 = 0x1A2B_3C4D;
const IF_NAME: u16 = 2;
const IF_TSRESOL: u16 = 9;

/// Byte order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    /// Little-endian (what the capture writes).
    Little,
    /// Big-endian.
    Big,
}

impl Order {
    fn u16(self, b: [u8; 2]) -> u16 {
        match self {
            Order::Little => u16::from_le_bytes(b),
            Order::Big => u16::from_be_bytes(b),
        }
    }

    fn u32(self, b: [u8; 4]) -> u32 {
        match self {
            Order::Little => u32::from_le_bytes(b),
            Order::Big => u32::from_be_bytes(b),
        }
    }
}

/// An interface's description.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Interface {
    /// The link type (1 Ethernet, 101 raw IP).
    pub link_type: u16,
    /// The most bytes kept per packet.
    pub snaplen: u32,
    /// Its name (hostile text, as recorded).
    pub name: Option<String>,
    /// Timestamp units per second.
    pub units_per_second: u64,
}

/// One block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Block<'a> {
    /// A new section, with its byte order.
    Section(Order),
    /// An interface's description.
    Interface(Interface),
    /// A packet.
    Packet {
        /// The interface's index in its section.
        interface: u32,
        /// The timestamp, in the interface's units.
        timestamp: u64,
        /// The bytes kept.
        data: &'a [u8],
        /// The length on the wire.
        original_len: u32,
    },
    /// A block of another type, skipped.
    Other(u32),
}

fn array<const N: usize>(bytes: &[u8], at: usize) -> Result<[u8; N], Error> {
    bytes
        .get(at..at.checked_add(N).ok_or(Error::Truncated)?)
        .and_then(|b| b.try_into().ok())
        .ok_or(Error::Truncated)
}

/// The byte order a Section Header Block declares, from its first 12 bytes.
fn section_order(bytes: &[u8]) -> Result<Order, Error> {
    let magic: [u8; 4] = array(bytes, 8)?;
    if u32::from_le_bytes(magic) == BYTE_ORDER_MAGIC {
        Ok(Order::Little)
    } else if u32::from_be_bytes(magic) == BYTE_ORDER_MAGIC {
        Ok(Order::Big)
    } else {
        Err(Error::Malformed("byte-order magic"))
    }
}

/// The type and total length of the block at the start of `bytes` (a section header sets the
/// order it is read in).
pub fn block_header(bytes: &[u8], order: Option<Order>) -> Result<(u32, usize, Order), Error> {
    let kind_bytes: [u8; 4] = array(bytes, 0)?;
    let order = if u32::from_le_bytes(kind_bytes) == SECTION_HEADER {
        section_order(bytes)?
    } else {
        order.ok_or(Error::Malformed("no section header"))?
    };
    let kind = order.u32(kind_bytes);
    let total =
        usize::try_from(order.u32(array(bytes, 4)?)).map_err(|_| Error::TooLarge("block"))?;
    if total > MAX_BLOCK {
        return Err(Error::TooLarge("block"));
    }
    if total < 12 || total % 4 != 0 {
        return Err(Error::Malformed("block length"));
    }
    Ok((kind, total, order))
}

/// Reads the block at the start of `bytes`; returns it and its length.
pub fn parse_block(bytes: &[u8], order: Option<Order>) -> Result<(Block<'_>, usize), Error> {
    let (kind, total, order) = block_header(bytes, order)?;
    let block = bytes.get(..total).ok_or(Error::Truncated)?;
    let trailer: [u8; 4] = array(block, total.saturating_sub(4))?;
    if usize::try_from(order.u32(trailer)).ok() != Some(total) {
        return Err(Error::Malformed("trailing length"));
    }
    let body = block
        .get(8..total.saturating_sub(4))
        .ok_or(Error::Truncated)?;
    let parsed = match kind {
        SECTION_HEADER => Block::Section(order),
        INTERFACE_DESCRIPTION => Block::Interface(interface(body, order)?),
        ENHANCED_PACKET => {
            let interface = order.u32(array(body, 0)?);
            let high = order.u32(array(body, 4)?);
            let low = order.u32(array(body, 8)?);
            let captured = usize::try_from(order.u32(array(body, 12)?))
                .map_err(|_| Error::TooLarge("packet"))?;
            let original_len = order.u32(array(body, 16)?);
            let data = body
                .get(20..20usize.checked_add(captured).ok_or(Error::Truncated)?)
                .ok_or(Error::Malformed("captured length"))?;
            Block::Packet {
                interface,
                timestamp: (u64::from(high) << 32) | u64::from(low),
                data,
                original_len,
            }
        }
        other => Block::Other(other),
    };
    Ok((parsed, total))
}

fn interface(body: &[u8], order: Order) -> Result<Interface, Error> {
    let link_type = order.u16(array(body, 0)?);
    let snaplen = order.u32(array(body, 4)?);
    let mut interface = Interface {
        link_type,
        snaplen,
        name: None,
        units_per_second: 1_000_000,
    };
    let mut options = body.get(8..).unwrap_or_default();
    while options.len() >= 4 {
        let code = order.u16(array(options, 0)?);
        let length = usize::from(order.u16(array(options, 2)?));
        if code == 0 {
            break;
        }
        let value = options
            .get(4..4usize.checked_add(length).ok_or(Error::Truncated)?)
            .ok_or(Error::Truncated)?;
        match code {
            IF_NAME => interface.name = Some(text(value.strip_suffix(&[0]).unwrap_or(value))),
            IF_TSRESOL => {
                let r = *value.first().ok_or(Error::Truncated)?;
                interface.units_per_second = if r & 0x80 == 0 {
                    10u64
                        .checked_pow(u32::from(r))
                        .ok_or(Error::Malformed("timestamp resolution"))?
                } else {
                    1u64.checked_shl(u32::from(r & 0x7f))
                        .ok_or(Error::Malformed("timestamp resolution"))?
                };
                if interface.units_per_second == 0 {
                    return Err(Error::Malformed("timestamp resolution"));
                }
            }
            _ => {}
        }
        let padded = length.checked_next_multiple_of(4).ok_or(Error::Truncated)?;
        options = options
            .get(4usize.checked_add(padded).ok_or(Error::Truncated)?..)
            .unwrap_or_default();
    }
    Ok(interface)
}

/// A packet read from a file, with its interface's details.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    /// The interface's link type.
    pub link_type: u16,
    /// The time, in microseconds since the Unix epoch.
    pub micros: u64,
    /// The bytes kept.
    pub data: Vec<u8>,
    /// The length on the wire.
    pub original_len: u32,
}

/// Why a stream couldn't be read.
#[derive(Debug)]
pub enum ReadError {
    /// The source failed.
    Io(io::Error),
    /// The bytes aren't pcapng.
    Format(Error),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::Io(e) => write!(f, "{e}"),
            ReadError::Format(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ReadError {}

/// Reads packets from a pcapng stream.
pub struct Reader<R> {
    inner: R,
    order: Option<Order>,
    interfaces: Vec<Interface>,
    buffer: Vec<u8>,
    done: bool,
}

impl<R: Read> Reader<R> {
    /// A reader of `inner`.
    pub fn new(inner: R) -> Reader<R> {
        Reader {
            inner,
            order: None,
            interfaces: Vec::new(),
            buffer: Vec::new(),
            done: false,
        }
    }

    /// The next packet; `None` at the end. After an error the reader returns `None`.
    pub fn next_packet(&mut self) -> Option<Result<Packet, ReadError>> {
        if self.done {
            return None;
        }
        let result = self.read_packet();
        if !matches!(result, Ok(Some(_))) {
            self.done = true;
        }
        result.transpose()
    }

    fn read_packet(&mut self) -> Result<Option<Packet>, ReadError> {
        loop {
            let mut header = [0u8; 12];
            match read_full(&mut self.inner, &mut header) {
                Ok(0) => return Ok(None),
                Ok(12) => {}
                Ok(_) => return Err(ReadError::Format(Error::Truncated)),
                Err(e) => return Err(ReadError::Io(e)),
            }
            let (_, total, order) = block_header(&header, self.order).map_err(ReadError::Format)?;
            self.buffer.clear();
            self.buffer.extend_from_slice(&header);
            let rest = total.saturating_sub(header.len());
            let start = self.buffer.len();
            self.buffer.resize(start.saturating_add(rest), 0);
            let tail = self.buffer.get_mut(start..).unwrap_or_default();
            match read_full(&mut self.inner, tail) {
                Ok(n) if n == rest => {}
                Ok(_) => return Err(ReadError::Format(Error::Truncated)),
                Err(e) => return Err(ReadError::Io(e)),
            }
            let (block, _) = parse_block(&self.buffer, Some(order)).map_err(ReadError::Format)?;
            match block {
                Block::Section(order) => {
                    self.order = Some(order);
                    self.interfaces.clear();
                }
                Block::Interface(interface) => {
                    if self.interfaces.len() >= MAX_INTERFACES {
                        return Err(ReadError::Format(Error::TooLarge("interfaces")));
                    }
                    self.interfaces.push(interface);
                }
                Block::Packet {
                    interface,
                    timestamp,
                    data,
                    original_len,
                } => {
                    let described = usize::try_from(interface)
                        .ok()
                        .and_then(|i| self.interfaces.get(i))
                        .ok_or(ReadError::Format(Error::Malformed("interface")))?;
                    let micros = u128::from(timestamp)
                        .saturating_mul(1_000_000)
                        .checked_div(u128::from(described.units_per_second))
                        .and_then(|m| u64::try_from(m).ok())
                        .ok_or(ReadError::Format(Error::Malformed("timestamp")))?;
                    return Ok(Some(Packet {
                        link_type: described.link_type,
                        micros,
                        data: data.to_vec(),
                        original_len,
                    }));
                }
                Block::Other(_) => {}
            }
        }
    }
}

/// Reads until `buf` is full or the source ends; returns how many bytes were read.
fn read_full(source: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0usize;
    while let Some(rest) = buf.get_mut(filled..).filter(|r| !r.is_empty()) {
        match source.read(rest) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use super::*;

    fn pad(buf: &mut Vec<u8>) {
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
    }

    fn block(out: &mut Vec<u8>, kind: u32, body: &[u8]) {
        let total = u32::try_from(body.len() + 12).unwrap();
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(&total.to_le_bytes());
    }

    /// A file as the capture writes it (crates/capture/src/pcapng.rs), with `packets` on one
    /// interface of `link_type`.
    pub(crate) fn file(link_type: u16, packets: &[(u64, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut body = BYTE_ORDER_MAGIC.to_le_bytes().to_vec();
        body.extend_from_slice(&[1, 0, 0, 0]);
        body.extend_from_slice(&u64::MAX.to_le_bytes());
        body.extend_from_slice(&[4, 0, 7, 0]);
        body.extend_from_slice(b"driveby");
        pad(&mut body);
        body.extend_from_slice(&[0, 0, 0, 0]);
        block(&mut out, SECTION_HEADER, &body);
        let mut body = link_type.to_le_bytes().to_vec();
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&256u32.to_le_bytes());
        body.extend_from_slice(&[2, 0, 4, 0]);
        body.extend_from_slice(b"eth0");
        body.extend_from_slice(&[9, 0, 1, 0, 6]);
        pad(&mut body);
        body.extend_from_slice(&[0, 0, 0, 0]);
        block(&mut out, INTERFACE_DESCRIPTION, &body);
        for (micros, data) in packets {
            let mut body = 0u32.to_le_bytes().to_vec();
            body.extend_from_slice(&u32::try_from(micros >> 32).unwrap().to_le_bytes());
            body.extend_from_slice(&u32::try_from(micros & 0xffff_ffff).unwrap().to_le_bytes());
            body.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
            body.extend_from_slice(&u32::try_from(data.len() + 100).unwrap().to_le_bytes());
            body.extend_from_slice(data);
            pad(&mut body);
            block(&mut out, ENHANCED_PACKET, &body);
        }
        out
    }

    #[test]
    fn reads_the_captures_format() {
        let bytes = file(1, &[(1_766_000_000_123_456, b"abc"), (5_000_000_000, b"")]);
        let mut reader = Reader::new(&bytes[..]);
        let first = reader.next_packet().unwrap().unwrap();
        assert_eq!(first.link_type, 1);
        assert_eq!(first.micros, 1_766_000_000_123_456);
        assert_eq!(first.data, b"abc");
        assert_eq!(first.original_len, 103);
        let second = reader.next_packet().unwrap().unwrap();
        assert_eq!(second.micros, 5_000_000_000);
        assert!(reader.next_packet().is_none());
    }

    #[test]
    fn interface_details() {
        let bytes = file(101, &[]);
        let (block, length) = parse_block(&bytes, None).unwrap();
        assert_eq!(block, Block::Section(Order::Little));
        let (block, _) = parse_block(&bytes[length..], Some(Order::Little)).unwrap();
        let Block::Interface(i) = block else {
            panic!("{block:?}")
        };
        assert_eq!(
            (i.link_type, i.snaplen, i.name.as_deref()),
            (101, 256, Some("eth0"))
        );
        assert_eq!(i.units_per_second, 1_000_000);
    }

    #[test]
    fn errors_end_the_stream() {
        let bytes = file(1, &[(1, b"abcdef")]);
        // Cut inside the packet block.
        let mut reader = Reader::new(&bytes[..bytes.len() - 3]);
        assert!(matches!(
            reader.next_packet(),
            Some(Err(ReadError::Format(Error::Truncated)))
        ));
        assert!(reader.next_packet().is_none());
        // A packet before any interface.
        let (_, section) = parse_block(&bytes, None).unwrap();
        let (_, described) = parse_block(&bytes[section..], Some(Order::Little)).unwrap();
        let mut no_interface = bytes[..section].to_vec();
        no_interface.extend_from_slice(&bytes[section + described..]);
        let mut reader = Reader::new(&no_interface[..]);
        assert!(reader.next_packet().unwrap().is_err());
        // Not pcapng.
        let mut reader = Reader::new(&b"GET / HTTP/1.1\r\n\r\n"[..]);
        assert!(reader.next_packet().unwrap().is_err());
    }

    proptest::proptest! {
        #[test]
        fn never_panics(bytes: Vec<u8>) {
            let mut reader = Reader::new(&bytes[..]);
            for _ in 0..1000 {
                if reader.next_packet().is_none() {
                    break;
                }
            }
            let _ = parse_block(&bytes, Some(Order::Big));
        }

        #[test]
        fn corrupted_files_never_panic(at in 0usize..200, byte: u8) {
            let mut bytes = file(1, &[(1, b"abcdef"), (2, b"ghij")]);
            let i = at % bytes.len();
            bytes[i] = byte;
            let mut reader = Reader::new(&bytes[..]);
            while reader.next_packet().is_some() {}
        }
    }
}
