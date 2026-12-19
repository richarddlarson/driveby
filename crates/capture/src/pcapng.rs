//! The pcapng writer (spec 09 §2, D-024): each segment file starts with a Section Header Block and
//! one Interface Description Block per interface, then holds one Enhanced Packet Block per packet.
//! It writes only what it is given, little-endian, with microsecond timestamps.

/// One interface's description.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    /// Its name (`if_name`).
    pub name: String,
    /// The pcapng link type of its frames.
    pub link_type: u16,
    /// The most bytes kept per packet.
    pub snaplen: u32,
}

const SECTION_HEADER: u32 = 0x0A0D_0D0A;
const INTERFACE_DESCRIPTION: u32 = 1;
const ENHANCED_PACKET: u32 = 6;
const BYTE_ORDER_MAGIC: u32 = 0x1A2B_3C4D;

const OPT_END: u16 = 0;
const SHB_USERAPPL: u16 = 4;
const IF_NAME: u16 = 2;
const IF_TSRESOL: u16 = 9;

fn pad(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

fn option(buf: &mut Vec<u8>, code: u16, value: &[u8]) {
    buf.extend_from_slice(&code.to_le_bytes());
    buf.extend_from_slice(&u16::try_from(value.len()).unwrap_or(u16::MAX).to_le_bytes());
    buf.extend_from_slice(value.get(..usize::from(u16::MAX)).unwrap_or(value));
    pad(buf);
}

/// Wraps a block body in its type and both length fields.
fn block(out: &mut Vec<u8>, kind: u32, body: &[u8]) {
    let total = u32::try_from(body.len() + 12).unwrap_or(u32::MAX);
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&total.to_le_bytes());
}

/// The bytes every capture segment starts with.
#[must_use]
pub fn header(application: &str, interfaces: &[Interface]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut body = Vec::new();
    body.extend_from_slice(&BYTE_ORDER_MAGIC.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    // Section length: not given.
    body.extend_from_slice(&u64::MAX.to_le_bytes());
    option(&mut body, SHB_USERAPPL, application.as_bytes());
    option(&mut body, OPT_END, &[]);
    block(&mut out, SECTION_HEADER, &body);
    for interface in interfaces {
        let mut body = Vec::new();
        body.extend_from_slice(&interface.link_type.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&interface.snaplen.to_le_bytes());
        option(&mut body, IF_NAME, interface.name.as_bytes());
        // Microseconds (10^-6).
        option(&mut body, IF_TSRESOL, &[6]);
        option(&mut body, OPT_END, &[]);
        block(&mut out, INTERFACE_DESCRIPTION, &body);
    }
    out
}

/// Appends one packet: `data` is what was kept, `original` its length on the wire.
pub fn packet(out: &mut Vec<u8>, interface: u32, micros: u64, data: &[u8], original: u32) {
    let mut body = Vec::with_capacity(20 + data.len() + 3);
    body.extend_from_slice(&interface.to_le_bytes());
    body.extend_from_slice(&u32::try_from(micros >> 32).unwrap_or(0).to_le_bytes());
    body.extend_from_slice(
        &u32::try_from(micros & 0xffff_ffff)
            .unwrap_or(0)
            .to_le_bytes(),
    );
    body.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
    body.extend_from_slice(&original.to_le_bytes());
    body.extend_from_slice(data);
    pad(&mut body);
    block(out, ENHANCED_PACKET, &body);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Splits a file into (type, body) blocks, checking both length fields of each.
    fn blocks(mut bytes: &[u8]) -> Vec<(u32, Vec<u8>)> {
        let mut out = Vec::new();
        while !bytes.is_empty() {
            let kind = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
            let total = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
            assert_eq!(total % 4, 0);
            let trailer = u32::from_le_bytes(bytes[total - 4..total].try_into().unwrap()) as usize;
            assert_eq!(total, trailer);
            out.push((kind, bytes[8..total - 4].to_vec()));
            bytes = &bytes[total..];
        }
        out
    }

    #[test]
    fn a_file_is_well_formed() {
        let interfaces = [
            Interface {
                name: "eth0".into(),
                link_type: 1,
                snaplen: 256,
            },
            Interface {
                name: "wg0".into(),
                link_type: 101,
                snaplen: 256,
            },
        ];
        let mut file = header("driveby-capture 0.1.0", &interfaces);
        packet(&mut file, 1, 1_797_603_300_123_456, &[0xab; 5], 1500);
        let blocks = blocks(&file);
        assert_eq!(blocks.len(), 4);
        assert_eq!(blocks[0].0, SECTION_HEADER);
        assert_eq!(&blocks[0].1[..4], &[0x4d, 0x3c, 0x2b, 0x1a]);
        assert_eq!(
            (blocks[1].0, &blocks[1].1[..2]),
            (INTERFACE_DESCRIPTION, &[1, 0][..])
        );
        assert_eq!(&blocks[2].1[..2], &[101, 0]);
        let (kind, epb) = &blocks[3];
        assert_eq!(*kind, ENHANCED_PACKET);
        let word = |i: usize| u32::from_le_bytes(epb[i * 4..i * 4 + 4].try_into().unwrap());
        assert_eq!(word(0), 1);
        assert_eq!(
            (u64::from(word(1)) << 32) | u64::from(word(2)),
            1_797_603_300_123_456
        );
        assert_eq!((word(3), word(4)), (5, 1500));
        assert_eq!(&epb[20..25], &[0xab; 5]);
        // 20 bytes of fields, then 5 bytes of data padded to 8.
        assert_eq!(epb.len(), 28);
    }
}
