//! The pcapng reader over any bytes: it never panics, ends after an error, and never returns a
//! packet larger than the input.
#![no_main]

use driveby_parse::pcapng::{Order, Reader, parse_block};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut reader = Reader::new(data);
    let mut failed = false;
    while let Some(item) = reader.next_packet() {
        assert!(!failed, "a packet after an error");
        match item {
            Ok(packet) => assert!(packet.data.len() <= data.len()),
            Err(_) => failed = true,
        }
    }
    for order in [None, Some(Order::Little), Some(Order::Big)] {
        if let Ok((_, length)) = parse_block(data, order) {
            assert!(length <= data.len());
        }
    }
});
