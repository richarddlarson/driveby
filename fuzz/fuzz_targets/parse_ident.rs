//! The protocol identifiers over any bytes, as TCP and as UDP: they never panic, and a protocol
//! is only ever "none" for empty input.
#![no_main]

use driveby_parse::ident::{Protocol, Transport, identify};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for transport in [Transport::Tcp, Transport::Udp] {
        let protocol = identify(transport, data);
        assert_eq!(protocol == Protocol::Empty, data.is_empty());
        assert!(!protocol.name().is_empty());
    }
});
