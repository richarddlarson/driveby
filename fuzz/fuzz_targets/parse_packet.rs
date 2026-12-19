//! The packet-header parser over any bytes, as Ethernet and as raw IP, and the TCP option
//! reader: they never panic.
#![no_main]

use driveby_parse::packet::{Frame, LINK_ETHERNET, LINK_RAW, options, parse, tells};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for link in [LINK_ETHERNET, LINK_RAW] {
        if let Ok(Frame::Ip(headers)) = parse(link, data) {
            let _ = tells(&headers);
        }
    }
    assert!(options(data).len() <= data.len());
});
