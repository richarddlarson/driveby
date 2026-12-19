//! The HTTP request-head parser over any bytes: it never panics, keeps at most its maximum of
//! headers, and its header-order fingerprint is always 12 hex digits.
#![no_main]

use driveby_parse::http::{MAX_HEADERS, parse};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(request) = parse(data) {
        assert!(request.headers.len() <= MAX_HEADERS);
        assert_eq!(request.header_order.len(), 12);
        assert!(request.body_len <= data.len());
    }
});
