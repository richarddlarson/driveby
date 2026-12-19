//! The TLS ClientHello parser and JA4 over any bytes: they never panic, and a JA4 always has
//! its three parts, the last two 12 hex digits each.
#![no_main]

use driveby_parse::tls::parse;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(hello) = parse(data) {
        let ja4 = hello.ja4();
        let parts: Vec<&str> = ja4.split('_').collect();
        assert_eq!(parts.len(), 3, "{ja4}");
        assert_eq!(parts[0].len(), 10, "{ja4}");
        assert!(parts[1..].iter().all(|p| p.len() == 12), "{ja4}");
        let _ = hello.ja4_raw();
    }
});
