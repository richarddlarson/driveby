//! The SSH identification and KEXINIT parser and HASSH over any bytes: they never panic, and a
//! HASSH is always 32 hex digits.
#![no_main]

use driveby_parse::ssh::parse;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(client) = parse(data) {
        assert!(client.identification.starts_with("SSH-"));
        if let Some(kexinit) = client.kexinit {
            assert_eq!(kexinit.hassh().len(), 32);
        }
    }
});
