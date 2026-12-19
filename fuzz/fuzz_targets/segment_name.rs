//! Segment file names: whatever parses writes back to exactly the same name, so the reporter only
//! ever acts on names the sensors could have written.
#![no_main]

use driveby_record::SegmentName;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Some(name) = SegmentName::parse(text) {
            assert_eq!(name.file_name(), text);
            assert!(!text.contains('/'));
        }
    }
});
