//! Payload extraction over any bytes: it never panics, keeps its bounds, and a defanged URL never
//! still reads as `http://`.
#![no_main]

use driveby_parse::extract::{MAX_ITEMS, defang, find};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let found = find(data);
    assert!(found.urls.len() <= MAX_ITEMS);
    assert!(found.commands.len() <= MAX_ITEMS);
    assert!(found.addresses.len() <= MAX_ITEMS);
    for url in &found.urls {
        let shown = defang(url).to_ascii_lowercase();
        assert!(!shown.starts_with("http://") && !shown.starts_with("https://"), "{shown}");
    }
});
