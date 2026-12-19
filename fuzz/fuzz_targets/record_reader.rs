//! The record reader over any bytes: it never panics, returns at most one event per line, and
//! every event it returns writes back to JSON that reads as the same event.
#![no_main]

use driveby_record::SegmentReader;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut reader = SegmentReader::new(data);
    let mut events = 0u64;
    for result in reader.by_ref() {
        if let Ok(event) = result {
            events += 1;
            let line = serde_json::to_vec(&event).expect("an event serializes");
            let again: driveby_record::Event = serde_json::from_slice(&line).expect("and reads back");
            assert_eq!(again, event);
        }
    }
    let counts = reader.counts();
    assert_eq!(counts.events, events);
    let newlines = data.iter().filter(|&&b| b == b'\n').count() as u64;
    assert_eq!(counts.lines, newlines);
    assert!(counts.torn <= 1);
});
