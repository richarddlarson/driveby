//! DriveBy's record format (spec 09 §2–4, D-016): the event types, the schema version, segment
//! names and their time arithmetic, the `SegmentWriter` the sensors append with, and the
//! `SegmentReader` the reporter reads with.
//!
//! Only the constants exist so far; the rest arrives with R-004. The writer side is part of the
//! sensors' attack surface (spec 17), so it stays minimal and uses only `std` for time.

#![deny(clippy::indexing_slicing)]

/// The record schema's major version, written as `v` in every event (spec 09 §2).
pub const SCHEMA_VERSION: u32 = 1;

/// The allowed segment lengths, in minutes (D-015): divisors of an hour, so segments align to
/// clock time.
pub const SEGMENT_MINUTES: [u32; 6] = [1, 5, 10, 15, 30, 60];

/// The default segment length, in minutes (D-015).
pub const DEFAULT_SEGMENT_MINUTES: u32 = 5;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_segment_length_divides_an_hour() {
        for minutes in SEGMENT_MINUTES {
            assert_eq!(60 % minutes, 0, "{minutes}");
        }
        assert!(SEGMENT_MINUTES.contains(&DEFAULT_SEGMENT_MINUTES));
    }
}
