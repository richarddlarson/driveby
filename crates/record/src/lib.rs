//! DriveBy's record format (spec 09 §2–4, D-016): the event types, the schema version, segment
//! names and their time arithmetic, the writer the sensors append with, and the reader the
//! reporter reads with.
//!
//! The writer side is part of the sensors' attack surface (spec 17), so it stays minimal and uses
//! only `std` for time.

#![deny(clippy::indexing_slicing)]

pub mod event;
pub mod name;
pub mod reader;
pub mod schema;
pub mod time;
pub mod writer;

pub use event::Event;
pub use name::{FileState, SegmentName, SensorId, Source};
pub use reader::{ReadCounts, ReadError, SegmentReader};
pub use time::{Micros, Segment, SegmentLength, now_micros};
pub use writer::{JsonlWriter, SegmentFiles, WriteError};

/// The record schema's major version, written as `v` in every event (spec 09 §2).
pub const SCHEMA_VERSION: u32 = 1;
