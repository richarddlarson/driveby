//! UTC time arithmetic with `std` only (spec 05 §5): segment lengths, segments, and the civil date
//! and time of a segment's start, which name its folder and file (spec 09 §3–4).

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// Microseconds since the Unix epoch, UTC: every time in a record (spec 09 §2).
pub type Micros = u64;

/// One second in microseconds.
pub const MICROS_PER_SECOND: Micros = 1_000_000;

/// The current wall-clock time in microseconds since the Unix epoch. A clock set before 1970 reads
/// as the epoch itself.
pub fn now_micros() -> Micros {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
}

/// A segment length (D-015): one of the divisors of an hour that the folder schema allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SegmentLength {
    /// One minute.
    M1,
    /// Five minutes (the default).
    M5,
    /// Ten minutes.
    M10,
    /// Fifteen minutes.
    M15,
    /// Thirty minutes.
    M30,
    /// Sixty minutes.
    M60,
}

impl SegmentLength {
    /// Every allowed length, shortest first.
    pub const ALL: [SegmentLength; 6] = [
        SegmentLength::M1,
        SegmentLength::M5,
        SegmentLength::M10,
        SegmentLength::M15,
        SegmentLength::M30,
        SegmentLength::M60,
    ];

    /// The length in minutes.
    pub const fn minutes(self) -> u32 {
        match self {
            SegmentLength::M1 => 1,
            SegmentLength::M5 => 5,
            SegmentLength::M10 => 10,
            SegmentLength::M15 => 15,
            SegmentLength::M30 => 30,
            SegmentLength::M60 => 60,
        }
    }

    /// The length in microseconds.
    pub const fn micros(self) -> Micros {
        self.minutes() as Micros * 60 * MICROS_PER_SECOND
    }

    /// The label used in file names and the configuration: `1m`, `5m`, … `60m`.
    pub const fn label(self) -> &'static str {
        match self {
            SegmentLength::M1 => "1m",
            SegmentLength::M5 => "5m",
            SegmentLength::M10 => "10m",
            SegmentLength::M15 => "15m",
            SegmentLength::M30 => "30m",
            SegmentLength::M60 => "60m",
        }
    }

    /// The length with this label, if it is one of the allowed ones.
    pub fn from_label(label: &str) -> Option<SegmentLength> {
        SegmentLength::ALL.into_iter().find(|l| l.label() == label)
    }
}

impl fmt::Display for SegmentLength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// A segment: the period `[start, start + length)`, where `start` is a multiple of `length` since
/// midnight UTC (spec 09 §4). Every length divides a day, so that is also a multiple since the
/// epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Segment {
    start: Micros,
    length: SegmentLength,
}

impl Segment {
    /// The segment of this length that contains `time`.
    pub const fn containing(time: Micros, length: SegmentLength) -> Segment {
        Segment {
            start: time - time % length.micros(),
            length,
        }
    }

    /// The segment's first microsecond.
    pub const fn start(self) -> Micros {
        self.start
    }

    /// The first microsecond after the segment (saturating at the end of time).
    pub const fn end(self) -> Micros {
        self.start.saturating_add(self.length.micros())
    }

    /// The segment's length.
    pub const fn length(self) -> SegmentLength {
        self.length
    }

    /// Whether `time` falls inside the segment.
    pub const fn contains(self, time: Micros) -> bool {
        time >= self.start && time < self.end()
    }

    /// The UTC date and time of the segment's start.
    pub fn start_utc(self) -> UtcMinute {
        UtcMinute::from_micros(self.start)
    }
}

/// A UTC date and time to the minute, as written in folder and file names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcMinute {
    /// The year (1970 or later).
    pub year: u32,
    /// The month, 1–12.
    pub month: u32,
    /// The day of the month, 1–31.
    pub day: u32,
    /// The hour, 0–23.
    pub hour: u32,
    /// The minute, 0–59.
    pub minute: u32,
}

impl UtcMinute {
    /// The UTC date and time containing `time`.
    pub fn from_micros(time: Micros) -> UtcMinute {
        let seconds = time / MICROS_PER_SECOND;
        let days = seconds / 86_400;
        let of_day = seconds % 86_400;
        let (year, month, day) = civil_from_days(days);
        UtcMinute {
            year,
            month,
            day,
            // Both are below 24 and 60, so the conversions can't fail.
            hour: u32::try_from(of_day / 3_600).unwrap_or(0),
            minute: u32::try_from(of_day % 3_600 / 60).unwrap_or(0),
        }
    }

    /// The first microsecond of this minute, or `None` if the fields don't name a real minute
    /// (or one before 1970).
    pub fn to_micros(self) -> Option<Micros> {
        if self.year < 1970
            || !(1..=12).contains(&self.month)
            || self.day < 1
            || self.day > days_in_month(self.year, self.month)
            || self.hour > 23
            || self.minute > 59
        {
            return None;
        }
        let days = days_from_civil(self.year, self.month, self.day);
        let seconds = days
            .checked_mul(86_400)?
            .checked_add(u64::from(self.hour) * 3_600 + u64::from(self.minute) * 60)?;
        seconds.checked_mul(MICROS_PER_SECOND)
    }
}

/// Whether `year` is a leap year in the Gregorian calendar.
pub const fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

/// The number of days in a month (1–12) of a year; 0 for a month out of range.
pub const fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

// Howard Hinnant's `civil_from_days` and `days_from_civil`, for days since 1970-01-01 (never
// negative here). The era arithmetic uses years counted from March, so February's leap day is
// the last day of the year.
fn civil_from_days(days: u64) -> (u32, u32, u32) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (
        u32::try_from(year).unwrap_or(u32::MAX),
        u32::try_from(month).unwrap_or(1),
        u32::try_from(day).unwrap_or(1),
    )
}

fn days_from_civil(year: u32, month: u32, day: u32) -> u64 {
    let year = u64::from(year) - u64::from(month <= 2);
    let era = year / 400;
    let yoe = year % 400;
    let month = u64::from(month);
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(year: u32, month: u32, day: u32, hour: u32, minute: u32) -> Micros {
        UtcMinute {
            year,
            month,
            day,
            hour,
            minute,
        }
        .to_micros()
        .unwrap()
    }

    #[test]
    fn known_dates() {
        assert_eq!(at(1970, 1, 1, 0, 0), 0);
        // 2026-12-18T14:15:00Z, checked with `date -u -d @1797603300`.
        assert_eq!(at(2026, 12, 18, 14, 15), 1_797_603_300 * MICROS_PER_SECOND);
        assert_eq!(at(2000, 3, 1, 0, 0), 951_868_800 * MICROS_PER_SECOND);
    }

    #[test]
    fn every_day_round_trips_through_four_centuries() {
        let mut expected = UtcMinute {
            year: 1970,
            month: 1,
            day: 1,
            hour: 0,
            minute: 0,
        };
        for days in 0..(400 * 366) {
            let time = days * 86_400 * MICROS_PER_SECOND;
            assert_eq!(UtcMinute::from_micros(time), expected, "day {days}");
            assert_eq!(expected.to_micros(), Some(time));
            expected.day += 1;
            if expected.day > days_in_month(expected.year, expected.month) {
                expected.day = 1;
                expected.month += 1;
                if expected.month > 12 {
                    expected.month = 1;
                    expected.year += 1;
                }
            }
        }
    }

    #[test]
    fn leap_years_and_month_ends() {
        assert!(is_leap_year(2000) && is_leap_year(2028) && !is_leap_year(2100));
        assert_eq!(days_in_month(2028, 2), 29);
        assert_eq!(days_in_month(2100, 2), 28);
        assert_eq!(UtcMinute::from_micros(at(2028, 2, 29, 23, 59)).day, 29);
        assert_eq!(
            UtcMinute {
                year: 2027,
                month: 2,
                day: 29,
                hour: 0,
                minute: 0
            }
            .to_micros(),
            None
        );
        assert_eq!(
            UtcMinute {
                year: 2026,
                month: 13,
                day: 1,
                hour: 0,
                minute: 0
            }
            .to_micros(),
            None
        );
    }

    #[test]
    fn segments_align_to_clock_time() {
        let time = at(2026, 12, 18, 14, 17) + 42 * MICROS_PER_SECOND;
        let segment = Segment::containing(time, SegmentLength::M5);
        assert_eq!(segment.start(), at(2026, 12, 18, 14, 15));
        assert_eq!(segment.end(), at(2026, 12, 18, 14, 20));
        assert!(segment.contains(time) && !segment.contains(segment.end()));
        let hour = Segment::containing(time, SegmentLength::M60);
        assert_eq!(hour.start_utc().minute, 0);
        for length in SegmentLength::ALL {
            assert_eq!(SegmentLength::from_label(length.label()), Some(length));
            assert_eq!(60 % length.minutes(), 0);
            let s = Segment::containing(time, length);
            assert_eq!(s.start_utc().minute % length.minutes(), 0);
        }
        assert_eq!(SegmentLength::from_label("7m"), None);
    }
}
