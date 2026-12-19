//! Periods (spec 13 §2, D-040): `--last <duration>`, `--from <time> --to <time>`, and
//! `--period <unit> --at <time>`, resolved in the report time zone. `dump` reads events by their
//! exact times; reports, whose smallest unit is a segment, round out to whole segments (R-016).

use driveby_record::Micros;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::{RoundMode, Span, Timestamp, Unit, ZonedDateTime, ZonedDateTimeRound};

/// A half-open time range, `[start, end)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Period {
    /// The first instant.
    pub start: Timestamp,
    /// The instant just after the last.
    pub end: Timestamp,
}

/// How a period was asked for (the command line's `PeriodArgs`).
#[derive(Clone, Debug, Default)]
pub struct Request<'a> {
    /// `--last`.
    pub last: Option<&'a str>,
    /// `--from`.
    pub from: Option<&'a str>,
    /// `--to`.
    pub to: Option<&'a str>,
    /// `--period`.
    pub period: Option<&'a str>,
    /// `--at`.
    pub at: Option<&'a str>,
}

/// A duration as `--last` takes it: `15m`, `6h`, `3d`, `2w`, `1mo`, `1y`. Days, weeks, months, and
/// years are calendar units in the report time zone.
pub fn parse_duration(text: &str) -> Result<Span, String> {
    let bad = || format!("{text:?} is not a duration such as 15m, 6h, 3d, 2w, 1mo, or 1y");
    let at = text.find(|c: char| !c.is_ascii_digit()).ok_or_else(bad)?;
    let (number, unit) = text.split_at(at);
    let n: i64 = number.parse().map_err(|_| bad())?;
    if n == 0 {
        return Err(bad());
    }
    let span = match unit {
        "m" => Span::new().try_minutes(n),
        "h" => Span::new().try_hours(n),
        "d" => Span::new().try_days(n),
        "w" => Span::new().try_weeks(n),
        "mo" => Span::new().try_months(n),
        "y" => Span::new().try_years(n),
        _ => return Err(bad()),
    };
    span.map_err(|_| bad())
}

/// A time: RFC 3339 with an offset (`2026-12-18T14:00Z`; seconds may be left out), or a date
/// (`2026-12-18`) or local date and time (`2026-12-18T14:00`) in the report time zone.
pub fn parse_time(text: &str, tz: &TimeZone) -> Result<Timestamp, String> {
    if let Ok(t) = text.parse::<Timestamp>() {
        return Ok(t);
    }
    // A date and time first: the date parser also accepts one and drops the time.
    let local = if text.contains('T') {
        text.parse::<jiff::civil::DateTime>().ok()
    } else {
        text.parse::<Date>()
            .ok()
            .map(|date| date.to_datetime(jiff::civil::Time::midnight()))
    };
    let Some(local) = local else {
        return Err(format!(
            "{text:?} is not a time such as 2026-12-18T14:00Z or a date such as 2026-12-18"
        ));
    };
    local
        .to_zoned_datetime(tz.clone())
        .map(|z| z.timestamp())
        .map_err(|e| format!("{text:?}: {e}"))
}

/// The calendar period of `unit` that contains `at`, in `tz`: `15m`, `30m`, `1h`, `2h`, `3h`,
/// `4h`, `6h`, `12h`, `day`, `week` (from Monday), `month`, `quarter`, or `year`.
pub fn calendar(unit: &str, at: Timestamp, tz: &TimeZone) -> Result<Period, String> {
    let zoned = at.to_zoned_datetime(tz.clone());
    let fail = |e: jiff::Error| e.to_string();
    let minutes = |n: i64| -> Result<(ZonedDateTime, Span), String> {
        // Rounding counts in its own unit, which must divide the next one up.
        let (unit, increment) = if n < 60 {
            (Unit::Minute, n)
        } else {
            (Unit::Hour, n / 60)
        };
        let round = ZonedDateTimeRound::new()
            .smallest(unit)
            .increment(increment)
            .mode(RoundMode::Trunc);
        Ok((zoned.round(round).map_err(fail)?, Span::new().minutes(n)))
    };
    let (start, length) = match unit {
        "15m" => minutes(15)?,
        "30m" => minutes(30)?,
        "1h" => minutes(60)?,
        "2h" => minutes(120)?,
        "3h" => minutes(180)?,
        "4h" => minutes(240)?,
        "6h" => minutes(360)?,
        "12h" => minutes(720)?,
        "day" => (zoned.start_of_day().map_err(fail)?, Span::new().days(1)),
        "week" => {
            let back = i64::from(zoned.date().weekday().to_monday_zero_offset());
            let monday = zoned
                .start_of_day()
                .and_then(|d| d.checked_sub(Span::new().days(back)))
                .map_err(fail)?;
            (monday, Span::new().weeks(1))
        }
        "month" => (
            zoned
                .first_of_month()
                .and_then(|d| d.start_of_day())
                .map_err(fail)?,
            Span::new().months(1),
        ),
        "quarter" => {
            let first = (zoned.month() - 1) / 3 * 3 + 1;
            let start = zoned
                .with()
                .month(first)
                .day(1)
                .build()
                .and_then(|d| d.start_of_day())
                .map_err(fail)?;
            (start, Span::new().months(3))
        }
        "year" => (
            zoned
                .first_of_year()
                .and_then(|d| d.start_of_day())
                .map_err(fail)?,
            Span::new().years(1),
        ),
        _ => {
            return Err(format!(
                "{unit:?} is not a calendar period (15m, 30m, 1h, 2h, 3h, 4h, 6h, 12h, day, \
                 week, month, quarter, year)"
            ));
        }
    };
    let end = start.checked_add(length).map_err(fail)?;
    Ok(Period {
        start: start.timestamp(),
        end: end.timestamp(),
    })
}

/// The period a request names; `default` (a duration) when it names none.
pub fn resolve(
    request: &Request<'_>,
    default: &str,
    tz: &TimeZone,
    now: Timestamp,
) -> Result<Period, String> {
    let period = match (
        request.last,
        request.from,
        request.to,
        request.period,
        request.at,
    ) {
        (Some(last), None, None, None, None) => last_of(last, tz, now)?,
        (None, Some(from), Some(to), None, None) => Period {
            start: parse_time(from, tz)?,
            end: parse_time(to, tz)?,
        },
        (None, None, None, Some(unit), Some(at)) => calendar(unit, parse_time(at, tz)?, tz)?,
        (None, None, None, None, None) => last_of(default, tz, now)?,
        _ => {
            return Err(
                "give one period: --last, --from with --to, or --period with --at".to_owned(),
            );
        }
    };
    if period.end <= period.start {
        return Err("the period ends before it starts".to_owned());
    }
    Ok(period)
}

fn last_of(duration: &str, tz: &TimeZone, now: Timestamp) -> Result<Period, String> {
    let span = parse_duration(duration)?;
    let start = now
        .to_zoned_datetime(tz.clone())
        .checked_sub(span)
        .map_err(|e| e.to_string())?;
    Ok(Period {
        start: start.timestamp(),
        end: now,
    })
}

/// A time as the record format counts it, or `None` before 1970.
pub fn micros(t: Timestamp) -> Option<Micros> {
    Micros::try_from(t.as_microsecond()).ok()
}

/// A time for people, in the report time zone: `2026-12-18 08:00 CST`.
pub fn show(t: Timestamp, tz: &TimeZone) -> String {
    t.to_zoned_datetime(tz.clone())
        .strftime("%Y-%m-%d %H:%M %Z")
        .to_string()
}

/// A period for people: `2026-12-18 08:00 CST to 2026-12-18 08:15 CST`.
pub fn show_period(period: Period, tz: &TimeZone) -> String {
    format!("{} to {}", show(period.start, tz), show(period.end, tz))
}

/// Whether `unit` is shorter than a day.
pub fn sub_day(unit: &str) -> bool {
    unit.ends_with('m') || unit.ends_with('h')
}

/// Where a calendar report goes, below the reports folder (spec 12 §4, D-074):
/// `periods/day/2026/12/18.html`, `periods/week/2026-W51.html`, `periods/1h/2026/12/18/1400.html`.
/// Shorter-than-a-day periods are named by their local start; in the hour a clock is turned back
/// the name also carries the offset (`0100-0500`), so the two hours don't share a file.
pub fn calendar_path(unit: &str, start: Timestamp, tz: &TimeZone) -> String {
    let z = start.to_zoned_datetime(tz.clone());
    match unit {
        "day" => format!("periods/day/{}.html", z.strftime("%Y/%m/%d")),
        "week" => {
            let week = z.date().iso_week_date();
            format!("periods/week/{:04}-W{:02}.html", week.year(), week.week())
        }
        "month" => format!("periods/month/{}.html", z.strftime("%Y-%m")),
        "quarter" => format!(
            "periods/quarter/{:04}-Q{}.html",
            z.year(),
            (z.month() - 1) / 3 + 1
        ),
        "year" => format!("periods/year/{:04}.html", z.year()),
        _ => {
            let ambiguous = tz.to_ambiguous_timestamp(z.datetime()).is_ambiguous();
            let time = if ambiguous {
                // `-0500` from `-05:00`: the name keeps to letters, digits, and `-`.
                z.strftime("%H%M%z").to_string()
            } else {
                z.strftime("%H%M").to_string()
            };
            format!("periods/{unit}/{}/{time}.html", z.strftime("%Y/%m/%d"))
        }
    }
}

/// A calendar period for people: `Friday 18 December 2026`, `Week 51 of 2026`, `December 2026`,
/// `Q4 2026`, `2026`, or for shorter periods `2026-12-18 14:00 to 15:00 CST`.
pub fn calendar_label(unit: &str, period: Period, tz: &TimeZone) -> String {
    let z = period.start.to_zoned_datetime(tz.clone());
    match unit {
        "day" => z.strftime("%A %-d %B %Y").to_string(),
        "week" => {
            let week = z.date().iso_week_date();
            format!("Week {} of {}", week.week(), week.year())
        }
        "month" => z.strftime("%B %Y").to_string(),
        "quarter" => format!("Q{} {}", (z.month() - 1) / 3 + 1, z.year()),
        "year" => z.year().to_string(),
        _ => {
            let end = period.end.to_zoned_datetime(tz.clone());
            format!(
                "{} to {}",
                z.strftime("%Y-%m-%d %H:%M"),
                end.strftime("%H:%M %Z")
            )
        }
    }
}

/// A rolling window for people: `Last 24 hours`, `Last 7 days`, `All time`.
pub fn rolling_label(window: &str) -> String {
    if window == "all" {
        return "All time".to_owned();
    }
    let digits = window.bytes().take_while(u8::is_ascii_digit).count();
    let (n, unit) = window.split_at(digits);
    let word = match unit {
        "m" => "minute",
        "h" => "hour",
        "d" => "day",
        "w" => "week",
        "mo" => "month",
        _ => "year",
    };
    if n == "1" {
        format!("Last {word}")
    } else {
        format!("Last {n} {word}s")
    }
}

/// The period `duration` long that ends at `end`, in `tz`.
pub fn ending(duration: &str, end: Timestamp, tz: &TimeZone) -> Result<Period, String> {
    last_of(duration, tz, end)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    #[test]
    fn durations_parse() {
        assert_eq!(parse_duration("15m").unwrap().get_minutes(), 15);
        assert_eq!(parse_duration("2w").unwrap().get_weeks(), 2);
        assert_eq!(parse_duration("1mo").unwrap().get_months(), 1);
        for bad in ["", "15", "m", "0m", "15x", "-1h", "1.5h", "99999999999999y"] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn times_parse_in_the_report_time_zone() {
        let chicago = TimeZone::get("America/Chicago").unwrap();
        assert_eq!(
            parse_time("2026-12-18T14:00Z", &chicago).unwrap(),
            ts("2026-12-18T14:00:00Z")
        );
        assert_eq!(
            parse_time("2026-12-18", &chicago).unwrap(),
            ts("2026-12-18T06:00:00Z")
        );
        assert_eq!(
            parse_time("2026-07-04T09:30", &chicago).unwrap(),
            ts("2026-07-04T14:30:00Z")
        );
        assert!(parse_time("yesterday", &chicago).is_err());
    }

    #[test]
    fn calendar_periods_follow_the_time_zone() {
        let chicago = TimeZone::get("America/Chicago").unwrap();
        let at = ts("2026-12-18T05:20:00Z"); // 23:20 on Thursday the 17th in Chicago
        let p = |unit| calendar(unit, at, &chicago).unwrap();
        assert_eq!(p("15m").start, ts("2026-12-18T05:15:00Z"));
        assert_eq!(p("6h").start, ts("2026-12-18T00:00:00Z"));
        assert_eq!(
            p("day"),
            Period {
                start: ts("2026-12-17T06:00:00Z"),
                end: ts("2026-12-18T06:00:00Z"),
            }
        );
        assert_eq!(p("week").start, ts("2026-12-14T06:00:00Z"));
        assert_eq!(p("week").end, ts("2026-12-21T06:00:00Z"));
        assert_eq!(p("month").start, ts("2026-12-01T06:00:00Z"));
        assert_eq!(p("quarter").start, ts("2026-10-01T05:00:00Z"));
        assert_eq!(p("quarter").end, ts("2027-01-01T06:00:00Z"));
        assert_eq!(p("year").start, ts("2026-01-01T06:00:00Z"));
        // The spring-forward day in Chicago has 23 hours.
        let short = calendar("day", ts("2026-03-08T12:00:00Z"), &chicago).unwrap();
        assert_eq!(short.end.duration_since(short.start).as_hours(), 23);
        assert!(calendar("fortnight", at, &chicago).is_err());
    }

    #[test]
    fn calendar_reports_have_names_and_labels() {
        let chicago = TimeZone::get("America/Chicago").unwrap();
        let at = ts("2026-12-18T20:20:00Z"); // 14:20 on Friday the 18th in Chicago
        let p = |unit| calendar(unit, at, &chicago).unwrap();
        let path = |unit| calendar_path(unit, p(unit).start, &chicago);
        let label = |unit| calendar_label(unit, p(unit), &chicago);
        assert_eq!(path("day"), "periods/day/2026/12/18.html");
        assert_eq!(path("week"), "periods/week/2026-W51.html");
        assert_eq!(path("month"), "periods/month/2026-12.html");
        assert_eq!(path("quarter"), "periods/quarter/2026-Q4.html");
        assert_eq!(path("year"), "periods/year/2026.html");
        assert_eq!(path("1h"), "periods/1h/2026/12/18/1400.html");
        assert_eq!(path("15m"), "periods/15m/2026/12/18/1415.html");
        assert_eq!(label("day"), "Friday 18 December 2026");
        assert_eq!(label("week"), "Week 51 of 2026");
        assert_eq!(label("month"), "December 2026");
        assert_eq!(label("quarter"), "Q4 2026");
        assert_eq!(label("1h"), "2026-12-18 14:00 to 15:00 CST");
        // The first week of 2027 by ISO's count starts in 2026's last days.
        let new_year = calendar("week", ts("2027-01-01T12:00:00Z"), &chicago).unwrap();
        assert_eq!(
            calendar_path("week", new_year.start, &chicago),
            "periods/week/2026-W53.html"
        );
        // The clocks go back at 02:00 on 1 November 2026: 01:00 happens twice.
        let first = calendar("1h", ts("2026-11-01T06:30:00Z"), &chicago).unwrap();
        let second = calendar("1h", ts("2026-11-01T07:30:00Z"), &chicago).unwrap();
        assert_eq!(
            calendar_path("1h", first.start, &chicago),
            "periods/1h/2026/11/01/0100-0500.html"
        );
        assert_eq!(
            calendar_path("1h", second.start, &chicago),
            "periods/1h/2026/11/01/0100-0600.html"
        );
        assert_eq!(rolling_label("24h"), "Last 24 hours");
        assert_eq!(rolling_label("1mo"), "Last month");
        assert_eq!(rolling_label("all"), "All time");
    }

    #[test]
    fn requests_resolve() {
        let utc = TimeZone::UTC;
        let now = ts("2026-12-18T14:07:30Z");
        let request = |last, from, to| Request {
            last,
            from,
            to,
            ..Request::default()
        };
        let p = resolve(&request(Some("15m"), None, None), "1h", &utc, now).unwrap();
        assert_eq!(p.start, ts("2026-12-18T13:52:30Z"));
        let default = resolve(&Request::default(), "1h", &utc, now).unwrap();
        assert_eq!(default.end, now);
        assert!(
            resolve(
                &request(None, Some("2026-12-18T15:00Z"), Some("2026-12-18T14:00Z")),
                "1h",
                &utc,
                now
            )
            .is_err()
        );
        assert!(
            resolve(
                &request(Some("1h"), Some("2026-12-18"), None),
                "1h",
                &utc,
                now
            )
            .is_err()
        );
    }
}
