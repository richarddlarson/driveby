//! `driveby dump` (spec 13 §2, D-039): the records of a period, safe for a terminal. Text shows one
//! header line per event and up to [`show::PREVIEW`] payload bytes, escaped; `--json` shows every
//! field as ASCII JSON, one event per line, with the sensor's id. Without a period it shows the
//! last 15 minutes. Events are in file order: segment by segment, each source's file in turn.

use std::fmt::Write as _;
use std::io::{self, BufWriter, Write};
use std::process::ExitCode;

use driveby_config::{Config, escape};
use driveby_record::{ReadError, SegmentReader, Source};
use jiff::Timestamp;

use crate::period::{self, Request};
use crate::rawdir::{self, Dir};
use crate::{data, show};

/// What `dump` was asked for.
pub struct Options<'a> {
    /// The period.
    pub request: Request<'a>,
    /// `--json`.
    pub json: bool,
    /// `--decode`.
    pub decode: bool,
}

/// What was read and what was left out, for the closing line.
#[derive(Default)]
struct Tally {
    files: u64,
    events: u64,
    skipped_lines: u64,
    refused: u64,
    packets: u64,
}

/// The report time zone, or why it can't be used.
pub fn time_zone(config: &Config) -> Result<jiff::tz::TimeZone, String> {
    let name = &config.reports.time_zone;
    jiff::tz::TimeZone::get(name).map_err(|_| {
        format!(
            "reports.time_zone: {} is not a known time zone (an IANA name such as \
             \"America/Chicago\", or \"UTC\")",
            escape(name)
        )
    })
}

/// `driveby dump`.
pub fn run(config: &Config, options: &Options<'_>) -> ExitCode {
    if options.decode {
        eprintln!("driveby dump: --decode comes with the protocol parsers (roadmap R-012)");
        return ExitCode::FAILURE;
    }
    let tz = match time_zone(config) {
        Ok(tz) => tz,
        Err(e) => {
            eprintln!("driveby dump: {e}");
            return ExitCode::from(2);
        }
    };
    let period = match period::resolve(&options.request, "15m", &tz, Timestamp::now()) {
        Ok(period) => period,
        Err(e) => {
            eprintln!("driveby dump: {}", escape(&e));
            return ExitCode::from(2);
        }
    };
    let (Some(start), Some(end)) = (period::micros(period.start), period::micros(period.end))
    else {
        eprintln!("driveby dump: periods start in 1970 or later");
        return ExitCode::from(2);
    };
    eprintln!("driveby dump: {}", period::show_period(period, &tz));
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    let mut tally = Tally::default();
    let result = dump(
        config,
        (start, end),
        options.json,
        &tz,
        &mut out,
        &mut tally,
    )
    .and_then(|()| out.flush());
    match result {
        Ok(()) => {}
        // A reader such as `head` that stops early isn't a failure.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("driveby dump: {}", escape(&e.to_string()));
            return ExitCode::FAILURE;
        }
    }
    let mut closing = format!("{} events from {} files", tally.events, tally.files);
    if tally.skipped_lines > 0 {
        let _ = write!(
            closing,
            "; {} unreadable lines skipped",
            tally.skipped_lines
        );
    }
    if tally.packets > 0 {
        let _ = write!(
            closing,
            "; {} packet capture files not shown (--decode, R-012)",
            tally.packets
        );
    }
    if tally.refused > 0 {
        let _ = write!(
            closing,
            "; {} files skipped as not DriveBy's (see the messages above)",
            tally.refused
        );
    }
    eprintln!("driveby dump: {closing}");
    ExitCode::SUCCESS
}

fn dump(
    config: &Config,
    (start, end): (u64, u64),
    json: bool,
    tz: &jiff::tz::TimeZone,
    out: &mut impl Write,
    tally: &mut Tally,
) -> io::Result<()> {
    let data_dir = &config.storage.data_dir;
    let in_context = |what: &str, e: io::Error| {
        let hint = if e.kind() == io::ErrorKind::PermissionDenied {
            " (run it as the driveby user, or root)"
        } else {
            ""
        };
        io::Error::new(e.kind(), format!("{what}: {e}{hint}"))
    };
    let sensors = data::sensors(data_dir)
        .map_err(|e| in_context(&data_dir.join("raw").display().to_string(), e))?;
    if sensors.is_empty() {
        return Ok(());
    }
    let raw = Dir::open(&data_dir.join("raw"))
        .map_err(|e| in_context(&data_dir.join("raw").display().to_string(), e))?;
    let sealer = Dir::open(data_dir)
        .and_then(|d| d.owner())
        .map_err(|e| in_context(&data_dir.display().to_string(), e))?;
    for (sensor, dir) in sensors {
        let files = data::between(&dir, start, end)
            .map_err(|e| in_context(&dir.display().to_string(), e))?;
        for file in files {
            if file.name.source == Source::Capture {
                tally.packets += 1;
                continue;
            }
            let shown = file.path.display().to_string();
            let opened = rawdir::hour_of(&raw, &sensor, &file.name)
                .and_then(|hour| rawdir::open_segment(&hour, &file.name, sealer));
            let input = match opened {
                Ok(input) => input,
                // Sealed since the folder was listed: its sealed name is listed next time.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                    eprintln!("driveby dump: skipped {}: {e}", escape(&shown));
                    tally.refused += 1;
                    continue;
                }
                Err(e) => return Err(in_context(&shown, e)),
            };
            tally.files += 1;
            for item in SegmentReader::new(input) {
                let event = match item {
                    Ok(event) => event,
                    Err(ReadError::Io(e)) => return Err(in_context(&shown, e)),
                    Err(_) => {
                        tally.skipped_lines += 1;
                        continue;
                    }
                };
                if event.ts() < start || event.ts() >= end {
                    continue;
                }
                tally.events += 1;
                if json {
                    let line = show::json_line(&event);
                    // `{"sensor":"<id>",` + the event's own fields; ids are [a-z0-9-] only.
                    writeln!(
                        out,
                        "{{\"sensor\":\"{}\",{}",
                        sensor.as_str(),
                        line.get(1..).unwrap_or_default()
                    )?;
                } else {
                    for line in show::text(&event, tz) {
                        writeln!(out, "{}  {line}", sensor.as_str())?;
                    }
                }
            }
        }
    }
    Ok(())
}
