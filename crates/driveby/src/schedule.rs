//! `driveby schedule` (spec 13 §2, 16 §3; D-032, D-074): the timers, for containers, where there
//! is no systemd. A foreground loop that runs `driveby run` 20 seconds after each segment
//! boundary, and the feed update when it starts and then once a day, at a minute of the day fixed
//! by the sensor's id (so sensors don't all ask the publishers at once, as the systemd timer's
//! `FixedRandomDelay` does).

use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::process::ExitCode;
use std::time::Duration;

use driveby_config::Config;
use driveby_record::{Micros, now_micros};

const SECOND: Micros = 1_000_000;
const DAY: Micros = 86_400 * SECOND;

/// How long after a segment boundary a run starts (the timer's `*:00/5:20`).
const DELAY: Micros = 20 * SECOND;

/// The longest single sleep, so a clock that jumps is noticed within a minute.
const NAP: Micros = 60 * SECOND;

/// The next run at or after `now`: 20 seconds past a boundary of `segment`.
fn next_run(now: Micros, segment: Micros) -> Micros {
    let segment = segment.max(SECOND);
    let boundary = now - now % segment + DELAY;
    if boundary > now {
        boundary
    } else {
        boundary + segment
    }
}

/// The minute of the (UTC) day the feeds update, fixed by `id`.
fn feeds_minute(id: &str) -> Micros {
    // `DefaultHasher::new()` is SipHash with fixed keys: the same id, the same minute.
    let mut h = DefaultHasher::new();
    id.hash(&mut h);
    h.finish() % 1440
}

/// The next feed update after `now`.
fn next_feeds(now: Micros, minute: Micros) -> Micros {
    let today = now - now % DAY + minute * 60 * SECOND;
    if today > now { today } else { today + DAY }
}

/// `driveby schedule`: runs until it is stopped.
pub fn run(config: &Config) -> ExitCode {
    let segment = config.storage.segment.micros();
    let minute = feeds_minute(driveby_config::sensor_id(config).as_str());
    println!(
        "driveby schedule: `driveby run` every {} (20 s past the boundary), feeds at start and \
         daily at {:02}:{:02} UTC",
        config.storage.segment.label(),
        minute / 60,
        minute % 60
    );
    let mut feeds_at = now_micros();
    let mut run_at = next_run(now_micros(), segment);
    loop {
        let now = now_micros();
        if now >= feeds_at {
            let _ = crate::feeds::run_update(config, &[]);
            feeds_at = next_feeds(now_micros(), minute);
            continue;
        }
        if now >= run_at {
            let _ = crate::pipeline::run(config, false, true);
            // In a container the reporter has the network: the published copies go right after.
            if config.publish.target != driveby_config::file::PublishTarget::None {
                let _ = crate::publish::run_command(config);
            }
            run_at = next_run(now_micros(), segment);
            continue;
        }
        let wait = run_at.min(feeds_at).saturating_sub(now).min(NAP);
        std::thread::sleep(Duration::from_micros(wait));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: Micros = 60 * SECOND;

    #[test]
    fn runs_follow_the_segments() {
        let five = 5 * MINUTE;
        let base = 1_797_600_000 * SECOND; // a boundary
        assert_eq!(next_run(base, five), base + DELAY);
        assert_eq!(next_run(base + DELAY, five), base + five + DELAY);
        assert_eq!(next_run(base + 3 * MINUTE, five), base + five + DELAY);
    }

    #[test]
    fn feeds_update_daily_at_a_fixed_minute() {
        let minute = feeds_minute("vps1");
        assert_eq!(minute, feeds_minute("vps1"));
        assert!(minute < 1440);
        let midnight = 1_797_552_000 * SECOND;
        let first = next_feeds(midnight, minute);
        assert!(first > midnight && first <= midnight + DAY);
        assert_eq!(next_feeds(first, minute), first + DAY);
    }
}
