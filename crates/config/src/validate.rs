//! The checks every program runs on the configuration at start, and `driveby config check`
//! (spec 13 §3). A problem names the key it is about and says what is wrong; errors stop every
//! program, warnings are printed and the program goes on.

use std::collections::BTreeSet;
use std::fmt;
use std::path::Component;

use crate::file::{CaptureLevel, Config, Context, Protocol, PublishTarget, Response};
use crate::presets;
use crate::units::{DiskAmount, Duration, Size};

/// How serious a problem is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Printed; the program goes on.
    Warning,
    /// Every program refuses to start.
    Error,
}

/// One thing wrong with a configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    /// How serious it is.
    pub severity: Severity,
    /// The key it is about, for example `listen.port[3].preset`.
    pub key: String,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let word = match self.severity {
            Severity::Warning => "warning",
            Severity::Error => "error",
        };
        write!(f, "{word}: {}: {}", self.key, self.message)
    }
}

struct Problems(Vec<Problem>);

impl Problems {
    fn error(&mut self, key: impl Into<String>, message: impl Into<String>) {
        self.0.push(Problem {
            severity: Severity::Error,
            key: key.into(),
            message: message.into(),
        });
    }

    fn warn(&mut self, key: impl Into<String>, message: impl Into<String>) {
        self.0.push(Problem {
            severity: Severity::Warning,
            key: key.into(),
            message: message.into(),
        });
    }

    fn range<T: PartialOrd + fmt::Display + Copy>(&mut self, key: &str, value: T, low: T, high: T) {
        if value < low || value > high {
            self.error(key, format!("{value} is outside {low} to {high}"));
        }
    }
}

const KIB: u64 = 1 << 10;
const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

/// The most `exclude_ports` and `exclude_sources` entries (D-059).
pub const MAX_EXCLUSIONS: usize = 64;

/// The most `[[network.forward]]` entries: more than any router's port-forwarding page holds.
pub const MAX_FORWARDS: usize = 256;

/// Every problem with `config`, errors and warnings, in the order of the file's sections.
pub fn validate(config: &Config) -> Vec<Problem> {
    let mut p = Problems(Vec::new());
    sensor(config, &mut p);
    forwards(config, &mut p);
    storage(config, &mut p);
    listen(config, &mut p);
    capture(config, &mut p);
    other(config, &mut p);
    p.0
}

fn sensor(config: &Config, p: &mut Problems) {
    let sensor = &config.sensor;
    if let Some(id) = &sensor.id
        && driveby_record::SensorId::new(id).is_none()
    {
        p.error(
            "sensor.id",
            "use 1 to 32 characters from a-z, 0-9, and -, not starting or ending with -",
        );
    }
    if sensor.exclude_ports.contains(&0) {
        p.error("sensor.exclude_ports", "port 0 is not a port");
    }
    // Each entry is a few instructions of the capture's kernel filter, which has a size limit.
    for (key, len) in [
        ("sensor.exclude_ports", sensor.exclude_ports.len()),
        ("sensor.exclude_sources", sensor.exclude_sources.len()),
    ] {
        if len > MAX_EXCLUSIONS {
            p.error(
                key,
                format!("at most {MAX_EXCLUSIONS} entries ({len} given)"),
            );
        }
    }
    if config.sensor.capture_level == CaptureLevel::AllPortsAndCapture
        && config.network.context == Context::Forwarded
    {
        p.warn(
            "sensor.capture_level",
            "all-ports-and-capture behind a router that forwards only some ports sees only those ports",
        );
    }
    for (i, host) in config.network.host.iter().enumerate() {
        let key = format!("network.host[{i}]");
        if host.name.is_empty()
            || host.name.chars().count() > 64
            || host.name.chars().any(char::is_control)
        {
            p.error(format!("{key}.name"), "use 1 to 64 printable characters");
        }
        if host.mac.is_none() && host.address.is_none() {
            p.error(&key, "give a mac or an address");
        }
        if let Some(mac) = &host.mac {
            let parts: Vec<&str> = mac.split(':').collect();
            if parts.len() != 6
                || !parts
                    .iter()
                    .all(|b| b.len() == 2 && b.bytes().all(|c| c.is_ascii_hexdigit()))
            {
                p.error(
                    format!("{key}.mac"),
                    "write a MAC address as 00:11:22:33:44:55",
                );
            }
        }
    }
}

/// `[[network.forward]]` (D-078): each forward maps as many public ports as local ones, and no
/// local port can be reached two ways (the reporter couldn't tell which public port was used).
fn forwards(config: &Config, p: &mut Problems) {
    let forwards = &config.network.forward;
    if forwards.is_empty() {
        return;
    }
    if forwards.len() > MAX_FORWARDS {
        p.error(
            "network.forward",
            format!("at most {MAX_FORWARDS} entries ({} given)", forwards.len()),
        );
        return;
    }
    if config.network.context == Context::Internet {
        p.warn(
            "network.forward",
            "nothing is forwarded on the internet: set network.context to forwarded or lan",
        );
    }
    let listened = |udp: bool, port: u16| {
        config
            .listen
            .port
            .iter()
            .any(|l| l.port == port && (l.protocol == Protocol::Udp) == udp)
    };
    for (i, f) in forwards.iter().enumerate() {
        let key = format!("network.forward[{i}]");
        if f.public.first == 0 || f.local.first == 0 {
            p.error(&key, "port 0 is not a port");
            continue;
        }
        if f.public.len() != f.local.len() {
            p.error(
                &key,
                format!(
                    "public covers {} ports and local {}: use as many of each",
                    f.public.len(),
                    f.local.len()
                ),
            );
            continue;
        }
        for (j, earlier) in forwards.iter().enumerate().take(i) {
            let shared = [false, true]
                .into_iter()
                .any(|udp| f.carries(udp) && earlier.carries(udp));
            if !shared {
                continue;
            }
            if f.local.overlaps(&earlier.local) {
                p.error(
                    format!("{key}.local"),
                    format!("network.forward[{j}] forwards to the same local port"),
                );
            }
            if f.public.overlaps(&earlier.public) {
                p.error(
                    format!("{key}.public"),
                    format!("network.forward[{j}] forwards the same public port"),
                );
            }
        }
        forward_reach(config, f, &key, &listened, p);
    }
}

/// Whether anything records a forward's local ports.
fn forward_reach(
    config: &Config,
    f: &crate::file::Forward,
    key: &str,
    listened: &dyn Fn(bool, u16) -> bool,
    p: &mut Problems,
) {
    let level = config.sensor.capture_level;
    if let Some(port) =
        (f.local.first..=f.local.last).find(|l| config.sensor.exclude_ports.contains(l))
    {
        p.warn(
            format!("{key}.local"),
            format!("port {port} is in sensor.exclude_ports, so nothing records it"),
        );
    }
    if level == CaptureLevel::AllPortsAndCapture
        && f.local.contains(config.listen.catch_all.port)
        && f.carries(false)
    {
        p.error(
            format!("{key}.local"),
            "this is the catch-all port (listen.catch_all.port)",
        );
    }
    for (udp, name) in [(false, "tcp"), (true, "udp")] {
        if !f.carries(udp) || (!udp && level == CaptureLevel::AllPortsAndCapture) {
            continue;
        }
        let Some(port) = (f.local.first..=f.local.last).find(|&l| !listened(udp, l)) else {
            continue;
        };
        let what = match (level, udp) {
            (CaptureLevel::PortsOnly, _) => "so nothing records it",
            (_, false) => "so only the capture records it, without its payload",
            (_, true) => "so only the capture records it, the first 256 bytes",
        };
        p.warn(
            format!("{key}.local"),
            format!("{name} port {port} isn't in [[listen.port]], {what}"),
        );
    }
}

fn storage(config: &Config, p: &mut Problems) {
    let dir = &config.storage.data_dir;
    if !dir.is_absolute()
        || dir
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        || dir.parent().is_none()
    {
        p.error(
            "storage.data_dir",
            "use an absolute path without . or .. that is not / itself",
        );
    }
    if let DiskAmount::Bytes(Size(bytes)) = config.storage.min_free_disk
        && bytes < 16 * MIB
    {
        p.error("storage.min_free_disk", "use at least 16MiB");
    }
    let r = &config.retention;
    let order = match (r.soft_limit, r.hard_limit) {
        (DiskAmount::Percent(s), DiskAmount::Percent(h)) => Some(s < h),
        (DiskAmount::Bytes(s), DiskAmount::Bytes(h)) => Some(s < h),
        _ => None,
    };
    if order == Some(false) {
        p.error("retention.hard_limit", "must be above retention.soft_limit");
    }
}

fn listen(config: &Config, p: &mut Problems) {
    let l = &config.listen;
    let segment = Duration(config.storage.segment.micros() / 1_000);
    p.range("listen.threads", u64::from(l.threads), 0, 64);
    p.range(
        "listen.max_connections",
        u64::from(l.max_connections),
        1,
        1_000_000,
    );
    p.range(
        "listen.max_connections_per_source",
        u64::from(l.max_connections_per_source),
        1,
        u64::from(l.max_connections.max(1)),
    );
    p.range(
        "listen.accept_rate_per_source",
        u64::from(l.accept_rate_per_source),
        1,
        100_000,
    );
    if l.accept_burst_per_source < l.accept_rate_per_source {
        p.error(
            "listen.accept_burst_per_source",
            "must be at least listen.accept_rate_per_source",
        );
    }
    p.range("listen.rx_cap", l.rx_cap, Size(KIB), Size(256 * KIB));
    p.range("listen.rx_max", l.rx_max, l.rx_cap, Size(GIB));
    p.range(
        "listen.tls_hello_cap",
        l.tls_hello_cap,
        Size(KIB),
        Size(64 * KIB),
    );
    p.range(
        "listen.idle_timeout",
        l.idle_timeout,
        Duration(1_000),
        l.total_timeout,
    );
    if l.total_timeout >= segment {
        p.error(
            "listen.total_timeout",
            format!("must be shorter than one segment ({segment}), so a connection is never counted twice (spec 09 §4)"),
        );
    }
    p.range(
        "listen.buffered_bytes_total",
        l.buffered_bytes_total,
        l.rx_cap,
        Size(4 * GIB),
    );
    p.range(
        "listen.record_queue",
        u64::from(l.record_queue),
        100,
        10_000_000,
    );
    p.range(
        "listen.chunk_timeline",
        u64::from(l.chunk_timeline),
        0,
        4096,
    );
    p.range("listen.udp_keep", l.udp_keep, Size(0), Size(64 * KIB));
    p.range(
        "listen.udp_rate_per_source",
        u64::from(l.udp_rate_per_source),
        1,
        100_000,
    );
    if l.udp_burst_per_source < l.udp_rate_per_source {
        p.error(
            "listen.udp_burst_per_source",
            "must be at least listen.udp_rate_per_source",
        );
    }
    p.range(
        "listen.tracked_sources",
        u64::from(l.tracked_sources),
        1_000,
        10_000_000,
    );
    if !l.port.is_empty() && l.addresses.is_empty() {
        p.error("listen.addresses", "list at least one address to listen on");
    }
    if l.default_response == Response::Emulate {
        p.error(
            "listen.default_response",
            "use banner or silent; emulate is set per port",
        );
    }

    ports(config, p);
}

fn ports(config: &Config, p: &mut Problems) {
    let l = &config.listen;
    let mut presets = presets::built_in();
    for (name, preset) in &l.preset {
        let key = format!("listen.preset.{name}");
        if driveby_record::SensorId::new(name).is_none() {
            p.error(
                &key,
                "name presets with 1 to 32 characters from a-z, 0-9, and -",
            );
        }
        match preset.resolve(name) {
            Ok(preset) => {
                presets.insert(name.clone(), preset);
            }
            Err(message) => p.error(key, message),
        }
    }

    let mut claimed = BTreeSet::new();
    for (i, port) in l.port.iter().enumerate() {
        let key = format!("listen.port[{i}]");
        if port.port == 0 {
            p.error(format!("{key}.port"), "port 0 is not a port");
        }
        if !claimed.insert((port.port, port.protocol)) {
            p.error(
                format!("{key}.port"),
                format!("port {} is listed twice", port.port),
            );
        }
        if port.protocol == Protocol::Udp {
            if port.response.is_some() || port.preset.is_some() {
                p.error(
                    &key,
                    "UDP is never answered (D-010): remove response and preset",
                );
            }
            continue;
        }
        if port.response == Some(Response::Emulate) {
            p.warn(
                format!("{key}.response"),
                "driveby-emulate isn't built yet (R-025); nothing listens on this port",
            );
        }
        if let Some(name) = &port.preset
            && !presets.contains_key(name)
        {
            p.error(
                format!("{key}.preset"),
                "no built-in or configured preset has this name",
            );
        }
        if port.port == l.catch_all.port {
            p.error(
                format!("{key}.port"),
                "this is the catch-all port (listen.catch_all.port)",
            );
        }
    }
    if config.sensor.capture_level == CaptureLevel::AllPortsAndCapture {
        let catch_all = &l.catch_all;
        if catch_all.port == 0 || config.sensor.exclude_ports.contains(&catch_all.port) {
            p.error(
                "listen.catch_all.port",
                "use a port that is not 0 and not excluded",
            );
        }
        if catch_all.response == Response::Emulate {
            p.error("listen.catch_all.response", "use banner or silent");
        }
    }
}

fn capture(config: &Config, p: &mut Problems) {
    let c = &config.capture;
    p.range("capture.snaplen", u64::from(c.snaplen), 64, 65_535);
    p.range(
        "capture.max_packets_per_second",
        u64::from(c.max_packets_per_second),
        1,
        10_000_000,
    );
    p.range("capture.rcvbuf", c.rcvbuf, Size(64 * KIB), Size(GIB));
    for (i, name) in c.interfaces.iter().enumerate() {
        // The kernel's rules for interface names (IFNAMSIZ).
        if name.is_empty()
            || name.len() > 15
            || name == "."
            || name == ".."
            || name
                .bytes()
                .any(|b| b == b'/' || b == b':' || !b.is_ascii_graphic())
        {
            p.error(
                format!("capture.interfaces[{i}]"),
                "not a valid interface name",
            );
        }
    }
}

/// The calendar periods a report can cover (spec 12 §2, D-020).
pub const CALENDAR_UNITS: [&str; 13] = [
    "15m", "30m", "1h", "2h", "3h", "4h", "6h", "12h", "day", "week", "month", "quarter", "year",
];

/// Whether `text` is a duration as `--last` takes it: a positive number and `m`, `h`, `d`, `w`,
/// `mo`, or `y`.
pub fn is_duration(text: &str) -> bool {
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    let (number, unit) = text.split_at(digits);
    number.parse::<u32>().is_ok_and(|n| n > 0) && ["m", "h", "d", "w", "mo", "y"].contains(&unit)
}

fn other(config: &Config, p: &mut Problems) {
    let reports = &config.reports;
    if reports.time_zone.is_empty() {
        p.error(
            "reports.time_zone",
            "name a time zone, such as \"UTC\" or \"America/Chicago\"",
        );
    }
    for (i, unit) in reports.calendar.iter().enumerate() {
        if !CALENDAR_UNITS.contains(&unit.as_str()) {
            p.error(
                format!("reports.calendar[{i}]"),
                format!("use one of {}", CALENDAR_UNITS.join(", ")),
            );
        }
    }
    for (i, window) in reports.rolling.iter().enumerate() {
        if window != "all" && !is_duration(window) {
            p.error(
                format!("reports.rolling[{i}]"),
                "use a duration such as \"24h\", \"7d\", or \"1mo\", or \"all\"",
            );
        }
    }
    if !is_duration(&reports.keep_runs) {
        p.error(
            "reports.keep_runs",
            "use a duration such as \"7d\" or \"2w\"",
        );
    }
    let resolver = &config.lookups.resolver;
    let address = resolver.parse::<std::net::IpAddr>().ok();
    if resolver != "system" && address.is_none() {
        p.error(
            "lookups.resolver",
            "use \"system\" or a resolver's address, such as \"9.9.9.9\"",
        );
    }
    // A PTR query sent from this machine (the system resolver, or one on the LAN that recurses
    // itself) reaches the sender's name servers from the sensor's own address (D-063).
    if config.lookups.ptr && !address.is_some_and(is_public) {
        p.error(
            "lookups.ptr",
            "reverse DNS needs lookups.resolver set to a public resolver's address, such as \
             \"9.9.9.9\", so the query doesn't come from this machine",
        );
    }
    feeds(config, p);
    viewer(config, p);
    publish(config, p);
}

/// The viewer's port must not be one the listener records (spec 12 §8).
fn viewer(config: &Config, p: &mut Problems) {
    let port = config.reports.viewer_port;
    if port == 0 {
        return;
    }
    let listed = config
        .listen
        .port
        .iter()
        .any(|l| l.port == port && l.protocol == Protocol::Tcp);
    let caught = config.sensor.capture_level == CaptureLevel::AllPortsAndCapture
        && !config.sensor.exclude_ports.contains(&port);
    if listed || caught {
        p.warn(
            "reports.viewer_port",
            format!(
                "the listener records port {port}, where the viewer serves the reports: move \
                 one, or add {port} to sensor.exclude_ports"
            ),
        );
    }
}

/// Whether `path` can go in an SSH command line as it is: absolute, without `..`, and only
/// letters, digits, and `/._-+@` (git runs `GIT_SSH_COMMAND` through a shell).
pub fn plain_path(path: &std::path::Path) -> bool {
    let Some(text) = path.to_str() else {
        return false;
    };
    path.is_absolute()
        && text.len() <= 1024
        && !path.components().any(|c| matches!(c, Component::ParentDir))
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-+@".contains(&b))
}

/// Whether `text` is a host name: labels of letters, digits, and `-`, joined by dots.
pub fn host_name(text: &str) -> bool {
    (1..=253).contains(&text.len())
        && text.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// An SSH destination's host: a host name, or an address in brackets.
fn ssh_host(text: &str) -> bool {
    if let Some(inner) = text.strip_prefix('[').and_then(|t| t.strip_suffix(']')) {
        return inner.parse::<std::net::IpAddr>().is_ok();
    }
    host_name(text) || text.parse::<std::net::Ipv4Addr>().is_ok()
}

/// `[user@]host:path` as rsync and git take it over SSH, or `None` if `text` isn't one.
pub fn ssh_destination(text: &str) -> Option<(Option<&str>, &str, &str)> {
    if text.starts_with('-') || text.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return None;
    }
    let (login, path) = if text.starts_with('[') {
        let close = text.find("]:")?;
        (&text[..=close], &text[close + 2..])
    } else {
        text.split_once(':')?
    };
    let (user, host) = match login.rsplit_once('@') {
        Some((user, host)) => (Some(user), host),
        None => (None, login),
    };
    let user_ok = user.is_none_or(|u| {
        (1..=64).contains(&u.len())
            && !u.starts_with('-')
            && u.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    });
    (user_ok && ssh_host(host) && !path.is_empty() && !path.starts_with('-'))
        .then_some((user, host, path))
}

/// A local destination: an absolute path without `..` or control characters.
fn local_destination(text: &str) -> bool {
    let path = std::path::Path::new(text);
    path.is_absolute()
        && !path.components().any(|c| matches!(c, Component::ParentDir))
        && !text.bytes().any(|b| b.is_ascii_control())
}

/// Whether `text` is a git remote DriveBy pushes to: `[user@]host:path`, `ssh://…`, or a local
/// path. Other transports (`ext::`, `http://`, `file://`) are refused.
pub fn git_remote(text: &str) -> bool {
    if let Some(rest) = text.strip_prefix("ssh://") {
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        let host = host
            .rsplit_once(':')
            .filter(|(_, port)| port.parse::<u16>().is_ok())
            .map_or(host, |(h, _)| h);
        return ssh_host(host)
            && !path.is_empty()
            && !text.bytes().any(|b| b.is_ascii_control() || b == b' ');
    }
    if text.contains("::") || text.contains("://") {
        return false;
    }
    local_destination(text) || ssh_destination(text).is_some()
}

/// A branch name: letters, digits, and `._/-`, not starting with `-` or `/`, without `..`.
fn branch(text: &str) -> bool {
    (1..=100).contains(&text.len())
        && !text.starts_with(['-', '/', '.'])
        && !text.ends_with(['/', '.'])
        && !text.contains("..")
        && !text.contains("//")
        && !text.to_ascii_lowercase().ends_with(".lock")
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
}

fn publish(config: &Config, p: &mut Problems) {
    let publish = &config.publish;
    for (i, name) in publish.sensor_names.iter().enumerate() {
        if !host_name(name) {
            p.error(format!("publish.sensor_names[{i}]"), "not a host name");
        }
    }
    let key_files = |p: &mut Problems,
                     section: &str,
                     key: &Option<std::path::PathBuf>,
                     hosts: &Option<std::path::PathBuf>,
                     needed: bool| {
        for (name, file) in [("key_file", key), ("known_hosts", hosts)] {
            match file {
                Some(path) if !plain_path(path) => p.error(
                    format!("publish.{section}.{name}"),
                    "use an absolute path of letters, digits, and /._-+@",
                ),
                None if needed => p.error(
                    format!("publish.{section}.{name}"),
                    "needed for a destination reached over SSH",
                ),
                _ => {}
            }
        }
    };
    match publish.target {
        PublishTarget::None => {}
        PublishTarget::Rsync => {
            let r = &publish.rsync;
            let remote = ssh_destination(&r.destination).is_some();
            if !remote && !local_destination(&r.destination) {
                p.error(
                    "publish.rsync.destination",
                    "use user@host:path, or an absolute local path",
                );
            }
            key_files(p, "rsync", &r.key_file, &r.known_hosts, remote);
        }
        PublishTarget::Git => {
            let g = &publish.git;
            if !git_remote(&g.remote) {
                p.error(
                    "publish.git.remote",
                    "use git@host:owner/repo.git, ssh://host/path, or an absolute local path",
                );
            }
            if !branch(&g.branch) {
                p.error("publish.git.branch", "not a branch name DriveBy can push");
            }
            let local = local_destination(&g.remote);
            key_files(p, "git", &g.key_file, &g.known_hosts, !local);
        }
        PublishTarget::S3 => s3(config, p),
    }
}

fn s3(config: &Config, p: &mut Problems) {
    let s = &config.publish.s3;
    let host = s
        .endpoint
        .strip_prefix("https://")
        .map(|h| h.trim_end_matches('/'));
    let host_ok = host.is_some_and(|h| {
        let name = h
            .rsplit_once(':')
            .filter(|(_, port)| port.parse::<u16>().is_ok())
            .map_or(h, |(name, _)| name);
        host_name(name)
    });
    if !host_ok {
        p.error(
            "publish.s3.endpoint",
            "use the service's https:// address, without a path, such as \
             \"https://s3.us-east-1.amazonaws.com\"",
        );
    }
    let bucket_ok = (3..=63).contains(&s.bucket.len())
        && !s.bucket.starts_with(['.', '-'])
        && !s.bucket.ends_with(['.', '-'])
        && s.bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
    if !bucket_ok {
        p.error(
            "publish.s3.bucket",
            "use 3 to 63 lower-case letters, digits, dots, and hyphens",
        );
    }
    if s.region.is_empty()
        || s.region.len() > 32
        || !s
            .region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        p.error(
            "publish.s3.region",
            "use a region such as \"us-east-1\", or \"auto\"",
        );
    }
    let prefix_ok = s.prefix.is_empty()
        || (s.prefix.len() <= 200
            && s.prefix.ends_with('/')
            && !s.prefix.starts_with('/')
            && s.prefix
                .split('/')
                .filter(|part| !part.is_empty())
                .all(|part| {
                    part != ".."
                        && part != "."
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                }));
    if !prefix_ok {
        p.error(
            "publish.s3.prefix",
            "use a folder such as \"reports/\": letters, digits, and ._-, ending in /",
        );
    }
    match &s.key_file {
        None => p.error(
            "publish.s3.key_file",
            "name the file holding the access key",
        ),
        Some(path) if !path.is_absolute() => {
            p.error("publish.s3.key_file", "use an absolute path");
        }
        Some(_) => {}
    }
}

/// The longest User-Agent or URL accepted.
const MAX_FEED_TEXT: usize = 512;

fn feeds(config: &Config, p: &mut Problems) {
    let feeds = &config.feeds;
    let ua = &feeds.user_agent;
    if ua.len() > MAX_FEED_TEXT || !ua.bytes().all(|c| (0x20..0x7f).contains(&c)) {
        p.error(
            "feeds.user_agent",
            format!("use at most {MAX_FEED_TEXT} printable ASCII characters"),
        );
    }
    if feeds.custom.len() > 64 {
        p.error("feeds.custom", "at most 64 feeds");
    }
    let mut names = BTreeSet::new();
    for (i, feed) in feeds.custom.iter().enumerate() {
        let key = format!("feeds.custom[{i}]");
        let name_ok = (1..=40).contains(&feed.name.len())
            && feed
                .name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
        if !name_ok {
            p.error(
                format!("{key}.name"),
                "use 1 to 40 lower-case letters, digits, and \"-\"",
            );
        } else if !names.insert(feed.name.as_str()) {
            p.error(format!("{key}.name"), "another custom feed has this name");
        }
        if !https_url(&feed.url) {
            p.error(
                format!("{key}.url"),
                "use an https:// address with a host name, such as \
                 \"https://example.org/list.txt\"",
            );
        }
    }
}

/// Whether `url` is an `https://` URL with a plain host (no user, no spaces or controls).
pub fn https_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.rsplit_once(':').map_or(authority, |(h, port)| {
        if port.parse::<u16>().is_ok() {
            h
        } else {
            authority
        }
    });
    url.len() <= MAX_FEED_TEXT
        && url.bytes().all(|c| (0x21..0x7f).contains(&c))
        && !host.is_empty()
        && !authority.contains('@')
        && host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-')
}

/// Whether an address is a public, routable one (not private, shared, loopback, or link-local).
fn is_public(address: std::net::IpAddr) -> bool {
    match address.to_canonical() {
        std::net::IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            let shared = a == 100 && (64..128).contains(&b);
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || shared)
        }
        std::net::IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            let unique_local = first & 0xfe00 == 0xfc00;
            let link_local = first & 0xffc0 == 0xfe80;
            let documentation = first == 0x2001 && v6.segments()[1] == 0x0db8;
            !(v6.is_loopback()
                || v6.is_unspecified()
                || unique_local
                || link_local
                || documentation)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn problems(text: &str) -> Vec<String> {
        let config: Config = toml::from_str(text).unwrap();
        validate(&config).iter().map(ToString::to_string).collect()
    }

    #[test]
    fn reverse_dns_needs_a_public_resolver() {
        let ptr = |resolver: &str| {
            problems(&format!(
                "[lookups]\nptr = true\nresolver = \"{resolver}\"\n"
            ))
        };
        assert_eq!(ptr("9.9.9.9"), Vec::<String>::new());
        assert_eq!(ptr("2620:fe::fe"), Vec::<String>::new());
        for local in [
            "system",
            "192.168.1.1",
            "10.0.0.53",
            "100.64.0.1",
            "127.0.0.53",
            "fd00::1",
            "::1",
        ] {
            let found = ptr(local);
            assert!(
                found.iter().any(|p| p.contains("lookups.ptr")),
                "{local}: {found:?}"
            );
        }
        assert_eq!(
            problems("[lookups]\nresolver = \"192.168.1.1\"\n"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn defaults_are_valid() {
        assert_eq!(problems(""), Vec::<String>::new());
    }

    #[test]
    fn ports_are_claimed_once_and_udp_is_never_answered() {
        let found = problems(
            r#"[[listen.port]]
               port = 80
               [[listen.port]]
               port = 80
               [[listen.port]]
               port = 80
               protocol = "udp"
               [[listen.port]]
               port = 123
               protocol = "udp"
               response = "banner"
               [[listen.port]]
               port = 65000
               [[listen.port]]
               port = 8080
               preset = "nope""#,
        );
        assert_eq!(
            found,
            [
                "error: listen.port[1].port: port 80 is listed twice",
                "error: listen.port[3]: UDP is never answered (D-010): remove response and preset",
                "error: listen.port[4].port: this is the catch-all port (listen.catch_all.port)",
                "error: listen.port[5].preset: no built-in or configured preset has this name",
            ]
        );
    }

    #[test]
    fn limits_and_timeouts_are_bounded() {
        let found = problems(
            r#"[storage]
               segment = "1m"
               [listen]
               total_timeout = "60s"
               rx_cap = "1MiB"
               max_connections = 0"#,
        );
        assert!(
            found
                .iter()
                .any(|f| f.contains("listen.total_timeout: must be shorter than one segment (1m)")),
            "{found:?}"
        );
        assert!(
            found.iter().any(|f| f.starts_with("error: listen.rx_cap")),
            "{found:?}"
        );
        assert!(
            found
                .iter()
                .any(|f| f.starts_with("error: listen.max_connections:")),
            "{found:?}"
        );
    }

    #[test]
    fn port_forwards() {
        let found = problems(
            r#"[network]
               context = "forwarded"
               [[network.forward]]
               public = 22
               local = 922
               [[network.forward]]
               public = 80
               local = 980
               [[network.forward]]
               public = 8080
               local = 980
               [[network.forward]]
               public = "10000-10010"
               local = "20000-20005"
               [[network.forward]]
               public = 53
               local = 953
               protocol = "udp"
               [[network.forward]]
               public = 443
               local = 0
               [[listen.port]]
               port = 922
               [[listen.port]]
               port = 980"#,
        );
        assert_eq!(
            found,
            [
                "error: network.forward[2].local: network.forward[1] forwards to the same local port",
                "error: network.forward[3]: public covers 11 ports and local 6: use as many of each",
                "warning: network.forward[4].local: udp port 953 isn't in [[listen.port]], so only the capture records it, the first 256 bytes",
                "error: network.forward[5]: port 0 is not a port",
            ],
        );
        let found = problems(
            "[sensor]\ncapture_level = \"ports-only\"\n[[network.forward]]\npublic = 22\nlocal = 22\n\
             protocol = \"both\"\n",
        );
        assert_eq!(
            found,
            [
                "warning: network.forward: nothing is forwarded on the internet: set network.context to forwarded or lan",
                "warning: network.forward[0].local: port 22 is in sensor.exclude_ports, so nothing records it",
                "warning: network.forward[0].local: tcp port 22 isn't in [[listen.port]], so nothing records it",
                "warning: network.forward[0].local: udp port 22 isn't in [[listen.port]], so nothing records it",
            ],
        );
    }

    #[test]
    fn other_checks() {
        let found = problems(
            r#"[sensor]
               id = "Bad Id"
               capture_level = "all-ports-and-capture"
               [network]
               context = "forwarded"
               [[network.host]]
               name = "printer"
               mac = "00:11:22:33:44"
               [storage]
               data_dir = "/var/../tmp"
               [retention]
               soft_limit = "90%"
               hard_limit = "80%"
               [capture]
               interfaces = ["eth0", "../x"]
               [reports]
               calendar = ["day", "fortnight"]
               rolling = ["all", "24", "7d"]
               keep_runs = "forever"
               viewer_port = 8080
               [[listen.port]]
               port = 8080
               [publish]
               target = "rsync"
               sensor_names = ["bad name"]
               [publish.rsync]
               destination = "-e sh:x"
               key_file = "/etc/driveby/keys/my key"
               [listen.preset.Mine]
               framing = "line"
               greeting = '\q'"#,
        );
        let keys: Vec<&str> = found
            .iter()
            .map(|f| f.split(':').nth(1).unwrap().trim())
            .collect();
        assert_eq!(
            keys,
            [
                "sensor.id",
                "sensor.capture_level",
                "network.host[0].mac",
                "storage.data_dir",
                "retention.hard_limit",
                "listen.preset.Mine",
                "listen.preset.Mine",
                "capture.interfaces[1]",
                "reports.calendar[1]",
                "reports.rolling[1]",
                "reports.keep_runs",
                "reports.viewer_port",
                "publish.sensor_names[0]",
                "publish.rsync.destination",
                "publish.rsync.key_file",
            ],
            "{found:?}"
        );
    }

    #[test]
    fn publish_destinations() {
        assert_eq!(
            ssh_destination("www@example.org:/srv/reports"),
            Some((Some("www"), "example.org", "/srv/reports"))
        );
        assert_eq!(
            ssh_destination("[2001:db8::1]:reports"),
            Some((None, "[2001:db8::1]", "reports"))
        );
        for bad in [
            "-oProxyCommand=x:y",
            "host:",
            "a b:c",
            "host:-x",
            "ex ample:/x",
            "/local",
        ] {
            assert_eq!(ssh_destination(bad), None, "{bad}");
        }
        for good in [
            "git@github.com:owner/site.git",
            "ssh://git@example.org:2222/srv/site.git",
            "/srv/git/site.git",
        ] {
            assert!(git_remote(good), "{good}");
        }
        for bad in [
            "ext::sh -c touch% /tmp/x",
            "https://github.com/owner/site.git",
            "file:///srv/site.git",
            "relative/path",
            "ssh://bad host/x",
        ] {
            assert!(!git_remote(bad), "{bad}");
        }
        assert!(branch("gh-pages") && branch("main") && !branch("-f") && !branch("a..b"));
        assert!(plain_path(std::path::Path::new(
            "/etc/driveby/keys/publish"
        )));
        assert!(!plain_path(std::path::Path::new("/etc/driveby/keys/a;b")));
        assert!(!plain_path(std::path::Path::new("keys/publish")));
        let found = problems(
            "[publish]\ntarget = \"s3\"\n[publish.s3]\nendpoint = \"http://x/\"\nbucket = \"A\"\n\
             region = \"\"\nprefix = \"../\"\n",
        );
        assert_eq!(found.len(), 5, "{found:?}");
        let fine: Vec<String> = Vec::new();
        assert_eq!(
            problems(
                "[publish]\ntarget = \"s3\"\n[publish.s3]\nendpoint = \"https://example.r2.cloudflarestorage.com\"\n\
                 bucket = \"my-reports\"\nregion = \"auto\"\nprefix = \"driveby/\"\nkey_file = \"/etc/driveby/keys/s3\"\n"
            ),
            fine
        );
    }

    #[test]
    fn feed_settings() {
        let none: Vec<String> = Vec::new();
        assert_eq!(
            problems(
                "[feeds]\nuser_agent = \"lab-sensor/1\"\n[[feeds.custom]]\nname = \"my-list\"\n\
                 url = \"https://example.org/list.txt\"\nformat = \"address-list\"\nkind = \"blocklist\"\n"
            ),
            none
        );
        let found = problems(
            "[feeds]\nuser_agent = \"a\\u0001\"\n[[feeds.custom]]\nname = \"My List\"\n\
             url = \"http://example.org/\"\nformat = \"geofeed\"\nkind = \"cloud\"\n\
             [[feeds.custom]]\nname = \"x\"\nurl = \"https://user@example.org/\"\n\
             format = \"prefix-json\"\nkind = \"crawler\"\n",
        );
        for key in [
            "feeds.user_agent",
            "feeds.custom[0].name",
            "feeds.custom[0].url",
            "feeds.custom[1].url",
        ] {
            assert!(found.iter().any(|p| p.contains(key)), "{key}: {found:?}");
        }
        assert!(https_url("https://iplists.firehol.org:443/files/x.netset"));
        assert!(!https_url("https://exa mple.org/"));
        assert!(!https_url("https:///path"));
    }

    #[test]
    fn exclusion_lists_are_bounded() {
        let ports: Vec<String> = (1..=65).map(|p| p.to_string()).collect();
        let found = problems(&format!("[sensor]\nexclude_ports = [{}]", ports.join(", ")));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("sensor.exclude_ports") && found[0].contains("at most 64"));
        let ranges: Vec<String> = (0..64).map(|i| format!("\"10.{i}.0.0/16\"")).collect();
        let none: Vec<String> = Vec::new();
        assert_eq!(
            problems(&format!(
                "[sensor]\nexclude_sources = [{}]",
                ranges.join(", ")
            )),
            none
        );
    }

    #[test]
    fn unknown_keys_and_bad_values_are_refused_when_read() {
        for text in [
            "[sensor]\nidd = \"x\"",
            "[surprise]",
            "[storage]\nsegment = \"7m\"",
            "[listen]\nrx_cap = 65536",
            "[sensor]\ncapture_level = \"everything\"",
            "[[listen.port]]\nport = 70000",
            "[sensor]\nexclude_sources = [\"10.0.0.1/8\"]",
        ] {
            assert!(toml::from_str::<Config>(text).is_err(), "{text}");
        }
    }
}
