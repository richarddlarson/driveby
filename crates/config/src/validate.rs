//! The checks every program runs on the configuration at start, and `driveby config check`
//! (spec 13 §3). A problem names the key it is about and says what is wrong; errors stop every
//! program, warnings are printed and the program goes on.

use std::collections::BTreeSet;
use std::fmt;
use std::path::Component;

use crate::file::{CaptureLevel, Config, Context, Protocol, Response};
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

/// Every problem with `config`, errors and warnings, in the order of the file's sections.
pub fn validate(config: &Config) -> Vec<Problem> {
    let mut p = Problems(Vec::new());
    sensor(config, &mut p);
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
            ],
            "{found:?}"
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
