//! Per-source limits (spec 06 §5): connections open, the accept rate, and the UDP rate, for at
//! most `tracked_sources` sources (IPv6 sources grouped by /64). Every refusal is counted per
//! source, for the `limits` events.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};

use driveby_record::Micros;
use driveby_record::time::MICROS_PER_SECOND;

/// A source as the limits see it: an IPv4 address, or an IPv6 /64 network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SourceKey(IpAddr);

impl SourceKey {
    /// The key of `address` (already canonical: mapped IPv4 is IPv4).
    pub fn of(address: IpAddr) -> SourceKey {
        match address {
            IpAddr::V4(_) => SourceKey(address),
            IpAddr::V6(v6) => {
                let network = u128::from(v6) & !u128::from(u64::MAX);
                SourceKey(IpAddr::V6(Ipv6Addr::from(network)))
            }
        }
    }

    /// The key as written in `limits` events: `192.0.2.1` or `2001:db8:1:2::/64`.
    pub fn text(self) -> String {
        match self.0 {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("{v6}/64"),
        }
    }
}

/// A token bucket: `rate` tokens a second, holding at most `burst`.
#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: f64,
    last: Micros,
}

impl Bucket {
    fn full(burst: u32, now: Micros) -> Bucket {
        Bucket {
            tokens: f64::from(burst),
            last: now,
        }
    }

    fn take(&mut self, now: Micros, rate: u32, burst: u32) -> bool {
        let elapsed = now.saturating_sub(self.last);
        self.last = now;
        #[allow(
            clippy::cast_precision_loss,
            reason = "microseconds: precision loss is harmless"
        )]
        let refill = elapsed as f64 / MICROS_PER_SECOND as f64 * f64::from(rate);
        self.tokens = (self.tokens + refill).min(f64::from(burst));
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// What the limits refused from one source since the last report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Drops {
    /// Connections refused because `max_connections` were open.
    pub max_connections: u64,
    /// Connections refused because of `max_connections_per_source`.
    pub per_source: u64,
    /// Connections refused because of the accept rate.
    pub accept_rate: u64,
    /// Datagrams dropped because of the UDP rate.
    pub udp_rate: u64,
}

impl Drops {
    fn any(&self) -> bool {
        *self != Drops::default()
    }
}

#[derive(Clone, Copy, Debug)]
struct Source {
    open: u32,
    accept: Bucket,
    udp: Bucket,
    last_seen: Micros,
    drops: Drops,
}

/// The limits' settings.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    /// `max_connections`.
    pub max_connections: u32,
    /// `max_connections_per_source`.
    pub per_source: u32,
    /// `accept_rate_per_source`.
    pub accept_rate: u32,
    /// `accept_burst_per_source`.
    pub accept_burst: u32,
    /// `udp_rate_per_source`.
    pub udp_rate: u32,
    /// `udp_burst_per_source`.
    pub udp_burst: u32,
    /// `tracked_sources`.
    pub tracked: u32,
}

/// Whether a new connection may proceed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Yes: it now counts as open until [`Tracker::release`].
    Admitted,
    /// No: `max_connections` are open.
    MaxConnections,
    /// No: its source has `max_connections_per_source` open.
    PerSource,
    /// No: its source passed the accept rate.
    AcceptRate,
}

/// The per-source state.
#[derive(Debug)]
pub struct Tracker {
    settings: Settings,
    open: u32,
    sources: HashMap<SourceKey, Source>,
}

impl Tracker {
    /// A tracker with these settings.
    pub fn new(settings: Settings) -> Tracker {
        Tracker {
            settings,
            open: 0,
            sources: HashMap::new(),
        }
    }

    /// Connections open now.
    pub fn open(&self) -> u32 {
        self.open
    }

    /// Sources tracked now.
    pub fn tracked(&self) -> usize {
        self.sources.len()
    }

    fn source(&mut self, key: SourceKey, now: Micros) -> &mut Source {
        if !self.sources.contains_key(&key) && self.sources.len() >= self.settings.tracked as usize
        {
            self.forget_oldest();
        }
        let s = self.settings;
        let source = self.sources.entry(key).or_insert_with(|| Source {
            open: 0,
            accept: Bucket::full(s.accept_burst, now),
            udp: Bucket::full(s.udp_burst, now),
            last_seen: now,
            drops: Drops::default(),
        });
        source.last_seen = now;
        source
    }

    /// Forgets the least recently seen tenth of the sources with nothing open (never one with an
    /// open connection, so `release` always finds its source).
    fn forget_oldest(&mut self) {
        let mut idle: Vec<(Micros, SourceKey)> = self
            .sources
            .iter()
            .filter(|(_, s)| s.open == 0)
            .map(|(k, s)| (s.last_seen, *k))
            .collect();
        if idle.is_empty() {
            return;
        }
        let count = (idle.len() / 10).max(1);
        idle.select_nth_unstable_by_key(count - 1, |(seen, _)| *seen);
        for (_, key) in idle.iter().take(count) {
            self.sources.remove(key);
        }
    }

    /// Decides on a new connection from `address` at `now`.
    pub fn admit(&mut self, address: IpAddr, now: Micros) -> Admission {
        let s = self.settings;
        let at_max = self.open >= s.max_connections;
        let source = self.source(SourceKey::of(address), now);
        let admission = if at_max {
            source.drops.max_connections += 1;
            Admission::MaxConnections
        } else if source.open >= s.per_source {
            source.drops.per_source += 1;
            Admission::PerSource
        } else if !source.accept.take(now, s.accept_rate, s.accept_burst) {
            source.drops.accept_rate += 1;
            Admission::AcceptRate
        } else {
            source.open += 1;
            Admission::Admitted
        };
        if admission == Admission::Admitted {
            self.open += 1;
        }
        admission
    }

    /// A connection admitted from `address` ended.
    pub fn release(&mut self, address: IpAddr) {
        if let Some(source) = self.sources.get_mut(&SourceKey::of(address)) {
            source.open = source.open.saturating_sub(1);
        }
        self.open = self.open.saturating_sub(1);
    }

    /// Whether a datagram from `address` may be recorded.
    pub fn admit_datagram(&mut self, address: IpAddr, now: Micros) -> bool {
        let s = self.settings;
        let source = self.source(SourceKey::of(address), now);
        let ok = source.udp.take(now, s.udp_rate, s.udp_burst);
        if !ok {
            source.drops.udp_rate += 1;
        }
        ok
    }

    /// Takes every source's drops since the last call (for the `limits` events).
    pub fn take_drops(&mut self) -> Vec<(SourceKey, Drops)> {
        let mut out = Vec::new();
        for (key, source) in &mut self.sources {
            if source.drops.any() {
                out.push((*key, std::mem::take(&mut source.drops)));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings {
            max_connections: 5,
            per_source: 2,
            accept_rate: 10,
            accept_burst: 3,
            udp_rate: 1,
            udp_burst: 2,
            tracked: 1000,
        }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn per_source_and_total_limits() {
        let mut t = Tracker::new(settings());
        let a = ip("192.0.2.1");
        assert_eq!(t.admit(a, 0), Admission::Admitted);
        assert_eq!(t.admit(a, 0), Admission::Admitted);
        assert_eq!(t.admit(a, 0), Admission::PerSource);
        t.release(a);
        assert_eq!(t.admit(a, 0), Admission::Admitted);
        // The burst of 3 is spent; a tenth of a second later one more token has arrived.
        t.release(a);
        assert_eq!(t.admit(a, 0), Admission::AcceptRate);
        assert_eq!(t.admit(a, 100_000), Admission::Admitted);
        for i in 0..3 {
            assert_eq!(
                t.admit(ip(&format!("198.51.100.{i}")), 0),
                Admission::Admitted
            );
        }
        assert_eq!(t.open(), 5);
        assert_eq!(t.admit(ip("203.0.113.1"), 0), Admission::MaxConnections);
        let mut drops = t.take_drops();
        drops.sort_by_key(|(k, _)| k.text());
        let text: Vec<(String, Drops)> = drops.into_iter().map(|(k, d)| (k.text(), d)).collect();
        assert_eq!(
            text,
            [
                (
                    "192.0.2.1".to_owned(),
                    Drops {
                        per_source: 1,
                        accept_rate: 1,
                        ..Drops::default()
                    }
                ),
                (
                    "203.0.113.1".to_owned(),
                    Drops {
                        max_connections: 1,
                        ..Drops::default()
                    }
                ),
            ]
        );
        assert_eq!(t.take_drops(), Vec::new());
    }

    #[test]
    fn ipv6_sources_share_their_64() {
        let mut t = Tracker::new(settings());
        assert_eq!(t.admit(ip("2001:db8:1:2::1"), 0), Admission::Admitted);
        assert_eq!(t.admit(ip("2001:db8:1:2:ffff::9"), 0), Admission::Admitted);
        assert_eq!(t.admit(ip("2001:db8:1:2::7"), 0), Admission::PerSource);
        assert_eq!(t.admit(ip("2001:db8:1:3::1"), 0), Admission::Admitted);
        assert_eq!(
            SourceKey::of(ip("2001:db8:1:2::1")).text(),
            "2001:db8:1:2::/64"
        );
    }

    #[test]
    fn udp_rate() {
        let mut t = Tracker::new(settings());
        let a = ip("192.0.2.9");
        assert!(t.admit_datagram(a, 0));
        assert!(t.admit_datagram(a, 0));
        assert!(!t.admit_datagram(a, 0));
        assert!(t.admit_datagram(a, MICROS_PER_SECOND));
        assert_eq!(t.take_drops()[0].1.udp_rate, 1);
    }

    #[test]
    fn tracking_is_bounded_and_never_forgets_open_sources() {
        let mut t = Tracker::new(Settings {
            tracked: 100,
            max_connections: 1000,
            ..settings()
        });
        let busy = ip("192.0.2.1");
        assert_eq!(t.admit(busy, 0), Admission::Admitted);
        for i in 0..10_000u32 {
            let a = IpAddr::V4((0x0a00_0000 + i).into());
            t.admit_datagram(a, u64::from(i));
            assert!(t.tracked() <= 100);
        }
        // The busy source is still known, so its limit still holds.
        assert_eq!(t.admit(busy, 20_000), Admission::Admitted);
        assert_eq!(t.admit(busy, 20_000), Admission::PerSource);
    }
}
