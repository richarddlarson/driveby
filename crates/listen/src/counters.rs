//! The listener's counters (spec 06 §6): bumped from any task, read and reset once a minute into a
//! `stats` event.

use std::sync::atomic::{AtomicU64, Ordering};

use driveby_record::event::{Close, CloseCounts, ListenStats};

/// One counter per field of [`ListenStats`] that counts events (the gauges are read elsewhere).
#[derive(Debug, Default)]
pub struct Counters {
    pub accepted: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub dgrams: AtomicU64,
    pub refused_max_connections: AtomicU64,
    pub refused_per_source: AtomicU64,
    pub refused_accept_rate: AtomicU64,
    pub dropped_udp_rate: AtomicU64,
    pub dropped_queue: AtomicU64,
    pub dropped_write: AtomicU64,
    pub omitted_disk: AtomicU64,
    pub accept_errors: AtomicU64,
    closed: [AtomicU64; Close::ALL.len()],
}

/// Adds one to a counter.
pub fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// Adds `n` to a counter.
pub fn add(counter: &AtomicU64, n: u64) {
    counter.fetch_add(n, Ordering::Relaxed);
}

fn take(counter: &AtomicU64) -> u64 {
    counter.swap(0, Ordering::Relaxed)
}

impl Counters {
    /// Counts a recorded connection that ended for `reason`.
    pub fn closed(&self, reason: Close) {
        if let Some(i) = Close::ALL.iter().position(|r| *r == reason)
            && let Some(counter) = self.closed.get(i)
        {
            bump(counter);
        }
    }

    /// Reads every counter and resets it to zero. The gauges (`open`, `queue_depth`,
    /// `buffered_bytes`, `sources_tracked`) are left at zero for the caller to fill in.
    pub fn take(&self) -> ListenStats {
        let mut closed = CloseCounts::default();
        for (reason, counter) in Close::ALL.iter().zip(&self.closed) {
            closed.add(*reason, take(counter));
        }
        ListenStats {
            accepted: take(&self.accepted),
            closed,
            rx_bytes: take(&self.rx_bytes),
            tx_bytes: take(&self.tx_bytes),
            dgrams: take(&self.dgrams),
            refused_max_connections: take(&self.refused_max_connections),
            refused_per_source: take(&self.refused_per_source),
            refused_accept_rate: take(&self.refused_accept_rate),
            dropped_udp_rate: take(&self.dropped_udp_rate),
            dropped_queue: take(&self.dropped_queue),
            dropped_write: take(&self.dropped_write),
            omitted_disk: take(&self.omitted_disk),
            accept_errors: take(&self.accept_errors),
            ..ListenStats::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn take_reads_and_resets() {
        let c = Counters::default();
        bump(&c.accepted);
        add(&c.rx_bytes, 40);
        c.closed(Close::Idle);
        c.closed(Close::Idle);
        c.closed(Close::PeerReset);
        let stats = c.take();
        assert_eq!((stats.accepted, stats.rx_bytes), (1, 40));
        assert_eq!((stats.closed.idle, stats.closed.peer_reset), (2, 1));
        assert_eq!(c.take(), ListenStats::default());
    }
}
