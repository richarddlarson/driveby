//! The writer thread and the per-interface readers. Readers take packets from their socket, apply
//! the rate and disk limits, and hand each packet to the writer through a bounded queue without
//! waiting; the writer is the only code that touches the segment files. It flushes every second,
//! rotates at segment boundaries, watches free disk space, and once a minute writes a `stats`
//! event (with the kernel's drop counters) to the `capture-stats` segment.

use std::io::Write;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use driveby_config::units::DiskAmount;
use driveby_record::event::{CaptureStats, SensorEvent, SensorKind, Stats};
use driveby_record::time::MICROS_PER_SECOND;
use driveby_record::writer::SegmentFiles;
use driveby_record::{Event, JsonlWriter, Micros, now_micros};

use crate::{pcapng, sys};

/// A packet on its way to the file.
#[derive(Debug)]
pub struct Packet {
    /// The interface's number in the file's interface blocks.
    pub interface: u32,
    /// The kernel's receive time.
    pub micros: u64,
    /// What the filter kept.
    pub data: Vec<u8>,
    /// Its length on the wire.
    pub original: u32,
}

/// The counters of the current minute.
#[derive(Debug, Default)]
pub struct Counters {
    packets: AtomicU64,
    bytes: AtomicU64,
    rate_drops: AtomicU64,
    write_drops: AtomicU64,
    disk_drops: AtomicU64,
}

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

impl Counters {
    fn take(&self, kernel_packets: u64, kernel_drops: u64) -> CaptureStats {
        let take = |c: &AtomicU64| c.swap(0, Ordering::Relaxed);
        CaptureStats {
            packets: take(&self.packets),
            bytes: take(&self.bytes),
            kernel_packets,
            kernel_drops,
            rate_drops: take(&self.rate_drops),
            write_drops: take(&self.write_drops),
            disk_drops: take(&self.disk_drops),
        }
    }
}

/// What readers share.
#[derive(Debug)]
pub struct Shared {
    /// The counters.
    pub counters: Counters,
    /// Set by the writer while free disk space is below `min_free_disk`.
    pub disk_low: AtomicBool,
    /// Set when the capture stops.
    pub stop: AtomicBool,
    /// `max_packets_per_second`.
    pub max_per_second: u32,
    /// The current second and the packets admitted in it.
    rate: Mutex<(u64, u32)>,
}

impl Shared {
    /// Shared state with this rate limit.
    pub fn new(max_per_second: u32) -> Shared {
        Shared {
            counters: Counters::default(),
            disk_low: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            max_per_second,
            rate: Mutex::new((0, 0)),
        }
    }

    /// Whether a packet received at `micros` fits within this second's limit.
    fn admit(&self, micros: u64) -> bool {
        let second = micros / MICROS_PER_SECOND;
        let mut rate = self.rate.lock().unwrap_or_else(PoisonError::into_inner);
        if rate.0 != second {
            *rate = (second, 0);
        }
        if rate.1 < self.max_per_second {
            rate.1 += 1;
            true
        } else {
            false
        }
    }
}

/// One interface's reader: runs until `shared.stop` is set (the socket's receive timeout makes
/// it look at least twice a second).
pub fn read(
    interface: u32,
    socket: &OwnedFd,
    snaplen: u32,
    tx: &SyncSender<Packet>,
    shared: &Shared,
) {
    let mut buffer = vec![0u8; snaplen as usize];
    let mut error_logged: Micros = 0;
    while !shared.stop.load(Ordering::Relaxed) {
        let packet = match sys::recv_packet(socket.as_fd(), &mut buffer) {
            Ok(packet) => packet,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => {
                let now = now_micros();
                if now >= error_logged {
                    eprintln!("driveby-capture: cannot read a packet: {e}");
                    error_logged = now + 60 * MICROS_PER_SECOND;
                }
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        let micros = packet.micros.unwrap_or_else(now_micros);
        if !shared.admit(micros) {
            bump(&shared.counters.rate_drops);
            continue;
        }
        if shared.disk_low.load(Ordering::Relaxed) {
            bump(&shared.counters.disk_drops);
            continue;
        }
        let data = buffer.get(..packet.kept).unwrap_or_default().to_vec();
        let original = packet
            .original
            .unwrap_or_else(|| u32::try_from(packet.kept).unwrap_or(u32::MAX));
        let packet = Packet {
            interface,
            micros,
            data,
            original,
        };
        if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) = tx.try_send(packet) {
            bump(&shared.counters.write_drops);
        }
    }
}

/// What the writer thread works with.
pub struct Writer {
    /// The pcapng segments.
    pub packets: SegmentFiles,
    /// The `capture-stats` segments.
    pub stats: JsonlWriter,
    /// The sockets, for the kernel's counters.
    pub sockets: Vec<Arc<OwnedFd>>,
    /// Shared with the readers.
    pub shared: Arc<Shared>,
    /// The threshold for `disk_low`.
    pub min_free_disk: DiskAmount,
    /// The `sensor` event written first (and, with `kind = stop`, last).
    pub sensor: SensorEvent,
}

const PROGRAM: &str = "driveby-capture";
const TICK: Micros = MICROS_PER_SECOND;
const DISK_CHECK: Micros = 10 * MICROS_PER_SECOND;
const MINUTE: Micros = 60 * MICROS_PER_SECOND;

fn next_minute(now: Micros) -> Micros {
    now - now % MINUTE + MINUTE
}

impl Writer {
    fn write_packet(&mut self, packet: &Packet, buffer: &mut Vec<u8>, error_logged: &mut Micros) {
        buffer.clear();
        pcapng::packet(
            buffer,
            packet.interface,
            packet.micros,
            &packet.data,
            packet.original,
        );
        let now = now_micros();
        let written = self
            .packets
            .file_for(now)
            .and_then(|(file, _)| file.write_all(buffer));
        match written {
            Ok(()) => {
                bump(&self.shared.counters.packets);
                self.shared
                    .counters
                    .bytes
                    .fetch_add(packet.data.len() as u64, Ordering::Relaxed);
            }
            Err(e) => {
                bump(&self.shared.counters.write_drops);
                if now >= *error_logged {
                    eprintln!("{PROGRAM}: cannot write a packet: {e}");
                    *error_logged = now + MINUTE;
                }
            }
        }
    }

    fn write_event(&mut self, mut event: Event) {
        if let Err(e) = self.stats.write(&mut event, now_micros()) {
            eprintln!("{PROGRAM}: cannot write a stats record: {e}");
        }
    }

    fn check_disk(&self) {
        if let Ok((free, total)) = self.packets.disk_space() {
            let low = free < self.min_free_disk.bytes(total);
            if low != self.shared.disk_low.swap(low, Ordering::Relaxed) {
                eprintln!(
                    "{PROGRAM}: free disk space is {} min_free_disk; {}",
                    if low { "below" } else { "back above" },
                    if low {
                        "dropping packets"
                    } else {
                        "writing packets again"
                    }
                );
            }
        }
    }

    fn stats(&mut self, now: Micros, since: Micros) {
        let (mut kernel_packets, mut kernel_drops) = (0, 0);
        for socket in &self.sockets {
            if let Ok((packets, drops)) = sys::statistics(socket.as_fd()) {
                kernel_packets += packets;
                kernel_drops += drops;
            }
        }
        let stats = self.shared.counters.take(kernel_packets, kernel_drops);
        // Counts only: the log never holds traffic data.
        eprintln!(
            "{PROGRAM}: last minute: {} packets written; dropped {} by the kernel, {} by the rate \
             limit, {} unwritten, {} for disk space",
            stats.packets,
            stats.kernel_drops,
            stats.rate_drops,
            stats.write_drops,
            stats.disk_drops
        );
        self.write_event(Event::Stats(Stats {
            v: driveby_record::SCHEMA_VERSION,
            ts: now,
            seq: 0,
            period: now.saturating_sub(since),
            listen: None,
            capture: Some(stats),
        }));
    }

    fn every_second(&mut self, now: Micros) {
        for result in [self.packets.flush(), self.stats.flush()] {
            if let Err(e) = result {
                eprintln!("{PROGRAM}: cannot flush: {e}");
            }
        }
        for result in [
            self.packets.rotate_if_due(now),
            self.stats.rotate_if_due(now),
        ] {
            if let Err(e) = result {
                eprintln!("{PROGRAM}: cannot close a segment: {e}");
            }
        }
    }

    /// Runs until every reader has stopped and the queue is empty.
    pub fn run(mut self, rx: &Receiver<Packet>) {
        let mut error_logged = 0;
        let mut buffer = Vec::new();
        let start = now_micros();
        self.sensor.ts = start;
        self.write_event(Event::Sensor(self.sensor.clone()));
        self.check_disk();
        let (mut since, mut minute) = (start, next_minute(start));
        let (mut tick, mut disk) = (start + TICK, start + DISK_CHECK);
        loop {
            let wait = tick.saturating_sub(now_micros());
            match rx.recv_timeout(Duration::from_micros(wait)) {
                Ok(packet) => self.write_packet(&packet, &mut buffer, &mut error_logged),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            let now = now_micros();
            // On schedule, and after the clock jumped backwards.
            if now >= tick || now < tick.saturating_sub(2 * TICK) {
                self.every_second(now);
                tick = now + TICK;
            }
            if now >= disk || now < disk.saturating_sub(2 * DISK_CHECK) {
                self.check_disk();
                disk = now + DISK_CHECK;
            }
            if now >= minute || now < minute.saturating_sub(2 * MINUTE) {
                self.stats(now, since);
                since = now;
                minute = next_minute(now);
            }
        }
        let now = now_micros();
        self.stats(now, since);
        let mut stop = self.sensor.clone();
        stop.kind = SensorKind::Stop;
        stop.ts = now;
        self.write_event(Event::Sensor(stop));
        for result in [self.packets.close(), self.stats.close()] {
            match result {
                Ok(Some(name)) => eprintln!("{PROGRAM}: closed {}", name.file_name()),
                Ok(None) => {}
                Err(e) => eprintln!("{PROGRAM}: cannot close the last segment: {e}"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rate_limit_resets_each_second() {
        let shared = Shared::new(3);
        let second = 1_797_603_300_000_000;
        assert!((0..3).all(|i| shared.admit(second + i)));
        assert!(!shared.admit(second + 999_999));
        assert!(shared.admit(second + 1_000_000));
    }
}
