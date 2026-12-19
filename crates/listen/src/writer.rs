//! The writer thread: the only code that touches the segment files (spec 05 §4). Connection and
//! datagram tasks hand it events through a bounded queue and never wait for it; it flushes every
//! second, rotates at segment boundaries, watches free disk space, and writes the per-minute
//! `stats` and `limits` events.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use driveby_config::units::DiskAmount;
use driveby_record::event::{Limits, SensorEvent, SensorKind, Stats};
use driveby_record::time::MICROS_PER_SECOND;
use driveby_record::{Event, JsonlWriter, Micros, now_micros};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::counters::{Counters, bump};
use crate::limits::Tracker;

/// An event on its way to the file, with the memory its payload holds (released once written).
#[derive(Debug)]
pub struct Record {
    /// The event.
    pub event: Event,
    /// Its share of `buffered_bytes_total`.
    pub permit: Option<OwnedSemaphorePermit>,
}

/// The sending side of the queue. Sending never waits: a full queue drops and counts.
#[derive(Clone, Debug)]
pub struct Sink {
    tx: SyncSender<Record>,
    depth: Arc<AtomicU64>,
    counters: Arc<Counters>,
}

impl Sink {
    /// Queues an event, or counts it as dropped (`dropped_queue`) if the queue is full.
    pub fn send(&self, event: Event, permit: Option<OwnedSemaphorePermit>) {
        self.depth.fetch_add(1, Ordering::Relaxed);
        if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) =
            self.tx.try_send(Record { event, permit })
        {
            self.depth.fetch_sub(1, Ordering::Relaxed);
            bump(&self.counters.dropped_queue);
        }
    }
}

/// What the writer thread works with.
pub struct Writer {
    /// The segment files.
    pub files: JsonlWriter,
    /// The shared counters.
    pub counters: Arc<Counters>,
    /// The per-source limits, for the gauges and the `limits` events.
    pub tracker: Arc<Mutex<Tracker>>,
    /// The payload memory, for the `buffered_bytes` gauge.
    pub memory: Arc<Semaphore>,
    /// Its size.
    pub memory_total: usize,
    /// Set while free disk space is below `min_free_disk`.
    pub disk_low: Arc<AtomicBool>,
    /// The threshold.
    pub min_free_disk: DiskAmount,
    /// The `sensor` event written first (and, with `kind = stop`, last).
    pub sensor: SensorEvent,
    /// The program's name, for its log lines.
    pub program: &'static str,
}

/// Starts the writer thread with a queue of `capacity` events.
pub fn spawn(writer: Writer, capacity: usize) -> (Sink, std::thread::JoinHandle<()>) {
    let (tx, rx) = sync_channel(capacity);
    let depth = Arc::new(AtomicU64::new(0));
    let sink = Sink {
        tx,
        depth: Arc::clone(&depth),
        counters: Arc::clone(&writer.counters),
    };
    let handle = std::thread::Builder::new()
        .name("writer".to_owned())
        .spawn(move || writer.run(&rx, &depth));
    match handle {
        Ok(handle) => (sink, handle),
        // Spawning a thread at start-up fails only when the system is out of resources.
        Err(e) => {
            eprintln!("driveby: cannot start the writer thread: {e}");
            std::process::exit(1);
        }
    }
}

const TICK: Micros = MICROS_PER_SECOND;
const DISK_CHECK: Micros = 10 * MICROS_PER_SECOND;
const MINUTE: Micros = 60 * MICROS_PER_SECOND;

fn next_minute(now: Micros) -> Micros {
    now - now % MINUTE + MINUTE
}

impl Writer {
    fn lock(&self) -> std::sync::MutexGuard<'_, Tracker> {
        self.tracker.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&mut self, mut event: Event, error_logged: &mut Micros) {
        let now = now_micros();
        if let Err(e) = self.files.write(&mut event, now) {
            bump(&self.counters.dropped_write);
            // One log line a minute at most; the message names the file (built from the clock)
            // or the size, never traffic data.
            if now >= *error_logged {
                eprintln!("{}: cannot write a record: {e}", self.program);
                *error_logged = now + MINUTE;
            }
        }
    }

    fn check_disk(&self) {
        if let Ok((free, total)) = self.files.disk_space() {
            let low = free < self.min_free_disk.bytes(total);
            let was = self.disk_low.swap(low, Ordering::Relaxed);
            if low != was {
                eprintln!(
                    "{}: free disk space is {} min_free_disk; {}",
                    self.program,
                    if low { "below" } else { "back above" },
                    if low {
                        "recording without payload bytes"
                    } else {
                        "recording payload bytes again"
                    }
                );
            }
        }
    }

    fn stats(&mut self, now: Micros, since: Micros, depth: &AtomicU64, error_logged: &mut Micros) {
        let mut stats = self.counters.take();
        let drops = {
            let mut tracker = self.lock();
            stats.open = u64::from(tracker.open());
            stats.sources_tracked = tracker.tracked() as u64;
            tracker.take_drops()
        };
        stats.queue_depth = depth.load(Ordering::Relaxed);
        stats.buffered_bytes = self
            .memory_total
            .saturating_sub(self.memory.available_permits()) as u64;
        let refused =
            stats.refused_max_connections + stats.refused_per_source + stats.refused_accept_rate;
        let dropped = stats.dropped_queue + stats.dropped_write + stats.dropped_udp_rate;
        // Counts only: the log never holds traffic data (spec 06 §7).
        eprintln!(
            "{}: last minute: {} connections, {} datagrams, {} refused, {} dropped; {} open",
            self.program, stats.accepted, stats.dgrams, refused, dropped, stats.open
        );
        let event = Event::Stats(Stats {
            v: driveby_record::SCHEMA_VERSION,
            ts: now,
            seq: 0,
            period: now.saturating_sub(since),
            listen: Some(stats),
            capture: None,
        });
        self.write(event, error_logged);
        for (source, d) in drops {
            let event = Event::Limits(Limits {
                v: driveby_record::SCHEMA_VERSION,
                ts: now,
                seq: 0,
                src: source.text(),
                max_connections: d.max_connections,
                per_source: d.per_source,
                accept_rate: d.accept_rate,
                udp_rate: d.udp_rate,
            });
            self.write(event, error_logged);
        }
    }

    fn run(mut self, rx: &Receiver<Record>, depth: &AtomicU64) {
        let mut error_logged = 0;
        let start = now_micros();
        self.sensor.ts = start;
        self.write(Event::Sensor(self.sensor.clone()), &mut error_logged);
        self.check_disk();
        let mut since = start;
        let mut minute = next_minute(start);
        let mut tick = start + TICK;
        let mut disk = start + DISK_CHECK;
        loop {
            let wait = tick.saturating_sub(now_micros());
            match rx.recv_timeout(Duration::from_micros(wait)) {
                Ok(record) => {
                    depth.fetch_sub(1, Ordering::Relaxed);
                    self.write(record.event, &mut error_logged);
                    drop(record.permit);
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            let now = now_micros();
            if now >= tick || now < tick.saturating_sub(2 * TICK) {
                // Every second (and after the clock jumped backwards): flush and rotate.
                if let Err(e) = self.files.flush() {
                    eprintln!("{}: cannot flush records: {e}", self.program);
                }
                if let Err(e) = self.files.rotate_if_due(now) {
                    eprintln!("{}: cannot close a segment: {e}", self.program);
                }
                tick = now + TICK;
            }
            if now >= disk || now < disk.saturating_sub(2 * DISK_CHECK) {
                self.check_disk();
                disk = now + DISK_CHECK;
            }
            if now >= minute || now < minute.saturating_sub(2 * MINUTE) {
                self.stats(now, since, depth, &mut error_logged);
                since = now;
                minute = next_minute(now);
            }
        }
        let now = now_micros();
        self.stats(now, since, depth, &mut error_logged);
        let mut stop = self.sensor.clone();
        stop.kind = SensorKind::Stop;
        stop.ts = now;
        self.write(Event::Sensor(stop), &mut error_logged);
        match self.files.close() {
            Ok(Some(name)) => eprintln!("{}: closed {}", self.program, name.file_name()),
            Ok(None) => {}
            Err(e) => eprintln!("{}: cannot close the last segment: {e}", self.program),
        }
    }
}
