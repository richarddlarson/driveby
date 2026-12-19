//! TCP: the accept loops and one task per connection (spec 06 §1–6). A connection is read until
//! the client closes it or a limit ends it, and recorded once, when it ends. Nothing received is
//! ever interpreted (D-008).

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use driveby_record::event::{Bytes, Close, Conn, ConnId, Mode, Omitted, Tls, canonical_ip};
use driveby_record::{Event, Micros, now_micros};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::{Instant, sleep_until};

use crate::counters::{Counters, add, bump};
use crate::limits::{Admission, Tracker};
use crate::settings::{PortSettings, Settings};
use crate::writer::Sink;

/// Where the listener is in its life (spec 06 §7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Accepting and recording.
    Running,
    /// Stopping: no new connections; open ones have a few seconds to end by themselves.
    Draining,
    /// Every open connection ends now (`close = "shutdown"`).
    Stop,
}

/// What every task shares.
pub struct Shared {
    /// The settings.
    pub settings: Settings,
    /// The counters.
    pub counters: Arc<Counters>,
    /// The per-source limits.
    pub tracker: Arc<Mutex<Tracker>>,
    /// Payload memory (`buffered_bytes_total`), in bytes.
    pub memory: Arc<Semaphore>,
    /// The writer's queue.
    pub sink: Sink,
    /// The listener's phase.
    pub phase: watch::Receiver<Phase>,
    /// Set by the writer while free disk space is below `min_free_disk`.
    pub disk_low: Arc<AtomicBool>,
    /// The TLS configuration, if any banner port terminates TLS.
    pub tls: Option<Arc<rustls::ServerConfig>>,
}

impl Shared {
    pub(crate) fn tracker(&self) -> std::sync::MutexGuard<'_, Tracker> {
        self.tracker.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Waits until the phase is at least `phase`.
pub async fn reached(mut rx: watch::Receiver<Phase>, phase: Phase) {
    let rank = |p: Phase| match p {
        Phase::Running => 0,
        Phase::Draining => 1,
        Phase::Stop => 2,
    };
    // An error means the sender is gone, which happens only as the process ends.
    let _ = rx.wait_for(|p| rank(*p) >= rank(phase)).await;
}

/// Accepts connections on one listening socket until the listener stops.
pub async fn accept_loop(listener: TcpListener, port: Arc<PortSettings>, shared: Arc<Shared>) {
    loop {
        let accepted = tokio::select! {
            biased;
            () = reached(shared.phase.clone(), Phase::Draining) => return,
            accepted = listener.accept() => accepted,
        };
        let Ok((stream, peer)) = accepted else {
            // For example out of descriptors: count, and give the system a moment.
            bump(&shared.counters.accept_errors);
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let source = canonical_ip(peer.ip());
        let admission = shared.tracker().admit(source, now_micros());
        let refused = match admission {
            Admission::Admitted => None,
            Admission::MaxConnections => Some(&shared.counters.refused_max_connections),
            Admission::PerSource => Some(&shared.counters.refused_per_source),
            Admission::AcceptRate => Some(&shared.counters.refused_accept_rate),
        };
        if let Some(counter) = refused {
            // Accepted and closed at once, so the backlog drains (spec 06 §5).
            bump(counter);
            drop(stream);
            continue;
        }
        bump(&shared.counters.accepted);
        let shared = Arc::clone(&shared);
        let port = Arc::clone(&port);
        tokio::spawn(async move {
            let _open = OpenGuard {
                shared: &shared,
                peer,
            };
            connection(stream, peer, &port, &shared).await;
        });
    }
}

/// Releases a connection's place in the limits when its task ends, however it ends.
struct OpenGuard<'a> {
    shared: &'a Shared,
    peer: SocketAddr,
}

impl Drop for OpenGuard<'_> {
    fn drop(&mut self) {
        self.shared.tracker().release(canonical_ip(self.peer.ip()));
    }
}

fn random_id() -> ConnId {
    let mut id = [0u8; 16];
    // `getrandom` never fails for 16 bytes once the kernel's pool is ready (it blocks until then).
    let _ = rustix::rand::getrandom(&mut id, rustix::rand::GetRandomFlags::empty());
    ConnId(id)
}

/// Why reading stopped.
pub(crate) type Ended = Close;

/// A connection's state while it is open: what has been received, and when.
pub(crate) struct Session<'a> {
    pub shared: &'a Shared,
    pub start: Micros,
    pub started: Instant,
    pub deadline: Instant,
    pub idle_deadline: Instant,
    pub rx: Vec<u8>,
    pub rx_len: u64,
    pub rx_truncated: bool,
    pub chunks: Vec<[u64; 2]>,
    pub permit: Option<OwnedSemaphorePermit>,
    /// Memory held for the connection's own state (a TLS session), released when it ends.
    pub scratch: Option<OwnedSemaphorePermit>,
    pub tx_len: u64,
    pub replies: u32,
    pub greeted: bool,
    pub tls: Option<Tls>,
}

impl<'a> Session<'a> {
    fn new(shared: &'a Shared) -> Session<'a> {
        let started = Instant::now();
        Session {
            shared,
            start: now_micros(),
            started,
            deadline: started + shared.settings.total_timeout,
            idle_deadline: started + shared.settings.idle_timeout,
            rx: Vec::new(),
            rx_len: 0,
            rx_truncated: false,
            chunks: Vec::new(),
            permit: None,
            scratch: None,
            tx_len: 0,
            replies: 0,
            greeted: false,
            tls: None,
        }
    }

    /// Takes `n` bytes of payload memory, waiting up to a second (spec 06 §5).
    pub async fn reserve(&mut self, n: usize) -> Result<(), Ended> {
        if n == 0 {
            return Ok(());
        }
        let n = u32::try_from(n).map_err(|_| Close::Memory)?;
        let memory = Arc::clone(&self.shared.memory);
        let permit = tokio::time::timeout(Duration::from_secs(1), memory.acquire_many_owned(n))
            .await
            .map_err(|_| Close::Memory)?
            .map_err(|_| Close::Memory)?;
        match &mut self.permit {
            Some(held) => held.merge(permit),
            None => self.permit = Some(permit),
        }
        Ok(())
    }

    /// Takes `n` bytes of payload memory for the connection's own state, held until it ends.
    pub async fn reserve_scratch(&mut self, n: u32) -> Result<(), Ended> {
        let memory = Arc::clone(&self.shared.memory);
        let permit = tokio::time::timeout(Duration::from_secs(1), memory.acquire_many_owned(n))
            .await
            .map_err(|_| Close::Memory)?
            .map_err(|_| Close::Memory)?;
        self.scratch = Some(permit);
        Ok(())
    }

    /// Records application bytes received (decrypted, for TLS): counted in full, kept up to
    /// `rx_cap`, with their timing.
    pub async fn received(&mut self, data: &[u8]) -> Result<(), Ended> {
        let settings = &self.shared.settings;
        let n = data.len();
        self.rx_len = self.rx_len.saturating_add(n as u64);
        add(&self.shared.counters.rx_bytes, n as u64);
        if self.chunks.len() < settings.chunk_timeline {
            let ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
            self.chunks.push([ms, n as u64]);
        }
        let keep = n.min(settings.rx_cap.saturating_sub(self.rx.len()));
        if keep < n {
            self.rx_truncated = true;
        }
        if keep > 0 {
            self.reserve(keep).await?;
            self.rx
                .extend_from_slice(data.get(..keep).unwrap_or_default());
        }
        if self.rx_len > settings.rx_max {
            return Err(Close::RxCap);
        }
        Ok(())
    }

    /// Restarts the idle timer.
    pub fn activity(&mut self) {
        self.idle_deadline = Instant::now() + self.shared.settings.idle_timeout;
    }

    /// The earlier of the idle and total deadlines, and the reason it would end the connection.
    pub fn next_deadline(&self) -> (Instant, Close) {
        if self.idle_deadline < self.deadline {
            (self.idle_deadline, Close::Idle)
        } else {
            (self.deadline, Close::Total)
        }
    }

    /// Waits until the socket is readable, or a deadline or the listener's stop ends the
    /// connection.
    pub async fn readable(&self, stream: &TcpStream) -> Result<(), Ended> {
        let (wake, reason) = self.next_deadline();
        tokio::select! {
            biased;
            () = reached(self.shared.phase.clone(), Phase::Stop) => Err(Close::Shutdown),
            () = sleep_until(wake) => Err(reason),
            ready = stream.readable() => ready.map_err(|e| error_close(&e)),
        }
    }

    /// Reads once: `Ok(None)` if nothing was ready after all.
    pub async fn read(
        &mut self,
        stream: &TcpStream,
        buffer: &mut [u8],
    ) -> Result<Option<usize>, Ended> {
        self.readable(stream).await?;
        match stream.try_read(buffer) {
            Ok(0) => Err(Close::PeerClosed),
            Ok(n) => {
                self.activity();
                Ok(Some(n))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(error_close(&e)),
        }
    }

    /// Writes all of `data`, within the connection's deadlines.
    pub async fn write_all(&mut self, stream: &TcpStream, mut data: &[u8]) -> Result<(), Ended> {
        while !data.is_empty() {
            let (wake, reason) = self.next_deadline();
            tokio::select! {
                biased;
                () = reached(self.shared.phase.clone(), Phase::Stop) => return Err(Close::Shutdown),
                () = sleep_until(wake) => return Err(reason),
                ready = stream.writable() => ready.map_err(|e| error_close(&e))?,
            }
            match stream.try_write(data) {
                Ok(n) => {
                    data = data.get(n..).unwrap_or_default();
                    add(&self.shared.counters.tx_bytes, n as u64);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(error_close(&e)),
            }
        }
        Ok(())
    }

    /// The connection's record.
    fn finish(
        mut self,
        close: Close,
        peer: SocketAddr,
        local: Option<SocketAddr>,
        port: &PortSettings,
        orig_dport: Option<u16>,
    ) {
        let shared = self.shared;
        let mut rx_omitted = None;
        if shared.disk_low.load(Ordering::Relaxed) {
            self.rx = Vec::new();
            self.permit = None;
            if let Some(tls) = &mut self.tls {
                tls.hello = Bytes::default();
            }
            rx_omitted = Some(Omitted::Disk);
            bump(&shared.counters.omitted_disk);
        }
        shared.counters.closed(close);
        let end = now_micros();
        let dst = local.map_or(peer.ip(), |l| l.ip());
        let event = Event::Conn(Conn {
            v: driveby_record::SCHEMA_VERSION,
            ts: end,
            seq: 0,
            id: random_id(),
            start: self.start,
            end,
            src: canonical_ip(peer.ip()),
            sport: peer.port(),
            dst: canonical_ip(dst),
            dport: local.map_or(port.port, |l| l.port()),
            orig_dport,
            mode: port.mode,
            preset: port.preset.as_ref().map(|p| p.name.clone()),
            tls: self.tls,
            rx: Bytes(self.rx),
            rx_len: self.rx_len,
            rx_truncated: self.rx_truncated,
            rx_omitted,
            chunks: self.chunks,
            tx_len: self.tx_len,
            replies: self.replies,
            greeted: self.greeted,
            close,
        });
        shared.sink.send(event, self.permit);
    }
}

/// The close reason for a socket error.
pub(crate) fn error_close(e: &io::Error) -> Close {
    match e.kind() {
        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted => Close::PeerReset,
        _ => Close::Error,
    }
}

/// One connection, from accept to its record.
async fn connection(stream: TcpStream, peer: SocketAddr, port: &PortSettings, shared: &Shared) {
    let local = stream.local_addr().ok();
    let redirected;
    let (port, orig_dport) = if port.catch_all {
        let orig_dport = original_port(&stream, local);
        let mut chosen = port.clone();
        if chosen.mode == Mode::Banner {
            chosen.preset = shared.settings.preset_for(orig_dport.unwrap_or(port.port));
        }
        redirected = chosen;
        (&redirected, orig_dport)
    } else {
        (port, None)
    };
    let mut session = Session::new(shared);
    let close = match port.mode {
        Mode::Silent | Mode::Emulate => silent(&stream, &mut session).await,
        Mode::Banner => crate::banner::serve(&stream, &mut session, port).await,
    };
    drop(stream);
    session.finish(close, peer, local, port, orig_dport);
}

/// The port a catch-all connection was sent to before the redirect (spec 07 §3): `None` for a
/// connection made straight to the catch-all port, or when the kernel has no record of it.
fn original_port(stream: &TcpStream, local: Option<SocketAddr>) -> Option<u16> {
    use std::os::fd::AsFd;
    let local = local?;
    let original =
        driveby_harden::sys::original_destination(stream.as_fd(), local.is_ipv6()).ok()?;
    (original.port() != local.port()).then_some(original.port())
}

/// Silent mode: read and record until the end; never write a byte.
pub(crate) async fn silent(stream: &TcpStream, session: &mut Session<'_>) -> Close {
    let mut buffer = [0u8; 4096];
    loop {
        match session.read(stream, &mut buffer).await {
            Ok(Some(n)) => {
                if let Err(close) = session.received(buffer.get(..n).unwrap_or_default()).await {
                    return close;
                }
            }
            Ok(None) => {}
            Err(close) => return close,
        }
    }
}
