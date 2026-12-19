//! Start-up and shutdown (spec 06 §7, spec 17 §3): bind every socket while still privileged, then
//! start the runtime, then stop cleanly on `SIGTERM` or `SIGINT`.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsFd, OwnedFd};
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use driveby_record::event::{SensorEvent, SensorKind};
use driveby_record::{JsonlWriter, Source};
use rustix::net::{AddressFamily, SocketFlags, SocketType, sockopt};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Semaphore, watch};

use crate::conn::{Phase, Shared};
use crate::counters::Counters;
use crate::limits::Tracker;
use crate::settings::{PortSettings, Settings};
use crate::{PROGRAM, writer};

/// The listen backlog (spec 06 §2); the kernel lowers it to `somaxconn` if that is lower.
const BACKLOG: i32 = 4096;

/// How long open connections get to end by themselves when the listener stops (spec 06 §7).
const DRAIN: Duration = Duration::from_secs(5);

/// The bound sockets, ready to run.
pub struct Bound {
    tcp: Vec<(Arc<PortSettings>, std::net::TcpListener)>,
    udp: Vec<(u16, IpAddr, std::net::UdpSocket)>,
}

impl Bound {
    /// The number of bound sockets.
    pub fn sockets(&self) -> u64 {
        (self.tcp.len() + self.udp.len()) as u64
    }
}

/// Why binding failed: the port and the error.
#[derive(Debug)]
pub struct BindError {
    /// The address that couldn't be bound.
    pub address: SocketAddr,
    /// The protocol's name.
    pub protocol: &'static str,
    /// Why.
    pub error: io::Error,
}

fn socket(address: SocketAddr, kind: SocketType) -> io::Result<OwnedFd> {
    let family = if address.is_ipv4() {
        AddressFamily::INET
    } else {
        AddressFamily::INET6
    };
    let fd = rustix::net::socket_with(
        family,
        kind,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    sockopt::set_socket_reuseaddr(&fd, true)?;
    if address.is_ipv6() {
        // `0.0.0.0` and `::` are separate sockets (spec 06 §2).
        sockopt::set_ipv6_v6only(&fd, true)?;
    }
    rustix::net::bind(&fd, &address)?;
    Ok(fd)
}

/// Binds every configured port on every configured address. A port marked `optional` that can't be
/// bound is skipped with a warning.
pub fn bind(settings: &Settings) -> Result<Bound, BindError> {
    let mut bound = Bound {
        tcp: Vec::new(),
        udp: Vec::new(),
    };
    for port in &settings.tcp {
        let port_settings = Arc::new(port.clone());
        for &ip in &settings.addresses {
            let address = SocketAddr::new(ip, port.port);
            let result = socket(address, SocketType::STREAM).and_then(|fd| {
                rustix::net::listen(&fd, BACKLOG)?;
                Ok(std::net::TcpListener::from(fd))
            });
            match result {
                Ok(listener) => bound.tcp.push((Arc::clone(&port_settings), listener)),
                Err(error) if port.optional => {
                    eprintln!("{PROGRAM}: skipping optional TCP port {address}: {error}");
                }
                Err(error) => {
                    return Err(BindError {
                        address,
                        protocol: "TCP",
                        error,
                    });
                }
            }
        }
    }
    for port in &settings.udp {
        for &ip in &settings.addresses {
            let address = SocketAddr::new(ip, port.port);
            let result = socket(address, SocketType::DGRAM).and_then(|fd| {
                driveby_harden::sys::enable_destination_info(fd.as_fd(), address.is_ipv6())?;
                Ok(std::net::UdpSocket::from(fd))
            });
            match result {
                Ok(socket) => bound.udp.push((port.port, ip, socket)),
                Err(error) if port.optional => {
                    eprintln!("{PROGRAM}: skipping optional UDP port {address}: {error}");
                }
                Err(error) => {
                    return Err(BindError {
                        address,
                        protocol: "UDP",
                        error,
                    });
                }
            }
        }
    }
    Ok(bound)
}

/// Runs the listener until a signal stops it. Returns the exit code.
pub fn run(settings: Settings, bound: Bound, tls: Option<Arc<rustls::ServerConfig>>) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(settings.threads)
        .thread_name("listen")
        .enable_io()
        .enable_time()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("{PROGRAM}: cannot start: {e}");
            return ExitCode::FAILURE;
        }
    };
    let counters = Arc::new(Counters::default());
    let tracker = Arc::new(Mutex::new(Tracker::new(settings.limits)));
    let memory = Arc::new(Semaphore::new(settings.buffered_bytes_total));
    let disk_low = Arc::new(AtomicBool::new(false));
    let sensor = SensorEvent {
        v: driveby_record::SCHEMA_VERSION,
        ts: 0,
        seq: 0,
        kind: SensorKind::Start,
        program: PROGRAM.to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        config_sha256: settings.config_sha256.clone(),
        capture_level: settings.capture_level.to_owned(),
        ports: settings.port_info(),
        interfaces: Vec::new(),
    };
    let (sink, writer) = writer::spawn(
        writer::Writer {
            files: JsonlWriter::new(
                settings.sensor_dir.clone(),
                Source::Listen,
                settings.segment,
            ),
            counters: Arc::clone(&counters),
            tracker: Arc::clone(&tracker),
            memory: Arc::clone(&memory),
            memory_total: settings.buffered_bytes_total,
            disk_low: Arc::clone(&disk_low),
            min_free_disk: settings.min_free_disk,
            sensor,
            program: PROGRAM,
        },
        settings.record_queue,
    );
    let (phase_tx, phase) = watch::channel(Phase::Running);
    let ports = settings.tcp.len() + settings.udp.len();
    let shared = Arc::new(Shared {
        settings,
        counters,
        tracker,
        memory,
        sink,
        phase,
        disk_low,
        tls,
    });
    let result = runtime.block_on(serve(bound, Arc::clone(&shared), phase_tx, ports));
    // Ending the runtime drops every task, and with them every sender of the writer's queue; the
    // writer then writes what is left, the last `stats` and the `stop` event, and closes the
    // segment.
    runtime.shutdown_timeout(Duration::from_secs(1));
    drop(shared);
    if writer.join().is_err() {
        eprintln!("{PROGRAM}: the writer thread failed");
        return ExitCode::FAILURE;
    }
    match result {
        Ok(()) => {
            eprintln!("{PROGRAM}: stopped");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{PROGRAM}: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Starts the tasks, waits for a signal, and stops them (spec 06 §7).
async fn serve(
    bound: Bound,
    shared: Arc<Shared>,
    phase_tx: watch::Sender<Phase>,
    ports: usize,
) -> io::Result<()> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    for (port, listener) in bound.tcp {
        let listener = tokio::net::TcpListener::from_std(listener)?;
        tokio::spawn(crate::conn::accept_loop(
            listener,
            port,
            Arc::clone(&shared),
        ));
    }
    for (port, ip, socket) in bound.udp {
        let socket = tokio::net::UdpSocket::from_std(socket)?;
        tokio::spawn(crate::udp::receive_loop(
            socket,
            port,
            ip,
            Arc::clone(&shared),
        ));
    }
    let plural = if ports == 1 { "" } else { "s" };
    eprintln!("{PROGRAM}: recording on {ports} port{plural}");
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    eprintln!("{PROGRAM}: stopping");
    let _ = phase_tx.send(Phase::Draining);
    let draining = Instant::now();
    while shared.tracker().open() > 0 && draining.elapsed() < DRAIN {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = phase_tx.send(Phase::Stop);
    let stopping = Instant::now();
    while shared.tracker().open() > 0 && stopping.elapsed() < Duration::from_secs(2) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Ok(())
}
