//! `driveby-capture`: writes the inbound packets the kernel filter keeps, truncated, to pcapng
//! segments (spec 07). It parses nothing (D-024): the filter decides in the kernel, and the
//! writer stores the bytes it is given.

#![deny(unsafe_code)]
#![deny(clippy::indexing_slicing)]

mod filter;
mod interfaces;
mod pcapng;
mod sys;
mod writer;

use std::fs::DirBuilder;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use driveby_config::file::{CaptureLevel, Context};
use driveby_config::sensor_args::{self, SensorCommand};
use driveby_config::{Loaded, Severity, escape};
use driveby_record::JsonlWriter;
use driveby_record::event::{SensorEvent, SensorKind};
use driveby_record::name::Source;
use driveby_record::writer::SegmentFiles;

use crate::interfaces::Interface;

const PROGRAM: &str = "driveby-capture";
const ABOUT: &str = "Writes inbound packets to DriveBy's pcapng segments (spec 07).";

/// Exit codes, as the listener's (spec 06 §7): 3 is a socket that couldn't be opened.
const EXIT_CONFIG: u8 = 2;
const EXIT_SOCKET: u8 = 3;
const EXIT_HARDEN: u8 = 4;

/// How long a reader waits for a packet before looking at the stop flag.
const READ_TIMEOUT: Duration = Duration::from_millis(500);
/// Packets waiting for the writer.
const QUEUE: usize = 8192;

fn main() -> ExitCode {
    let env_config = std::env::var_os(driveby_config::CONFIG_ENV);
    let (path, check) = match sensor_args::parse(std::env::args_os().skip(1), env_config) {
        Ok(SensorCommand::Version) => {
            println!("{}", driveby_config::version_line(PROGRAM));
            return ExitCode::SUCCESS;
        }
        Ok(SensorCommand::Help) => {
            print!("{}", sensor_args::usage(PROGRAM, ABOUT));
            return ExitCode::SUCCESS;
        }
        Ok(SensorCommand::Run { config }) => (config, false),
        Ok(SensorCommand::Check { config }) => (config, true),
        Err(error) => {
            eprintln!(
                "{PROGRAM}: {error}\n\n{}",
                sensor_args::usage(PROGRAM, ABOUT)
            );
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    start(&path, check)
}

/// What the capture needs from the configuration and the system.
struct Settings {
    sensor_dir: PathBuf,
    interfaces: Vec<Interface>,
    rules: Vec<filter::Rules>,
    loaded: Loaded,
}

fn settings(loaded: Loaded) -> Result<Settings, String> {
    let config = &loaded.config;
    let interfaces = interfaces::resolve(&config.capture.interfaces)?;
    let ephemeral = interfaces::ephemeral_range()?;
    let rules = interfaces
        .iter()
        .map(|interface| filter::Rules {
            link: interface.link,
            lan: config.network.context == Context::Lan,
            exclude_ports: config.sensor.exclude_ports.clone(),
            exclude_sources: config.sensor.exclude_sources.clone(),
            ephemeral,
            snaplen: config.capture.snaplen,
        })
        .collect();
    Ok(Settings {
        sensor_dir: config
            .storage
            .data_dir
            .join("raw")
            .join(driveby_config::sensor_id(config).as_str()),
        interfaces,
        rules,
        loaded,
    })
}

/// Loads the configuration, then checks it (`--check`) or opens the sockets and runs.
fn start(path: &Path, check: bool) -> ExitCode {
    let loaded = match driveby_config::load(path) {
        Ok(loaded) => loaded,
        Err(error) => {
            eprintln!("{PROGRAM}: {error}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    for warning in loaded
        .warnings
        .iter()
        .filter(|p| p.severity == Severity::Warning)
    {
        eprintln!("{PROGRAM}: {}", escape(&warning.to_string()));
    }
    let config = &loaded.config;
    if config.sensor.capture_level == CaptureLevel::PortsOnly || !config.capture.enabled {
        eprintln!(
            "{PROGRAM}: the capture is off (capture_level = \"ports-only\" or [capture] enabled = \
             false); nothing to do"
        );
        return ExitCode::SUCCESS;
    }
    let settings = match settings(loaded) {
        Ok(settings) => settings,
        Err(e) => {
            eprintln!("{PROGRAM}: {e}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let programs: Result<Vec<_>, _> = settings.rules.iter().map(filter::build).collect();
    let programs = match programs {
        Ok(programs) => programs,
        Err(e) => {
            eprintln!("{PROGRAM}: {e}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    if check {
        println!(
            "{}: the configuration is valid for {PROGRAM} ({} interfaces)",
            escape(&path.display().to_string()),
            settings.interfaces.len()
        );
        return ExitCode::SUCCESS;
    }
    if let Err(e) = DirBuilder::new()
        .recursive(true)
        .mode(driveby_record::writer::DIR_MODE)
        .create(&settings.sensor_dir)
    {
        eprintln!(
            "{PROGRAM}: cannot create {}: {e}",
            escape(&settings.sensor_dir.display().to_string())
        );
        return ExitCode::FAILURE;
    }
    let mut sockets = Vec::new();
    for (interface, program) in settings.interfaces.iter().zip(&programs) {
        match open(interface, program, &settings) {
            Ok(socket) => sockets.push(Arc::new(socket)),
            Err(e) => {
                eprintln!("{PROGRAM}: cannot open {}: {e}", escape(&interface.name));
                return ExitCode::from(EXIT_SOCKET);
            }
        }
    }

    // Spec 17 §3 steps 3–6, while this is the only thread.
    let plan = driveby_harden::Plan {
        program: driveby_harden::Program::Capture,
        data: &settings.sensor_dir,
        open_files: sockets.len() as u64 + 64,
        account: driveby_harden::SENSOR_ACCOUNT,
        passwd: Path::new("/etc/passwd"),
    };
    match driveby_harden::harden(&plan) {
        Ok(report) => eprintln!("{PROGRAM}: hardened: {report}"),
        Err(e) => {
            eprintln!("{PROGRAM}: cannot harden the process: {e}");
            return ExitCode::from(EXIT_HARDEN);
        }
    }
    if let Err(e) = sys::block_stop_signals() {
        eprintln!("{PROGRAM}: cannot block the stop signals: {e}");
        return ExitCode::FAILURE;
    }
    run(&settings, sockets)
}

/// Opens one interface's socket: protocol 0 (nothing arrives yet), the filter, its options, and
/// only then the bind, so no packet is ever queued unfiltered.
fn open(
    interface: &Interface,
    program: &[filter::Insn],
    settings: &Settings,
) -> std::io::Result<OwnedFd> {
    let socket = rustix::net::socket(
        rustix::net::AddressFamily::PACKET,
        rustix::net::SocketType::RAW,
        None,
    )?;
    sys::attach_filter(socket.as_fd(), program)?;
    sys::enable_metadata(socket.as_fd())?;
    let wanted = usize::try_from(settings.loaded.config.capture.rcvbuf.0).unwrap_or(usize::MAX);
    rustix::net::sockopt::set_socket_recv_buffer_size(&socket, wanted)?;
    // The kernel caps it at net.core.rmem_max and reports twice what it keeps.
    let got = rustix::net::sockopt::socket_recv_buffer_size(&socket)? / 2;
    if got < wanted {
        eprintln!(
            "{PROGRAM}: {}: the socket buffer is {} KiB, not the {} KiB of [capture] rcvbuf \
             (raise net.core.rmem_max)",
            escape(&interface.name),
            got / 1024,
            wanted / 1024
        );
    }
    rustix::net::sockopt::set_socket_timeout(
        &socket,
        rustix::net::sockopt::Timeout::Recv,
        Some(READ_TIMEOUT),
    )?;
    sys::bind_interface(socket.as_fd(), interface.index)?;
    Ok(socket)
}

fn run(settings: &Settings, sockets: Vec<Arc<OwnedFd>>) -> ExitCode {
    let config = &settings.loaded.config;
    let snaplen = config.capture.snaplen;
    let described: Vec<pcapng::Interface> = settings
        .interfaces
        .iter()
        .map(|i| pcapng::Interface {
            name: i.name.clone(),
            link_type: i.link.link_type(),
            snaplen,
        })
        .collect();
    let mut packets = SegmentFiles::new(
        settings.sensor_dir.clone(),
        Source::Capture,
        config.storage.segment,
    );
    packets.set_header(pcapng::header(
        &driveby_config::version_line(PROGRAM),
        &described,
    ));
    let shared = Arc::new(writer::Shared::new(config.capture.max_packets_per_second));
    let sensor = SensorEvent {
        v: driveby_record::SCHEMA_VERSION,
        ts: 0,
        seq: 0,
        kind: SensorKind::Start,
        program: PROGRAM.to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        config_sha256: settings.loaded.sha256.clone(),
        capture_level: config.sensor.capture_level.name().to_owned(),
        ports: Vec::new(),
        interfaces: settings.interfaces.iter().map(|i| i.name.clone()).collect(),
    };
    let writer = writer::Writer {
        packets,
        stats: JsonlWriter::new(
            settings.sensor_dir.clone(),
            Source::CaptureStats,
            config.storage.segment,
        ),
        sockets: sockets.clone(),
        shared: Arc::clone(&shared),
        min_free_disk: config.storage.min_free_disk,
        sensor,
    };
    let (tx, rx) = std::sync::mpsc::sync_channel(QUEUE);
    let threads = std::thread::Builder::new()
        .name("writer".to_owned())
        .spawn(move || writer.run(&rx))
        .and_then(|writer| {
            let readers: std::io::Result<Vec<_>> = sockets
                .into_iter()
                .zip(0u32..)
                .map(|(socket, number)| {
                    let (tx, shared) = (tx.clone(), Arc::clone(&shared));
                    std::thread::Builder::new()
                        .name(format!("read{number}"))
                        .spawn(move || writer::read(number, &socket, snaplen, &tx, &shared))
                })
                .collect();
            Ok((writer, readers?))
        });
    // The readers hold the only senders now: the writer stops once they have.
    drop(tx);
    let (writer, readers) = match threads {
        Ok(threads) => threads,
        Err(e) => {
            eprintln!("{PROGRAM}: cannot start a thread: {e}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!(
        "{PROGRAM}: capturing on {} interface{}",
        readers.len(),
        if readers.len() == 1 { "" } else { "s" }
    );
    while !sys::wait_for_stop(Duration::from_secs(1)) {}
    eprintln!("{PROGRAM}: stopping");
    shared.stop.store(true, Ordering::Relaxed);
    for reader in readers {
        let _ = reader.join();
    }
    let _ = writer.join();
    eprintln!("{PROGRAM}: stopped");
    ExitCode::SUCCESS
}
