//! `driveby-listen`: records every connection and datagram on the configured ports and, in banner
//! mode, sends only fixed bytes (spec 06). It does nothing else (D-008).

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]

mod banner;
mod conn;
mod counters;
mod limits;
mod run;
mod settings;
mod tls;
mod udp;
mod writer;

use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt;
use std::process::ExitCode;

use driveby_config::sensor_args::{self, SensorCommand};
use driveby_config::{Severity, escape};

const PROGRAM: &str = "driveby-listen";
const ABOUT: &str =
    "Records every connection and datagram on DriveBy's configured ports (spec 06).";

/// Exit codes (spec 06 §7).
const EXIT_CONFIG: u8 = 2;
const EXIT_BIND: u8 = 3;
const EXIT_HARDEN: u8 = 4;

/// Descriptors beyond one per connection: the bound sockets, the runtime's own, the segment file,
/// and the folder being synced.
const SPARE_FILES: u64 = 256;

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

/// Loads the configuration, then checks it (`--check`) or binds and runs.
fn start(path: &std::path::Path, check: bool) -> ExitCode {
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
    let settings = settings::Settings::new(&loaded);
    if settings.tcp.is_empty() && settings.udp.is_empty() {
        eprintln!("{PROGRAM}: no ports to listen on: add [[listen.port]] entries");
        return ExitCode::from(EXIT_CONFIG);
    }
    for port in &settings.skipped {
        eprintln!(
            "{PROGRAM}: port {port} is in emulate mode; driveby-emulate isn't built yet (R-025)"
        );
    }
    if check {
        println!(
            "{}: the configuration is valid for {PROGRAM} ({} TCP and {} UDP ports)",
            escape(&path.display().to_string()),
            settings.tcp.len(),
            settings.udp.len()
        );
        return ExitCode::SUCCESS;
    }

    // The sensor's own folder under raw/ (spec 09 §1); the package creates raw/ itself.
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

    // The TLS key and certificate are read now, before any sandbox (spec 17 §3 step 1).
    let tls = if settings.needs_tls() {
        match tls::server_config(&settings.tls_certificate, &settings.tls_key) {
            Ok(config) => Some(config),
            Err(e) => {
                eprintln!(
                    "{PROGRAM}: cannot load the TLS certificate for banner mode: {e}\n\
                     (driveby init creates one; or set tls = \"off\" in the ports' presets)"
                );
                return ExitCode::from(EXIT_CONFIG);
            }
        }
    } else {
        None
    };

    let bound = match run::bind(&settings) {
        Ok(bound) => bound,
        Err(e) => {
            eprintln!(
                "{PROGRAM}: cannot bind {} {}: {}",
                e.protocol, e.address, e.error
            );
            return ExitCode::from(EXIT_BIND);
        }
    };

    // Spec 17 §3 steps 3–6: from here on, no capabilities, no new privileges, files only under
    // raw/<sensor>/, and the seccomp allowlist. Still one thread: the runtime starts after.
    let plan = driveby_harden::Plan {
        program: driveby_harden::Program::Listen,
        data: &settings.sensor_dir,
        open_files: u64::from(settings.limits.max_connections) + bound.sockets() + SPARE_FILES,
        account: driveby_harden::SENSOR_ACCOUNT,
        passwd: std::path::Path::new("/etc/passwd"),
    };
    match driveby_harden::harden(&plan) {
        Ok(report) => eprintln!("{PROGRAM}: hardened: {report}"),
        Err(e) => {
            eprintln!("{PROGRAM}: cannot harden the process: {e}");
            return ExitCode::from(EXIT_HARDEN);
        }
    }
    run::run(settings, bound, tls)
}
