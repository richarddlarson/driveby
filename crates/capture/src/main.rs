//! `driveby-capture`: writes the inbound packets the kernel filter keeps, truncated, to pcapng segments (spec 07). It parses nothing (D-024).

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]

use std::process::ExitCode;

use driveby_config::sensor_args::{self, SensorCommand};

const PROGRAM: &str = "driveby-capture";
const ABOUT: &str = "Writes inbound packets to DriveBy's pcapng segments (spec 07).";

fn main() -> ExitCode {
    let env_config = std::env::var_os(driveby_config::CONFIG_ENV);
    match sensor_args::parse(std::env::args_os().skip(1), env_config) {
        Ok(SensorCommand::Version) => {
            println!("{}", driveby_config::version_line(PROGRAM));
            ExitCode::SUCCESS
        }
        Ok(SensorCommand::Help) => {
            print!("{}", sensor_args::usage(PROGRAM, ABOUT));
            ExitCode::SUCCESS
        }
        Ok(SensorCommand::Run { .. } | SensorCommand::Check { .. }) => {
            eprintln!("{PROGRAM}: not built yet (roadmap R-008)");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!(
                "{PROGRAM}: {error}\n\n{}",
                sensor_args::usage(PROGRAM, ABOUT)
            );
            ExitCode::from(2)
        }
    }
}
