//! `driveby-listen`: records every connection and datagram on the configured ports and, in banner mode, sends only fixed bytes (spec 06). It does nothing else (D-008).

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]

use std::process::ExitCode;

use driveby_config::sensor_args::{self, SensorCommand};

const PROGRAM: &str = "driveby-listen";
const ABOUT: &str =
    "Records every connection and datagram on DriveBy's configured ports (spec 06).";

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
            eprintln!("{PROGRAM}: not built yet (roadmap R-005)");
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
