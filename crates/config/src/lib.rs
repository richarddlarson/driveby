//! The configuration of every DriveBy program (spec 13 §3, D-029) and the sensors' few
//! command-line options (spec 13 §1).
//!
//! The configuration file's types and validation arrive with R-004; for now this crate holds the
//! defaults and the option parser the sensors share.

pub mod sensor_args;

/// Where every program looks for the configuration file unless told otherwise (spec 13 §1).
pub const DEFAULT_CONFIG_PATH: &str = "/etc/driveby/driveby.toml";

/// The environment variable that overrides [`DEFAULT_CONFIG_PATH`] (spec 13 §1).
pub const CONFIG_ENV: &str = "DRIVEBY_CONFIG";

/// The line `--version` prints for a program: its name, DriveBy's version, and the machine
/// architecture it was built for, for example `driveby-listen 0.1.0 (x86_64-linux)`.
pub fn version_line(program: &str) -> String {
    format!(
        "{program} {} ({}-linux)",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::ARCH
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_line_names_program_version_and_architecture() {
        let line = version_line("driveby-listen");
        assert!(line.starts_with("driveby-listen 0."), "{line}");
        assert!(line.ends_with("-linux)"), "{line}");
    }
}
