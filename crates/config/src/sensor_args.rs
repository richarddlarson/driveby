//! The sensors' command-line options (spec 13 §1): `--config <path>`, `--check`, `--version`, and
//! `--help`. Parsed with the standard library only, so the sensors don't depend on `clap` (D-048).

use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;

use crate::DEFAULT_CONFIG_PATH;

/// What a sensor was asked to do.
#[derive(Debug, PartialEq, Eq)]
pub enum SensorCommand {
    /// Start recording with this configuration file.
    Run { config: PathBuf },
    /// Validate this configuration file for this program and exit.
    Check { config: PathBuf },
    /// Print the version line and exit.
    Version,
    /// Print the usage text and exit.
    Help,
}

/// A command line the sensor can't accept. The caller prints it with the usage text and exits
/// with code 2 (spec 06 §7).
#[derive(Debug, PartialEq, Eq)]
pub enum ArgError {
    /// An option that needs a value came last.
    MissingValue(&'static str),
    /// An option given twice.
    Repeated(&'static str),
    /// Anything else, shown with control characters escaped.
    Unknown(String),
}

impl fmt::Display for ArgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingValue(option) => write!(f, "{option} needs a value"),
            Self::Repeated(option) => write!(f, "{option} was given more than once"),
            Self::Unknown(arg) => write!(f, "unknown argument \"{}\"", arg.escape_debug()),
        }
    }
}

impl std::error::Error for ArgError {}

/// Parse a sensor's arguments (without the program name). `env_config` is the value of
/// [`crate::CONFIG_ENV`], used when `--config` isn't given; an empty value counts as unset.
/// `--help` and `--version` win over everything else, wherever they appear.
pub fn parse<I>(args: I, env_config: Option<OsString>) -> Result<SensorCommand, ArgError>
where
    I: IntoIterator<Item = OsString>,
{
    let mut config: Option<PathBuf> = None;
    let mut check = false;
    let mut error: Option<ArgError> = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if arg == "--help" || arg == "-h" {
            return Ok(SensorCommand::Help);
        }
        if arg == "--version" || arg == "-V" {
            return Ok(SensorCommand::Version);
        }
        if error.is_some() {
            continue; // keep looking for --help or --version
        }
        let value = if arg == "--config" {
            let Some(value) = args.next() else {
                error = Some(ArgError::MissingValue("--config"));
                continue;
            };
            Some(value)
        } else {
            arg.to_str()
                .and_then(|text| text.strip_prefix("--config="))
                .map(OsString::from)
        };
        if let Some(value) = value {
            if value.is_empty() {
                error = Some(ArgError::MissingValue("--config"));
            } else if config.replace(PathBuf::from(value)).is_some() {
                error = Some(ArgError::Repeated("--config"));
            }
        } else if arg == "--check" {
            if check {
                error = Some(ArgError::Repeated("--check"));
            }
            check = true;
        } else {
            error = Some(ArgError::Unknown(arg.to_string_lossy().into_owned()));
        }
    }
    if let Some(error) = error {
        return Err(error);
    }
    let config = config
        .or_else(|| env_config.filter(|v| !v.is_empty()).map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH));
    Ok(if check {
        SensorCommand::Check { config }
    } else {
        SensorCommand::Run { config }
    })
}

/// The usage text a sensor prints for `--help` and after an argument error.
pub fn usage(program: &str, about: &str) -> String {
    format!(
        "{about}\n\n\
         Usage: {program} [--config <path>] [--check]\n\n\
         Options:\n  \
         --config <path>  The configuration file (default: ${env}, or {DEFAULT_CONFIG_PATH})\n  \
         --check          Validate the configuration for this program and exit\n  \
         -V, --version    Print the version and exit\n  \
         -h, --help       Print this help and exit\n\n\
         Everything else is set in the configuration file (spec 13 §3).\n",
        env = crate::CONFIG_ENV,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    fn run(config: &str) -> SensorCommand {
        SensorCommand::Run {
            config: PathBuf::from(config),
        }
    }

    #[test]
    fn defaults_to_the_standard_configuration_file() {
        assert_eq!(parse(args(&[]), None), Ok(run(DEFAULT_CONFIG_PATH)));
    }

    #[test]
    fn the_environment_overrides_the_default_and_the_option_overrides_both() {
        let env = Some(OsString::from("/env.toml"));
        assert_eq!(parse(args(&[]), env.clone()), Ok(run("/env.toml")));
        assert_eq!(
            parse(args(&["--config", "/opt.toml"]), env.clone()),
            Ok(run("/opt.toml"))
        );
        assert_eq!(
            parse(args(&["--config=/eq.toml"]), env),
            Ok(run("/eq.toml"))
        );
        assert_eq!(
            parse(args(&[]), Some(OsString::new())),
            Ok(run(DEFAULT_CONFIG_PATH))
        );
    }

    #[test]
    fn check_validates_instead_of_running() {
        assert_eq!(
            parse(args(&["--check", "--config", "/c.toml"]), None),
            Ok(SensorCommand::Check {
                config: PathBuf::from("/c.toml")
            })
        );
    }

    #[test]
    fn help_and_version_win_wherever_they_appear() {
        assert_eq!(
            parse(args(&["--bogus", "--help"]), None),
            Ok(SensorCommand::Help)
        );
        assert_eq!(
            parse(args(&["--check", "-V"]), None),
            Ok(SensorCommand::Version)
        );
    }

    #[test]
    fn rejects_bad_command_lines() {
        assert_eq!(
            parse(args(&["--config"]), None),
            Err(ArgError::MissingValue("--config"))
        );
        assert_eq!(
            parse(args(&["--config="]), None),
            Err(ArgError::MissingValue("--config"))
        );
        assert_eq!(
            parse(args(&["--config", "/a", "--config=/b"]), None),
            Err(ArgError::Repeated("--config"))
        );
        assert_eq!(
            parse(args(&["--check", "--check"]), None),
            Err(ArgError::Repeated("--check"))
        );
        assert_eq!(
            parse(args(&["serve"]), None),
            Err(ArgError::Unknown("serve".into()))
        );
    }

    #[test]
    fn unknown_arguments_are_shown_with_control_characters_escaped() {
        let message = ArgError::Unknown("\u{1b}[31mred".into()).to_string();
        assert!(!message.contains('\u{1b}'), "{message}");
        assert!(message.contains("\\u{1b}"), "{message}");
    }

    #[test]
    fn usage_names_the_program_and_every_option() {
        let text = usage("driveby-listen", "About.");
        for needle in [
            "driveby-listen",
            "--config",
            "--check",
            "--version",
            "--help",
        ] {
            assert!(text.contains(needle), "missing {needle}");
        }
    }
}
