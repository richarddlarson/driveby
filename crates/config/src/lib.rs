//! The configuration of every DriveBy program (spec 13 §3, D-029): the file's types, loading it
//! (bounded, strictly parsed), its validation, the response presets, and the sensors' few
//! command-line options (spec 13 §1).

pub mod file;
pub mod firewall;
pub mod presets;
pub mod sensor_args;
pub mod units;
pub mod validate;

use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

pub use file::Config;
pub use validate::{Problem, Severity, validate};

/// Where every program looks for the configuration file unless told otherwise (spec 13 §1).
pub const DEFAULT_CONFIG_PATH: &str = "/etc/driveby/driveby.toml";

/// The environment variable that overrides [`DEFAULT_CONFIG_PATH`] (spec 13 §1).
pub const CONFIG_ENV: &str = "DRIVEBY_CONFIG";

/// The largest configuration file read.
pub const MAX_CONFIG_BYTES: u64 = 1 << 20;

/// The line `--version` prints for a program: its name, DriveBy's version, and the machine
/// architecture it was built for, for example `driveby-listen 0.1.0 (x86_64-linux)`.
pub fn version_line(program: &str) -> String {
    format!(
        "{program} {} ({}-linux)",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::ARCH
    )
}

/// A configuration file, read and validated.
#[derive(Clone, Debug)]
pub struct Loaded {
    /// The configuration.
    pub config: Config,
    /// The SHA-256 of the file's bytes, as 64 lowercase hex digits (in `sensor` events).
    pub sha256: String,
    /// The warnings found.
    pub warnings: Vec<Problem>,
}

/// Why a configuration file wasn't accepted.
#[derive(Debug)]
pub enum LoadError {
    /// It couldn't be read.
    Read(PathBuf, std::io::Error),
    /// It is larger than [`MAX_CONFIG_BYTES`].
    TooLarge(PathBuf),
    /// It isn't valid TOML or has unknown keys or bad values (the parser's message).
    Syntax(PathBuf, String),
    /// It has errors (and maybe warnings).
    Invalid(PathBuf, Vec<Problem>),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoadError::Read(path, e) => write!(f, "{}: {e}", escape(&path.display().to_string())),
            LoadError::TooLarge(path) => write!(
                f,
                "{}: larger than {MAX_CONFIG_BYTES} bytes",
                escape(&path.display().to_string())
            ),
            LoadError::Syntax(path, message) => {
                write!(
                    f,
                    "{}: {}",
                    escape(&path.display().to_string()),
                    escape_lines(message)
                )
            }
            LoadError::Invalid(path, problems) => {
                write!(f, "{}:", escape(&path.display().to_string()))?;
                for problem in problems {
                    write!(f, "\n  {}", escape(&problem.to_string()))?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for LoadError {}

/// Reads, parses, and validates the configuration file at `path`.
pub fn load(path: &Path) -> Result<Loaded, LoadError> {
    let file = std::fs::File::open(path).map_err(|e| LoadError::Read(path.to_owned(), e))?;
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| LoadError::Read(path.to_owned(), e))?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(LoadError::TooLarge(path.to_owned()));
    }
    parse(&bytes).map_err(|e| match e {
        ParseError::Syntax(message) => LoadError::Syntax(path.to_owned(), message),
        ParseError::Invalid(problems) => LoadError::Invalid(path.to_owned(), problems),
    })
}

/// Why configuration text wasn't accepted.
#[derive(Debug)]
pub enum ParseError {
    /// Not valid TOML, or unknown keys or bad values.
    Syntax(String),
    /// Errors found by validation (warnings included).
    Invalid(Vec<Problem>),
}

/// Parses and validates configuration text.
pub fn parse(bytes: &[u8]) -> Result<Loaded, ParseError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|e| ParseError::Syntax(format!("not UTF-8 text ({e})")))?;
    let config: Config = toml::from_str(text).map_err(|e| ParseError::Syntax(e.to_string()))?;
    let problems = validate(&config);
    if problems.iter().any(|p| p.severity == Severity::Error) {
        return Err(ParseError::Invalid(problems));
    }
    let digest = Sha256::digest(bytes);
    let sha256 = digest.iter().fold(String::with_capacity(64), |mut hex, b| {
        let _ = fmt::Write::write_fmt(&mut hex, format_args!("{b:02x}"));
        hex
    });
    Ok(Loaded {
        config,
        sha256,
        warnings: problems,
    })
}

/// The sensor id: the configured one, or one made from the host name (spec 09 §1).
pub fn sensor_id(config: &Config) -> driveby_record::SensorId {
    config
        .sensor
        .id
        .as_deref()
        .and_then(driveby_record::SensorId::new)
        .unwrap_or_else(|| {
            // uname() rather than /proc/sys/kernel/hostname, which systemd's ProcSubset=pid hides
            // from the sensors (spec 16 §2): every program must derive the same id.
            let uname = rustix::system::uname();
            let host = uname.nodename().to_string_lossy();
            driveby_record::SensorId::from_host_name(host.trim())
        })
}

/// Text made safe for a terminal: control characters, bidirectional overrides, and other
/// invisible formatting characters are escaped (D-039).
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() || is_format_char(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// Like [`escape`], but keeps newlines (for multi-line messages such as the TOML parser's).
pub fn escape_lines(text: &str) -> String {
    text.split('\n').map(escape).collect::<Vec<_>>().join("\n")
}

fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{00ad}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}')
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

    #[test]
    fn the_annotated_template_is_valid() {
        let text = include_str!("../../../deploy/config/driveby.toml");
        let loaded = parse(text.as_bytes()).unwrap();
        assert_eq!(loaded.sha256.len(), 64);
        assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
        assert_eq!(loaded.config.listen.port.len(), 21);
    }

    #[test]
    fn errors_are_escaped() {
        let Err(ParseError::Syntax(message)) = parse(b"[sensor]\nid = \"\x1b[31m\"\nidd = 1")
        else {
            panic!("accepted");
        };
        assert!(!escape_lines(&message).contains('\x1b'));
        assert_eq!(escape("a\u{202e}b\x07"), "a\\u{202e}b\\u{7}");
        assert!(matches!(parse(b"\xff"), Err(ParseError::Syntax(_))));
    }
}
