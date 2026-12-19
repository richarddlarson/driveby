//! `driveby init` (spec 13 §2, D-061): the configuration file, the data folders with their owners
//! and modes (spec 05 §2), and the listener's TLS certificate. It asks three questions (the capture
//! level, the network context, the report time zone; `--yes` takes the defaults), never
//! overwrites a file, and refuses, printing the commands, when the two accounts don't exist.

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use driveby_config::{Config, TEMPLATE, escape};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SerialNumber};

use crate::accounts::{self, Accounts};

/// The certificate's only name: it tells scanners nothing about the machine (the owner's choice).
const CERT_NAME: &str = "localhost";
/// A certificate's life, like a public one's: 397 days.
const CERT_DAYS: i64 = 397;
/// Below this much memory, the listener's defaults are smaller (spec 19 §2).
const SMALL_MEMORY: u64 = 2 << 30;

/// Where `init` looks and what it may assume, so tests can point it elsewhere.
pub struct Machine {
    /// `/etc`, for the accounts.
    pub etc: PathBuf,
    /// `/proc/meminfo`.
    pub meminfo: PathBuf,
    /// The system's time zone, offered as the default.
    pub time_zone: Option<String>,
    /// Whether to refuse unless running as root (owners can only be set by root).
    pub require_root: bool,
}

impl Machine {
    /// This machine.
    pub fn this() -> Machine {
        Machine {
            etc: PathBuf::from("/etc"),
            meminfo: PathBuf::from("/proc/meminfo"),
            time_zone: jiff::tz::TimeZone::system().iana_name().map(str::to_owned),
            require_root: true,
        }
    }
}

/// The answers to the three questions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answers {
    /// `sensor.capture_level`.
    pub capture_level: &'static str,
    /// `network.context`.
    pub context: &'static str,
    /// `reports.time_zone`.
    pub time_zone: String,
}

const LEVELS: [(&str, &str); 3] = [
    (
        "ports-and-capture",
        "the listener's ports, plus every packet sent to this machine",
    ),
    ("ports-only", "only connections to the listener's ports"),
    (
        "all-ports-and-capture",
        "every TCP port, sent to the listener by `driveby firewall`, plus every packet",
    ),
];

const CONTEXTS: [(&str, &str); 3] = [
    (
        "internet",
        "the machine faces the internet directly (a VPS)",
    ),
    (
        "forwarded",
        "a router or Docker forwards some ports to it (a home server)",
    ),
    ("lan", "it watches a local network from inside it"),
];

/// Asks one multiple-choice question; an empty answer or the end of input takes the first.
fn choose(
    input: &mut impl BufRead,
    out: &mut impl Write,
    title: &str,
    options: &[(&'static str, &str)],
) -> io::Result<&'static str> {
    loop {
        writeln!(out, "\n{title}")?;
        for (i, (name, about)) in options.iter().enumerate() {
            writeln!(out, "  {}) {name:<22} {about}", i + 1)?;
        }
        write!(out, "Choose [1]: ")?;
        out.flush()?;
        let mut line = String::new();
        if input.read_line(&mut line)? == 0 {
            writeln!(out)?;
            return Ok(options.first().map_or("", |o| o.0));
        }
        let answer = line.trim();
        if answer.is_empty() {
            return Ok(options.first().map_or("", |o| o.0));
        }
        let picked = answer
            .parse::<usize>()
            .ok()
            .and_then(|n| n.checked_sub(1))
            .and_then(|i| options.get(i))
            .or_else(|| options.iter().find(|o| o.0 == answer));
        match picked {
            Some(option) => return Ok(option.0),
            None => writeln!(out, "Please answer with a number from the list.")?,
        }
    }
}

/// Asks for the time zone until it is one `jiff` knows.
fn ask_time_zone(
    input: &mut impl BufRead,
    out: &mut impl Write,
    default: &str,
) -> io::Result<String> {
    loop {
        write!(
            out,
            "\nReports' time zone, for days, weeks, and months (an IANA name) [{default}]: "
        )?;
        out.flush()?;
        let mut line = String::new();
        if input.read_line(&mut line)? == 0 {
            writeln!(out)?;
            return Ok(default.to_owned());
        }
        let answer = line.trim();
        if answer.is_empty() {
            return Ok(default.to_owned());
        }
        if jiff::tz::TimeZone::get(answer).is_ok() {
            return Ok(answer.to_owned());
        }
        writeln!(
            out,
            "{} is not a time zone name such as America/Chicago or UTC.",
            escape(answer)
        )?;
    }
}

/// The three answers: asked, or the defaults with `--yes`.
pub fn ask(
    yes: bool,
    system_time_zone: Option<&str>,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> io::Result<Answers> {
    let default_zone = system_time_zone
        .filter(|z| jiff::tz::TimeZone::get(z).is_ok())
        .unwrap_or("UTC");
    if yes {
        return Ok(Answers {
            capture_level: LEVELS[0].0,
            context: CONTEXTS[0].0,
            time_zone: default_zone.to_owned(),
        });
    }
    writeln!(
        out,
        "A few questions; press Enter for the default. Everything else is in the file, with \
         notes, to change later."
    )?;
    Ok(Answers {
        capture_level: choose(input, out, "What should the sensors record?", &LEVELS)?,
        context: choose(input, out, "Where does this machine sit?", &CONTEXTS)?,
        time_zone: ask_time_zone(input, out, default_zone)?,
    })
}

/// Sets `key = <value>` on the template's line for `key` (the first one), keeping its note.
fn set(text: &str, key: &str, value: &str) -> String {
    let prefix = format!("{key} = ");
    let mut done = false;
    text.lines()
        .map(|line| {
            if !done && line.starts_with(&prefix) {
                done = true;
                let note = line.find('#').map_or("", |i| &line[i..]);
                let assignment = format!("{prefix}{value}");
                if note.is_empty() {
                    assignment
                } else {
                    format!("{assignment:<36} {note}")
                }
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

/// The configuration file's text for these answers.
pub fn config_text(answers: &Answers, memory: Option<u64>) -> String {
    let mut text = set(
        TEMPLATE,
        "capture_level",
        &format!("\"{}\"", answers.capture_level),
    );
    text = set(&text, "context", &format!("\"{}\"", answers.context));
    text = set(&text, "time_zone", &format!("\"{}\"", answers.time_zone));
    if memory.is_some_and(|m| m < SMALL_MEMORY) {
        text = set(&text, "max_connections", "1024");
        text = set(&text, "buffered_bytes_total", "\"16MiB\"");
    }
    text
}

/// `MemTotal` from `/proc/meminfo`, in bytes.
fn memory(meminfo: &Path) -> Option<u64> {
    let text = fs::read_to_string(meminfo).ok()?;
    let line = text.lines().find(|l| l.starts_with("MemTotal:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    kib.checked_mul(1024)
}

/// One folder `init` makes.
struct Folder {
    path: PathBuf,
    uid: u32,
    gid: u32,
    mode: u32,
}

/// The folders of spec 09 §1, with the owners and modes of spec 05 §2.
fn folders(config: &Config, a: &Accounts) -> Vec<Folder> {
    let data = &config.storage.data_dir;
    let reporter = |path: PathBuf, mode| Folder {
        path,
        uid: a.reporter.uid,
        gid: a.group,
        mode,
    };
    let raw = |path: PathBuf| Folder {
        path,
        uid: a.sensor.uid,
        gid: a.group,
        mode: 0o2770,
    };
    let sensor = driveby_config::sensor_id(config);
    let mut all = vec![
        // Others may pass through, to reach the reports, but not list it.
        reporter(data.clone(), 0o711),
        raw(data.join("raw")),
        raw(data.join("raw").join(sensor.as_str())),
    ];
    for name in ["summary", "rollup", "state", "feeds", "cache"] {
        all.push(reporter(data.join(name), 0o750));
    }
    all.push(reporter(config.reports.dir.clone(), 0o750));
    all
}

/// Makes a folder with its owner and mode, or says how an existing one differs.
fn make_folder(folder: &Folder, out: &mut impl Write) -> io::Result<()> {
    let shown = escape(&folder.path.display().to_string());
    match fs::symlink_metadata(&folder.path) {
        Ok(meta) => {
            let mode = meta.mode() & 0o7777;
            if !meta.is_dir() {
                return Err(io::Error::other(format!(
                    "{shown} exists and isn't a folder"
                )));
            }
            if meta.uid() != folder.uid || meta.gid() != folder.gid || mode != folder.mode {
                writeln!(
                    out,
                    "  kept {shown}, but it has owner {}:{} and mode {mode:o}; DriveBy expects \
                     {}:{} and {:o}",
                    meta.uid(),
                    meta.gid(),
                    folder.uid,
                    folder.gid,
                    folder.mode
                )?;
            } else {
                writeln!(out, "  kept {shown}")?;
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = folder.path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::DirBuilder::new().mode(0o700).create(&folder.path)?;
            std::os::unix::fs::chown(&folder.path, Some(folder.uid), Some(folder.gid))?;
            // After the owner: a change of owner clears the setgid bit.
            fs::set_permissions(&folder.path, fs::Permissions::from_mode(folder.mode))?;
            writeln!(out, "  made {shown}")?;
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Writes a new file (never replacing one) with its mode and owner.
fn write_new(path: &Path, bytes: &[u8], mode: u32, owner: Option<(u32, u32)>) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)?;
    if let Some((uid, gid)) = owner {
        std::os::unix::fs::chown(path, Some(uid), Some(gid))?;
    }
    // The umask may have taken bits off.
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// A self-signed ECDSA P-256 certificate and its key, as PEM. It names only `localhost` and has
/// ordinary dates (a start up to 30 days ago, 397 days long) and a random serial, unlike the
/// defaults of certificate libraries that scanners recognize.
pub fn certificate(now: jiff::Timestamp) -> Result<(String, String), String> {
    let mut random = [0u8; 17];
    rustix::rand::getrandom(&mut random, rustix::rand::GetRandomFlags::empty())
        .map_err(|e| e.to_string())?;
    let [back, serial @ ..] = random;
    let start = now
        .to_zoned_datetime(jiff::tz::TimeZone::UTC)
        .date()
        .checked_sub(jiff::Span::new().days(1 + i64::from(back % 30)))
        .map_err(|e| e.to_string())?;
    let end = start
        .checked_add(jiff::Span::new().days(CERT_DAYS))
        .map_err(|e| e.to_string())?;
    let ymd = |d: jiff::civil::Date| {
        rcgen::date_time_ymd(
            i32::from(d.year()),
            u8::try_from(d.month()).unwrap_or(1),
            u8::try_from(d.day()).unwrap_or(1),
        )
    };
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
    let mut params =
        CertificateParams::new(vec![CERT_NAME.to_owned()]).map_err(|e| e.to_string())?;
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, CERT_NAME);
    params.distinguished_name = name;
    params.not_before = ymd(start);
    params.not_after = ymd(end);
    let mut serial = serial;
    // A positive integer, as RFC 5280 asks.
    if let Some(first) = serial.first_mut() {
        *first &= 0x7f;
    }
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// Writes the certificate and key if the listener needs them and both are missing.
fn make_certificate(config: &Config, a: &Accounts, out: &mut impl Write) -> io::Result<()> {
    if !crate::configure::listener_uses_tls(config) {
        return Ok(());
    }
    let (cert, key) = (&config.listen.tls_certificate, &config.listen.tls_key);
    let shown = |p: &Path| escape(&p.display().to_string());
    match (cert.exists(), key.exists()) {
        (true, true) => writeln!(out, "  kept {} and its key", shown(cert)),
        (false, false) => {
            for parent in [cert.parent(), key.parent()].into_iter().flatten() {
                if !parent.exists() {
                    fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o755)
                        .create(parent)?;
                }
            }
            let (cert_pem, key_pem) =
                certificate(jiff::Timestamp::now()).map_err(io::Error::other)?;
            write_new(
                key,
                key_pem.as_bytes(),
                0o600,
                Some((a.sensor.uid, a.sensor.gid)),
            )?;
            write_new(cert, cert_pem.as_bytes(), 0o644, None)?;
            writeln!(
                out,
                "  made {} and its key {} (self-signed, for {CERT_NAME})",
                shown(cert),
                shown(key)
            )
        }
        _ => writeln!(
            out,
            "  kept {} and {}, though one is missing: remove the other to have a new pair \
             made, or supply both",
            shown(cert),
            shown(key)
        ),
    }
}

/// Why `init` stopped.
pub enum Stop {
    /// The accounts are missing (the commands are printed).
    Accounts,
    /// Not root.
    NotRoot,
    /// The existing configuration isn't valid.
    Config(String),
    /// Something couldn't be written.
    Io(io::Error),
}

impl From<io::Error> for Stop {
    fn from(e: io::Error) -> Stop {
        Stop::Io(e)
    }
}

/// Everything `init` does.
pub fn init(
    config_path: &Path,
    yes: bool,
    machine: &Machine,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<(), Stop> {
    let accounts = match Accounts::find(&machine.etc) {
        Ok(accounts) => accounts,
        Err(missing) => {
            writeln!(
                out,
                "driveby init: the account(s) {} don't exist. The package creates them; \
                 otherwise run, as root:",
                missing.join(", ")
            )?;
            for command in accounts::create_commands(&missing) {
                writeln!(out, "  {command}")?;
            }
            writeln!(out, "and then `driveby init` again.")?;
            return Err(Stop::Accounts);
        }
    };
    if machine.require_root && !rustix::process::geteuid().is_root() {
        return Err(Stop::NotRoot);
    }
    let shown = escape(&config_path.display().to_string());
    let config = if config_path.exists() {
        let loaded = driveby_config::load(config_path).map_err(|e| Stop::Config(e.to_string()))?;
        writeln!(out, "Kept {shown} (its settings are used below).")?;
        loaded.config
    } else {
        let answers = ask(yes, machine.time_zone.as_deref(), input, out)?;
        let text = config_text(&answers, memory(&machine.meminfo));
        let config = driveby_config::parse(text.as_bytes())
            .map_err(|e| Stop::Config(format!("{e:?}")))?
            .config;
        if let Some(parent) = config_path.parent()
            && !parent.exists()
        {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(parent)?;
        }
        write_new(config_path, text.as_bytes(), 0o644, None)?;
        writeln!(out, "\nMade {shown}.")?;
        config
    };
    writeln!(out, "Folders:")?;
    for folder in folders(&config, &accounts) {
        make_folder(&folder, out)?;
    }
    writeln!(out, "The listener's TLS certificate:")?;
    make_certificate(&config, &accounts, out)?;
    next_steps(&config, out)?;
    Ok(())
}

/// Host preparation (spec 16 §4), then the responsible-operation notes of spec 17 §6.
fn next_steps(config: &Config, out: &mut impl Write) -> io::Result<()> {
    use driveby_config::file::{CaptureLevel, Context};
    let all_ports = config.sensor.capture_level == CaptureLevel::AllPortsAndCapture;
    let mut steps = vec![
        "If the sensor should record port 22, move your SSH server to another port first and \
         add that port to sensor.exclude_ports."
            .to_owned(),
        format!(
            "Allow inbound connections to {}; keep your admin port open only to your own \
             addresses where you can.",
            if all_ports {
                "every port"
            } else {
                "the listener's ports"
            }
        ),
        "Install deploy/sysctl/90-driveby.conf (SYN cookies and larger backlogs).".to_owned(),
    ];
    if config.network.context == Context::Forwarded {
        steps.push(
            "On the router, forward the chosen ports to this machine without changing the \
             source address (no SNAT or masquerade)."
                .to_owned(),
        );
    }
    steps.push("`driveby config check` checks everything on this machine.".to_owned());
    steps.push(format!(
        "systemctl enable --now driveby-listen driveby-capture{}",
        if all_ports { " driveby-firewall" } else { "" }
    ));
    writeln!(out, "\nNext:")?;
    for step in steps {
        writeln!(out, "  - {step}")?;
    }
    writeln!(out, "\nPlease keep in mind:")?;
    for note in [
        "Use a dedicated machine (or VM) for an internet-facing sensor, with nothing valuable on \
         it.",
        "The banners imitate real servers so scanners proceed. They advertise software that \
         isn't there, which harms no one; you can make them generic.",
        "DriveBy never hacks back and has no feature to do so.",
        "Source addresses can be personal data in some jurisdictions (for example the GDPR). \
         Recording traffic sent to your own machine is generally lawful, but publishing it may \
         not be. Running a honeypot on a network you don't own or administer needs that \
         network's permission.",
        "Credentials in reports are attackers' guesses, but may include real leaked passwords; \
         treat reports with credentials as confidential.",
    ] {
        writeln!(out, "  - {note}")?;
    }
    Ok(())
}

/// `driveby init`.
pub fn run(config_path: &Path, yes: bool) -> ExitCode {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    match init(config_path, yes, &Machine::this(), &mut input, &mut out) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Stop::Accounts) => ExitCode::FAILURE,
        Err(Stop::NotRoot) => {
            eprintln!(
                "driveby init: run it as root (it sets the owners of the folders and the key)"
            );
            ExitCode::FAILURE
        }
        Err(Stop::Config(e)) => {
            eprintln!("driveby init: {}", escape(&e));
            ExitCode::from(2)
        }
        Err(Stop::Io(e)) => {
            eprintln!("driveby init: {}", escape(&e.to_string()));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(test: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("driveby-init-{test}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc")).unwrap();
        dir
    }

    /// Both accounts as the current user, so the test can set them as owners without root.
    fn machine(dir: &Path, with_accounts: bool) -> Machine {
        let uid = rustix::process::getuid().as_raw();
        let gid = rustix::process::getgid().as_raw();
        let (passwd, group) = if with_accounts {
            (
                format!(
                    "driveby-sensor:x:{uid}:{gid}::/nonexistent:/usr/sbin/nologin\n\
                     driveby:x:{uid}:{gid}::/var/lib/driveby:/usr/sbin/nologin\n"
                ),
                format!("driveby:x:{gid}:\n"),
            )
        } else {
            (String::new(), String::new())
        };
        fs::write(dir.join("etc/passwd"), passwd).unwrap();
        fs::write(dir.join("etc/group"), group).unwrap();
        fs::write(dir.join("meminfo"), "MemTotal:        1000000 kB\n").unwrap();
        Machine {
            etc: dir.join("etc"),
            meminfo: dir.join("meminfo"),
            time_zone: Some("America/Chicago".to_owned()),
            require_root: false,
        }
    }

    /// The template with its paths moved into `dir`.
    fn relocate(dir: &Path, config: &Path) {
        let text = fs::read_to_string(config).unwrap();
        let d = dir.display();
        let text = text
            .replace("\"/var/lib/driveby", &format!("\"{d}/data"))
            .replace("\"/etc/driveby", &format!("\"{d}/etc/driveby"));
        fs::remove_file(config).unwrap();
        fs::write(config, text).unwrap();
    }

    #[test]
    fn answers_shape_the_file() {
        let mut input = io::Cursor::new("3\nwrong\n2\nMars/Base\nEurope/Berlin\n");
        let mut out = Vec::new();
        let answers = ask(false, Some("America/Chicago"), &mut input, &mut out).unwrap();
        assert_eq!(
            answers,
            Answers {
                capture_level: "all-ports-and-capture",
                context: "forwarded",
                time_zone: "Europe/Berlin".to_owned(),
            }
        );
        let shown = String::from_utf8(out).unwrap();
        assert!(shown.contains("Please answer with a number"), "{shown}");
        assert!(shown.contains("Mars/Base is not a time zone"), "{shown}");
        let defaults = ask(
            false,
            Some("Nowhere/Land"),
            &mut io::Cursor::new(""),
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(defaults.time_zone, "UTC");

        let text = config_text(&answers, Some(1 << 30));
        let config = driveby_config::parse(text.as_bytes()).unwrap().config;
        assert_eq!(config.sensor.capture_level.name(), "all-ports-and-capture");
        assert_eq!(
            config.network.context,
            driveby_config::file::Context::Forwarded
        );
        assert_eq!(config.reports.time_zone, "Europe/Berlin");
        assert_eq!(config.listen.max_connections, 1024);
        assert!(
            text.contains(
                "capture_level = \"all-ports-and-capture\" # ports-and-capture | ports-only"
            ),
            "{text}"
        );
        let big = driveby_config::parse(config_text(&answers, Some(8 << 30)).as_bytes())
            .unwrap()
            .config;
        assert_eq!(big.listen.max_connections, 4096);
    }

    #[test]
    fn the_certificate_looks_ordinary() {
        let now: jiff::Timestamp = "2026-12-18T12:00:00Z".parse().unwrap();
        let (cert, key) = certificate(now).unwrap();
        assert!(cert.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(key.starts_with("-----BEGIN PRIVATE KEY-----"));
        let (cert2, _) = certificate(now).unwrap();
        assert_ne!(cert, cert2, "serials and keys are random");
    }

    #[test]
    fn missing_accounts_stop_it_with_the_commands() {
        let dir = temp("accounts");
        let mut out = Vec::new();
        let result = init(
            &dir.join("etc/driveby/driveby.toml"),
            true,
            &machine(&dir, false),
            &mut io::Cursor::new(""),
            &mut out,
        );
        assert!(matches!(result, Err(Stop::Accounts)));
        let shown = String::from_utf8(out).unwrap();
        assert!(
            shown.contains(
                "useradd --system --user-group --no-create-home --home-dir \
                                /nonexistent --shell /usr/sbin/nologin driveby-sensor"
            ),
            "{shown}"
        );
        assert!(!dir.join("etc/driveby").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn everything_is_made_once_and_kept_after() {
        let dir = temp("all");
        let machine = machine(&dir, true);
        let config_path = dir.join("etc/driveby/driveby.toml");
        // First a configuration only, then the folders and certificate from it.
        let mut out = Vec::new();
        let answers = ask(
            true,
            machine.time_zone.as_deref(),
            &mut io::Cursor::new(""),
            &mut out,
        )
        .unwrap();
        fs::create_dir_all(config_path.parent().unwrap()).unwrap();
        fs::write(&config_path, config_text(&answers, None)).unwrap();
        relocate(&dir, &config_path);
        init(
            &config_path,
            true,
            &machine,
            &mut io::Cursor::new(""),
            &mut out,
        )
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&out)));
        let mode = |p: &str| fs::metadata(dir.join(p)).unwrap().mode() & 0o7777;
        assert_eq!(mode("data"), 0o711);
        assert_eq!(mode("data/raw"), 0o2770);
        assert_eq!(mode("data/summary"), 0o750);
        assert_eq!(mode("data/reports"), 0o750);
        assert_eq!(mode("etc/driveby/tls/key.pem"), 0o600);
        assert_eq!(mode("etc/driveby/tls/cert.pem"), 0o644);
        let sensors = fs::read_dir(dir.join("data/raw")).unwrap().count();
        assert_eq!(sensors, 1);
        let first = fs::read(dir.join("etc/driveby/tls/cert.pem")).unwrap();
        let shown = String::from_utf8(out).unwrap();
        assert!(
            shown.contains("made ") && shown.contains("Please keep in mind"),
            "{shown}"
        );

        // Again: nothing is replaced, and a changed mode is reported, not changed.
        fs::set_permissions(dir.join("data/summary"), fs::Permissions::from_mode(0o755)).unwrap();
        let mut again = Vec::new();
        init(
            &config_path,
            false,
            &machine,
            &mut io::Cursor::new(""),
            &mut again,
        )
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&again)));
        let again = String::from_utf8(again).unwrap();
        assert!(!again.contains("made "), "{again}");
        assert!(again.contains("mode 755; DriveBy expects"), "{again}");
        assert_eq!(mode("data/summary"), 0o755);
        assert_eq!(
            fs::read(dir.join("etc/driveby/tls/cert.pem")).unwrap(),
            first
        );
        let check = crate::configure::machine(
            &driveby_config::load(&config_path).unwrap().config,
            &dir.join("etc"),
            Path::new("/sys/class/net"),
        );
        assert!(check.iter().all(|f| !f.error), "{check:#?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_configuration_is_written_from_the_answers() {
        let dir = temp("new");
        let machine = machine(&dir, true);
        let config_path = dir.join("etc/driveby/driveby.toml");
        // Stop before the folders: the template's data folder is /var/lib/driveby.
        let answers = ask(
            true,
            machine.time_zone.as_deref(),
            &mut io::Cursor::new(""),
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(answers.time_zone, "America/Chicago");
        fs::create_dir_all(config_path.parent().unwrap()).unwrap();
        write_new(
            &config_path,
            config_text(&answers, memory(&machine.meminfo)).as_bytes(),
            0o644,
            None,
        )
        .unwrap();
        assert!(
            write_new(&config_path, b"x", 0o644, None).is_err(),
            "never overwrites"
        );
        let config = driveby_config::load(&config_path).unwrap().config;
        assert_eq!(config.listen.max_connections, 1024, "under 2 GiB of memory");
        let _ = fs::remove_dir_all(&dir);
    }
}
