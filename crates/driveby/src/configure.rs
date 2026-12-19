//! `driveby config check` and `driveby config show` (spec 13 §2). Loading already validates the
//! file (spec 13 §3); `check` adds what can only be checked on this machine: the files and folders
//! the programs will use, the capture's interfaces, and the report time zone.

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::process::ExitCode;

use driveby_config::file::{CaptureLevel, Protocol, Response};
use driveby_config::{Config, Loaded, escape, escape_lines};

use crate::accounts::{self, Accounts};

/// One finding of `check`.
#[derive(Debug, PartialEq, Eq)]
pub struct Finding {
    /// An error stops a program; a warning doesn't.
    pub error: bool,
    /// What is wrong, and what to do.
    pub message: String,
}

fn error(message: String) -> Finding {
    Finding {
        error: true,
        message,
    }
}

fn warning(message: String) -> Finding {
    Finding {
        error: false,
        message,
    }
}

/// Whether the listener terminates TLS anywhere: a banner port (whose preset may answer TLS) or a
/// banner catch-all port.
pub fn listener_uses_tls(config: &Config) -> bool {
    let l = &config.listen;
    let banner_port = l.port.iter().any(|p| {
        p.protocol == Protocol::Tcp && p.response.unwrap_or(l.default_response) == Response::Banner
    });
    let banner_catch_all = config.sensor.capture_level == CaptureLevel::AllPortsAndCapture
        && l.catch_all.response == Response::Banner;
    banner_port || banner_catch_all
}

/// The checks that look at this machine. `etc` is normally `/etc`, `sys_net` `/sys/class/net`.
pub fn machine(config: &Config, etc: &Path, sys_net: &Path) -> Vec<Finding> {
    let mut found = Vec::new();
    let accounts = Accounts::find(etc);
    if let Err(missing) = &accounts {
        found.push(warning(format!(
            "the account(s) {} don't exist yet: `driveby init` says how to create them",
            missing.join(", ")
        )));
    }
    let data_dir = &config.storage.data_dir;
    if !data_dir.join("raw").is_dir() {
        found.push(warning(format!(
            "storage.data_dir: {} has no raw/ folder yet: `driveby init` creates it",
            escape(&data_dir.display().to_string())
        )));
    }
    if listener_uses_tls(config) {
        let l = &config.listen;
        if !l.tls_certificate.is_file() {
            found.push(error(format!(
                "listen.tls_certificate: {} doesn't exist: `driveby init` writes one",
                escape(&l.tls_certificate.display().to_string())
            )));
        }
        match std::fs::metadata(&l.tls_key) {
            Err(_) => found.push(error(format!(
                "listen.tls_key: {} doesn't exist: `driveby init` writes one",
                escape(&l.tls_key.display().to_string())
            ))),
            Ok(meta) => {
                if meta.mode() & 0o077 != 0 {
                    found.push(error(format!(
                        "listen.tls_key: {} is readable by others; chmod 600 it",
                        escape(&l.tls_key.display().to_string())
                    )));
                }
                if let Ok(accounts) = &accounts
                    && meta.uid() != accounts.sensor.uid
                {
                    found.push(error(format!(
                        "listen.tls_key: {} must belong to {}, which runs the listener",
                        escape(&l.tls_key.display().to_string()),
                        accounts::SENSOR
                    )));
                }
            }
        }
    }
    let capture = &config.capture;
    if capture.enabled && config.sensor.capture_level != CaptureLevel::PortsOnly {
        for name in &capture.interfaces {
            if !sys_net.join(name).exists() {
                found.push(error(format!(
                    "capture.interfaces: there is no interface {}",
                    escape(name)
                )));
            }
        }
    }
    if let Err(e) = crate::dump::time_zone(config) {
        found.push(error(e));
    }
    publish_files(config, accounts.as_ref().ok(), &mut found);
    found
}

/// The publishing target's key files: there, and readable only by the reporter's user (`ssh`
/// refuses a key anyone else can read).
fn publish_files(config: &Config, accounts: Option<&Accounts>, found: &mut Vec<Finding>) {
    use driveby_config::file::PublishTarget;
    let p = &config.publish;
    let files: Vec<(&str, &Path, bool)> = match p.target {
        PublishTarget::None => Vec::new(),
        PublishTarget::Rsync => [
            ("publish.rsync.key_file", p.rsync.key_file.as_deref(), true),
            (
                "publish.rsync.known_hosts",
                p.rsync.known_hosts.as_deref(),
                false,
            ),
        ]
        .into_iter()
        .filter_map(|(k, f, secret)| f.map(|f| (k, f, secret)))
        .collect(),
        PublishTarget::Git => [
            ("publish.git.key_file", p.git.key_file.as_deref(), true),
            (
                "publish.git.known_hosts",
                p.git.known_hosts.as_deref(),
                false,
            ),
        ]
        .into_iter()
        .filter_map(|(k, f, secret)| f.map(|f| (k, f, secret)))
        .collect(),
        PublishTarget::S3 => {
            p.s3.key_file
                .as_deref()
                .map_or_else(Vec::new, |f| vec![("publish.s3.key_file", f, true)])
        }
    };
    for (key, file, secret) in files {
        let shown = escape(&file.display().to_string());
        match std::fs::metadata(file) {
            Err(_) => found.push(error(format!("{key}: {shown} doesn't exist"))),
            Ok(meta) => {
                if secret && meta.mode() & 0o077 != 0 {
                    found.push(error(format!(
                        "{key}: {shown} is readable by others; chmod 600 it"
                    )));
                }
                if secret
                    && let Some(accounts) = accounts
                    && meta.uid() != accounts.reporter.uid
                {
                    found.push(error(format!(
                        "{key}: {shown} must belong to {}, which publishes",
                        accounts::REPORTER
                    )));
                }
            }
        }
    }
}

/// `driveby config check`.
pub fn check(loaded: &Loaded, path: &Path) -> ExitCode {
    let findings = machine(
        &loaded.config,
        Path::new("/etc"),
        Path::new("/sys/class/net"),
    );
    for finding in &findings {
        let kind = if finding.error { "error" } else { "warning" };
        eprintln!("driveby config check: {kind}: {}", finding.message);
    }
    let shown = escape(&path.display().to_string());
    if findings.iter().any(|f| f.error) {
        eprintln!("driveby config check: {shown} has errors");
        ExitCode::from(2)
    } else {
        println!("driveby config check: {shown} is valid for every program");
        ExitCode::SUCCESS
    }
}

/// `driveby config show`: every setting, defaults included, as TOML. Keys live in their own
/// files, so there is nothing secret to mask; their paths are shown.
pub fn show(loaded: &Loaded, path: &Path) -> ExitCode {
    match toml::to_string(&loaded.config) {
        Ok(text) => {
            println!(
                "# The effective configuration of {} (defaults included)\n# sha256 {}\n",
                escape(&path.display().to_string()),
                loaded.sha256
            );
            print!("{}", escape_lines(&text));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("driveby config show: {}", escape(&e.to_string()));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn the_machine_is_checked() {
        let dir = std::env::temp_dir().join(format!("driveby-check-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("etc")).unwrap();
        std::fs::create_dir_all(dir.join("net/eth0")).unwrap();
        std::fs::create_dir_all(dir.join("data/raw")).unwrap();
        let text = format!(
            "[storage]\ndata_dir = \"{d}/data\"\n[listen]\ntls_certificate = \"{d}/cert.pem\"\n\
             tls_key = \"{d}/key.pem\"\n[[listen.port]]\nport = 80\n[capture]\n\
             interfaces = [\"eth0\", \"wlan9\"]\n[reports]\ntime_zone = \"Mars/Olympus\"\n",
            d = dir.display()
        );
        let config = driveby_config::parse(text.as_bytes()).unwrap().config;
        let messages = |found: Vec<Finding>| -> Vec<(bool, String)> {
            found.into_iter().map(|f| (f.error, f.message)).collect()
        };
        let found = messages(machine(&config, &dir.join("etc"), &dir.join("net")));
        assert_eq!(found.len(), 5, "{found:#?}");
        assert!(!found[0].0 && found[0].1.contains("driveby-sensor, driveby"));
        assert!(found[1].0 && found[1].1.starts_with("listen.tls_certificate"));
        assert!(found[2].0 && found[2].1.starts_with("listen.tls_key"));
        assert!(found[3].0 && found[3].1.contains("wlan9"));
        assert!(found[4].0 && found[4].1.starts_with("reports.time_zone"));

        // With the files in place, a key others can read is still an error.
        std::fs::write(dir.join("cert.pem"), "x").unwrap();
        std::fs::write(dir.join("key.pem"), "x").unwrap();
        std::fs::set_permissions(dir.join("key.pem"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        let found = messages(machine(&config, &dir.join("etc"), &dir.join("net")));
        assert!(
            found
                .iter()
                .any(|(e, m)| *e && m.contains("readable by others")),
            "{found:#?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
