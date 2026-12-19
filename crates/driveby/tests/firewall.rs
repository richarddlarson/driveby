//! `driveby firewall` for real (spec 07 §3, spec 18 §4): the test runs itself again in a private
//! network namespace (an unprivileged user namespace with `CAP_NET_ADMIN` as an ambient
//! capability), where `nft` changes only that namespace's tables, and runs the command the way an
//! owner would: show, apply, refusals, remove. Systems without unprivileged user namespaces or
//! without `nft` skip it, saying so.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::print_stderr
)]

use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const HELPER: &str = "DRIVEBY_FIREWALL_HELPER";

fn namespaces_allowed() -> bool {
    Command::new("unshare")
        .args([
            "--user",
            "--map-current-user",
            "--net",
            "--keep-caps",
            "true",
        ])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn nft_installed() -> bool {
    ["/usr/sbin/nft", "/sbin/nft"]
        .into_iter()
        .any(|p| Path::new(p).is_file())
}

fn write_config(dir: &Path, name: &str, level: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(
        &path,
        format!(
            "[sensor]\nid = \"test\"\ncapture_level = \"{level}\"\nexclude_ports = [22]\n\
             [storage]\ndata_dir = \"{}\"\n[[listen.port]]\nport = 8080\n\
             [listen.catch_all]\nport = 65000\n",
            dir.join("data").display()
        ),
    )
    .unwrap();
    path
}

/// Runs `driveby --config <config> firewall <action>` without an SSH session.
fn firewall(config: &Path, action: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_driveby"))
        .arg("--config")
        .arg(config)
        .args(["firewall", action])
        .env_remove("SSH_CONNECTION")
        .output()
        .unwrap()
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Inside the namespace: the whole life of the table.
fn helper(dir: &Path) {
    let config = write_config(dir, "all-ports.toml", "all-ports-and-capture");

    let shown = firewall(&config, "show");
    assert!(shown.status.success(), "{}", text(&shown));
    assert!(
        text(&shown).contains("no table inet driveby"),
        "{}",
        text(&shown)
    );

    // A service on a port the redirect would take over: refused, naming the port. One bound to
    // loopback only is no concern.
    let exposed = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 9090)).unwrap();
    let _private = TcpListener::bind((Ipv4Addr::LOCALHOST, 9091)).unwrap();
    let refused = firewall(&config, "apply");
    assert_eq!(refused.status.code(), Some(2), "{}", text(&refused));
    assert!(
        text(&refused).contains("port(s) 9090,"),
        "{}",
        text(&refused)
    );
    assert!(!text(&refused).contains("9091"), "{}", text(&refused));
    drop(exposed);

    // An SSH session on a port that isn't excluded: refused, from its own environment or, as
    // under `sudo`, from a parent's.
    let own = Command::new(env!("CARGO_BIN_EXE_driveby"))
        .arg("--config")
        .arg(&config)
        .args(["firewall", "apply"])
        .env("SSH_CONNECTION", "203.0.113.9 51234 198.51.100.2 2200")
        .output()
        .unwrap();
    assert_eq!(own.status.code(), Some(2), "{}", text(&own));
    assert!(
        text(&own).contains("arrived on port 2200"),
        "{}",
        text(&own)
    );
    let parent = Command::new("sh")
        .args([
            "-c",
            "env -u SSH_CONNECTION \"$0\" --config \"$1\" firewall apply; exit $?",
        ])
        .arg(env!("CARGO_BIN_EXE_driveby"))
        .arg(&config)
        .env("SSH_CONNECTION", "203.0.113.9 51234 198.51.100.2 2201")
        .output()
        .unwrap();
    assert_eq!(parent.status.code(), Some(2), "{}", text(&parent));
    assert!(
        text(&parent).contains("arrived on port 2201"),
        "{}",
        text(&parent)
    );
    // On an excluded port it goes ahead.
    let ssh_ok = Command::new(env!("CARGO_BIN_EXE_driveby"))
        .arg("--config")
        .arg(&config)
        .args(["firewall", "apply"])
        .env("SSH_CONNECTION", "203.0.113.9 51234 198.51.100.2 22")
        .output()
        .unwrap();
    assert!(ssh_ok.status.success(), "{}", text(&ssh_ok));

    // Applying again replaces the table rather than adding a second rule.
    let applied = firewall(&config, "apply");
    assert!(applied.status.success(), "{}", text(&applied));
    assert!(
        text(&applied).contains("every port but 22, 8080, 65000 now go to port 65000"),
        "{}",
        text(&applied)
    );
    let shown = text(&firewall(&config, "show"));
    assert_eq!(shown.matches("redirect to :65000").count(), 1, "{shown}");
    assert!(
        shown.contains("tcp dport != { 22, 8080, 65000 }"),
        "{shown}"
    );
    assert!(shown.contains("fib daddr type local"), "{shown}");

    // Not in all-ports mode: refused, and the table is left as it is.
    let other = write_config(dir, "ports.toml", "ports-and-capture");
    let wrong = firewall(&other, "apply");
    assert_eq!(wrong.status.code(), Some(2), "{}", text(&wrong));
    assert!(text(&wrong).contains("only for \"all-ports-and-capture\""));

    // Removing works with any configuration, and twice.
    for _ in 0..2 {
        let removed = firewall(&other, "remove");
        assert!(removed.status.success(), "{}", text(&removed));
    }
    assert!(text(&firewall(&config, "show")).contains("no table inet driveby"));
}

#[test]
fn helper_in_namespace() {
    if let Some(dir) = std::env::var_os(HELPER) {
        helper(Path::new(&dir));
    }
}

#[test]
fn the_table_is_applied_shown_and_removed() {
    if std::env::var_os(HELPER).is_some() {
        return;
    }
    if !namespaces_allowed() || !nft_installed() {
        eprintln!(
            "skipped: this system doesn't allow unprivileged user and network namespaces, or \
             has no nft"
        );
        return;
    }
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("driveby-firewall-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let out = Command::new("unshare")
        .args(["--user", "--map-current-user", "--net", "--keep-caps", "--"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "helper_in_namespace", "--nocapture"])
        .env(HELPER, &dir)
        .output()
        .unwrap();
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{log}");
    let _ = std::fs::remove_dir_all(&dir);
}
