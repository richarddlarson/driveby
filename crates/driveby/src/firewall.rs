//! `driveby firewall apply|remove|show` (spec 07 §3, D-025, D-060): the nftables table that sends
//! new inbound TCP connections on every port that nothing else claims to the listener's catch-all
//! port. Only this command changes the firewall, and only its own table, by running `nft` with
//! fixed arguments and a script built from port numbers alone.
//!
//! Before applying, two guards keep the owner from locking themselves out: the port of the SSH
//! session the command runs in must be excluded, and no other service may be listening on a port
//! the redirect would take over.

use std::collections::BTreeSet;
use std::io::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};

use driveby_config::firewall::{Plan, TABLE, remove_script};
use driveby_config::{Config, escape, escape_lines};

/// Where `nft` is looked for, in order. Never `PATH`: the command runs as root.
const NFT: [&str; 2] = ["/usr/sbin/nft", "/sbin/nft"];

/// How many parent processes are searched for an SSH session.
const MAX_ANCESTORS: usize = 64;

/// Why the table wasn't applied.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The capture level isn't `all-ports-and-capture`.
    NotAllPorts(&'static str),
    /// The SSH session this command runs in arrived on a port that would be redirected.
    SshSession(u16),
    /// Services listen on ports that would be redirected.
    Shadowed(Vec<u16>),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::NotAllPorts(level) => write!(
                f,
                "sensor.capture_level is \"{level}\"; the redirect is only for \
                 \"all-ports-and-capture\""
            ),
            Refusal::SshSession(port) => write!(
                f,
                "this SSH session arrived on port {port}, which the redirect would take over; \
                 add {port} to sensor.exclude_ports first"
            ),
            Refusal::Shadowed(ports) => {
                let list = list(ports.iter().copied());
                write!(
                    f,
                    "services are listening on port(s) {list}, which the redirect would take \
                     over; add them to sensor.exclude_ports, or stop those services"
                )
            }
        }
    }
}

fn list(ports: impl Iterator<Item = u16>) -> String {
    ports.map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
}

/// Ports in `listening` (not on loopback) that the redirect would take over.
pub fn shadowed(plan: &Plan, listening: &[(IpAddr, u16)]) -> Vec<u16> {
    let ports: BTreeSet<u16> = listening
        .iter()
        .filter(|(ip, port)| !is_loopback(*ip) && !plan.kept.contains(port))
        .map(|(_, port)| *port)
        .collect();
    ports.into_iter().collect()
}

fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// The server port of an `SSH_CONNECTION` value (`client_ip client_port server_ip server_port`).
pub fn ssh_server_port(value: &str) -> Option<u16> {
    let fields: Vec<&str> = value.split_ascii_whitespace().collect();
    match fields.as_slice() {
        [_, _, _, port] => port.parse().ok(),
        _ => None,
    }
}

/// `SSH_CONNECTION` from an `/proc/<pid>/environ` (NUL-separated `NAME=value` entries).
fn ssh_connection_in(environ: &[u8]) -> Option<String> {
    environ
        .split(|b| *b == 0)
        .find_map(|entry| entry.strip_prefix(b"SSH_CONNECTION="))
        .map(|value| String::from_utf8_lossy(value).into_owned())
}

/// The parent of `pid`, from `/proc/<pid>/status`.
fn parent_of(proc: &Path, pid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(proc.join(pid.to_string()).join("status")).ok()?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("PPid:"))
        .and_then(|ppid| ppid.trim().parse().ok())
}

/// The server port of the SSH session this command runs in: from its own environment, or, since
/// `sudo` usually clears `SSH_CONNECTION`, from the nearest parent process that has it.
pub fn ssh_session_port(proc: &Path) -> Option<u16> {
    if let Some(value) = std::env::var_os("SSH_CONNECTION") {
        return ssh_server_port(&value.to_string_lossy());
    }
    let mut pid = parent_of(proc, std::process::id())?;
    for _ in 0..MAX_ANCESTORS {
        if pid <= 1 {
            return None;
        }
        if let Ok(environ) = std::fs::read(proc.join(pid.to_string()).join("environ"))
            && let Some(value) = ssh_connection_in(&environ)
        {
            return ssh_server_port(&value);
        }
        pid = parent_of(proc, pid)?;
    }
    None
}

/// The listening sockets in a `/proc/net/tcp` or `/proc/net/tcp6` table.
pub fn listening(table: &str) -> Vec<(IpAddr, u16)> {
    const LISTEN: &str = "0A";
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_ascii_whitespace().collect();
            let (local, state) = (fields.get(1)?, fields.get(3)?);
            if *state != LISTEN {
                return None;
            }
            let (address, port) = local.split_once(':')?;
            Some((proc_address(address)?, u16::from_str_radix(port, 16).ok()?))
        })
        .collect()
}

/// An address as `/proc/net/tcp*` prints it: each 32-bit word in hex, in the machine's byte order.
fn proc_address(hex: &str) -> Option<IpAddr> {
    let word = |i: usize| -> Option<[u8; 4]> {
        let text = hex.get(i * 8..i * 8 + 8)?;
        Some(u32::from_str_radix(text, 16).ok()?.to_ne_bytes())
    };
    match hex.len() {
        8 => Some(IpAddr::V4(Ipv4Addr::from(word(0)?))),
        32 => {
            let [a, b, c, d] = [word(0)?, word(1)?, word(2)?, word(3)?];
            let bytes: [u8; 16] = [a, b, c, d].concat().try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

/// Every listening TCP socket in this network namespace.
fn listening_here(proc: &Path) -> io::Result<Vec<(IpAddr, u16)>> {
    let mut all = listening(&std::fs::read_to_string(proc.join("net/tcp"))?);
    // A kernel without IPv6 has no `tcp6`.
    if let Ok(table) = std::fs::read_to_string(proc.join("net/tcp6")) {
        all.extend(listening(&table));
    }
    Ok(all)
}

/// The checks `apply` makes before changing anything.
pub fn check(
    plan: &Plan,
    ssh_port: Option<u16>,
    listening: &[(IpAddr, u16)],
) -> Result<(), Refusal> {
    if let Some(port) = ssh_port
        && !plan.kept.contains(&port)
    {
        return Err(Refusal::SshSession(port));
    }
    let shadowed = shadowed(plan, listening);
    if shadowed.is_empty() {
        Ok(())
    } else {
        Err(Refusal::Shadowed(shadowed))
    }
}

fn nft() -> io::Result<&'static str> {
    NFT.into_iter()
        .find(|path| Path::new(path).is_file())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "nft is not installed (nftables)"))
}

/// Runs `nft` with fixed arguments and, if given, a script on its standard input. Returns its
/// standard output.
fn run_nft(args: &[&str], script: Option<&str>) -> io::Result<String> {
    let mut child = Command::new(nft()?)
        .args(args)
        .env_clear()
        .stdin(if script.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let (Some(script), Some(mut stdin)) = (script, child.stdin.take()) {
        stdin.write_all(script.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let message: Vec<&str> = stderr
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        let hint = if stderr.contains("Operation not permitted") {
            " (it needs root, or CAP_NET_ADMIN)"
        } else {
            ""
        };
        Err(io::Error::other(format!(
            "nft failed{hint}: {}",
            message.join("; ")
        )))
    }
}

/// Whether the table exists.
fn exists() -> io::Result<bool> {
    let tables = run_nft(&["list", "tables", "inet"], None)?;
    Ok(tables
        .lines()
        .any(|line| line.trim() == format!("table {TABLE}")))
}

/// `driveby firewall apply`.
pub fn apply(config: &Config) -> ExitCode {
    let plan = match Plan::new(config) {
        Ok(plan) => plan,
        Err(level) => return refuse(&Refusal::NotAllPorts(level)),
    };
    let proc = Path::new("/proc");
    let listening = match listening_here(proc) {
        Ok(listening) => listening,
        Err(e) => return fail(&format!("cannot read the listening sockets: {e}")),
    };
    if let Err(refusal) = check(&plan, ssh_session_port(proc), &listening) {
        return refuse(&refusal);
    }
    match run_nft(&["-f", "-"], Some(&plan.script())) {
        Ok(_) => {
            println!(
                "driveby firewall: new TCP connections to every port but {} now go to port {} \
                 (table {TABLE})",
                list(plan.kept.iter().copied()),
                plan.catch_all
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e.to_string()),
    }
}

/// `driveby firewall remove`.
pub fn remove() -> ExitCode {
    match run_nft(&["-f", "-"], Some(&remove_script())) {
        Ok(_) => {
            println!("driveby firewall: table {TABLE} removed");
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e.to_string()),
    }
}

/// `driveby firewall show`.
pub fn show() -> ExitCode {
    let shown = exists().and_then(|exists| {
        if exists {
            run_nft(&["list", "table", "inet", "driveby"], None).map(Some)
        } else {
            Ok(None)
        }
    });
    match shown {
        Ok(Some(table)) => {
            print!("{}", escape_lines(&table));
            ExitCode::SUCCESS
        }
        Ok(None) => {
            println!("driveby firewall: no table {TABLE}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e.to_string()),
    }
}

fn refuse(refusal: &Refusal) -> ExitCode {
    eprintln!("driveby firewall: {}", escape(&refusal.to_string()));
    ExitCode::from(2)
}

fn fail(message: &str) -> ExitCode {
    eprintln!("driveby firewall: {}", escape(message));
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(text: &str) -> Config {
        driveby_config::parse(text.as_bytes()).unwrap().config
    }

    const ALL_PORTS: &str = r#"[sensor]
capture_level = "all-ports-and-capture"
exclude_ports = [22, 2222]
[[listen.port]]
port = 80
[[listen.port]]
port = 443
[[listen.port]]
port = 53
protocol = "udp"
[listen.catch_all]
port = 65000
"#;

    #[test]
    fn ssh_sessions_are_found() {
        assert_eq!(
            ssh_server_port("203.0.113.9 51234 198.51.100.2 2222"),
            Some(2222)
        );
        assert_eq!(
            ssh_server_port("2001:db8::9 51234 2001:db8::2 22"),
            Some(22)
        );
        assert_eq!(ssh_server_port("203.0.113.9 51234 198.51.100.2"), None);
        assert_eq!(ssh_server_port(""), None);
        let environ = b"HOME=/root\0SSH_CONNECTION=203.0.113.9 1 198.51.100.2 2200\0TERM=x\0";
        assert_eq!(
            ssh_connection_in(environ).as_deref(),
            Some("203.0.113.9 1 198.51.100.2 2200")
        );
        assert_eq!(ssh_connection_in(b"HOME=/root\0"), None);
    }

    #[test]
    fn listening_sockets_are_read() {
        // As the kernel prints them on a little-endian machine: 127.0.0.1:631, 0.0.0.0:2222
        // listening, 10.0.0.5:22 established, and in tcp6 [::]:8443 and [::1]:5432 listening.
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1
   1: 00000000:08AE 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1
   2: 0500000A:0016 0900000A:C350 01 00000000:00000000 00:00000000 00000000     0        0 3 1
";
        let tcp6 =
            "  sl  local_address                         remote_address                        st
   0: 00000000000000000000000000000000:20FB 00000000000000000000000000000000:0000 0A
   1: 00000000000000000000000001000000:1538 00000000000000000000000000000000:0000 0A
";
        if cfg!(target_endian = "little") {
            let mut found = listening(tcp);
            found.extend(listening(tcp6));
            assert_eq!(
                found,
                [
                    (IpAddr::from([127, 0, 0, 1]), 631),
                    (IpAddr::from([0, 0, 0, 0]), 2222),
                    (IpAddr::from(Ipv6Addr::UNSPECIFIED), 8443),
                    (IpAddr::from(Ipv6Addr::LOCALHOST), 5432),
                ]
            );
            let plan = Plan::new(&config(ALL_PORTS)).unwrap();
            // 631 and 5432 are loopback only; 2222 is excluded; 8443 would be taken over.
            assert_eq!(shadowed(&plan, &found), [8443]);
        }
    }

    #[test]
    fn apply_refuses_what_would_lock_the_owner_out() {
        let plan = Plan::new(&config(ALL_PORTS)).unwrap();
        let any = IpAddr::from([0, 0, 0, 0]);
        assert_eq!(check(&plan, Some(22), &[(any, 22), (any, 80)]), Ok(()));
        assert_eq!(check(&plan, None, &[]), Ok(()));
        assert_eq!(
            check(&plan, Some(2200), &[]),
            Err(Refusal::SshSession(2200))
        );
        assert_eq!(
            check(&plan, Some(22), &[(any, 9090), (any, 3000), (any, 9090)]),
            Err(Refusal::Shadowed(vec![3000, 9090]))
        );
        let mapped = IpAddr::from(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        assert_eq!(check(&plan, None, &[(mapped, 9090)]), Ok(()));
    }
}
