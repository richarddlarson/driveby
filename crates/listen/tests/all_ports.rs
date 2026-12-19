//! All-ports mode for real (spec 07 §3, spec 18 §4): the test runs itself again in a private
//! network namespace (an unprivileged user namespace with ambient capabilities, the way systemd
//! starts the sensors), joins it to a second namespace with a veth pair, applies the redirect table
//! exactly as `driveby firewall apply` writes it, and starts the listener, hardened as always. A
//! client in the second namespace then connects to ports nothing listens on, and the records must
//! show each original port and the preset chosen for it. Systems that don't allow unprivileged
//! user namespaces skip it, saying so.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::print_stderr
)]

mod common;

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use driveby_config::firewall::Plan;
use driveby_record::Event;

const HELPER: &str = "DRIVEBY_ALL_PORTS_HELPER";
const CLIENT: &str = "DRIVEBY_ALL_PORTS_CLIENT";
const HOST_V4: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 1);
const HOST_V6: Ipv6Addr = Ipv6Addr::new(0xfd09, 0, 0, 0, 0, 0, 0, 1);
const CATCH_ALL: u16 = 65000;
const OWN_PORT: u16 = 8080;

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

fn nft() -> Option<&'static str> {
    ["/usr/sbin/nft", "/sbin/nft"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
}

fn run(program: &str, args: &[&str]) {
    let status = Command::new(program).args(args).status().unwrap();
    assert!(status.success(), "{program} {args:?}: {status}");
}

/// Kills a child the helper started if it fails before stopping it.
struct Guard(Child);

impl Drop for Guard {
    fn drop(&mut self) {
        if let Ok(None) = self.0.try_wait() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn config(dir: &Path) -> PathBuf {
    let path = dir.join("driveby.toml");
    std::fs::write(
        &path,
        format!(
            r#"[sensor]
id = "test"
capture_level = "all-ports-and-capture"
exclude_ports = [22]
[storage]
data_dir = "{data}"
min_free_disk = "16MiB"
[listen]
default_response = "banner"
tls_certificate = "{dir}/cert.pem"
tls_key = "{dir}/key.pem"
[[listen.port]]
port = {OWN_PORT}
[listen.catch_all]
port = {CATCH_ALL}
"#,
            data = dir.join("data").display(),
            dir = dir.display(),
        ),
    )
    .unwrap();
    common::prepare_tls(dir);
    path
}

/// A veth pair to a second network namespace (kept alive by a `sleep`), with an IPv4 and an IPv6
/// address on each side.
fn peer_namespace() -> Guard {
    let peer = Guard(
        Command::new("unshare")
            .args(["--net", "sleep", "120"])
            .spawn()
            .unwrap(),
    );
    let ns = format!("/proc/{}/ns/net", peer.0.id());
    // Wait until `unshare` has made the namespace.
    let own = std::fs::read_link("/proc/self/ns/net").unwrap();
    while std::fs::read_link(&ns).is_ok_and(|n| n == own) {
        std::thread::sleep(Duration::from_millis(10));
    }
    let pid = peer.0.id().to_string();
    run(
        "ip",
        &[
            "link", "add", "veth0", "type", "veth", "peer", "name", "veth1", "netns", &pid,
        ],
    );
    run("ip", &["addr", "add", "10.9.0.1/24", "dev", "veth0"]);
    run(
        "ip",
        &["-6", "addr", "add", "fd09::1/64", "dev", "veth0", "nodad"],
    );
    run("ip", &["link", "set", "veth0", "up"]);
    let net = format!("--net={ns}");
    let inside = |args: &[&str]| {
        let mut all = vec![net.as_str(), "ip"];
        all.extend_from_slice(args);
        run("nsenter", &all);
    };
    inside(&["link", "set", "lo", "up"]);
    inside(&["addr", "add", "10.9.0.2/24", "dev", "veth1"]);
    inside(&["-6", "addr", "add", "fd09::2/64", "dev", "veth1", "nodad"]);
    inside(&["link", "set", "veth1", "up"]);
    peer
}

/// Inside the first namespace: the network, the table, the listener, and the client's run.
fn helper(dir: &Path) {
    run("ip", &["link", "set", "lo", "up"]);
    let peer = peer_namespace();
    let config = config(dir);
    let loaded = driveby_config::load(&config).unwrap();
    let script = Plan::new(&loaded.config).unwrap().script();
    let mut nft = Command::new(nft().unwrap())
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    nft.stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    assert!(nft.wait().unwrap().success());

    let mut listener = Guard(
        Command::new(common::bin())
            .arg("--config")
            .arg(&config)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut log = BufReader::new(listener.0.stderr.take().unwrap());
    let mut line = String::new();
    while !line.contains("recording on") {
        line.clear();
        assert!(
            log.read_line(&mut line).unwrap() > 0,
            "the listener exited early"
        );
        eprint!("listen: {line}");
    }
    // A connection made straight to the catch-all port, over loopback (never redirected).
    TcpStream::connect((Ipv4Addr::LOCALHOST, CATCH_ALL))
        .unwrap()
        .write_all(b"marker-direct")
        .unwrap();

    let client = Command::new("nsenter")
        .args([&format!("--net=/proc/{}/ns/net", peer.0.id()), "--"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "client_in_peer_namespace", "--nocapture"])
        .env(CLIENT, "1")
        .env_remove(HELPER)
        .output()
        .unwrap();
    eprint!("{}", String::from_utf8_lossy(&client.stderr));
    assert!(client.status.success(), "the client failed");

    std::thread::sleep(Duration::from_millis(300));
    let pid = rustix::process::Pid::from_raw(i32::try_from(listener.0.id()).unwrap()).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    let mut rest = String::new();
    log.read_to_string(&mut rest).unwrap();
    eprint!("{rest}");
    let status = listener.0.wait().unwrap();
    assert!(status.success(), "the listener ended with {status}");
}

/// Reads until the peer has sent `expected`, or fails.
fn expect(stream: &mut TcpStream, expected: &[u8]) {
    let mut got = vec![0u8; expected.len()];
    stream.read_exact(&mut got).unwrap();
    assert_eq!(got, expected);
}

#[test]
fn client_in_peer_namespace() {
    if std::env::var_os(CLIENT).is_none() {
        return;
    }
    let timeout = Some(Duration::from_secs(5));
    let connect = |ip: IpAddr, port: u16| {
        let stream =
            TcpStream::connect_timeout(&SocketAddr::new(ip, port), Duration::from_secs(5)).unwrap();
        stream.set_read_timeout(timeout).unwrap();
        stream
    };
    // Redirected, each answered with the preset of the port it was sent to.
    let mut ftp = connect(HOST_V4.into(), 21);
    expect(&mut ftp, b"220 (vsFTPd 3.0.5)\r\n");
    ftp.write_all(b"USER marker-ftp\r\n").unwrap();
    expect(&mut ftp, b"331 Please specify the password.\r\n");
    drop(ftp);
    let mut telnet = connect(HOST_V6.into(), 2323);
    expect(&mut telnet, b"\r\nlogin: ");
    drop(telnet);
    connect(HOST_V4.into(), 4444)
        .write_all(b"marker-generic")
        .unwrap();
    // Not redirected: the listener's own port, and the excluded port nothing listens on.
    connect(HOST_V6.into(), OWN_PORT)
        .write_all(b"GET /marker-own HTTP/1.0\r\n\r\n")
        .unwrap();
    let refused =
        TcpStream::connect_timeout(&SocketAddr::new(HOST_V4.into(), 22), Duration::from_secs(5));
    assert_eq!(refused.unwrap_err().kind(), ErrorKind::ConnectionRefused);
}

#[test]
fn helper_in_namespace() {
    if let Some(dir) = std::env::var_os(HELPER) {
        helper(Path::new(&dir));
    }
}

#[test]
fn redirected_connections_keep_their_original_port() {
    if std::env::var_os(HELPER).is_some() || std::env::var_os(CLIENT).is_some() {
        return;
    }
    if !namespaces_allowed() || nft().is_none() {
        eprintln!(
            "skipped: this system doesn't allow unprivileged user and network namespaces, or \
             has no nft"
        );
        return;
    }
    let dir = common::temp_dir("all-ports");
    let out = Command::new("unshare")
        .args(["--user", "--map-current-user", "--net", "--keep-caps", "--"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "helper_in_namespace", "--nocapture"])
        .env(HELPER, &dir)
        .output()
        .unwrap();
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{log}");
    // Hardened as always: the original-destination lookup passed the seccomp filter.
    assert!(log.contains("hardened:"), "{log}");

    let events = common::read_records(&dir.join("data"));
    let mut seen: Vec<(u16, Option<u16>, Option<&str>, IpAddr)> = common::conns(&events)
        .iter()
        .map(|c| (c.dport, c.orig_dport, c.preset.as_deref(), c.dst))
        .collect();
    seen.sort_unstable();
    let v4 = IpAddr::from(HOST_V4);
    let v6 = IpAddr::from(HOST_V6);
    let localhost = IpAddr::from(Ipv4Addr::LOCALHOST);
    assert_eq!(
        seen,
        [
            (OWN_PORT, None, Some("http"), v6),
            (CATCH_ALL, None, Some("generic"), localhost),
            (CATCH_ALL, Some(21), Some("ftp"), v4),
            (CATCH_ALL, Some(2323), Some("telnet"), v6),
            (CATCH_ALL, Some(4444), Some("generic"), v4),
        ]
    );
    let sensor = events.iter().find_map(|e| match e {
        Event::Sensor(s) => Some(s),
        _ => None,
    });
    assert!(
        sensor
            .unwrap()
            .ports
            .iter()
            .any(|p| p.port == CATCH_ALL && p.preset.is_none())
    );
    let _ = std::fs::remove_dir_all(&dir);
}
