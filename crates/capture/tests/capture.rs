//! `driveby-capture` for real (spec 07 §2, spec 18 §4): the test runs itself again in a private
//! network namespace (an unprivileged user namespace with `CAP_NET_RAW` and `CAP_NET_ADMIN` as
//! ambient capabilities, the way systemd starts the capture), starts the capture on loopback,
//! sends traffic each rule should keep or drop, stops it, and reads the files back. Systems that
//! don't allow unprivileged user namespaces skip it, saying so.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::print_stderr
)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use driveby_record::event::SensorKind;
use driveby_record::{Event, SegmentReader};

const HELPER: &str = "DRIVEBY_CAPTURE_HELPER";
const SNAPLEN: usize = 128;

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

fn config(dir: &Path) -> PathBuf {
    let path = dir.join("driveby.toml");
    std::fs::write(
        &path,
        format!(
            "[sensor]\nid = \"test\"\nexclude_ports = [22]\n[storage]\ndata_dir = \"{}\"\n\
             [capture]\ninterfaces = [\"lo\"]\nsnaplen = {SNAPLEN}\n",
            dir.join("data").display()
        ),
    )
    .unwrap();
    path
}

/// Kills the capture if the helper fails before stopping it.
struct Guard(std::process::Child);

impl Drop for Guard {
    fn drop(&mut self) {
        if let Ok(None) = self.0.try_wait() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

/// Inside the namespace: bring loopback up, start the capture, send the traffic, stop it.
fn helper(dir: &Path) {
    let ip = ["/usr/sbin/ip", "/sbin/ip", "ip"]
        .into_iter()
        .find(|p| Path::new(p).exists() || *p == "ip")
        .unwrap();
    assert!(
        Command::new(ip)
            .args(["link", "set", "lo", "up"])
            .status()
            .unwrap()
            .success()
    );
    let mut capture = Guard(
        Command::new(
            std::env::var_os("DRIVEBY_CAPTURE_BIN")
                .unwrap_or_else(|| env!("CARGO_BIN_EXE_driveby-capture").into()),
        )
        .arg("--config")
        .arg(config(dir))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap(),
    );
    let mut log = BufReader::new(capture.0.stderr.take().unwrap());
    let mut line = String::new();
    while !line.contains("capturing on") {
        line.clear();
        assert!(
            log.read_line(&mut line).unwrap() > 0,
            "the capture exited early"
        );
        eprint!("capture: {line}");
    }
    let localhost = Ipv4Addr::LOCALHOST;
    // Something listens on every destination port, so loopback answers no datagram with an ICMP
    // error (which would quote it, and is kept: ICMP is).
    let receivers: Vec<UdpSocket> = [9999, 22, 40000]
        .into_iter()
        .map(|port| UdpSocket::bind((localhost, port)).unwrap())
        .collect();
    let send = |from: u16, to: u16, payload: &[u8]| {
        let socket = UdpSocket::bind((localhost, from)).unwrap();
        socket.send_to(payload, (localhost, to)).unwrap();
    };
    // Kept: UDP to an ordinary port, and a large datagram (truncated).
    send(0, 9999, b"marker-udp-kept");
    let mut large = b"marker-large".to_vec();
    large.resize(1000, b'.');
    send(0, 9999, &large);
    // Dropped: the administration port, either way.
    send(0, 22, b"marker-admin-to");
    receivers[1]
        .send_to(b"marker-admin-from", (localhost, 9999))
        .unwrap();
    // Dropped: a DNS answer to an ephemeral port; kept: anything else there.
    send(53, 40000, b"marker-dns-answer");
    send(5300, 40000, b"marker-other-to-ephemeral");
    // TCP: the client's SYN and data to the server are kept; the server's answers go to the
    // client's ephemeral port and are dropped.
    let server = TcpListener::bind((localhost, 8080)).unwrap();
    let mut client = TcpStream::connect((localhost, 8080)).unwrap();
    let (mut accepted, _) = server.accept().unwrap();
    client.write_all(b"marker-tcp-request").unwrap();
    accepted.write_all(b"marker-tcp-answer").unwrap();
    let mut got = [0u8; 17];
    client.read_exact(&mut got).unwrap();
    drop((client, accepted));
    std::thread::sleep(Duration::from_millis(300));
    let pid = rustix::process::Pid::from_raw(i32::try_from(capture.0.id()).unwrap()).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    let mut rest = String::new();
    log.read_to_string(&mut rest).unwrap();
    eprint!("{rest}");
    let status = capture.0.wait().unwrap();
    assert!(status.success(), "the capture ended with {status}");
}

/// The packets of a pcapng file: (interface, captured bytes, original length).
/// An interface block: link type and name.
type InterfaceBlock = (u16, String);
/// A packet block: interface, captured bytes, original length.
type PacketBlock = (u32, Vec<u8>, u32);

fn packets(bytes: &[u8]) -> (Vec<InterfaceBlock>, Vec<PacketBlock>) {
    let (mut interfaces, mut packets, mut at) = (Vec::new(), Vec::new(), 0);
    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    while at < bytes.len() {
        let (kind, total) = (word(at), word(at + 4) as usize);
        assert_eq!(word(at + total - 4) as usize, total);
        let body = &bytes[at + 8..at + total - 4];
        match kind {
            1 => {
                let link = u16::from_le_bytes([body[0], body[1]]);
                // The first option is if_name.
                let len = usize::from(u16::from_le_bytes([body[10], body[11]]));
                interfaces.push((
                    link,
                    String::from_utf8(body[12..12 + len].to_vec()).unwrap(),
                ));
            }
            6 => {
                let field =
                    |i: usize| u32::from_le_bytes(body[i * 4..i * 4 + 4].try_into().unwrap());
                let captured = field(3) as usize;
                packets.push((field(0), body[20..20 + captured].to_vec(), field(4)));
            }
            _ => {}
        }
        at += total;
    }
    (interfaces, packets)
}

fn files(dir: &Path, suffix: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(d).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.to_string_lossy().ends_with(suffix) {
                found.push(path);
            }
        }
    }
    found
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn captures_what_the_rules_keep() {
    if std::env::var_os(HELPER).is_some() {
        return;
    }
    if !namespaces_allowed() {
        eprintln!("skipped: this system doesn't allow unprivileged user and network namespaces");
        return;
    }
    let dir = std::env::temp_dir().join(format!("driveby-capture-{}", std::process::id()));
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
    assert!(log.contains("hardened:"), "{log}");

    let data = dir.join("data/raw/test");
    let pcaps = files(&data, "_capture.pcapng");
    assert_eq!(pcaps.len(), 1, "{pcaps:?}");
    let bytes = std::fs::read(&pcaps[0]).unwrap();
    let (interfaces, packets) = packets(&bytes);
    assert_eq!(interfaces, [(1, "lo".to_owned())]);
    let with = |marker: &[u8]| {
        packets
            .iter()
            .filter(|(_, d, _)| contains(d, marker))
            .count()
    };
    assert_eq!(with(b"marker-udp-kept"), 1);
    assert_eq!(with(b"marker-other-to-ephemeral"), 1);
    assert_eq!(with(b"marker-tcp-request"), 1);
    for dropped in [
        &b"marker-admin-to"[..],
        b"marker-admin-from",
        b"marker-dns-answer",
        b"marker-tcp-answer",
    ] {
        assert_eq!(with(dropped), 0, "{}", String::from_utf8_lossy(dropped));
    }
    let (_, large, original) = packets
        .iter()
        .find(|(_, d, _)| contains(d, b"marker-large"))
        .unwrap();
    assert_eq!(large.len(), SNAPLEN);
    assert_eq!(*original, 14 + 20 + 8 + 1000);
    // No packet seen twice (loopback shows each one leaving and arriving).
    assert_eq!(with(b"marker-"), 4);
    // The SYN to the server, never the server's SYN-ACK.
    let syns = packets
        .iter()
        .filter(|(_, d, _)| {
            d.len() >= 54 && d[23] == 6 && d[36..38] == [0x1f, 0x90] && d[47] & 0x12 == 0x02
        })
        .count();
    assert_eq!(syns, 1);

    let stats = files(&data, "_capture-stats.jsonl");
    assert_eq!(stats.len(), 1);
    let events: Vec<Event> =
        SegmentReader::new(BufReader::new(std::fs::File::open(&stats[0]).unwrap()))
            .filter_map(Result::ok)
            .collect();
    let kinds: Vec<SensorKind> = events
        .iter()
        .filter_map(|e| {
            if let Event::Sensor(s) = e {
                Some(s.kind)
            } else {
                None
            }
        })
        .collect();
    assert_eq!(kinds, [SensorKind::Start, SensorKind::Stop]);
    let written: u64 = events
        .iter()
        .filter_map(|e| {
            if let Event::Stats(s) = e {
                s.capture.map(|c| c.packets)
            } else {
                None
            }
        })
        .sum();
    assert_eq!(written, packets.len() as u64);

    // Another reader agrees the file is well-formed pcapng.
    if let Ok(read) = Command::new("tcpdump")
        .arg("-nn")
        .arg("-r")
        .arg(&pcaps[0])
        .output()
        && read.status.success()
    {
        let lines = String::from_utf8_lossy(&read.stdout).lines().count();
        assert_eq!(lines, packets.len());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Runs only when [`captures_what_the_rules_keep`] starts it inside the namespace.
#[test]
fn helper_in_namespace() {
    if let Some(dir) = std::env::var_os(HELPER) {
        helper(Path::new(&dir));
    }
}
