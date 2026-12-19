//! Helpers shared by the listener's integration tests.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use std::io::{BufReader, Read};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use driveby_record::event::{Conn, Dgram, ListenStats};
use driveby_record::{Event, SegmentReader};

/// The listener under test: this build's, or another (CI's static release build) named by
/// `DRIVEBY_LISTEN_BIN`.
pub fn bin() -> std::ffi::OsString {
    std::env::var_os("DRIVEBY_LISTEN_BIN")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_driveby-listen").into())
}

pub fn temp_dir(test: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "listen-{test}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A port free on both loopback addresses, TCP and UDP (racy in theory, fine in practice).
/// A port free for TCP and UDP on both loopback addresses, never handed out twice in this
/// process: the kernel may offer a released port again, and tests run in parallel, so without
/// that two listeners could be given the same port and one would fail to bind.
pub fn free_port() -> u16 {
    static GIVEN: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
    loop {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        if TcpListener::bind(("::1", port)).is_ok()
            && UdpSocket::bind(("127.0.0.1", port)).is_ok()
            && UdpSocket::bind(("::1", port)).is_ok()
        {
            let mut given = GIVEN.lock().unwrap();
            if !given.contains(&port) {
                given.push(port);
                return port;
            }
        }
    }
}

/// The local ports in a `/proc/net` socket table whose state is `state` (`0A`: a TCP socket
/// listening; `07`: a UDP socket bound).
fn ports_in(table: &str, state: &str) -> Vec<u16> {
    std::fs::read_to_string(format!("/proc/net/{table}"))
        .unwrap_or_default()
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let local = fields.get(1)?;
            (fields.get(3) == Some(&state))
                .then(|| u16::from_str_radix(local.rsplit(':').next()?, 16).ok())
                .flatten()
        })
        .collect()
}

/// Waits until every TCP port is listening and every UDP port is bound, on IPv4 and IPv6, read
/// from `/proc/net` so the wait itself makes no connection a test would count.
pub fn wait_bound(tcp: &[u16], udp: &[u16]) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let tables = [
            (ports_in("tcp", "0A"), tcp),
            (ports_in("tcp6", "0A"), tcp),
            (ports_in("udp", "07"), udp),
            (ports_in("udp6", "07"), udp),
        ];
        if tables
            .iter()
            .all(|(bound, wanted)| wanted.iter().all(|p| bound.contains(p)))
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the listener didn't bind every port"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

pub struct Listener {
    pub child: Child,
    pub dir: PathBuf,
    pub tcp: u16,
    pub udp: u16,
}

impl Listener {
    /// Starts the listener with one silent TCP port, one UDP port, and `extra` added to `[listen]`.
    pub fn start(test: &str, extra: &str) -> Listener {
        Self::start_with(test, extra, "silent", "")
    }

    /// Starts the listener with `extra` in `[listen]`, the given default response, and `ports`
    /// (more `[[listen.port]]` entries) after the two standard ones.
    pub fn start_with(test: &str, extra: &str, response: &str, ports: &str) -> Listener {
        let dir = temp_dir(test);
        let (tcp, udp) = (free_port(), free_port());
        let config = format!(
            r#"[sensor]
id = "test"
[storage]
data_dir = "{}"
min_free_disk = "16MiB"
[listen]
addresses = ["127.0.0.1", "::1"]
default_response = "{response}"
tls_certificate = "{}/cert.pem"
tls_key = "{}/key.pem"
{extra}
[[listen.port]]
port = {tcp}
[[listen.port]]
port = {udp}
protocol = "udp"
{ports}
"#,
            dir.join("data").display(),
            dir.display(),
            dir.display(),
        );
        std::fs::write(dir.join("driveby.toml"), config).unwrap();
        prepare_tls(&dir);
        let child = Command::new(bin())
            .arg("--config")
            .arg(dir.join("driveby.toml"))
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut listener = Listener {
            child,
            dir,
            tcp,
            udp,
        };
        listener.wait_ready();
        // The probe only shows the first port is listening; the listener binds the others one by
        // one before it serves, so a test could otherwise reach a port that isn't bound yet.
        let (mut tcp_ports, mut udp_ports) = (vec![tcp], vec![udp]);
        for entry in ports.split("[[listen.port]]").skip(1) {
            let port = entry
                .lines()
                .find_map(|l| l.trim().strip_prefix("port = "))
                .and_then(|p| p.trim().parse().ok());
            if let Some(port) = port {
                if entry.contains("protocol = \"udp\"") {
                    udp_ports.push(port);
                } else {
                    tcp_ports.push(port);
                }
            }
        }
        wait_bound(&tcp_ports, &udp_ports);
        listener
    }

    pub fn wait_ready(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while TcpStream::connect(("127.0.0.1", self.tcp)).is_err() {
            if let Ok(Some(status)) = self.child.try_wait() {
                let mut log = String::new();
                let _ = self
                    .child
                    .stderr
                    .take()
                    .map(|mut e| e.read_to_string(&mut log));
                panic!("the listener ended at start ({status}):\n{log}");
            }
            assert!(Instant::now() < deadline, "the listener didn't start");
            std::thread::sleep(Duration::from_millis(20));
        }
        // That probe is a connection too; tests count from here.
    }

    pub fn v4(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.tcp))
    }

    /// Stops the listener with SIGTERM and returns its exit status, its log, and its records.
    pub fn stop(mut self) -> (ExitStatus, String, Vec<Event>) {
        let pid = rustix::process::Pid::from_raw(i32::try_from(self.child.id()).unwrap()).unwrap();
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
        let status = self.child.wait().unwrap();
        let mut log = String::new();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut log)
            .unwrap();
        (status, log, read_records(&self.dir.join("data")))
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

/// A self-signed certificate and key where the configuration expects them (key mode 0600).
pub fn prepare_tls(dir: &Path) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    std::fs::write(dir.join("cert.pem"), cert.pem()).unwrap();
    let key_path = dir.join("key.pem");
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    std::fs::set_permissions(
        &key_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
}

pub fn read_records(dir: &Path) -> Vec<Event> {
    let mut files = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(d).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files.sort();
    let mut events = Vec::new();
    for file in files {
        assert!(
            !file.to_string_lossy().ends_with(".part"),
            "left open: {}",
            file.display()
        );
        let mut reader = SegmentReader::new(BufReader::new(std::fs::File::open(&file).unwrap()));
        events.extend(reader.by_ref().map(Result::unwrap));
        assert_eq!(reader.counts().torn, 0);
    }
    events
}

pub fn conns(events: &[Event]) -> Vec<&Conn> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Conn(c) => Some(c),
            _ => None,
        })
        .collect()
}

pub fn dgrams(events: &[Event]) -> Vec<&Dgram> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Dgram(d) => Some(d),
            _ => None,
        })
        .collect()
}

pub fn total_stats(events: &[Event]) -> ListenStats {
    let mut total = ListenStats::default();
    for e in events {
        if let Event::Stats(s) = e {
            let l = s.listen.unwrap();
            total.accepted += l.accepted;
            total.refused_per_source += l.refused_per_source;
            total.refused_accept_rate += l.refused_accept_rate;
            total.refused_max_connections += l.refused_max_connections;
            total.dropped_udp_rate += l.dropped_udp_rate;
            total.dropped_queue += l.dropped_queue;
            total.dgrams += l.dgrams;
        }
    }
    total
}

/// The connection whose received bytes start with `prefix`.
pub fn conn_with<'a>(events: &'a [Event], prefix: &[u8]) -> &'a Conn {
    conns(events)
        .into_iter()
        .find(|c| c.rx.0.starts_with(prefix))
        .unwrap_or_else(|| panic!("no connection sent {:?}", String::from_utf8_lossy(prefix)))
}

/// Resident memory of a process, from /proc.
pub fn rss_kib(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    status
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.trim().trim_end_matches(" kB").parse().ok())
        .unwrap()
}
