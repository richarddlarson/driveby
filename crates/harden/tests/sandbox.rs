//! The sandbox proof (spec 18 §3): a child process goes through `driveby-harden`'s start-up
//! sequence, then tries something the sandbox forbids; the parent checks that it failed, or that
//! seccomp killed the child. It has its own `main` (no test harness), so each probe really is
//! single-threaded when it hardens.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, ExitStatus};

use driveby_harden::{Enforcement, Error, Plan, Program, harden};

const PROBE: &str = "DRIVEBY_SANDBOX_PROBE";
const DIR: &str = "DRIVEBY_SANDBOX_DIR";

/// What a probe reports with its exit code.
const DONE: i32 = 0;
const ALLOWED: i32 = 1;
const HARDEN_FAILED: i32 = 2;
const TOO_MANY_THREADS: i32 = 3;
const NO_ACCOUNT: i32 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    /// The probe ran to its end (what it tried was refused, or was meant to work).
    Done,
    /// Seccomp killed it.
    Killed,
    /// `harden` refused to start: more than one thread.
    TooManyThreads,
    /// `harden` refused to start: no usable sensor account.
    NoAccount,
}

const CASES: &[(&str, Expect)] = &[
    ("works", Expect::Done),
    ("exec", Expect::Killed),
    ("spawn", Expect::Killed),
    ("socket", Expect::Killed),
    ("connect", Expect::Killed),
    ("udp_reply", Expect::Killed),
    ("read_outside", Expect::Done),
    ("write_outside", Expect::Done),
    ("read_records", Expect::Done),
    ("threads", Expect::TooManyThreads),
];

/// Run as root in a user namespace, when the system allows one.
const ROOT_CASES: &[(&str, Expect)] = &[
    ("root_without_account", Expect::NoAccount),
    ("root_account_is_root", Expect::NoAccount),
];

fn plan(dir: &Path) -> (PathBuf, PathBuf) {
    (dir.join("raw").join("test"), dir.join("passwd"))
}

/// Hardens; returns whether Landlock is in force (it isn't on kernels before 5.13).
fn hardened(dir: &Path) -> bool {
    let (data, passwd) = plan(dir);
    let plan = Plan {
        program: Program::Listen,
        data: &data,
        open_files: 64,
        account: "driveby-sensor",
        passwd: &passwd,
    };
    match harden(&plan) {
        Ok(report) => {
            eprintln!("hardened: {report}");
            report.landlock != Enforcement::None
        }
        Err(Error::Threads(_)) => std::process::exit(TOO_MANY_THREADS),
        Err(Error::Account(message)) => {
            eprintln!("{message}");
            std::process::exit(NO_ACCOUNT);
        }
        Err(e) => {
            eprintln!("harden failed: {e}");
            std::process::exit(HARDEN_FAILED);
        }
    }
}

/// `Done` if the attempt was refused with a permission error, `ALLOWED` otherwise.
fn refused<T>(what: &str, result: std::io::Result<T>) -> i32 {
    match result {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => DONE,
        Err(e) => {
            eprintln!("{what}: unexpected error {e}");
            ALLOWED
        }
        Ok(_) => {
            eprintln!("{what}: allowed");
            ALLOWED
        }
    }
}

/// What a sensor does after hardening: folders, a new file, appending, renaming, syncing, threads.
fn works(dir: &Path) -> i32 {
    let (data, _) = plan(dir);

    hardened(dir);
    // What a sensor does: folders, a new file, appending, renaming, syncing, threads.
    let hour = data.join("2026/12/18/04");
    fs::create_dir_all(&hour).unwrap();
    let part = hour.join("x.jsonl.part");
    let mut file = OpenOptions::new()
        .create_new(true)
        .append(true)
        .open(&part)
        .unwrap();
    file.write_all(b"{}\n").unwrap();
    file.sync_all().unwrap();
    fs::rename(&part, hour.join("x.jsonl")).unwrap();
    let worker = std::thread::spawn(move || {
        let mut more = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(hour.join("y"))
            .unwrap();
        more.write_all(b"y").unwrap();
    });
    worker.join().unwrap();
    DONE
}

/// Leaving the process: programs, processes, sockets, and replies to UDP.
fn escapes(name: &str, dir: &Path) -> i32 {
    match name {
        "exec" => {
            hardened(dir);
            let e = Command::new("/bin/true").exec();
            eprintln!("exec returned: {e}");
            ALLOWED
        }
        "spawn" => {
            hardened(dir);
            let status = Command::new("/bin/true").status();
            eprintln!("spawn returned: {status:?}");
            ALLOWED
        }
        "socket" => {
            let target = TcpListener::bind("127.0.0.1:0").unwrap();
            hardened(dir);
            let stream = TcpStream::connect(target.local_addr().unwrap());
            eprintln!("connect returned: {stream:?}");
            ALLOWED
        }
        "connect" => {
            // The socket exists before the sandbox; connecting it is what's refused.
            let target = TcpListener::bind("127.0.0.1:0").unwrap();
            let socket = rustix::net::socket(
                rustix::net::AddressFamily::INET,
                rustix::net::SocketType::STREAM,
                None,
            )
            .unwrap();
            hardened(dir);
            let result = rustix::net::connect(&socket, &target.local_addr().unwrap());
            eprintln!("connect returned: {result:?}");
            ALLOWED
        }
        "udp_reply" => {
            // A bound UDP socket, like the listener's: sending to any address is fatal (D-010).
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
            hardened(dir);
            let result = socket.send_to(b"reply", peer.local_addr().unwrap());
            eprintln!("send_to returned: {result:?}");
            ALLOWED
        }
        other => panic!("no probe {other}"),
    }
}

/// Files outside what a sensor writes.
fn files(name: &str, dir: &Path) -> i32 {
    let (data, _) = plan(dir);
    match name {
        "read_outside" => {
            if !hardened(dir) {
                return DONE;
            }
            refused("reading /etc/hostname", File::open("/etc/hostname")).max(refused(
                "reading the passwd file",
                File::open(dir.join("passwd")),
            ))
        }
        "write_outside" => {
            if !hardened(dir) {
                return DONE;
            }
            refused(
                "creating a file beside raw/test",
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(dir.join("raw/escape")),
            )
            .max(refused(
                "creating a folder in the parent",
                fs::create_dir(dir.join("escape")),
            ))
        }
        "read_records" => {
            // A sensor writes records but never reads them back.
            fs::write(data.join("old.jsonl"), b"{}\n").unwrap();
            if !hardened(dir) {
                return DONE;
            }
            refused("reading a record file", File::open(data.join("old.jsonl")))
        }
        other => panic!("no probe {other}"),
    }
}

fn probe(name: &str, dir: &Path) -> i32 {
    match name {
        "works" => works(dir),
        "exec" | "spawn" | "socket" | "connect" | "udp_reply" => escapes(name, dir),
        "read_outside" | "write_outside" | "read_records" => files(name, dir),
        "threads" => {
            let _idle =
                std::thread::spawn(|| std::thread::sleep(std::time::Duration::from_secs(5)));
            hardened(dir);
            ALLOWED
        }
        "root_without_account" => {
            fs::write(dir.join("passwd"), "root:x:0:0:root:/root:/bin/sh\n").unwrap();
            hardened(dir);
            ALLOWED
        }
        "root_account_is_root" => {
            fs::write(dir.join("passwd"), "driveby-sensor:x:0:0::/:/bin/false\n").unwrap();
            hardened(dir);
            ALLOWED
        }
        other => panic!("no probe {other}"),
    }
}

fn outcome(status: ExitStatus) -> Option<Expect> {
    if status.signal() == Some(libc::SIGSYS) {
        return Some(Expect::Killed);
    }
    match status.code() {
        Some(DONE) => Some(Expect::Done),
        Some(TOO_MANY_THREADS) => Some(Expect::TooManyThreads),
        Some(NO_ACCOUNT) => Some(Expect::NoAccount),
        _ => None,
    }
}

fn run_case(name: &str, expect: Expect, in_namespace: bool) -> bool {
    let dir = std::env::temp_dir().join(format!("driveby-sandbox-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(plan(&dir).0).unwrap();
    fs::write(dir.join("passwd"), "nobody:x:65534:65534::/:/bin/false\n").unwrap();
    let exe = std::env::current_exe().unwrap();
    let mut command = if in_namespace {
        let mut c = Command::new("unshare");
        c.arg("--user").arg("--map-root-user").arg(&exe);
        c
    } else {
        Command::new(&exe)
    };
    let out = command.env(PROBE, name).env(DIR, &dir).output().unwrap();
    let _ = fs::remove_dir_all(&dir);
    let got = outcome(out.status);
    let ok = got == Some(expect);
    eprintln!(
        "probe {name}: expected {expect:?}, got {got:?} ({}){}",
        out.status,
        if ok {
            String::new()
        } else {
            format!("\n{}", String::from_utf8_lossy(&out.stderr))
        }
    );
    ok
}

fn main() -> ExitCode {
    if let (Some(name), Some(dir)) = (std::env::var_os(PROBE), std::env::var_os(DIR)) {
        let code = probe(&name.to_string_lossy(), Path::new(&dir));
        return ExitCode::from(u8::try_from(code).unwrap_or(1));
    }
    let mut ok = true;
    for (name, expect) in CASES {
        ok &= run_case(name, *expect, false);
    }
    let namespaces = Command::new("unshare")
        .args(["--user", "--map-root-user", "true"])
        .output()
        .is_ok_and(|o| o.status.success());
    if namespaces {
        for (name, expect) in ROOT_CASES {
            ok &= run_case(name, *expect, true);
        }
    } else {
        eprintln!("root probes skipped: this system doesn't allow unprivileged user namespaces");
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
