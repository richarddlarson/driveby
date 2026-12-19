//! The start-up hardening every DriveBy sensor goes through before it reads the network
//! (spec 17 §3, D-027, D-058). After reading its configuration and binding its sockets, a sensor
//! calls [`harden`], which, in this order: drops every capability (switching to the sensor account
//! first when started as root), sets `no_new_privs`, makes the process undumpable, sets its
//! resource limits and `umask`, applies Landlock (files only under its own `raw/<sensor>/`), and
//! applies a seccomp allowlist that kills the process on any other system call. It must be called
//! while the process has only one thread: every restriction is inherited by threads created
//! afterwards, and none reaches threads created before.
//!
//! This crate and `crates/capture` are the only places `unsafe` code may appear, each in a module
//! named `sys.rs` (spec 17 §3).

mod files;
mod privileges;
pub mod seccomp;
pub mod sys;

use std::fmt;
use std::io;
use std::path::Path;

pub use files::Enforcement;
pub use privileges::find_account;

/// The account sensors run as (spec 05 §2).
pub const SENSOR_ACCOUNT: &str = "driveby-sensor";

/// The largest file a sensor may write (`RLIMIT_FSIZE`): a backstop far above any real segment,
/// so a runaway writer fails with `EFBIG` instead of filling the disk (D-058).
pub const MAX_FILE_SIZE: u64 = 64 << 30;

/// The `umask` sensors run with: files and folders are never readable by others (spec 09 §1).
pub const UMASK: u32 = 0o007;

/// Which sensor is being hardened: each has its own seccomp allowlist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Program {
    /// `driveby-listen`.
    Listen,
    /// `driveby-capture`.
    Capture,
}

/// What [`harden`] needs to know.
#[derive(Clone, Copy, Debug)]
pub struct Plan<'a> {
    /// The sensor.
    pub program: Program,
    /// The one folder the sensor may write afterwards: `raw/<sensor>/`, which must exist.
    pub data: &'a Path,
    /// The most descriptors it may hold (`RLIMIT_NOFILE`).
    pub open_files: u64,
    /// The account to switch to when started as root.
    pub account: &'a str,
    /// The account database, normally `/etc/passwd`.
    pub passwd: &'a Path,
}

/// What [`harden`] did, for the sensor's log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The account switched to (name, uid, gid), when started as root.
    pub switched_to: Option<(String, u32, u32)>,
    /// Whether the bounding set was emptied (it can be only with `CAP_SETPCAP`; without it,
    /// `no_new_privs` makes the bounding set irrelevant).
    pub bounding_set_cleared: bool,
    /// How far Landlock is enforced.
    pub landlock: Enforcement,
    /// The number of system calls the seccomp allowlist names.
    pub syscalls: usize,
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some((name, uid, gid)) = &self.switched_to {
            write!(f, "running as {name} ({uid}:{gid}); ")?;
        }
        write!(
            f,
            "capabilities dropped{}; no_new_privs; Landlock {}; seccomp allows {} system calls",
            if self.bounding_set_cleared {
                " (bounding set too)"
            } else {
                ""
            },
            self.landlock,
            self.syscalls
        )
    }
}

/// Which step failed, and why. Every failure is fatal (exit code 4).
#[derive(Debug)]
pub enum Error {
    /// The process already had more than one thread.
    Threads(usize),
    /// Started as root, but the sensor account couldn't be found or used.
    Account(String),
    /// A step's system call failed.
    Step(&'static str, io::Error),
    /// Landlock refused the ruleset.
    Landlock(String),
    /// The seccomp filter couldn't be built or applied.
    Seccomp(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Threads(n) => write!(
                f,
                "the process has {n} threads; hardening must happen before any thread starts"
            ),
            Error::Account(message) => write!(f, "{message}"),
            Error::Step(step, e) => write!(f, "{step}: {e}"),
            Error::Landlock(message) => write!(f, "Landlock: {message}"),
            Error::Seccomp(message) => write!(f, "seccomp: {message}"),
        }
    }
}

impl std::error::Error for Error {}

/// Runs spec 17 §3 steps 3–6. On success the process can no longer gain privileges, open files
/// outside `plan.data`, start programs, open sockets, or make system calls outside its allowlist.
pub fn harden(plan: &Plan<'_>) -> Result<Report, Error> {
    let threads = privileges::thread_count().map_err(|e| Error::Step("counting threads", e))?;
    if threads != 1 {
        return Err(Error::Threads(threads));
    }
    // Step 3.
    let switched_to = privileges::switch_account(plan.account, plan.passwd)?;
    let bounding_set_cleared = privileges::drop_capabilities()?;
    // Step 4.
    rustix::thread::set_no_new_privs(true)
        .map_err(|e| Error::Step("setting no_new_privs", e.into()))?;
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|e| Error::Step("making the process undumpable", e.into()))?;
    privileges::set_limits(plan.open_files)?;
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(UMASK));
    // Step 5.
    let landlock = files::restrict(plan.data)?;
    // Step 6.
    let syscalls = seccomp::apply(plan.program)?;
    Ok(Report {
        switched_to,
        bounding_set_cleared,
        landlock,
        syscalls,
    })
}
