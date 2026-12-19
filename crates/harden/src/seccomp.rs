//! Step 6: the seccomp allowlist (spec 17 §3, D-058). Any system call not on a sensor's list, or
//! on it with arguments outside its rule, kills the whole process (`SECCOMP_RET_KILL_PROCESS`).
//! The lists come from tracing every code path the integration tests reach, on both glibc and
//! musl, and are kept as short as that allows. Rules that matter:
//!
//! - `mmap` and `mprotect` only without `PROT_EXEC`: no new executable memory.
//! - `clone` only with `CLONE_THREAD`: threads, never processes. `clone3` passes its flags in
//!   memory a filter can't read, so a second filter makes it fail with `ENOSYS`, and the C
//!   library falls back to `clone`.
//! - `sendto` only without a destination address: replies go to connected TCP peers only, so a
//!   UDP datagram can never be answered (D-010) even by mistake.
//! - `socketpair` only for `AF_UNIX` (the runtime's signal pipe); no `socket`, `connect`, `bind`,
//!   or `listen` at all.
//! - no `ioctl` at all; `prctl` only `PR_SET_NAME` (thread names); `tgkill` only within this
//!   process (`abort`).

use std::collections::BTreeMap;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};

use crate::{Error, Program};

/// When a system call is allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rule {
    /// Always.
    Always,
    /// When argument `.0` equals one of `.1`.
    OneOf(u8, &'static [u64]),
    /// When argument `.0` has none of the bits `.1`.
    Without(u8, u64),
    /// When argument `.0` has all of the bits `.1`.
    With(u8, u64),
    /// When argument 0 is this process's id (filled in when the filter is built).
    OwnProcess,
    /// When argument `.0` equals one of `.1` and argument `.2` equals `.3`.
    OneOfAnd(u8, &'static [u64], u8, u64),
}

const NO_EXEC: Rule = Rule::Without(2, libc::PROT_EXEC as u64);

/// One allowed system call.
#[derive(Clone, Copy, Debug)]
struct Allowed {
    name: &'static str,
    number: libc::c_long,
    rule: Rule,
}

macro_rules! allow {
    ($($name:ident $(= $rule:expr)?),* $(,)?) => {
        &[$(Allowed {
            name: stringify!($name),
            number: paste_sys!($name),
            rule: allow!(@rule $($rule)?),
        }),*]
    };
    (@rule) => { Rule::Always };
    (@rule $rule:expr) => { $rule };
}

macro_rules! paste_sys {
    (read) => {
        libc::SYS_read
    };
    (write) => {
        libc::SYS_write
    };
    (readv) => {
        libc::SYS_readv
    };
    (writev) => {
        libc::SYS_writev
    };
    (close) => {
        libc::SYS_close
    };
    (openat) => {
        libc::SYS_openat
    };
    (fstat) => {
        libc::SYS_fstat
    };
    (newfstatat) => {
        libc::SYS_newfstatat
    };
    (statx) => {
        libc::SYS_statx
    };
    (lseek) => {
        libc::SYS_lseek
    };
    (fsync) => {
        libc::SYS_fsync
    };
    (fdatasync) => {
        libc::SYS_fdatasync
    };
    (mkdirat) => {
        libc::SYS_mkdirat
    };
    (renameat) => {
        libc::SYS_renameat
    };
    (renameat2) => {
        libc::SYS_renameat2
    };
    (getdents64) => {
        libc::SYS_getdents64
    };
    (statfs) => {
        libc::SYS_statfs
    };
    (fstatfs) => {
        libc::SYS_fstatfs
    };
    (fcntl) => {
        libc::SYS_fcntl
    };
    (ioctl) => {
        libc::SYS_ioctl
    };
    (accept4) => {
        libc::SYS_accept4
    };
    (recvfrom) => {
        libc::SYS_recvfrom
    };
    (recvmsg) => {
        libc::SYS_recvmsg
    };
    (sendto) => {
        libc::SYS_sendto
    };
    (shutdown) => {
        libc::SYS_shutdown
    };
    (getsockopt) => {
        libc::SYS_getsockopt
    };
    (getsockname) => {
        libc::SYS_getsockname
    };
    (getpeername) => {
        libc::SYS_getpeername
    };
    (socketpair) => {
        libc::SYS_socketpair
    };
    (epoll_create1) => {
        libc::SYS_epoll_create1
    };
    (epoll_ctl) => {
        libc::SYS_epoll_ctl
    };
    (epoll_pwait) => {
        libc::SYS_epoll_pwait
    };
    (epoll_pwait2) => {
        libc::SYS_epoll_pwait2
    };
    (eventfd2) => {
        libc::SYS_eventfd2
    };
    (ppoll) => {
        libc::SYS_ppoll
    };
    (futex) => {
        libc::SYS_futex
    };
    (sched_yield) => {
        libc::SYS_sched_yield
    };
    (sched_getaffinity) => {
        libc::SYS_sched_getaffinity
    };
    (nanosleep) => {
        libc::SYS_nanosleep
    };
    (clock_nanosleep) => {
        libc::SYS_clock_nanosleep
    };
    (clock_gettime) => {
        libc::SYS_clock_gettime
    };
    (gettimeofday) => {
        libc::SYS_gettimeofday
    };
    (mmap) => {
        libc::SYS_mmap
    };
    (mprotect) => {
        libc::SYS_mprotect
    };
    (munmap) => {
        libc::SYS_munmap
    };
    (mremap) => {
        libc::SYS_mremap
    };
    (madvise) => {
        libc::SYS_madvise
    };
    (brk) => {
        libc::SYS_brk
    };
    (clone) => {
        libc::SYS_clone
    };
    (clone3) => {
        libc::SYS_clone3
    };
    (set_robust_list) => {
        libc::SYS_set_robust_list
    };
    (rseq) => {
        libc::SYS_rseq
    };
    (sigaltstack) => {
        libc::SYS_sigaltstack
    };
    (rt_sigprocmask) => {
        libc::SYS_rt_sigprocmask
    };
    (rt_sigaction) => {
        libc::SYS_rt_sigaction
    };
    (rt_sigreturn) => {
        libc::SYS_rt_sigreturn
    };
    (gettid) => {
        libc::SYS_gettid
    };
    (getpid) => {
        libc::SYS_getpid
    };
    (tgkill) => {
        libc::SYS_tgkill
    };
    (prctl) => {
        libc::SYS_prctl
    };
    (exit) => {
        libc::SYS_exit
    };
    (exit_group) => {
        libc::SYS_exit_group
    };
    (getrandom) => {
        libc::SYS_getrandom
    };
    (rt_sigtimedwait) => {
        libc::SYS_rt_sigtimedwait
    };
    (restart_syscall) => {
        libc::SYS_restart_syscall
    };
    (membarrier) => {
        libc::SYS_membarrier
    };
    (set_tid_address) => {
        libc::SYS_set_tid_address
    };
    // x86_64 only.
    (epoll_wait) => {
        libc::SYS_epoll_wait
    };
    (poll) => {
        libc::SYS_poll
    };
    (rename) => {
        libc::SYS_rename
    };
    (mkdir) => {
        libc::SYS_mkdir
    };
    (open) => {
        libc::SYS_open
    };
    (stat) => {
        libc::SYS_stat
    };
    (lstat) => {
        libc::SYS_lstat
    };
}

/// What every sensor needs: files under its data folder, its runtime, and its threads. Calls
/// that the traces didn't show but that the same code makes elsewhere stay listed: the other
/// architecture's spelling (`mkdirat`, `renameat`, `newfstatat`), the C library's fallbacks
/// (`fstat` without `statx`, `clock_gettime` without the vDSO; musl's `open`, `stat`, and `lstat` on
/// `x86_64`, where it prefers them to the `*at` forms), sleeping (`nanosleep` on musl),
/// and `abort` (`getpid`, `tgkill`), so a panic ends with `SIGABRT` rather than `SIGSYS`.
const COMMON: &[Allowed] = allow![
    read,
    write,
    close,
    openat,
    newfstatat,
    statx,
    fsync,
    mkdirat,
    renameat,
    renameat2,
    statfs,
    fcntl,
    futex,
    sched_yield,
    sched_getaffinity,
    nanosleep,
    clock_nanosleep,
    clock_gettime,
    gettimeofday,
    mmap = NO_EXEC,
    mprotect = NO_EXEC,
    munmap,
    mremap,
    madvise,
    brk,
    clone = Rule::With(0, libc::CLONE_THREAD as u64),
    clone3,
    set_robust_list,
    rseq,
    sigaltstack,
    rt_sigprocmask,
    rt_sigaction,
    rt_sigreturn,
    restart_syscall,
    gettid,
    getpid,
    tgkill = Rule::OwnProcess,
    prctl = Rule::OneOf(0, &[libc::PR_SET_NAME as u64]),
    exit,
    exit_group,
    getrandom,
];

#[cfg(target_arch = "x86_64")]
const COMMON_ARCH: &[Allowed] = allow![open, fstat, stat, lstat, epoll_wait, rename, mkdir];
#[cfg(target_arch = "aarch64")]
const COMMON_ARCH: &[Allowed] = allow![fstat];

/// `driveby-listen`: accepted TCP connections, UDP reads, and the `tokio` runtime; `getsockopt`
/// only for a redirected connection's original destination (`SO_ORIGINAL_DST` and
/// `IP6T_SO_ORIGINAL_DST`, both 80, at `SOL_IP` or `SOL_IPV6`; spec 07 §3).
const LISTEN: &[Allowed] = allow![
    accept4,
    getsockopt = Rule::OneOfAnd(
        1,
        &[libc::SOL_IP as u64, libc::SOL_IPV6 as u64],
        2,
        libc::SO_ORIGINAL_DST as u64
    ),
    recvfrom,
    recvmsg,
    sendto = Rule::OneOf(4, &[0]),
    getsockname,
    socketpair = Rule::OneOf(0, &[libc::AF_UNIX as u64]),
    epoll_create1,
    epoll_ctl,
    epoll_pwait,
    eventfd2,
];

/// `driveby-capture`: packets from its packet sockets, their kernel counters, and a signal wait.
const CAPTURE: &[Allowed] = allow![
    recvmsg,
    getsockopt = Rule::OneOf(1, &[libc::SOL_PACKET as u64]),
    rt_sigtimedwait,
];

fn lists(program: Program) -> [&'static [Allowed]; 3] {
    match program {
        Program::Listen => [COMMON, COMMON_ARCH, LISTEN],
        Program::Capture => [COMMON, COMMON_ARCH, CAPTURE],
    }
}

/// The names of the system calls a sensor may make, sorted.
#[must_use]
pub fn allowed(program: Program) -> Vec<&'static str> {
    let mut names: Vec<_> = lists(program)
        .iter()
        .flat_map(|l| l.iter().map(|a| a.name))
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

fn arch() -> Result<TargetArch, Error> {
    std::env::consts::ARCH
        .try_into()
        .map_err(|e: seccompiler::BackendError| Error::Seccomp(e.to_string()))
}

fn condition(arg: u8, op: SeccompCmpOp, value: u64) -> Result<SeccompCondition, Error> {
    SeccompCondition::new(arg, SeccompCmpArgLen::Qword, op, value)
        .map_err(|e| Error::Seccomp(e.to_string()))
}

fn rules(rule: Rule, pid: u64) -> Result<Vec<SeccompRule>, Error> {
    let one =
        |c: SeccompCondition| SeccompRule::new(vec![c]).map_err(|e| Error::Seccomp(e.to_string()));
    Ok(match rule {
        Rule::Always => Vec::new(),
        Rule::OneOf(arg, values) => values
            .iter()
            .map(|v| one(condition(arg, SeccompCmpOp::Eq, *v)?))
            .collect::<Result<_, _>>()?,
        Rule::Without(arg, bits) => vec![one(condition(arg, SeccompCmpOp::MaskedEq(bits), 0)?)?],
        Rule::With(arg, bits) => vec![one(condition(arg, SeccompCmpOp::MaskedEq(bits), bits)?)?],
        Rule::OwnProcess => vec![one(condition(0, SeccompCmpOp::Eq, pid)?)?],
        Rule::OneOfAnd(arg, values, other, value) => values
            .iter()
            .map(|v| {
                SeccompRule::new(vec![
                    condition(arg, SeccompCmpOp::Eq, *v)?,
                    condition(other, SeccompCmpOp::Eq, value)?,
                ])
                .map_err(|e| Error::Seccomp(e.to_string()))
            })
            .collect::<Result<_, _>>()?,
    })
}

/// The main filter: the allowlist, everything else kills the process.
fn allowlist(program: Program, pid: u64) -> Result<BpfProgram, Error> {
    let mut map: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for allowed in lists(program).iter().flat_map(|l| l.iter()) {
        let number = allowed.number;
        if map.insert(number, rules(allowed.rule, pid)?).is_some() {
            return Err(Error::Seccomp(format!("{} is listed twice", allowed.name)));
        }
    }
    let filter = SeccompFilter::new(
        map,
        SeccompAction::KillProcess,
        SeccompAction::Allow,
        arch()?,
    )
    .map_err(|e| Error::Seccomp(e.to_string()))?;
    filter
        .try_into()
        .map_err(|e: seccompiler::BackendError| Error::Seccomp(e.to_string()))
}

/// The second filter: `clone3` fails with `ENOSYS` (the most restrictive answer of all filters
/// wins, so this one overrides the allowlist's `Allow`).
fn no_clone3() -> Result<BpfProgram, Error> {
    let map = BTreeMap::from([(libc::SYS_clone3, Vec::new())]);
    let filter = SeccompFilter::new(
        map,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS.cast_unsigned()),
        arch()?,
    )
    .map_err(|e| Error::Seccomp(e.to_string()))?;
    filter
        .try_into()
        .map_err(|e: seccompiler::BackendError| Error::Seccomp(e.to_string()))
}

/// Installs both filters on this thread (inherited by every thread it starts). Returns the number
/// of system calls allowed.
pub fn apply(program: Program) -> Result<usize, Error> {
    let pid = u64::from(
        rustix::process::getpid()
            .as_raw_nonzero()
            .get()
            .cast_unsigned(),
    );
    let main = allowlist(program, pid)?;
    let clone3 = no_clone3()?;
    // `seccomp` itself isn't on the allowlist, so the small filter goes first.
    seccompiler::apply_filter(&clone3).map_err(|e| Error::Seccomp(e.to_string()))?;
    seccompiler::apply_filter(&main).map_err(|e| Error::Seccomp(e.to_string()))?;
    Ok(allowed(program).len())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KILL: u32 = 0x8000_0000;
    const ALLOW: u32 = 0x7fff_0000;
    const ERRNO: u32 = 0x0005_0000;

    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xc000_00b7;

    /// Runs a classic BPF seccomp program over one system call, as the kernel would: the
    /// `seccomp_data` it reads is the call number, the architecture, the instruction pointer,
    /// and six 64-bit arguments, in native (little-endian) byte order.
    fn run(
        program: &[seccompiler::sock_filter],
        arch: u32,
        nr: libc::c_long,
        args: [u64; 6],
    ) -> u32 {
        let mut data = Vec::with_capacity(64);
        data.extend_from_slice(&i32::try_from(nr).unwrap().to_le_bytes());
        data.extend_from_slice(&arch.to_le_bytes());
        data.extend_from_slice(&0u64.to_le_bytes());
        for arg in args {
            data.extend_from_slice(&arg.to_le_bytes());
        }
        let (mut a, mut pc) = (0u32, 0usize);
        loop {
            let i = &program[pc];
            let k = i.k;
            pc += 1;
            match i.code {
                // BPF_LD | BPF_W | BPF_ABS
                0x20 => {
                    let at = k as usize;
                    a = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
                }
                // BPF_ALU | BPF_AND | BPF_K
                0x54 => a &= k,
                // BPF_JMP | BPF_JA
                0x05 => pc += k as usize,
                // BPF_JMP | BPF_JEQ, JGT, JGE (with K)
                0x15 | 0x25 | 0x35 => {
                    let taken = match i.code {
                        0x15 => a == k,
                        0x25 => a > k,
                        _ => a >= k,
                    };
                    pc += usize::from(if taken { i.jt } else { i.jf });
                }
                // BPF_RET | BPF_K
                0x06 => return k,
                code => panic!("instruction {code:#x} not interpreted"),
            }
        }
    }

    fn listen(nr: libc::c_long, args: [u64; 6]) -> u32 {
        run(
            &allowlist(Program::Listen, 1234).unwrap(),
            AUDIT_ARCH,
            nr,
            args,
        )
    }

    #[test]
    fn the_allowlist_allows_what_it_lists_and_kills_the_rest() {
        let no = [0; 6];
        for allowed in lists(Program::Listen).iter().flat_map(|l| l.iter()) {
            if allowed.rule == Rule::Always {
                assert_eq!(listen(allowed.number, no), ALLOW, "{}", allowed.name);
            }
        }
        for nr in [
            libc::SYS_execve,
            libc::SYS_execveat,
            libc::SYS_ptrace,
            libc::SYS_socket,
            libc::SYS_connect,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_sendmsg,
            libc::SYS_ioctl,
            libc::SYS_kill,
            libc::SYS_setsockopt,
            libc::SYS_mount,
            libc::SYS_bpf,
            libc::SYS_memfd_create,
            libc::SYS_seccomp,
            libc::SYS_unshare,
            libc::SYS_process_vm_writev,
            libc::SYS_getdents64,
            libc::SYS_unlinkat,
        ] {
            assert_eq!(listen(nr, no), KILL, "{nr}");
        }
        // Another architecture's call numbers are never trusted.
        assert_eq!(
            run(
                &allowlist(Program::Listen, 1).unwrap(),
                0x4000_0003,
                libc::SYS_read,
                no
            ),
            KILL
        );
    }

    #[test]
    fn argument_rules_hold() {
        let rw = (libc::PROT_READ | libc::PROT_WRITE) as u64;
        let exec = rw | libc::PROT_EXEC as u64;
        assert_eq!(
            listen(libc::SYS_mmap, [0, 4096, rw, 0x22, u64::MAX, 0]),
            ALLOW
        );
        assert_eq!(
            listen(libc::SYS_mmap, [0, 4096, exec, 0x22, u64::MAX, 0]),
            KILL
        );
        assert_eq!(
            listen(libc::SYS_mprotect, [0x1000, 4096, rw, 0, 0, 0]),
            ALLOW
        );
        assert_eq!(
            listen(
                libc::SYS_mprotect,
                [0x1000, 4096, libc::PROT_EXEC as u64, 0, 0, 0]
            ),
            KILL
        );
        let thread = (libc::CLONE_VM
            | libc::CLONE_FS
            | libc::CLONE_FILES
            | libc::CLONE_SIGHAND
            | libc::CLONE_THREAD
            | libc::CLONE_SYSVSEM) as u64;
        assert_eq!(listen(libc::SYS_clone, [thread, 0, 0, 0, 0, 0]), ALLOW);
        assert_eq!(
            listen(libc::SYS_clone, [libc::SIGCHLD as u64, 0, 0, 0, 0, 0]),
            KILL
        );
        assert_eq!(
            listen(
                libc::SYS_clone,
                [(libc::CLONE_VM | libc::CLONE_VFORK) as u64, 0, 0, 0, 0, 0]
            ),
            KILL
        );
        // Replies only to connected peers: any destination address is fatal, all 64 bits of it.
        assert_eq!(listen(libc::SYS_sendto, [5, 0x1000, 10, 0, 0, 0]), ALLOW);
        assert_eq!(
            listen(libc::SYS_sendto, [5, 0x1000, 10, 0, 0x7ffd_0000, 16]),
            KILL
        );
        assert_eq!(
            listen(libc::SYS_sendto, [5, 0x1000, 10, 0, 1 << 32, 16]),
            KILL
        );
        assert_eq!(listen(libc::SYS_tgkill, [1234, 1235, 6, 0, 0, 0]), ALLOW);
        assert_eq!(listen(libc::SYS_tgkill, [1, 1, 9, 0, 0, 0]), KILL);
        assert_eq!(
            listen(libc::SYS_socketpair, [libc::AF_UNIX as u64, 1, 0, 0, 0, 0]),
            ALLOW
        );
        assert_eq!(
            listen(libc::SYS_socketpair, [libc::AF_INET as u64, 1, 0, 0, 0, 0]),
            KILL
        );
        assert_eq!(
            listen(libc::SYS_prctl, [libc::PR_SET_NAME as u64, 0, 0, 0, 0, 0]),
            ALLOW
        );
        assert_eq!(
            listen(
                libc::SYS_prctl,
                [libc::PR_SET_DUMPABLE as u64, 1, 0, 0, 0, 0]
            ),
            KILL
        );
    }

    #[test]
    fn getsockopt_is_only_for_the_original_destination() {
        let original = libc::SO_ORIGINAL_DST as u64;
        for level in [libc::SOL_IP, libc::SOL_IPV6] {
            let level = u64::from(level.cast_unsigned());
            assert_eq!(
                listen(libc::SYS_getsockopt, [5, level, original, 0, 0, 0]),
                ALLOW
            );
        }
        assert_eq!(
            listen(
                libc::SYS_getsockopt,
                [
                    5,
                    libc::SOL_SOCKET as u64,
                    libc::SO_PEERCRED as u64,
                    0,
                    0,
                    0
                ]
            ),
            KILL
        );
        assert_eq!(
            listen(
                libc::SYS_getsockopt,
                [5, libc::SOL_IP as u64, libc::IP_OPTIONS as u64, 0, 0, 0]
            ),
            KILL
        );
        assert_eq!(
            listen(
                libc::SYS_getsockopt,
                [5, libc::SOL_PACKET as u64, original, 0, 0, 0]
            ),
            KILL
        );
    }

    #[test]
    fn clone3_fails_with_enosys() {
        let program = no_clone3().unwrap();
        let no = [0; 6];
        assert_eq!(
            run(&program, AUDIT_ARCH, libc::SYS_clone3, no),
            ERRNO | libc::ENOSYS.cast_unsigned()
        );
        assert_eq!(run(&program, AUDIT_ARCH, libc::SYS_read, no), ALLOW);
    }

    #[test]
    fn dangerous_calls_are_never_listed() {
        let names = allowed(Program::Listen);
        for forbidden in [
            "execve",
            "execveat",
            "fork",
            "vfork",
            "socket",
            "connect",
            "bind",
            "listen",
            "ptrace",
            "mount",
            "bpf",
            "io_uring_setup",
            "keyctl",
            "memfd_create",
            "userfaultfd",
            "kexec_load",
            "sendmsg",
            "kill",
            "setsockopt",
            "seccomp",
            "process_vm_writev",
            "pkey_mprotect",
            "personality",
            "unshare",
            "setns",
            "chmod",
            "unlinkat",
            "linkat",
            "ioctl",
            "symlinkat",
        ] {
            assert!(!names.contains(&forbidden), "{forbidden} is allowed");
        }
    }
}
