//! The packet-socket calls `rustix` doesn't wrap, and waiting for a stop signal (spec 07 §2,
//! spec 17 §3). This module and `crates/harden/src/sys.rs` are the only places `unsafe` code may
//! appear; every block says why it is sound. Each function takes borrowed descriptors and Rust
//! buffers, so callers stay safe code.

#![allow(unsafe_code)]

use std::io;
use std::mem::{size_of, size_of_val, zeroed};
use std::os::fd::{AsRawFd, BorrowedFd};
use std::time::Duration;

use crate::filter::Insn;

fn check(result: libc::c_int) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn socklen<T>() -> libc::socklen_t {
    libc::socklen_t::try_from(size_of::<T>()).unwrap_or(libc::socklen_t::MAX)
}

/// Sets an integer socket option.
fn set_int(
    fd: BorrowedFd<'_>,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: `fd` is open for the call (borrowed); the value points to a live `c_int` and the
    // length is its size, so the kernel reads exactly that many valid bytes.
    check(unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            name,
            (&raw const value).cast(),
            socklen::<libc::c_int>(),
        )
    })
}

/// Attaches the kernel filter (`SO_ATTACH_FILTER`). The kernel copies the program.
pub fn attach_filter(fd: BorrowedFd<'_>, program: &[Insn]) -> io::Result<()> {
    let mut filter: Vec<libc::sock_filter> = program
        .iter()
        .map(|i| libc::sock_filter {
            code: i.code,
            jt: i.jt,
            jf: i.jf,
            k: i.k,
        })
        .collect();
    let len =
        u16::try_from(filter.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let fprog = libc::sock_fprog {
        len,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: `fprog` points to `len` initialized instructions that outlive the call; the kernel
    // copies them and doesn't keep the pointer. The option length is `sock_fprog`'s size.
    check(unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&raw const fprog).cast(),
            socklen::<libc::sock_fprog>(),
        )
    })
}

/// Asks for each packet's kernel timestamp (`SO_TIMESTAMP`) and original length
/// (`PACKET_AUXDATA`).
pub fn enable_metadata(fd: BorrowedFd<'_>) -> io::Result<()> {
    set_int(fd, libc::SOL_SOCKET, libc::SO_TIMESTAMP, 1)?;
    set_int(fd, libc::SOL_PACKET, libc::PACKET_AUXDATA, 1)
}

/// Binds a packet socket to one interface, for every protocol (`ETH_P_ALL`). Until this call the
/// socket (opened with protocol 0) receives nothing, so the filter attached before applies to
/// every packet it will ever queue.
pub fn bind_interface(fd: BorrowedFd<'_>, index: u32) -> io::Result<()> {
    // SAFETY: `sockaddr_ll` is plain data; all zeroes is a valid value.
    let mut address: libc::sockaddr_ll = unsafe { zeroed() };
    address.sll_family = u16::try_from(libc::AF_PACKET).unwrap_or(0);
    address.sll_protocol = u16::try_from(libc::ETH_P_ALL).unwrap_or(0).to_be();
    address.sll_ifindex =
        libc::c_int::try_from(index).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: the address is a live, initialized `sockaddr_ll` and the length is its size.
    check(unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const address).cast(),
            socklen::<libc::sockaddr_ll>(),
        )
    })
}

/// One packet received by [`recv_packet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    /// Bytes copied into the buffer (what the filter kept).
    pub kept: usize,
    /// The packet's length on the wire, if the kernel reported it.
    pub original: Option<u32>,
    /// The kernel's receive time, in microseconds since the Unix epoch, if reported.
    pub micros: Option<u64>,
}

/// Receives one packet, waiting at most the socket's receive timeout (then `WouldBlock`).
pub fn recv_packet(fd: BorrowedFd<'_>, buffer: &mut [u8]) -> io::Result<Packet> {
    // Room for a `timeval` and a `tpacket_auxdata`, each with its header, aligned like `cmsghdr`.
    let mut control = [0u64; 16];
    let mut iov = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    // SAFETY: `msghdr` is plain data; all zeroes is a valid value.
    let mut message: libc::msghdr = unsafe { zeroed() };
    message.msg_iov = &raw mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = size_of_val(&control) as _;
    // SAFETY: the iovec points to `buffer`, valid for writes of its length; the control buffer is
    // valid for writes of `msg_controllen` bytes and aligned for `cmsghdr`; all outlive the call.
    let received = unsafe { libc::recvmsg(fd.as_raw_fd(), &raw mut message, 0) };
    let kept = usize::try_from(received).map_err(|_| io::Error::last_os_error())?;
    let mut packet = Packet {
        kept: kept.min(buffer.len()),
        original: None,
        micros: None,
    };
    // SAFETY: after a successful `recvmsg`, the kernel has filled `msg_control` with
    // `msg_controllen` bytes of well-formed control messages; the CMSG macros walk only within
    // them, and each payload is read unaligned with the size its type has.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&raw const message);
        while !header.is_null() {
            let data = libc::CMSG_DATA(header);
            match ((*header).cmsg_level, (*header).cmsg_type) {
                (libc::SOL_SOCKET, libc::SCM_TIMESTAMP) => {
                    let tv: libc::timeval = std::ptr::read_unaligned(data.cast());
                    let seconds = u64::try_from(tv.tv_sec).unwrap_or(0);
                    let micros = u64::try_from(tv.tv_usec).unwrap_or(0);
                    packet.micros = Some(seconds * 1_000_000 + micros);
                }
                (libc::SOL_PACKET, libc::PACKET_AUXDATA) => {
                    let aux: libc::tpacket_auxdata = std::ptr::read_unaligned(data.cast());
                    packet.original = Some(aux.tp_len);
                }
                _ => {}
            }
            header = libc::CMSG_NXTHDR(&raw const message, header);
        }
    }
    Ok(packet)
}

/// The kernel's counters since the last call (`PACKET_STATISTICS`, which resets them): packets
/// that passed the filter, and those dropped because the socket buffer was full.
pub fn statistics(fd: BorrowedFd<'_>) -> io::Result<(u64, u64)> {
    let mut stats = libc::tpacket_stats {
        tp_packets: 0,
        tp_drops: 0,
    };
    let mut len = socklen::<libc::tpacket_stats>();
    // SAFETY: `stats` is a live `tpacket_stats` and `len` its size; the kernel writes at most
    // `len` bytes and updates `len`.
    check(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_PACKET,
            libc::PACKET_STATISTICS,
            (&raw mut stats).cast(),
            &raw mut len,
        )
    })?;
    Ok((u64::from(stats.tp_packets), u64::from(stats.tp_drops)))
}

fn stop_signals() -> libc::sigset_t {
    // SAFETY: `sigset_t` is plain data, initialized by `sigemptyset` before use; the
    // set functions only write within it.
    unsafe {
        let mut set: libc::sigset_t = zeroed();
        libc::sigemptyset(&raw mut set);
        libc::sigaddset(&raw mut set, libc::SIGTERM);
        libc::sigaddset(&raw mut set, libc::SIGINT);
        set
    }
}

/// Blocks `SIGTERM` and `SIGINT` in this thread and every thread it starts afterwards, so they
/// wait for [`wait_for_stop`] instead of ending the process.
pub fn block_stop_signals() -> io::Result<()> {
    let set = stop_signals();
    // SAFETY: `set` is a valid signal set; the old mask isn't asked for.
    let result =
        unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, std::ptr::null_mut()) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(result))
    }
}

/// Waits up to `timeout` for `SIGTERM` or `SIGINT` (blocked by [`block_stop_signals`]); returns
/// whether one arrived.
pub fn wait_for_stop(timeout: Duration) -> bool {
    let set = stop_signals();
    let time = libc::timespec {
        tv_sec: libc::time_t::try_from(timeout.as_secs()).unwrap_or(1),
        tv_nsec: libc::c_long::from(timeout.subsec_nanos().cast_signed()),
    };
    // SAFETY: `set` and `time` are valid for the call; the signal information isn't asked for.
    let signal =
        unsafe { libc::sigtimedwait(&raw const set, std::ptr::null_mut(), &raw const time) };
    signal > 0
}
