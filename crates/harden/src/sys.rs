//! The system calls that neither `rustix` nor `landlock` wraps (spec 17 §3). This module and
//! `crates/capture/src/sys.rs` are the only places `unsafe` code may appear; every block says why
//! it is sound. Each function here takes borrowed descriptors and Rust buffers, so callers stay
//! safe code.

#![allow(unsafe_code)]

use std::io;
use std::mem::{size_of, size_of_val};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd, BorrowedFd};

fn check(result: libc::c_int) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Sets an integer socket option.
fn set_int_option(
    fd: BorrowedFd<'_>,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    let len = libc::socklen_t::try_from(size_of::<libc::c_int>()).unwrap_or(4);
    // SAFETY: `fd` is an open descriptor for the duration of the call (it is borrowed); the
    // option value points to a live `c_int` and `len` is its size, so the kernel reads exactly
    // that many valid bytes.
    check(unsafe { libc::setsockopt(fd.as_raw_fd(), level, name, (&raw const value).cast(), len) })
}

/// Asks a UDP socket to report each datagram's destination address (`IP_PKTINFO` or
/// `IPV6_RECVPKTINFO`), so a socket bound to a wildcard address can record where a datagram was
/// sent.
pub fn enable_destination_info(fd: BorrowedFd<'_>, ipv6: bool) -> io::Result<()> {
    if ipv6 {
        set_int_option(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1)
    } else {
        set_int_option(fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1)
    }
}

/// One datagram received by [`recv_datagram`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Datagram {
    /// The datagram's true length (it may be longer than the buffer).
    pub len: usize,
    /// How many bytes were copied into the buffer.
    pub kept: usize,
    /// Where it came from.
    pub source: SocketAddr,
    /// The local address it was sent to, if the kernel reported it.
    pub destination: Option<IpAddr>,
}

/// Receives one datagram without waiting (`WouldBlock` if none is queued): its first
/// `buffer.len()` bytes, its true length (`MSG_TRUNC`), its source, and its destination address
/// (see [`enable_destination_info`]).
pub fn recv_datagram(fd: BorrowedFd<'_>, buffer: &mut [u8]) -> io::Result<Datagram> {
    // SAFETY: an all-zero `sockaddr_storage` is a valid value (an unspecified address family).
    let mut source: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    // Room for one `in6_pktinfo` control message (and an `in_pktinfo` one), aligned for `cmsghdr`.
    let mut control = [0u64; 16];
    // SAFETY: an all-zero `msghdr` is valid (null pointers with zero lengths); every pointer set
    // below refers to a local that outlives the `recvmsg` call.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_name = (&raw mut source).cast();
    message.msg_namelen =
        libc::socklen_t::try_from(size_of::<libc::sockaddr_storage>()).unwrap_or(0);
    message.msg_iov = &raw mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    // `msg_controllen` is `size_t` in glibc and `socklen_t` in musl.
    #[allow(clippy::useless_conversion, reason = "a different type in musl")]
    {
        message.msg_controllen = size_of_val(&control).try_into().unwrap_or(0);
    }
    // SAFETY: `fd` is open for the call; `message` describes one buffer of `buffer.len()` writable
    // bytes, a `sockaddr_storage` of the stated size, and a control buffer of the stated size, all
    // live until the call returns. The kernel writes at most those sizes.
    let received = unsafe {
        libc::recvmsg(
            fd.as_raw_fd(),
            &raw mut message,
            libc::MSG_TRUNC | libc::MSG_DONTWAIT,
        )
    };
    let len = usize::try_from(received).map_err(|_| io::Error::last_os_error())?;
    let source =
        socket_address(&source).ok_or_else(|| io::Error::other("unknown address family"))?;
    let mut destination = None;
    // SAFETY: `message` was filled in by a successful `recvmsg`, so its control fields describe
    // the control buffer above; `CMSG_FIRSTHDR` and `CMSG_NXTHDR` stay within `msg_controllen`
    // and return null at the end.
    let mut header = unsafe { libc::CMSG_FIRSTHDR(&raw const message) };
    while !header.is_null() {
        // SAFETY: `header` is non-null and points inside the control buffer (see above).
        let (level, kind) = unsafe { ((*header).cmsg_level, (*header).cmsg_type) };
        // SAFETY: `CMSG_DATA` of a valid header points at its payload, which the kernel sized for
        // the message type checked here; `read_unaligned` copes with any alignment.
        unsafe {
            if level == libc::IPPROTO_IP && kind == libc::IP_PKTINFO {
                let info: libc::in_pktinfo =
                    std::ptr::read_unaligned(libc::CMSG_DATA(header).cast());
                destination = Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                    info.ipi_addr.s_addr,
                ))));
            } else if level == libc::IPPROTO_IPV6 && kind == libc::IPV6_PKTINFO {
                let info: libc::in6_pktinfo =
                    std::ptr::read_unaligned(libc::CMSG_DATA(header).cast());
                destination = Some(IpAddr::V6(Ipv6Addr::from(info.ipi6_addr.s6_addr)));
            }
            header = libc::CMSG_NXTHDR(&raw const message, header);
        }
    }
    Ok(Datagram {
        len,
        kept: len.min(buffer.len()),
        source,
        destination,
    })
}

/// The address a connection was sent to before an nftables `redirect` changed it
/// (`SO_ORIGINAL_DST`, or `IP6T_SO_ORIGINAL_DST` for IPv6; spec 07 §3). A connection that wasn't
/// redirected returns its own local address, or an error when connection tracking has no entry.
pub fn original_destination(fd: BorrowedFd<'_>, ipv6: bool) -> io::Result<SocketAddr> {
    // SAFETY: an all-zero `sockaddr_storage` is a valid value (an unspecified address family).
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let (level, name, size) = if ipv6 {
        (
            libc::SOL_IPV6,
            libc::IP6T_SO_ORIGINAL_DST,
            size_of::<libc::sockaddr_in6>(),
        )
    } else {
        (
            libc::SOL_IP,
            libc::SO_ORIGINAL_DST,
            size_of::<libc::sockaddr_in>(),
        )
    };
    let mut len = libc::socklen_t::try_from(size).unwrap_or(0);
    // SAFETY: `fd` is open for the call (borrowed); the kernel writes at most `len` bytes, which
    // is no more than the size of `storage`, and stores the written length in `len`.
    check(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            level,
            name,
            (&raw mut storage).cast(),
            &raw mut len,
        )
    })?;
    socket_address(&storage).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
}

fn socket_address(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match libc::c_int::from(storage.ss_family) {
        libc::AF_INET => {
            // SAFETY: the family says the storage holds a `sockaddr_in`, which fits inside
            // `sockaddr_storage`; `read_unaligned` makes no alignment assumption.
            let a: libc::sockaddr_in =
                unsafe { std::ptr::read_unaligned((&raw const *storage).cast()) };
            Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)),
                u16::from_be(a.sin_port),
            )))
        }
        libc::AF_INET6 => {
            // SAFETY: as above, for `sockaddr_in6`.
            let a: libc::sockaddr_in6 =
                unsafe { std::ptr::read_unaligned((&raw const *storage).cast()) };
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(a.sin6_addr.s6_addr),
                u16::from_be(a.sin6_port),
                a.sin6_flowinfo,
                a.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

/// Ignores `SIGXFSZ`, so a write past `RLIMIT_FSIZE` fails with `EFBIG` (which the writer logs)
/// instead of killing the process.
pub fn ignore_file_size_signal() -> io::Result<()> {
    // SAFETY: `SIG_IGN` is a valid disposition for `SIGXFSZ`; no handler code is installed, so
    // nothing runs in signal context.
    let previous = unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
    if previous == libc::SIG_ERR {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::UdpSocket;
    use std::os::fd::AsFd;

    use super::*;

    #[test]
    fn datagrams_report_true_length_source_and_destination() {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        enable_destination_info(receiver.as_fd(), false).unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender
            .send_to(&[7u8; 100], receiver.local_addr().unwrap())
            .unwrap();
        let mut buffer = [0u8; 10];
        let mut got = None;
        for _ in 0..100 {
            match recv_datagram(receiver.as_fd(), &mut buffer) {
                Ok(d) => {
                    got = Some(d);
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => panic!("{e}"),
            }
        }
        let got = got.unwrap();
        assert_eq!((got.len, got.kept), (100, 10));
        assert_eq!(got.source, sender.local_addr().unwrap());
        assert_eq!(got.destination, Some("127.0.0.1".parse().unwrap()));
        assert_eq!(buffer, [7u8; 10]);
        assert_eq!(
            recv_datagram(receiver.as_fd(), &mut buffer)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn ipv6_destinations_too() {
        let Ok(receiver) = UdpSocket::bind("[::1]:0") else {
            return; // no IPv6 on this machine
        };
        enable_destination_info(receiver.as_fd(), true).unwrap();
        let sender = UdpSocket::bind("[::1]:0").unwrap();
        sender.send_to(b"", receiver.local_addr().unwrap()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let got = recv_datagram(receiver.as_fd(), &mut [0u8; 4]).unwrap();
        assert_eq!((got.len, got.kept), (0, 0));
        assert_eq!(got.destination, Some("::1".parse().unwrap()));
    }
}
