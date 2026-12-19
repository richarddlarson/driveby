//! UDP (spec 06 §2): every datagram is one `dgram` event, and **nothing is ever sent back**
//! (D-010): this module has no code that writes to a socket.

use std::io;
use std::net::IpAddr;
use std::os::fd::AsFd;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use driveby_record::event::{Bytes, Dgram, Omitted, canonical_ip};
use driveby_record::{Event, now_micros};
use tokio::io::Interest;
use tokio::net::UdpSocket;

use crate::conn::{Phase, Shared, reached};
use crate::counters::bump;

/// Receives datagrams on one socket until the listener stops.
pub async fn receive_loop(socket: UdpSocket, port: u16, bound: IpAddr, shared: Arc<Shared>) {
    // The buffer holds what is kept; `MSG_TRUNC` still reports the true length.
    let mut buffer = vec![0u8; shared.settings.udp_keep];
    loop {
        tokio::select! {
            biased;
            () = reached(shared.phase.clone(), Phase::Draining) => return,
            ready = socket.readable() => {
                if ready.is_err() {
                    return;
                }
            }
        }
        // Drain what is queued, then wait again.
        loop {
            let received = socket.try_io(Interest::READABLE, || {
                driveby_harden::sys::recv_datagram(socket.as_fd(), &mut buffer)
            });
            match received {
                Ok(datagram) => {
                    let data = buffer.get(..datagram.kept).unwrap_or_default();
                    record(&shared, port, bound, datagram, data);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    bump(&shared.counters.accept_errors);
                    break;
                }
            }
        }
    }
}

fn record(
    shared: &Shared,
    port: u16,
    bound: IpAddr,
    datagram: driveby_harden::sys::Datagram,
    data: &[u8],
) {
    let now = now_micros();
    let source = canonical_ip(datagram.source.ip());
    if !shared.tracker().admit_datagram(source, now) {
        bump(&shared.counters.dropped_udp_rate);
        return;
    }
    bump(&shared.counters.dgrams);
    let mut omitted = None;
    let mut permit = None;
    let mut kept = Vec::new();
    if shared.disk_low.load(Ordering::Relaxed) {
        omitted = Some(Omitted::Disk);
        bump(&shared.counters.omitted_disk);
    } else if !data.is_empty() {
        // Payload memory, without waiting: a datagram never holds up the others.
        let n = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let Ok(p) = Arc::clone(&shared.memory).try_acquire_many_owned(n) else {
            bump(&shared.counters.dropped_queue);
            return;
        };
        permit = Some(p);
        kept = data.to_vec();
    }
    let event = Event::Dgram(Dgram {
        v: driveby_record::SCHEMA_VERSION,
        ts: now,
        seq: 0,
        src: source,
        sport: datagram.source.port(),
        dst: canonical_ip(datagram.destination.unwrap_or(bound)),
        dport: port,
        truncated: (kept.len() as u64) < datagram.len as u64 && omitted.is_none(),
        data: Bytes(kept),
        len: datagram.len as u64,
        omitted,
    });
    shared.sink.send(event, permit);
}
