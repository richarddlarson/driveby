//! The events of record schema version 1 (spec 09 §2, D-016). Readers reject unknown fields, so
//! within a major version fields are only ever added, never renamed or removed.

use std::fmt;
use std::net::IpAddr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::time::Micros;

/// One line of a JSON Lines segment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Event {
    /// One TCP connection, written when it ends.
    Conn(Conn),
    /// One UDP datagram.
    Dgram(Dgram),
    /// A sensor started or stopped.
    Sensor(SensorEvent),
    /// The counters of the last minute.
    Stats(Stats),
    /// What the limits dropped from one source in the last minute.
    Limits(Limits),
}

macro_rules! each {
    ($event:expr, $e:ident => $body:expr) => {
        match $event {
            Event::Conn($e) => $body,
            Event::Dgram($e) => $body,
            Event::Sensor($e) => $body,
            Event::Stats($e) => $body,
            Event::Limits($e) => $body,
        }
    };
}

impl Event {
    /// The record schema version (`v`).
    pub fn version(&self) -> u32 {
        each!(self, e => e.v)
    }

    /// The event's time (`ts`).
    pub fn ts(&self) -> Micros {
        each!(self, e => e.ts)
    }

    /// The event's number within its segment file (`seq`).
    pub fn seq(&self) -> u64 {
        each!(self, e => e.seq)
    }

    /// Sets `seq` (the writer does, as it writes the event).
    pub fn set_seq(&mut self, seq: u64) {
        each!(self, e => e.seq = seq);
    }

    /// The event type's word (`t`).
    pub const fn kind(&self) -> &'static str {
        match self {
            Event::Conn(_) => "conn",
            Event::Dgram(_) => "dgram",
            Event::Sensor(_) => "sensor",
            Event::Stats(_) => "stats",
            Event::Limits(_) => "limits",
        }
    }
}

/// Raw bytes, written as standard base64 (spec 09 §2).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Bytes(pub Vec<u8>);

impl fmt::Debug for Bytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print hostile bytes raw, even in a debug message.
        write!(f, "Bytes({} bytes)", self.0.len())
    }
}

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        STANDARD
            .decode(text.as_bytes())
            .map(Bytes)
            .map_err(|_| serde::de::Error::custom("invalid base64"))
    }
}

/// An address as written in records: `::ffff:`-mapped IPv4 becomes plain IPv4 (spec 09 §2).
pub fn canonical_ip(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// A connection id: 128 random bits, written as 32 lowercase hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnId(pub [u8; 16]);

impl fmt::Debug for ConnId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ConnId({self})")
    }
}

impl fmt::Display for ConnId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl Serialize for ConnId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ConnId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        let invalid = || serde::de::Error::custom("a connection id is 32 lowercase hex digits");
        if text.len() != 32
            || !text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(invalid());
        }
        let mut id = [0u8; 16];
        for (slot, pair) in id.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
            let pair = std::str::from_utf8(pair.as_slice()).map_err(|_| invalid())?;
            *slot = u8::from_str_radix(pair, 16).map_err(|_| invalid())?;
        }
        Ok(ConnId(id))
    }
}

/// A port's response mode (spec 06 §3) as recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Never sends a byte.
    Silent,
    /// Sends the preset's fixed bytes and terminates TLS.
    Banner,
    /// Handled by `driveby-emulate`.
    Emulate,
}

/// How a connection ended (spec 06 §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Close {
    /// The client closed its side.
    PeerClosed,
    /// The client reset the connection.
    PeerReset,
    /// Nothing arrived for `idle_timeout`.
    Idle,
    /// The connection reached `total_timeout`.
    Total,
    /// The client sent more than the discard limit (spec 06 §5).
    RxCap,
    /// No buffer space for `buffered_bytes_total` within a second.
    Memory,
    /// The TLS handshake failed (the reason is in `tls.error`).
    Tls,
    /// The preset closes after its reply (`close_after_reply`).
    Replied,
    /// The listener was stopping.
    Shutdown,
    /// Any other error on the socket.
    Error,
}

impl Close {
    /// Every reason, in the order of the `closed` counters.
    pub const ALL: [Close; 10] = [
        Close::PeerClosed,
        Close::PeerReset,
        Close::Idle,
        Close::Total,
        Close::RxCap,
        Close::Memory,
        Close::Tls,
        Close::Replied,
        Close::Shutdown,
        Close::Error,
    ];
}

/// Why a TLS handshake failed (spec 06 §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsError {
    /// The handshake's bytes passed `tls_hello_cap`.
    HelloTooLarge,
    /// The client's messages were malformed.
    BadHello,
    /// No protocol version, cipher suite, or ALPN protocol both sides support.
    NoSharedCipher,
    /// The client closed or reset the connection during the handshake.
    PeerClosed,
    /// The handshake didn't finish within the connection's time limits.
    Timeout,
    /// The client sent a TLS alert.
    Alert,
    /// Anything else `rustls` reported.
    Other,
}

/// A connection's TLS details (spec 09 §2).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    /// The raw bytes received during the handshake, up to `tls_hello_cap`.
    pub hello: Bytes,
    /// How many bytes the handshake received in all.
    pub hello_len: u64,
    /// Whether the handshake completed.
    pub established: bool,
    /// The protocol version, as `rustls` names it (`TLSv1_3`).
    pub version: Option<String>,
    /// The cipher suite, as `rustls` names it.
    pub cipher: Option<String>,
    /// The ALPN protocol agreed, if any (only ever one the listener offered).
    pub alpn: Option<String>,
    /// The server name the client sent, if any (hostile text).
    pub sni: Option<String>,
    /// Why the handshake failed.
    pub error: Option<TlsError>,
}

/// Why payload bytes were left out of a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Omitted {
    /// Free disk space was below `min_free_disk` (spec 06 §5).
    Disk,
}

/// One TCP connection (spec 09 §2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Conn {
    /// The record schema's major version ([`crate::SCHEMA_VERSION`] when written).
    pub v: u32,
    /// The event's time: when the connection ended.
    pub ts: Micros,
    /// The event's number within its segment file, from 0 (set by the writer).
    pub seq: u64,
    /// The connection's random id.
    pub id: ConnId,
    /// When it was accepted.
    pub start: Micros,
    /// When it ended.
    pub end: Micros,
    /// The source address.
    pub src: IpAddr,
    /// The source port.
    pub sport: u16,
    /// The local address it arrived at.
    pub dst: IpAddr,
    /// The local port it arrived at.
    pub dport: u16,
    /// The port it was sent to before the all-ports redirect (spec 07 §3), if redirected.
    pub orig_dport: Option<u16>,
    /// The port's response mode.
    pub mode: Mode,
    /// The preset used in banner mode.
    pub preset: Option<String>,
    /// The TLS details, if the client started a TLS handshake that the listener answered or
    /// recorded.
    pub tls: Option<Tls>,
    /// The received application bytes (decrypted, for TLS), up to `rx_cap`.
    pub rx: Bytes,
    /// How many application bytes were received in all.
    pub rx_len: u64,
    /// Whether `rx` holds fewer bytes than `rx_len`.
    pub rx_truncated: bool,
    /// Why `rx` was left empty, if it was.
    pub rx_omitted: Option<Omitted>,
    /// `[milliseconds since start, length]` of each read, up to `chunk_timeline` entries.
    pub chunks: Vec<[u64; 2]>,
    /// How many bytes were sent (in TLS, before encryption).
    pub tx_len: u64,
    /// How many of the preset's replies were sent (not counting the greeting).
    pub replies: u32,
    /// Whether the preset's greeting was sent.
    #[serde(default)]
    pub greeted: bool,
    /// How it ended.
    pub close: Close,
}

/// One UDP datagram (spec 09 §2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dgram {
    /// The record schema's major version ([`crate::SCHEMA_VERSION`] when written).
    pub v: u32,
    /// The event's time: when the datagram arrived.
    pub ts: Micros,
    /// The event's number within its segment file, from 0 (set by the writer).
    pub seq: u64,
    /// The source address.
    pub src: IpAddr,
    /// The source port.
    pub sport: u16,
    /// The local address it arrived at.
    pub dst: IpAddr,
    /// The local port it arrived at.
    pub dport: u16,
    /// The datagram's bytes, up to `udp_keep`.
    pub data: Bytes,
    /// The datagram's true length.
    pub len: u64,
    /// Whether `data` holds fewer bytes than `len`.
    pub truncated: bool,
    /// Why `data` was left empty, if it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omitted: Option<Omitted>,
}

/// Whether a sensor started or stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorKind {
    /// The sensor finished starting and is reading the network.
    Start,
    /// The sensor is stopping.
    Stop,
}

/// A transport protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

/// One port as a `sensor` event lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortInfo {
    /// The port number.
    pub port: u16,
    /// The protocol.
    pub protocol: Protocol,
    /// The response mode (UDP ports are always `silent`).
    pub mode: Mode,
    /// The preset, in banner mode.
    pub preset: Option<String>,
}

/// A sensor's start or stop (spec 09 §2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SensorEvent {
    /// The record schema's major version ([`crate::SCHEMA_VERSION`] when written).
    pub v: u32,
    /// The event's time: when it happened.
    pub ts: Micros,
    /// The event's number within its segment file, from 0 (set by the writer).
    pub seq: u64,
    /// Start or stop.
    pub kind: SensorKind,
    /// The program (`driveby-listen`, `driveby-capture`).
    pub program: String,
    /// DriveBy's version.
    pub version: String,
    /// The SHA-256 of the configuration file, as 64 hex digits.
    pub config_sha256: String,
    /// The instance's capture level (D-009).
    pub capture_level: String,
    /// The ports the listener serves (empty for the capture).
    pub ports: Vec<PortInfo>,
    /// The interfaces the capture reads (empty for the listener).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
}

/// How many connections ended for each reason.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CloseCounts {
    /// `peer_closed`.
    pub peer_closed: u64,
    /// `peer_reset`.
    pub peer_reset: u64,
    /// `idle`.
    pub idle: u64,
    /// `total`.
    pub total: u64,
    /// `rx_cap`.
    pub rx_cap: u64,
    /// `memory`.
    pub memory: u64,
    /// `tls`.
    pub tls: u64,
    /// `replied`.
    pub replied: u64,
    /// `shutdown`.
    pub shutdown: u64,
    /// `error`.
    pub error: u64,
}

impl CloseCounts {
    /// Counts `n` more connections that ended for `reason`.
    pub fn add(&mut self, reason: Close, n: u64) {
        let slot = match reason {
            Close::PeerClosed => &mut self.peer_closed,
            Close::PeerReset => &mut self.peer_reset,
            Close::Idle => &mut self.idle,
            Close::Total => &mut self.total,
            Close::RxCap => &mut self.rx_cap,
            Close::Memory => &mut self.memory,
            Close::Tls => &mut self.tls,
            Close::Replied => &mut self.replied,
            Close::Shutdown => &mut self.shutdown,
            Close::Error => &mut self.error,
        };
        *slot = slot.saturating_add(n);
    }
}

/// The listener's counters for one minute (spec 06 §5–6). Counts are for the minute, except
/// `open`, `queue_depth`, `buffered_bytes`, and `sources_tracked`, which are the values at `ts`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ListenStats {
    /// Connections open at `ts`.
    pub open: u64,
    /// Connections accepted and recorded.
    pub accepted: u64,
    /// Recorded connections that ended, by reason.
    pub closed: CloseCounts,
    /// Application bytes received.
    pub rx_bytes: u64,
    /// Bytes sent.
    pub tx_bytes: u64,
    /// UDP datagrams recorded.
    pub dgrams: u64,
    /// Connections closed at once because `max_connections` were open.
    pub refused_max_connections: u64,
    /// Connections closed at once because their source had `max_connections_per_source` open.
    pub refused_per_source: u64,
    /// Connections closed at once because their source passed `accept_rate_per_source`.
    pub refused_accept_rate: u64,
    /// Datagrams dropped because their source passed `udp_rate_per_source`.
    pub dropped_udp_rate: u64,
    /// Events dropped because the writer's queue (`record_queue`) was full.
    pub dropped_queue: u64,
    /// Events dropped because the writer couldn't write them (a full disk, an error).
    pub dropped_write: u64,
    /// Events recorded without their payload because of `min_free_disk`.
    pub omitted_disk: u64,
    /// Accept errors other than limits (for example running out of descriptors).
    pub accept_errors: u64,
    /// Events waiting in the writer's queue at `ts`.
    pub queue_depth: u64,
    /// Payload bytes held in memory at `ts` (bounded by `buffered_bytes_total`).
    pub buffered_bytes: u64,
    /// Sources whose counters are kept at `ts` (bounded by `tracked_sources`).
    pub sources_tracked: u64,
}

/// The capture's counters for one minute (spec 07 §2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CaptureStats {
    /// Packets written.
    pub packets: u64,
    /// Bytes of packets written (after truncation to `snaplen`).
    pub bytes: u64,
    /// Packets the kernel passed to the socket (`PACKET_STATISTICS`).
    pub kernel_packets: u64,
    /// Packets the kernel dropped because the socket's buffer was full.
    pub kernel_drops: u64,
    /// Packets dropped by `max_packets_per_second`.
    pub rate_drops: u64,
    /// Packets dropped because the writer couldn't write them.
    pub write_drops: u64,
    /// Packets dropped because free disk space was below `min_free_disk`.
    pub disk_drops: u64,
}

/// The counters of the last minute (spec 09 §2): exactly one of `listen` and `capture`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stats {
    /// The record schema's major version ([`crate::SCHEMA_VERSION`] when written).
    pub v: u32,
    /// The event's time: the end of the minute.
    pub ts: Micros,
    /// The event's number within its segment file, from 0 (set by the writer).
    pub seq: u64,
    /// How many microseconds the counts cover (normally a minute; shorter at start and stop).
    pub period: Micros,
    /// The listener's counters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<ListenStats>,
    /// The capture's counters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture: Option<CaptureStats>,
}

/// What the limits dropped from one source in the last minute (spec 06 §5): one event per source
/// per minute with drops, so a flood can't multiply writes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// The record schema's major version ([`crate::SCHEMA_VERSION`] when written).
    pub v: u32,
    /// The event's time: the end of the minute.
    pub ts: Micros,
    /// The event's number within its segment file, from 0 (set by the writer).
    pub seq: u64,
    /// The source: an IPv4 address, or the /64 network of an IPv6 address (`2001:db8:1:2::/64`).
    pub src: String,
    /// Connections refused because `max_connections` were open.
    #[serde(default)]
    pub max_connections: u64,
    /// Connections refused because of `max_connections_per_source`.
    #[serde(default)]
    pub per_source: u64,
    /// Connections refused because of `accept_rate_per_source`.
    #[serde(default)]
    pub accept_rate: u64,
    /// Datagrams dropped because of `udp_rate_per_source`.
    #[serde(default)]
    pub udp_rate: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_canonical() {
        let mapped: IpAddr = "::ffff:203.0.113.45".parse().unwrap();
        assert_eq!(canonical_ip(mapped).to_string(), "203.0.113.45");
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(canonical_ip(v6), v6);
    }

    #[test]
    fn connection_ids_are_hex() {
        let id = ConnId([
            0x5f, 0x0c, 0x3e, 0x8a, 0x9b, 0x1d, 0x4c, 0x2e, 0x8f, 0x7a, 0x6b, 0x5c, 0x4d, 0x3e,
            0x2f, 0x10,
        ]);
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, "\"5f0c3e8a9b1d4c2e8f7a6b5c4d3e2f10\"");
        assert_eq!(serde_json::from_str::<ConnId>(&json).unwrap(), id);
        for bad in [
            "\"5F0C3E8A9B1D4C2E8F7A6B5C4D3E2F10\"",
            "\"00\"",
            "\"+f0c3e8a9b1d4c2e8f7a6b5c4d3e2f10\"",
        ] {
            assert!(serde_json::from_str::<ConnId>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn bytes_are_base64_and_never_printed() {
        let bytes = Bytes(b"GET /.env HTTP/1.1\r\n\x1b[31m".to_vec());
        let json = serde_json::to_string(&bytes).unwrap();
        assert_eq!(json, "\"R0VUIC8uZW52IEhUVFAvMS4xDQobWzMxbQ==\"");
        assert_eq!(serde_json::from_str::<Bytes>(&json).unwrap(), bytes);
        assert_eq!(format!("{bytes:?}"), "Bytes(25 bytes)");
        assert!(serde_json::from_str::<Bytes>("\"not base64!\"").is_err());
    }

    #[test]
    fn the_spec_example_reads() {
        // Spec 09 §2's example, with `greeted` added.
        let line = r#"{"v":1,"t":"conn","ts":1797603312480113,"seq":17,
 "id":"5f0c3e8a9b1d4c2e8f7a6b5c4d3e2f10",
 "start":1797603310112004,"end":1797603312480113,
 "src":"203.0.113.45","sport":51234,"dst":"198.51.100.7","dport":443,"orig_dport":null,
 "mode":"banner","preset":"https",
 "tls":{"hello":"FgMBAgAB","hello_len":517,"established":true,"version":"TLSv1_3",
        "cipher":"TLS13_AES_128_GCM_SHA256","alpn":"http/1.1","sni":"198.51.100.7","error":null},
 "rx":"R0VUIC8uZW52IEhUVFAvMS4xDQpIb3N0OiAxOTguNTEuMTAwLjcNCg0K","rx_len":44,"rx_truncated":false,
 "rx_omitted":null,
 "chunks":[[1204,44]],
 "tx_len":75,"replies":1,"greeted":false,
 "close":"peer_closed"}"#;
        let Event::Conn(conn) = serde_json::from_str::<Event>(line).unwrap() else {
            panic!("not a conn");
        };
        assert_eq!(conn.seq, 17);
        assert_eq!(
            conn.rx.0,
            b"GET /.env HTTP/1.1\r\nHost: 198.51.100.7\r\n\r\n"
        );
        assert_eq!(conn.tls.unwrap().alpn.as_deref(), Some("http/1.1"));
        assert_eq!(conn.close, Close::PeerClosed);
    }

    #[test]
    fn unknown_fields_are_refused() {
        let line = r#"{"v":1,"t":"limits","ts":1,"seq":0,"src":"192.0.2.1","per_source":3}"#;
        assert!(serde_json::from_str::<Event>(line).is_ok());
        let extra = r#"{"v":1,"t":"limits","ts":1,"seq":0,"src":"192.0.2.1","surprise":3}"#;
        assert!(serde_json::from_str::<Event>(extra).is_err());
        let unknown_type = r#"{"v":1,"t":"exploit","ts":1,"seq":0}"#;
        assert!(serde_json::from_str::<Event>(unknown_type).is_err());
    }
}
