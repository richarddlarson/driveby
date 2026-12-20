//! The configuration file's sections (spec 13 §3, D-029). Every struct refuses unknown keys, so a
//! typo is an error, never a silently ignored security setting.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use driveby_record::SegmentLength;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::presets::PresetConfig;
use crate::units::{DiskAmount, Duration, IpRange, Keep, PortSpan, Size};

/// The whole file. Every section may be left out, which means its defaults.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// `[sensor]`.
    pub sensor: SensorConfig,
    /// `[network]`.
    pub network: NetworkConfig,
    /// `[storage]`.
    pub storage: StorageConfig,
    /// `[retention]`.
    pub retention: RetentionConfig,
    /// `[listen]`.
    pub listen: ListenConfig,
    /// `[capture]`.
    pub capture: CaptureConfig,
    /// `[reports]`.
    pub reports: ReportsConfig,
    /// `[feeds]`.
    pub feeds: FeedsConfig,
    /// `[lookups]`.
    pub lookups: LookupsConfig,
    /// `[publish]`.
    pub publish: PublishConfig,
}

/// Which programs record on this instance (D-009, spec 07 §1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureLevel {
    /// The configured ports, plus `driveby-capture` (unless `[capture] enabled = false`).
    #[default]
    PortsAndCapture,
    /// Only the configured ports.
    PortsOnly,
    /// The configured ports, every other TCP port through the catch-all, and the capture.
    AllPortsAndCapture,
}

impl CaptureLevel {
    /// The level's name in the configuration.
    pub const fn name(self) -> &'static str {
        match self {
            CaptureLevel::PortsAndCapture => "ports-and-capture",
            CaptureLevel::PortsOnly => "ports-only",
            CaptureLevel::AllPortsAndCapture => "all-ports-and-capture",
        }
    }
}

/// `[sensor]`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct SensorConfig {
    /// The sensor's id (default: from the host name, spec 09 §1).
    pub id: Option<String>,
    /// The capture level.
    pub capture_level: CaptureLevel,
    /// Ports never captured or redirected (the owner's own access).
    pub exclude_ports: Vec<u16>,
    /// Addresses or ranges never captured.
    pub exclude_sources: Vec<IpRange>,
}

impl Default for SensorConfig {
    fn default() -> Self {
        SensorConfig {
            id: None,
            capture_level: CaptureLevel::default(),
            exclude_ports: vec![22],
            exclude_sources: Vec::new(),
        }
    }
}

/// Where the sensor sits (D-011, spec 07 §5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Context {
    /// A public address.
    #[default]
    Internet,
    /// Behind a router that forwards some ports.
    Forwarded,
    /// Inside a network perimeter.
    Lan,
}

/// `[[network.host]]`: a known LAN host.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    /// Its name in reports.
    pub name: String,
    /// Its MAC address (`00:11:22:33:44:55`).
    pub mac: Option<String>,
    /// Its address.
    pub address: Option<IpAddr>,
}

/// `[network]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct NetworkConfig {
    /// The network context.
    pub context: Context,
    /// Internal ranges in LAN context (default: RFC 1918, RFC 4193, link-local).
    pub lan_ranges: Option<Vec<IpRange>>,
    /// Known hosts.
    pub host: Vec<Host>,
    /// The router's port forwards (D-078).
    pub forward: Vec<Forward>,
}

impl NetworkConfig {
    /// The public port that the router forwards to `local`, if any (D-078).
    pub fn public_port(&self, udp: bool, local: u16) -> Option<u16> {
        public_port(&self.forward, udp, local)
    }
}

/// The public port that one of `forwards` maps to `local`, if any (D-078).
pub fn public_port(forwards: &[Forward], udp: bool, local: u16) -> Option<u16> {
    forwards.iter().find_map(|f| f.public_of(udp, local))
}

/// `[[network.forward]]`: a port forward on the router in front of the sensor (D-078). Traffic to
/// the router's `public` port arrives at this machine's `local` port.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    /// The port or ports the internet sees on the router.
    pub public: PortSpan,
    /// The port or ports on this machine (as many as `public`, mapped in order).
    pub local: PortSpan,
    /// Which transport the forward is for.
    #[serde(default)]
    pub protocol: ForwardProtocol,
}

impl Forward {
    /// Whether the forward is for `udp` (or TCP).
    pub fn carries(&self, udp: bool) -> bool {
        match self.protocol {
            ForwardProtocol::Tcp => !udp,
            ForwardProtocol::Udp => udp,
            ForwardProtocol::Both => true,
        }
    }

    /// The public port this forward maps to `local`, if it carries it.
    pub fn public_of(&self, udp: bool, local: u16) -> Option<u16> {
        if !self.carries(udp) || !self.local.contains(local) {
            return None;
        }
        self.public.first.checked_add(local - self.local.first)
    }
}

/// `[[network.forward]] protocol`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardProtocol {
    /// TCP only.
    #[default]
    Tcp,
    /// UDP only.
    Udp,
    /// Both.
    Both,
}

/// `[storage]`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct StorageConfig {
    /// The data folder (spec 09 §1).
    pub data_dir: PathBuf,
    /// The segment length (D-015).
    #[serde(deserialize_with = "segment_length", serialize_with = "segment_label")]
    pub segment: SegmentLength,
    /// Below this much free space, the sensors record without payload bytes (spec 06 §5).
    pub min_free_disk: DiskAmount,
}

impl Default for StorageConfig {
    fn default() -> Self {
        StorageConfig {
            data_dir: PathBuf::from("/var/lib/driveby"),
            segment: SegmentLength::M5,
            min_free_disk: DiskAmount::Bytes(Size(1 << 30)),
        }
    }
}

fn segment_length<'de, D: Deserializer<'de>>(d: D) -> Result<SegmentLength, D::Error> {
    let text = String::deserialize(d)?;
    SegmentLength::from_label(&text).ok_or_else(|| {
        serde::de::Error::custom(format!(
            "{text:?} is not a segment length (1m, 5m, 10m, 15m, 30m, or 60m)"
        ))
    })
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's serialize_with passes the field by reference"
)]
fn segment_label<S: Serializer>(length: &SegmentLength, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(length.label())
}

/// `[retention]` (spec 09 §7).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct RetentionConfig {
    /// How long raw data is kept.
    pub raw: Keep,
    /// Above this, warn.
    pub soft_limit: DiskAmount,
    /// Above this, prune.
    pub hard_limit: DiskAmount,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        RetentionConfig {
            raw: Keep::Forever,
            soft_limit: DiskAmount::Percent(80),
            hard_limit: DiskAmount::Percent(90),
        }
    }
}

/// A port's response mode as configured.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Response {
    /// Fixed bytes from the preset; TLS terminated (D-010).
    Banner,
    /// Never a byte.
    Silent,
    /// The port belongs to `driveby-emulate` (spec 08).
    Emulate,
}

/// A transport protocol.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// TCP.
    #[default]
    Tcp,
    /// UDP (recorded only, never answered: D-010).
    Udp,
}

/// `[[listen.port]]`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PortConfig {
    /// The port number.
    pub port: u16,
    /// The protocol.
    #[serde(default)]
    pub protocol: Protocol,
    /// The response mode (default: `[listen] default_response`); TCP only.
    pub response: Option<Response>,
    /// The preset (default: by port number, spec 06 §4); TCP only.
    pub preset: Option<String>,
    /// Whether a port that can't be bound is skipped instead of stopping the listener.
    #[serde(default)]
    pub optional: bool,
}

/// `[listen.catch_all]` (spec 07 §3).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct CatchAllConfig {
    /// The port nftables redirects every other TCP port to.
    pub port: u16,
    /// Its response mode (presets are chosen by the original port).
    pub response: Response,
}

impl Default for CatchAllConfig {
    fn default() -> Self {
        CatchAllConfig {
            port: 65000,
            response: Response::Banner,
        }
    }
}

/// `[listen]` (spec 06, the limits of §5).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct ListenConfig {
    /// The local addresses each port binds on.
    pub addresses: Vec<IpAddr>,
    /// The response mode of ports that don't set one.
    pub default_response: Response,
    /// The TLS certificate chain (PEM).
    pub tls_certificate: PathBuf,
    /// The TLS private key (PEM), readable only by the sensors' user.
    pub tls_key: PathBuf,
    /// Worker threads (0: one per CPU, at most 4).
    pub threads: u16,
    /// Connections open at once.
    pub max_connections: u32,
    /// Connections open at once from one source (IPv6: one /64).
    pub max_connections_per_source: u32,
    /// New connections per second from one source.
    pub accept_rate_per_source: u32,
    /// The burst allowed above that rate.
    pub accept_burst_per_source: u32,
    /// Received bytes kept per connection.
    pub rx_cap: Size,
    /// Received bytes after which a connection is closed (`close = "rx_cap"`).
    pub rx_max: Size,
    /// Bytes of a TLS handshake kept before it is abandoned.
    pub tls_hello_cap: Size,
    /// Time without data before a connection is closed.
    pub idle_timeout: Duration,
    /// The longest a connection may last.
    pub total_timeout: Duration,
    /// Payload bytes held in memory across all connections.
    pub buffered_bytes_total: Size,
    /// Events waiting for the writer.
    pub record_queue: u32,
    /// Chunk timings kept per connection.
    pub chunk_timeline: u32,
    /// Bytes kept per datagram.
    pub udp_keep: Size,
    /// Datagrams per second from one source.
    pub udp_rate_per_source: u32,
    /// The burst allowed above that rate.
    pub udp_burst_per_source: u32,
    /// Sources whose counters are kept.
    pub tracked_sources: u32,
    /// The ports.
    pub port: Vec<PortConfig>,
    /// The catch-all port.
    pub catch_all: CatchAllConfig,
    /// Presets defined or overridden by the owner.
    pub preset: BTreeMap<String, PresetConfig>,
}

impl Default for ListenConfig {
    fn default() -> Self {
        ListenConfig {
            addresses: vec![
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            ],
            default_response: Response::Banner,
            tls_certificate: PathBuf::from("/etc/driveby/tls/cert.pem"),
            tls_key: PathBuf::from("/etc/driveby/tls/key.pem"),
            threads: 0,
            max_connections: 4096,
            max_connections_per_source: 32,
            accept_rate_per_source: 10,
            accept_burst_per_source: 50,
            rx_cap: Size(64 << 10),
            rx_max: Size(4 << 20),
            tls_hello_cap: Size(16 << 10),
            idle_timeout: Duration(15_000),
            total_timeout: Duration(60_000),
            buffered_bytes_total: Size(64 << 20),
            record_queue: 50_000,
            chunk_timeline: 64,
            udp_keep: Size(2 << 10),
            udp_rate_per_source: 50,
            udp_burst_per_source: 200,
            tracked_sources: 100_000,
            port: Vec::new(),
            catch_all: CatchAllConfig::default(),
            preset: BTreeMap::new(),
        }
    }
}

/// `[capture]` (spec 07 §2).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct CaptureConfig {
    /// Whether `driveby-capture` runs (in the levels that have it).
    pub enabled: bool,
    /// Interfaces to read (empty: the default route's).
    pub interfaces: Vec<String>,
    /// Bytes kept per packet.
    pub snaplen: u32,
    /// Packets written per second; the rest are counted.
    pub max_packets_per_second: u32,
    /// The kernel socket buffer.
    pub rcvbuf: Size,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        CaptureConfig {
            enabled: true,
            interfaces: Vec::new(),
            snaplen: 256,
            max_packets_per_second: 20_000,
            rcvbuf: Size(8 << 20),
        }
    }
}

/// `[reports]` (spec 12).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct ReportsConfig {
    /// Where reports are written.
    pub dir: PathBuf,
    /// The IANA time zone of calendar periods (D-040).
    pub time_zone: String,
    /// Calendar reports.
    pub calendar: Vec<String>,
    /// Rolling reports.
    pub rolling: Vec<String>,
    /// The most data embedded in one report.
    pub max_data: Size,
    /// How long run reports are kept (a duration such as `7d`; D-074).
    pub keep_runs: String,
    /// The viewer's port (spec 12 §8), which the listener must not record; 0: no viewer.
    pub viewer_port: u16,
}

impl Default for ReportsConfig {
    fn default() -> Self {
        ReportsConfig {
            dir: PathBuf::from("/var/lib/driveby/reports"),
            time_zone: "UTC".to_owned(),
            calendar: ["1h", "day", "week", "month", "year"]
                .map(String::from)
                .to_vec(),
            rolling: ["1h", "24h", "7d", "30d", "all"].map(String::from).to_vec(),
            max_data: Size(2_000_000),
            keep_runs: "7d".to_owned(),
            viewer_port: 9443,
        }
    }
}

/// `[feeds]` (spec 10 §2, D-071).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct FeedsConfig {
    /// Feeds turned off.
    pub disabled: Vec<String>,
    /// Feeds that are off by default, turned on.
    pub enabled: Vec<String>,
    /// The User-Agent sent with downloads; empty: the HTTP library's own, which says nothing
    /// about DriveBy.
    pub user_agent: String,
    /// The owner's own feeds, in one of the built-in formats.
    pub custom: Vec<CustomFeed>,
}

/// The format of a feed the owner adds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CustomFormat {
    /// One address or network per line, `#` comments.
    AddressList,
    /// A geofeed (RFC 8805).
    Geofeed,
    /// JSON of the shape Google publishes (`{"prefixes": [{"ipv4Prefix": …}]}`).
    PrefixJson,
}

/// What membership in an owner's feed says about an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CustomKind {
    /// A blocklist.
    Blocklist,
    /// A hosting or cloud provider.
    Cloud,
    /// A crawler.
    Crawler,
    /// A research scanner.
    Scanner,
}

/// `[[feeds.custom]]`: a feed the owner adds.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CustomFeed {
    /// Its name: lower-case letters, digits, and `-`.
    pub name: String,
    /// Where it is downloaded from (HTTPS only).
    pub url: String,
    /// Its format.
    pub format: CustomFormat,
    /// What membership says.
    pub kind: CustomKind,
}

/// A keyed source's key file.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyFile {
    /// The account id, for sources that need one (MaxMind).
    pub account_id: Option<u64>,
    /// The file holding the key, readable only by the reporter's user.
    pub key_file: PathBuf,
}

/// `[lookups.keys]` (spec 10 §3).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Keys {
    /// MaxMind (the GeoLite2 databases).
    pub maxmind: Option<KeyFile>,
    /// IPinfo.
    pub ipinfo: Option<KeyFile>,
    /// GreyNoise.
    pub greynoise: Option<KeyFile>,
    /// AbuseIPDB.
    pub abuseipdb: Option<KeyFile>,
    /// abuse.ch.
    pub abusech: Option<KeyFile>,
}

/// `[lookups]` (spec 10 §4).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is an independent on/off setting, written as true or false in the file"
)]
pub struct LookupsConfig {
    /// RDAP lookups through the registries.
    pub rdap: bool,
    /// Team Cymru's IP-to-ASN service.
    pub cymru: bool,
    /// Shodan's InternetDB.
    pub shodan_internetdb: bool,
    /// Reverse DNS (PTR) lookups of sources, shown as claimed names (D-063). Needs `resolver` to be
    /// a public resolver's address.
    pub ptr: bool,
    /// The resolver: `system` or an address.
    pub resolver: String,
    /// The most sources looked up per day.
    pub top_sources_per_day: u32,
    /// API keys.
    pub keys: Keys,
}

impl Default for LookupsConfig {
    fn default() -> Self {
        LookupsConfig {
            rdap: true,
            cymru: false,
            shodan_internetdb: false,
            ptr: false,
            resolver: "system".to_owned(),
            top_sources_per_day: 500,
            keys: Keys::default(),
        }
    }
}

/// Where reports are published (spec 12 §7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PublishTarget {
    /// Nowhere.
    #[default]
    None,
    /// rsync over SSH.
    Rsync,
    /// A git repository.
    Git,
    /// An S3-compatible bucket.
    S3,
}

/// `[publish]` (spec 12 §7, D-066, D-075).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct PublishConfig {
    /// The target.
    pub target: PublishTarget,
    /// Whether published reports hide the sensor's own address.
    pub redact_sensor: bool,
    /// The sensor's other addresses (a public address behind NAT), hidden with `redact_sensor`.
    pub sensor_addresses: Vec<IpAddr>,
    /// Host names that lead to the sensor, hidden with `redact_sensor`.
    pub sensor_names: Vec<String>,
    /// How published reports show source addresses (D-066).
    pub source_addresses: AddressDetail,
    /// Whether published reports show collected credentials.
    pub credentials: Detail,
    /// Whether published reports show payloads (always defanged).
    pub payloads: Detail,
    /// Whether published pages ask search engines not to index them.
    pub noindex: bool,
    /// `[publish.rsync]`.
    pub rsync: RsyncConfig,
    /// `[publish.git]`.
    pub git: GitConfig,
    /// `[publish.s3]`.
    pub s3: S3Config,
}

impl Default for PublishConfig {
    fn default() -> Self {
        PublishConfig {
            target: PublishTarget::None,
            redact_sensor: true,
            sensor_addresses: Vec::new(),
            sensor_names: Vec::new(),
            source_addresses: AddressDetail::Truncate,
            credentials: Detail::Hide,
            payloads: Detail::Show,
            noindex: true,
            rsync: RsyncConfig::default(),
            git: GitConfig::default(),
            s3: S3Config::default(),
        }
    }
}

/// `[publish.rsync]`: the published reports copied with `rsync` over SSH.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct RsyncConfig {
    /// `user@host:path`, or an absolute local path (a mounted share).
    pub destination: String,
    /// The SSH key used only for this (not needed for a local path).
    pub key_file: Option<PathBuf>,
    /// The destination's host key, as a `known_hosts` file.
    pub known_hosts: Option<PathBuf>,
}

/// `[publish.git]`: the published reports committed to a clone and pushed.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct GitConfig {
    /// The repository: `git@host:owner/repo.git`, `ssh://…`, or an absolute local path.
    pub remote: String,
    /// The branch pushed.
    pub branch: String,
    /// The deploy key (not needed for a local path).
    pub key_file: Option<PathBuf>,
    /// The host's key, as a `known_hosts` file.
    pub known_hosts: Option<PathBuf>,
}

impl Default for GitConfig {
    fn default() -> Self {
        GitConfig {
            remote: String::new(),
            branch: "main".to_owned(),
            key_file: None,
            known_hosts: None,
        }
    }
}

/// `[publish.s3]`: the published reports uploaded to an S3-compatible bucket.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct S3Config {
    /// The service's `https://` address, such as `https://s3.us-east-1.amazonaws.com`.
    pub endpoint: String,
    /// The bucket.
    pub bucket: String,
    /// The region the requests are signed for (`auto` for Cloudflare R2).
    pub region: String,
    /// A folder in the bucket, such as `reports/`; empty: the top.
    pub prefix: String,
    /// `https://endpoint/bucket/…` instead of `https://bucket.endpoint/…`.
    pub path_style: bool,
    /// A file with the access key id on its first line and the secret on its second.
    pub key_file: Option<PathBuf>,
}

impl Default for S3Config {
    fn default() -> Self {
        S3Config {
            endpoint: String::new(),
            bucket: String::new(),
            region: "us-east-1".to_owned(),
            prefix: String::new(),
            path_style: false,
            key_file: None,
        }
    }
}

/// How a published report shows source addresses (D-066).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressDetail {
    /// Whole addresses.
    Full,
    /// IPv4 to its /24, IPv6 to its /48.
    #[default]
    Truncate,
    /// No addresses, only counts and networks.
    Hide,
}

/// Whether a published report shows something (D-066).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Detail {
    /// Shown.
    Show,
    /// Left out.
    #[default]
    Hide,
}
