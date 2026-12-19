//! The listener's settings, taken once from the validated configuration: the ports and their modes,
//! the presets, and every limit as the type the code uses.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use driveby_config::file::{CaptureLevel, Protocol, Response};
use driveby_config::presets::{self, Preset};
use driveby_config::units::DiskAmount;
use driveby_config::{Config, Loaded};
use driveby_record::SegmentLength;
use driveby_record::event::{Mode, PortInfo};

use crate::limits;

/// How one TCP port answers.
#[derive(Clone, Debug)]
pub struct PortSettings {
    /// The port number.
    pub port: u16,
    /// Silent or banner.
    pub mode: Mode,
    /// The preset, in banner mode.
    pub preset: Option<Arc<Preset>>,
    /// Whether the port may be skipped if it can't be bound.
    pub optional: bool,
    /// Whether this is the all-ports catch-all port (spec 07 §3): its connections' presets are
    /// chosen by the port they were sent to before the redirect.
    pub catch_all: bool,
}

/// A UDP port.
#[derive(Clone, Copy, Debug)]
pub struct UdpPort {
    /// The port number.
    pub port: u16,
    /// Whether the port may be skipped if it can't be bound.
    pub optional: bool,
}

/// Everything the listener needs from the configuration.
#[derive(Clone, Debug)]
pub struct Settings {
    /// `<data_dir>/raw/<sensor>`.
    pub sensor_dir: PathBuf,
    /// The segment length.
    pub segment: SegmentLength,
    /// Below this, payload bytes are left out.
    pub min_free_disk: DiskAmount,
    /// The addresses every port binds on.
    pub addresses: Vec<IpAddr>,
    /// Worker threads.
    pub threads: usize,
    /// The TCP ports.
    pub tcp: Vec<PortSettings>,
    /// The UDP ports.
    pub udp: Vec<UdpPort>,
    /// Ports in emulate mode, left to `driveby-emulate`.
    pub skipped: Vec<u16>,
    /// The per-source limits.
    pub limits: limits::Settings,
    /// Bytes kept per connection.
    pub rx_cap: usize,
    /// Bytes read before a connection is closed.
    pub rx_max: u64,
    /// Bytes of a TLS handshake kept.
    pub tls_hello_cap: usize,
    /// Time without data before a connection is closed.
    pub idle_timeout: Duration,
    /// The longest a connection lasts.
    pub total_timeout: Duration,
    /// Payload bytes held in memory.
    pub buffered_bytes_total: usize,
    /// Events waiting for the writer.
    pub record_queue: usize,
    /// Chunk timings kept per connection.
    pub chunk_timeline: usize,
    /// Bytes kept per datagram.
    pub udp_keep: usize,
    /// The configuration file's hash.
    pub config_sha256: String,
    /// The capture level's name.
    pub capture_level: &'static str,
    /// The TLS certificate chain.
    pub tls_certificate: PathBuf,
    /// The TLS key.
    pub tls_key: PathBuf,
    /// Every preset by name (the built-in ones, with the configured ones over them).
    pub presets: BTreeMap<String, Arc<Preset>>,
    /// The router's port forwards (D-078): a forwarded port's preset is chosen by its public port.
    pub forwards: Vec<driveby_config::file::Forward>,
}

/// The built-in presets, with the configured ones over them.
fn all_presets(l: &driveby_config::file::ListenConfig) -> BTreeMap<String, Arc<Preset>> {
    let mut all = presets::built_in();
    for (name, preset) in &l.preset {
        // Validation already proved every configured preset resolves.
        if let Ok(preset) = preset.resolve(name) {
            all.insert(name.clone(), preset);
        }
    }
    all.into_iter()
        .map(|(name, preset)| (name, Arc::new(preset)))
        .collect()
}

fn to_usize(n: u64) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

impl Settings {
    /// The settings of a loaded (so already validated) configuration.
    pub fn new(loaded: &Loaded) -> Settings {
        let config: &Config = &loaded.config;
        let l = &config.listen;
        let all_presets = all_presets(l);
        let mut tcp = Vec::new();
        let mut udp = Vec::new();
        let mut skipped = Vec::new();
        for port in &l.port {
            if port.protocol == Protocol::Udp {
                udp.push(UdpPort {
                    port: port.port,
                    optional: port.optional,
                });
                continue;
            }
            let mode = match port.response.unwrap_or(l.default_response) {
                Response::Emulate => {
                    skipped.push(port.port);
                    continue;
                }
                Response::Silent => Mode::Silent,
                Response::Banner => Mode::Banner,
            };
            let preset = (mode == Mode::Banner)
                .then(|| {
                    // A forwarded port answers as its public port would (D-078).
                    let public = config
                        .network
                        .public_port(false, port.port)
                        .unwrap_or(port.port);
                    let name = port.preset.as_deref().unwrap_or(presets::for_port(public));
                    all_presets.get(name).cloned()
                })
                .flatten();
            tcp.push(PortSettings {
                port: port.port,
                mode,
                preset,
                optional: port.optional,
                catch_all: false,
            });
        }
        if config.sensor.capture_level == CaptureLevel::AllPortsAndCapture {
            // Validation keeps the catch-all port out of the port list and refuses emulate here.
            tcp.push(PortSettings {
                port: l.catch_all.port,
                mode: match l.catch_all.response {
                    Response::Silent => Mode::Silent,
                    Response::Banner | Response::Emulate => Mode::Banner,
                },
                preset: None,
                optional: false,
                catch_all: true,
            });
        }
        let threads = match l.threads {
            0 => std::thread::available_parallelism()
                .map_or(1, std::num::NonZero::get)
                .min(4),
            n => usize::from(n),
        };
        Settings {
            sensor_dir: config
                .storage
                .data_dir
                .join("raw")
                .join(driveby_config::sensor_id(config).as_str()),
            segment: config.storage.segment,
            min_free_disk: config.storage.min_free_disk,
            addresses: l.addresses.clone(),
            threads,
            tcp,
            udp,
            skipped,
            limits: limits::Settings {
                max_connections: l.max_connections,
                per_source: l.max_connections_per_source,
                accept_rate: l.accept_rate_per_source,
                accept_burst: l.accept_burst_per_source,
                udp_rate: l.udp_rate_per_source,
                udp_burst: l.udp_burst_per_source,
                tracked: l.tracked_sources,
            },
            rx_cap: to_usize(l.rx_cap.0),
            rx_max: l.rx_max.0,
            tls_hello_cap: to_usize(l.tls_hello_cap.0),
            idle_timeout: l.idle_timeout.std(),
            total_timeout: l.total_timeout.std(),
            buffered_bytes_total: to_usize(l.buffered_bytes_total.0),
            record_queue: l.record_queue as usize,
            chunk_timeline: l.chunk_timeline as usize,
            udp_keep: to_usize(l.udp_keep.0),
            config_sha256: loaded.sha256.clone(),
            capture_level: config.sensor.capture_level.name(),
            tls_certificate: l.tls_certificate.clone(),
            tls_key: l.tls_key.clone(),
            presets: all_presets,
            forwards: config.network.forward.clone(),
        }
    }

    /// The preset for a catch-all connection that was sent to `port` (spec 06 §4): by the public
    /// port when the router forwards one to it (D-078).
    pub fn preset_for(&self, port: u16) -> Option<Arc<Preset>> {
        let public = driveby_config::file::public_port(&self.forwards, false, port).unwrap_or(port);
        self.presets.get(presets::for_port(public)).cloned()
    }

    /// Whether any port terminates TLS, so the certificate is needed.
    pub fn needs_tls(&self) -> bool {
        let auto = |preset: &Arc<Preset>| preset.tls == driveby_config::presets::TlsMode::Auto;
        self.tcp.iter().any(|p| {
            if p.catch_all {
                // Any preset may be chosen, by the original port.
                p.mode == Mode::Banner && self.presets.values().any(auto)
            } else {
                p.preset.as_ref().is_some_and(auto)
            }
        })
    }

    /// The ports as a `sensor` event lists them.
    pub fn port_info(&self) -> Vec<PortInfo> {
        let tcp = self.tcp.iter().map(|p| PortInfo {
            port: p.port,
            protocol: driveby_record::event::Protocol::Tcp,
            mode: p.mode,
            preset: p.preset.as_ref().map(|p| p.name.clone()),
        });
        let udp = self.udp.iter().map(|p| PortInfo {
            port: p.port,
            protocol: driveby_record::event::Protocol::Udp,
            mode: Mode::Silent,
            preset: None,
        });
        tcp.chain(udp).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_ports_answer_as_their_public_port() {
        let loaded = driveby_config::parse(
            b"[sensor]\nid = \"t\"\ncapture_level = \"all-ports-and-capture\"\n\
              [network]\ncontext = \"forwarded\"\n\
              [[network.forward]]\npublic = 22\nlocal = 922\n\
              [[network.forward]]\npublic = 443\nlocal = 943\n\
              [[listen.port]]\nport = 943\n[[listen.port]]\nport = 9999\n",
        )
        .unwrap();
        let settings = Settings::new(&loaded);
        let preset = |port: u16| {
            settings
                .tcp
                .iter()
                .find(|p| p.port == port)
                .and_then(|p| p.preset.as_ref())
                .map(|p| p.name.clone())
        };
        assert_eq!(preset(943).as_deref(), Some(presets::for_port(443)));
        assert_eq!(preset(9999).as_deref(), Some("generic"));
        // Behind the catch-all, by the original port.
        assert_eq!(
            settings.preset_for(922).map(|p| p.name.clone()).as_deref(),
            Some(presets::for_port(22))
        );
        assert_ne!(presets::for_port(22), "generic");
        assert_ne!(presets::for_port(443), "generic");
    }
}
