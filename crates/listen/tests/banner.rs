//! Banner mode and TLS termination for real (spec 06 §3–4, spec 18 §4): fixed bytes driven by
//! framing, greetings, and TLS handshakes from a real client, with every record checked.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use common::{Listener, conn_with, conns, free_port, temp_dir};
use driveby_config::presets::built_in;
use driveby_record::event::{Close, Mode, TlsError};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

/// Ports with named presets, all banner mode.
struct Ports {
    http: u16,
    telnet: u16,
    generic: u16,
    raw_tls: u16,
}

fn start(test: &str, extra: &str) -> (Listener, Ports) {
    let ports = Ports {
        http: free_port(),
        telnet: free_port(),
        generic: free_port(),
        raw_tls: free_port(),
    };
    let entries = format!(
        r#"[[listen.port]]
port = {}
preset = "http"
[[listen.port]]
port = {}
preset = "telnet"
[[listen.port]]
port = {}
preset = "generic"
[[listen.port]]
port = {}
preset = "notls"
[listen.preset.notls]
framing = "chunk"
replies = ['ok\n']
tls = "off""#,
        ports.http, ports.telnet, ports.generic, ports.raw_tls
    );
    let listener = Listener::start_with(test, extra, "banner", &entries);
    (listener, ports)
}

fn connect(port: u16) -> TcpStream {
    let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s
}

fn read_exact_len(stream: &mut TcpStream, n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf).unwrap();
    buf
}

#[test]
fn http_gets_a_404_and_the_connection_closes() {
    let (listener, ports) = start("http", "");
    let presets = built_in();
    let reply = presets["http"].replies[0].clone();
    let mut s = connect(ports.http);
    s.write_all(b"GET /wp-login.php HTTP/1.1\r\nHost: </script>\r\n\r\n")
        .unwrap();
    let mut back = Vec::new();
    s.read_to_end(&mut back).unwrap();
    assert_eq!(back, reply);
    let (status, _, events) = listener.stop();
    assert!(status.success());
    let c = conn_with(&events, b"GET /wp-login.php");
    assert_eq!((c.mode, c.preset.as_deref()), (Mode::Banner, Some("http")));
    assert_eq!(
        (c.replies, c.tx_len, c.close),
        (1, reply.len() as u64, Close::Replied)
    );
    assert!(c.tls.is_none());
}

#[test]
fn telnet_greets_and_answers_each_line() {
    let (listener, ports) = start("telnet", "");
    let mut s = connect(ports.telnet);
    assert_eq!(read_exact_len(&mut s, 9), b"\r\nlogin: ");
    s.write_all(b"root\r\n").unwrap();
    assert_eq!(read_exact_len(&mut s, 10), b"Password: ");
    s.write_all(b"xc3511\r\n").unwrap();
    let failed = b"\r\nLogin incorrect\r\n\r\nlogin: ";
    assert_eq!(read_exact_len(&mut s, failed.len()), failed);
    s.shutdown(Shutdown::Write).unwrap();
    let _ = s.read_to_end(&mut Vec::new());
    let (_, _, events) = listener.stop();
    let c = conn_with(&events, b"root\r\n");
    assert_eq!(c.rx.0, b"root\r\nxc3511\r\n");
    assert!(c.greeted);
    assert_eq!(c.replies, 2);
    assert_eq!(c.tx_len, (9 + 10 + failed.len()) as u64);
    assert_eq!(c.close, Close::PeerClosed);
}

#[test]
fn generic_waits_and_says_nothing() {
    let (listener, ports) = start("generic", "idle_timeout = \"2s\"");
    let mut s = connect(ports.generic);
    s.set_read_timeout(Some(Duration::from_millis(1500)))
        .unwrap();
    assert!(s.read(&mut [0u8; 16]).is_err(), "generic sent something");
    s.write_all(b"\x00\x01binary").unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut back = Vec::new();
    s.read_to_end(&mut back).unwrap();
    assert_eq!(back, Vec::<u8>::new());
    let (_, _, events) = listener.stop();
    let c = conn_with(&events, b"\x00\x01binary");
    assert_eq!((c.tx_len, c.greeted, c.replies), (0, false, 0));
}

#[derive(Debug)]
struct AcceptAnything;

impl rustls::client::danger::ServerCertVerifier for AcceptAnything {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn client(
    versions: &[&'static rustls::SupportedProtocolVersion],
    alpn: &[&[u8]],
) -> Arc<rustls::ClientConfig> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnything))
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(config)
}

/// A TLS request through a real client; returns the decrypted response.
fn tls_request(port: u16, config: Arc<rustls::ClientConfig>, sni: &str, request: &[u8]) -> Vec<u8> {
    let name = ServerName::try_from(sni.to_owned()).unwrap();
    let mut conn = rustls::ClientConnection::new(config, name).unwrap();
    let mut sock = connect(port);
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(request).unwrap();
    let mut back = Vec::new();
    let _ = tls.read_to_end(&mut back);
    back
}

#[test]
fn tls_is_terminated_and_the_handshake_recorded() {
    let (listener, ports) = start("tls", "");
    let presets = built_in();
    let back = tls_request(
        ports.http,
        client(&[&rustls::version::TLS13], &[b"h2", b"http/1.1"]),
        "example.com",
        b"GET /tls13 HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );
    assert_eq!(back, presets["http"].replies[0]);
    let back12 = tls_request(
        ports.http,
        client(&[&rustls::version::TLS12], &[]),
        "www.example.org",
        b"GET /tls12 HTTP/1.1\r\n\r\n",
    );
    assert_eq!(back12, presets["http"].replies[0]);
    let (_, _, events) = listener.stop();

    let c = conn_with(&events, b"GET /tls13");
    let tls = c.tls.as_ref().unwrap();
    assert!(tls.established);
    assert_eq!(tls.version.as_deref(), Some("TLSv1_3"));
    assert_eq!(tls.alpn.as_deref(), Some("http/1.1"));
    assert_eq!(tls.sni.as_deref(), Some("example.com"));
    assert_eq!(tls.error, None);
    // The raw ClientHello: a handshake record holding a ClientHello message.
    assert_eq!(&tls.hello.0[..1], &[0x16]);
    assert_eq!(tls.hello.0[5], 0x01);
    assert!(tls.hello_len >= tls.hello.0.len() as u64);
    assert_eq!((c.replies, c.close), (1, Close::Replied));
    assert!(c.rx.0.ends_with(b"\r\n\r\n"));

    let c12 = conn_with(&events, b"GET /tls12");
    let tls12 = c12.tls.as_ref().unwrap();
    assert_eq!(tls12.version.as_deref(), Some("TLSv1_2"));
    assert_eq!(tls12.alpn, None);
    assert_eq!(tls12.sni.as_deref(), Some("www.example.org"));
    assert!(tls12.cipher.as_deref().unwrap().starts_with("TLS_ECDHE_"));
}

#[test]
fn broken_and_oversized_handshakes_are_recorded_as_failures() {
    let (listener, ports) = start("bad-tls", "tls_hello_cap = \"1KiB\"");
    // A handshake record of garbage.
    let mut s = connect(ports.http);
    s.write_all(b"\x16\x03\x01\x00\x10garbage-garbage!")
        .unwrap();
    let _ = s.read_to_end(&mut Vec::new());
    // A record that claims 16 KiB and keeps coming.
    let mut s = connect(ports.http);
    let _ = s.write_all(b"\x16\x03\x01\x40\x00");
    let _ = s.write_all(&[0x01; 4000]);
    let _ = s.read_to_end(&mut Vec::new());
    // A ClientHello offering only an ALPN protocol the listener doesn't speak.
    let name = ServerName::try_from("example.com").unwrap();
    let mut conn =
        rustls::ClientConnection::new(client(&[&rustls::version::TLS13], &[b"acme-tls/1"]), name)
            .unwrap();
    let mut sock = connect(ports.http);
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    assert!(tls.write_all(b"x").is_err());
    let (_, _, events) = listener.stop();
    let errors: Vec<(Option<TlsError>, Close, u64)> = conns(&events)
        .iter()
        .filter_map(|c| c.tls.as_ref().map(|t| (t.error, c.close, t.hello_len)))
        .collect();
    assert!(
        errors.contains(&(Some(TlsError::BadHello), Close::Tls, 21)),
        "{errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|(e, c, len)| *e == Some(TlsError::HelloTooLarge)
                && *c == Close::Tls
                && *len > 1024),
        "{errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|(e, _, _)| *e == Some(TlsError::NoSharedCipher)),
        "{errors:?}"
    );
    for c in conns(&events).iter().filter(|c| c.tls.is_some()) {
        assert!(c.tls.as_ref().unwrap().hello.0.len() <= 1024);
        assert!(!c.tls.as_ref().unwrap().established);
    }
}

#[test]
fn a_port_with_tls_off_records_the_hello_as_data() {
    let (listener, ports) = start("tls-off", "");
    let mut s = connect(ports.raw_tls);
    let hello = b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00";
    s.write_all(hello).unwrap();
    assert_eq!(read_exact_len(&mut s, 3), b"ok\n");
    s.shutdown(Shutdown::Write).unwrap();
    let _ = s.read_to_end(&mut Vec::new());
    let (_, _, events) = listener.stop();
    let c = conn_with(&events, hello);
    assert!(c.tls.is_none());
    assert_eq!(c.replies, 1);
}

#[test]
fn banner_mode_without_a_certificate_is_a_configuration_error() {
    let dir = temp_dir("no-cert");
    let port = free_port();
    let path = dir.join("driveby.toml");
    std::fs::write(
        &path,
        format!(
            "[storage]\ndata_dir = \"{}\"\n[listen]\naddresses = [\"127.0.0.1\"]\ntls_certificate = \"{}/missing.pem\"\ntls_key = \"{}/missing.key\"\n[[listen.port]]\nport = {port}\n",
            dir.join("data").display(),
            dir.display(),
            dir.display()
        ),
    )
    .unwrap();
    let out = std::process::Command::new(common::bin())
        .arg("--config")
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("TLS certificate"));
    // A key readable by others is refused too.
    common::prepare_tls(&dir);
    std::fs::set_permissions(
        dir.join("key.pem"),
        std::os::unix::fs::PermissionsExt::from_mode(0o644),
    )
    .unwrap();
    let text = std::fs::read_to_string(&path)
        .unwrap()
        .replace("missing.pem", "cert.pem")
        .replace("missing.key", "key.pem");
    std::fs::write(&path, text).unwrap();
    let out = std::process::Command::new(common::bin())
        .arg("--config")
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("readable by others"));
}

#[test]
fn many_tls_sessions_stay_within_memory() {
    // Hanging TLS sessions, each counted against a small buffered_bytes_total: once it is spent,
    // further handshakes wait a second and are closed with `close = "memory"`.
    let (listener, ports) = start(
        "tls-flood",
        "max_connections = 1024\nmax_connections_per_source = 1024\naccept_rate_per_source = 100000\naccept_burst_per_source = 100000\nbuffered_bytes_total = \"4MiB\"\nidle_timeout = \"4s\"\ntotal_timeout = \"5s\"",
    );
    let pid = listener.child.id();
    let mut handles = Vec::new();
    for _ in 0..8 {
        let port = ports.http;
        handles.push(std::thread::spawn(move || {
            let mut open = Vec::new();
            for i in 0..40 {
                let name = ServerName::try_from("example.com").unwrap();
                let mut conn =
                    rustls::ClientConnection::new(client(&[&rustls::version::TLS13], &[]), name)
                        .unwrap();
                let mut sock = connect(port);
                sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                // Complete the handshake, then send a partial request and hang.
                let ok = {
                    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
                    tls.write_all(format!("GET /{i} HTTP/1.1\r\n").as_bytes())
                        .is_ok()
                };
                if ok {
                    open.push((conn, sock));
                }
            }
            std::thread::sleep(Duration::from_secs(2));
            open.len()
        }));
    }
    let mut peak = 0;
    for _ in 0..40 {
        peak = peak.max(common::rss_kib(pid));
        std::thread::sleep(Duration::from_millis(50));
    }
    let completed: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
    std::thread::sleep(Duration::from_secs(5));
    let (status, log, events) = listener.stop();
    assert!(status.success(), "{log}");
    let tls_conns: Vec<_> = conns(&events)
        .into_iter()
        .filter(|c| c.tls.is_some())
        .collect();
    let memory = conns(&events)
        .iter()
        .filter(|c| c.close == Close::Memory)
        .count();
    // 4 MiB / 32 KiB = 128 sessions at a time; the rest were refused for memory.
    assert!(memory > 0, "no session was refused for memory");
    assert!(peak < 128 * 1024, "peak resident memory {peak} KiB");
    eprintln!(
        "tls flood: 320 clients, {completed} handshakes completed, {} TLS records, {memory} closed for memory, peak RSS {peak} KiB",
        tls_conns.len()
    );
}
