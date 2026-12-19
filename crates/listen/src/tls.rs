//! TLS termination in banner mode (spec 06 §3 step 2): `rustls` (with `ring`) completes the
//! handshake with the instance's self-signed certificate, while every raw byte received during the
//! handshake is kept (up to `tls_hello_cap`) for the reporter's fingerprints. Afterwards the
//! decrypted bytes are recorded and answered exactly as in plain text. The listener drives
//! `rustls` by hand, so no adapter crate is needed.

use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Arc;

use driveby_config::presets::Preset;
use driveby_record::event::{Close, Tls, TlsError};
use rustls::ServerConnection;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpStream;

use crate::banner::Script;
use crate::conn::Session;

/// The one ALPN protocol offered (spec 06 §3).
const ALPN: &[u8] = b"http/1.1";

/// What a TLS session's own buffers are counted as against `buffered_bytes_total` (D-057): a
/// `rustls` server connection holds about one record (16 KiB) in and out, plus its state.
const TLS_STATE: u32 = 32 * 1024;

/// Loads the certificate chain and key and builds the server configuration: TLS 1.2 and 1.3, the
/// `ring` provider's cipher suites, ALPN `http/1.1` only, no client authentication. The key file
/// must not be readable by group or others.
pub fn server_config(certificate: &Path, key: &Path) -> Result<Arc<rustls::ServerConfig>, String> {
    let shown = |p: &Path| driveby_config::escape(&p.display().to_string());
    let key_file = std::fs::File::open(key).map_err(|e| format!("{}: {e}", shown(key)))?;
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &key_file
            .metadata()
            .map_err(|e| format!("{}: {e}", shown(key)))?
            .permissions(),
    );
    if mode & 0o077 != 0 {
        return Err(format!(
            "{}: the TLS key is readable by others (mode {:o}); make it 0600",
            shown(key),
            mode & 0o777
        ));
    }
    let mut pem = Vec::new();
    key_file
        .take(1 << 20)
        .read_to_end(&mut pem)
        .map_err(|e| format!("{}: {e}", shown(key)))?;
    let key_der =
        PrivateKeyDer::from_pem_slice(&pem).map_err(|e| format!("{}: {e}", shown(key)))?;
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(certificate)
        .map_err(|e| format!("{}: {e}", shown(certificate)))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", shown(certificate)))?;
    if chain.is_empty() {
        return Err(format!(
            "{}: no certificate in the file",
            shown(certificate)
        ));
    }
    // `ring` cross-compiles to the static musl targets more simply than `aws-lc-rs` (D-023).
    // rustls 0.23.48 deprecated its provider for lacking post-quantum key exchange, which a
    // honeypot's handshake doesn't need (D-057).
    #[allow(
        deprecated,
        reason = "the ring provider is the one D-023 chose; see D-057"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(chain, key_der)
        .map_err(|e| format!("{}: {e}", shown(certificate)))?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    Ok(Arc::new(config))
}

fn classify(error: &rustls::Error) -> TlsError {
    match error {
        rustls::Error::AlertReceived(_) => TlsError::Alert,
        rustls::Error::PeerIncompatible(_) | rustls::Error::NoApplicationProtocol => {
            TlsError::NoSharedCipher
        }
        rustls::Error::InvalidMessage(_)
        | rustls::Error::PeerMisbehaved(_)
        | rustls::Error::InappropriateMessage { .. }
        | rustls::Error::InappropriateHandshakeMessage { .. }
        | rustls::Error::DecryptError => TlsError::BadHello,
        _ => TlsError::Other,
    }
}

/// Sends whatever `rustls` has queued (handshake messages, alerts, or encrypted replies).
async fn flush(
    conn: &mut ServerConnection,
    stream: &TcpStream,
    session: &mut Session<'_>,
) -> Result<(), Close> {
    let mut out = Vec::new();
    while conn.wants_write() {
        if conn.write_tls(&mut out).is_err() {
            return Err(Close::Error);
        }
    }
    if out.is_empty() {
        Ok(())
    } else {
        session.write_all(stream, &out).await
    }
}

/// Feeds received bytes to `rustls`; returns its error, if any.
fn feed(conn: &mut ServerConnection, mut data: &[u8]) -> Result<(), rustls::Error> {
    let mut stuck = false;
    while !data.is_empty() {
        match conn.read_tls(&mut data) {
            Ok(0) => break,
            Ok(_) => stuck = false,
            // Its buffer is full: process what it has, then try once more.
            Err(_) if !stuck => stuck = true,
            Err(_) => return Err(rustls::Error::General("buffer full".to_owned())),
        }
        conn.process_new_packets()?;
    }
    conn.process_new_packets().map(|_| ())
}

/// Serves a connection whose first byte started a TLS handshake.
pub(crate) async fn serve(
    stream: &TcpStream,
    session: &mut Session<'_>,
    preset: &Preset,
    config: Arc<rustls::ServerConfig>,
) -> Close {
    let close = handshake(stream, session, config).await;
    match close {
        Ok(conn) => application(stream, session, preset, conn).await,
        Err(close) => close,
    }
}

/// Runs the handshake, keeping its raw bytes. Fills in `session.tls`.
async fn handshake(
    stream: &TcpStream,
    session: &mut Session<'_>,
    config: Arc<rustls::ServerConfig>,
) -> Result<ServerConnection, Close> {
    let cap = session.shared.settings.tls_hello_cap;
    session.reserve_scratch(TLS_STATE).await?;
    session.tls = Some(Tls::default());
    let Ok(mut conn) = ServerConnection::new(config) else {
        return Err(fail(session, TlsError::Other));
    };
    let mut buffer = [0u8; 4096];
    while conn.is_handshaking() {
        if let Err(close) = flush(&mut conn, stream, session).await {
            return Err(fail_with(session, close, TlsError::PeerClosed));
        }
        let n = match session.read(stream, &mut buffer).await {
            Ok(Some(n)) => n,
            Ok(None) => continue,
            Err(Close::Shutdown) => return Err(Close::Shutdown),
            Err(close @ (Close::Idle | Close::Total)) => {
                return Err(fail_with(session, close, TlsError::Timeout));
            }
            Err(Close::Memory) => return Err(Close::Memory),
            Err(_) => return Err(fail(session, TlsError::PeerClosed)),
        };
        let data = buffer.get(..n).unwrap_or_default();
        let kept = session.tls.as_ref().map_or(0, |t| t.hello.0.len());
        if let Some(tls) = &mut session.tls {
            tls.hello_len += n as u64;
        }
        if kept + n > cap {
            return Err(fail(session, TlsError::HelloTooLarge));
        }
        session.reserve(n).await?;
        if let Some(tls) = &mut session.tls {
            tls.hello.0.extend_from_slice(data);
        }
        if let Err(error) = feed(&mut conn, data) {
            // Send the alert `rustls` prepared, if the client still listens.
            let _ = flush(&mut conn, stream, session).await;
            return Err(fail(session, classify(&error)));
        }
    }
    flush(&mut conn, stream, session).await?;
    if let Some(tls) = &mut session.tls {
        tls.established = true;
        tls.version = conn
            .protocol_version()
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        tls.cipher = conn
            .negotiated_cipher_suite()
            .and_then(|s| s.suite().as_str())
            .map(str::to_owned);
        // Only ever the one protocol offered.
        tls.alpn = conn
            .alpn_protocol()
            .filter(|p| *p == ALPN)
            .map(|_| String::from_utf8_lossy(ALPN).into_owned());
        tls.sni = conn.server_name().map(str::to_owned);
    }
    Ok(conn)
}

fn fail(session: &mut Session<'_>, error: TlsError) -> Close {
    fail_with(session, Close::Tls, error)
}

fn fail_with(session: &mut Session<'_>, close: Close, error: TlsError) -> Close {
    if let Some(tls) = &mut session.tls {
        tls.error = Some(error);
    }
    if matches!(close, Close::Idle | Close::Total) {
        Close::Tls
    } else {
        close
    }
}

/// After the handshake: decrypted bytes are recorded and answered like plain text.
async fn application(
    stream: &TcpStream,
    session: &mut Session<'_>,
    preset: &Preset,
    mut conn: ServerConnection,
) -> Close {
    let mut script = Script::new(preset);
    let mut buffer = [0u8; 4096];
    let mut plain = [0u8; 4096];
    loop {
        // Everything already decrypted first (it may have arrived with the handshake).
        loop {
            match conn.reader().read(&mut plain) {
                Ok(0) => return Close::PeerClosed,
                Ok(n) => {
                    let data = plain.get(..n).unwrap_or_default();
                    if let Err(close) = session.received(data).await {
                        return close;
                    }
                    let answer = script.received(data);
                    for reply in &answer.replies {
                        if conn.writer().write_all(reply).is_err() {
                            return Close::Error;
                        }
                        session.tx_len += reply.len() as u64;
                    }
                    session.replies = script.sent();
                    if let Err(close) = flush(&mut conn, stream, session).await {
                        return close;
                    }
                    if answer.close {
                        conn.send_close_notify();
                        let _ = flush(&mut conn, stream, session).await;
                        return Close::Replied;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => return Close::PeerClosed,
            }
        }
        let n = match session.read(stream, &mut buffer).await {
            Ok(Some(n)) => n,
            Ok(None) => continue,
            Err(close) => return close,
        };
        if feed(&mut conn, buffer.get(..n).unwrap_or_default()).is_err() {
            let _ = flush(&mut conn, stream, session).await;
            return Close::Error;
        }
        if let Err(close) = flush(&mut conn, stream, session).await {
            return close;
        }
    }
}
