//! Every request DriveBy sends (spec 10 §5, D-028, D-071). The only entry point, [`fetch`], takes
//! a [`SourceUrl`], which only the feed catalog builds, so nothing the traffic contains can become a
//! destination. Downloads are HTTPS only, checked against the system's roots, with no proxy;
//! redirects are followed here, three at most, and only to the hosts the catalog entry names; every
//! body has a size cap and every request a timeout.
//!
//! The network itself is a [`Network`]: [`Https`] in the product, a recording fake in the tests,
//! which prove that every request goes to an allowed host.
//!
//! Publishing to an S3-compatible bucket (R-017, D-075) is the one other kind of request: a
//! [`Store`] sends `PUT` and `DELETE` to the bucket the configuration names, never anywhere else.

use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::Duration;

use crate::feeds::catalog::{SourceUrl, host_of};

/// Redirects followed, at most.
pub const MAX_REDIRECTS: usize = 3;
/// How long one download may take, start to end.
const TOTAL_TIMEOUT: Duration = Duration::from_mins(20);
/// How long connecting may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the server may take to start answering.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);
/// The longest header value kept (`ETag`, `Last-Modified`, `Location`).
const MAX_HEADER: usize = 1024;

/// The validators of a previous download, sent so an unchanged file isn't sent again.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Validators {
    /// The `ETag` it had.
    pub etag: Option<String>,
    /// The `Last-Modified` it had.
    pub last_modified: Option<String>,
}

/// A response.
pub struct Reply {
    /// The status code.
    pub status: u16,
    /// `Location`, on a redirect.
    pub location: Option<String>,
    /// The validators to send next time.
    pub validators: Validators,
    /// The body.
    pub body: Box<dyn Read>,
}

/// One GET to an `https://` URL `fetch` has already checked.
pub trait Network {
    /// Sends the request; any status is a reply, not an error.
    fn get(&self, url: &str, validators: &Validators) -> Result<Reply, String>;
}

/// A bucket's network: one signed request to an `https://` URL built from the configuration.
pub trait Store {
    /// Sends `method` (`PUT` or `DELETE`) with `headers` and `body`; returns the status and the
    /// start of the response body (for an error message).
    fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<(u16, String), String>;
}

/// The most of an error response kept for the message.
const MAX_ERROR_BODY: u64 = 4096;

/// Why a download failed.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// A redirect to a host the catalog entry doesn't name.
    NotAllowed(String),
    /// A redirect without a usable `Location`.
    BadRedirect,
    /// More than [`MAX_REDIRECTS`].
    TooManyRedirects,
    /// A status other than 200 or 304.
    Status(u16),
    /// The body passed the cap.
    TooLarge(u64),
    /// The network failed.
    Network(String),
    /// Writing the body failed.
    Write(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NotAllowed(host) => write!(
                f,
                "redirected to {}, which this feed may not reach",
                driveby_config::escape(host)
            ),
            Error::BadRedirect => f.write_str("redirected without a usable address"),
            Error::TooManyRedirects => write!(f, "more than {MAX_REDIRECTS} redirects"),
            Error::Status(code) => write!(f, "the server answered {code}"),
            Error::TooLarge(cap) => write!(f, "larger than the {cap}-byte limit"),
            Error::Network(e) => write!(f, "{}", driveby_config::escape(e)),
            Error::Write(e) => write!(f, "saving it failed: {}", driveby_config::escape(e)),
        }
    }
}

/// What a download got.
#[derive(Debug, PartialEq, Eq)]
pub enum Fetched {
    /// The file hasn't changed since the validators' download.
    NotModified,
    /// The body was written.
    Body {
        /// Its length.
        bytes: u64,
        /// The validators to send next time.
        validators: Validators,
        /// The URL it finally came from.
        url: String,
    },
}

/// Where a redirect goes: an absolute `https://` URL, or a path on the same host.
fn redirect_target(current: &str, location: &str) -> Option<String> {
    if location.starts_with("https://") {
        return host_of(location).map(|_| location.to_owned());
    }
    if location.starts_with('/') && !location.starts_with("//") {
        let host = current
            .strip_prefix("https://")?
            .split(['/', '?', '#'])
            .next()?;
        let url = format!("https://{host}{location}");
        return host_of(&url).map(|_| url);
    }
    None
}

/// Downloads `source` into `out`, at most `max_bytes`.
pub fn fetch(
    net: &dyn Network,
    source: &SourceUrl,
    validators: &Validators,
    max_bytes: u64,
    out: &mut dyn Write,
) -> Result<Fetched, Error> {
    let allowed = |url: &str| -> Result<(), Error> {
        let host = host_of(url).ok_or(Error::BadRedirect)?;
        if source.hosts().contains(&host) {
            Ok(())
        } else {
            Err(Error::NotAllowed(host))
        }
    };
    let mut url = source.as_str().to_owned();
    for _ in 0..=MAX_REDIRECTS {
        allowed(&url)?;
        let reply = net.get(&url, validators).map_err(Error::Network)?;
        match reply.status {
            200 => {
                let mut body = reply.body.take(max_bytes.saturating_add(1));
                let bytes = io::copy(&mut body, out).map_err(|e| Error::Network(e.to_string()))?;
                if bytes > max_bytes {
                    return Err(Error::TooLarge(max_bytes));
                }
                out.flush().map_err(|e| Error::Write(e.to_string()))?;
                return Ok(Fetched::Body {
                    bytes,
                    validators: reply.validators,
                    url,
                });
            }
            304 => return Ok(Fetched::NotModified),
            301 | 302 | 303 | 307 | 308 => {
                let location = reply.location.ok_or(Error::BadRedirect)?;
                url = redirect_target(&url, &location).ok_or(Error::BadRedirect)?;
            }
            code => return Err(Error::Status(code)),
        }
    }
    Err(Error::TooManyRedirects)
}

/// Where Linux distributions keep the CA bundle (Debian and Ubuntu, Fedora and RHEL, openSUSE,
/// Alpine), after `$SSL_CERT_FILE`.
const BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// The system's root certificates.
fn system_roots() -> Result<Vec<ureq::tls::Certificate<'static>>, String> {
    let from_env = std::env::var_os("SSL_CERT_FILE").map(std::path::PathBuf::from);
    let candidates = from_env
        .into_iter()
        .chain(BUNDLES.iter().map(std::path::PathBuf::from));
    for path in candidates {
        let Ok(pem) = std::fs::read(&path) else {
            continue;
        };
        let certs: Vec<_> = ureq::tls::parse_pem(&pem)
            .filter_map(|item| match item {
                Ok(ureq::tls::PemItem::Certificate(c)) => Some(c.to_owned()),
                _ => None,
            })
            .collect();
        if !certs.is_empty() {
            return Ok(certs);
        }
    }
    Err(
        "no CA certificates found: install the ca-certificates package, or set SSL_CERT_FILE"
            .to_owned(),
    )
}

/// The real network: HTTPS through `ureq` and rustls (ring), the system's roots, no proxy.
pub struct Https {
    agent: ureq::Agent,
}

impl Https {
    /// A client sending `user_agent` (empty: the library's own).
    pub fn new(user_agent: &str) -> Result<Https, String> {
        let roots = system_roots()?;
        // The provider D-023 chose; the downloads are public data, so post-quantum key exchange
        // (which ring lacks, D-057) protects nothing here.
        #[allow(
            deprecated,
            reason = "the ring provider is the one D-023 chose; see D-057"
        )]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .root_certs(ureq::tls::RootCerts::new_with_certs(&roots))
            .unversioned_rustls_crypto_provider(provider)
            .build();
        let mut config = ureq::Agent::config_builder()
            .https_only(true)
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(TOTAL_TIMEOUT))
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_recv_response(Some(RESPONSE_TIMEOUT))
            .tls_config(tls);
        if !user_agent.is_empty() {
            config = config.user_agent(user_agent);
        }
        #[allow(
            clippy::disallowed_methods,
            reason = "the one place DriveBy builds an HTTP client (spec 10 §5)"
        )]
        let agent = ureq::Agent::new_with_config(config.build());
        Ok(Https { agent })
    }
}

fn header(response: &ureq::http::Response<ureq::Body>, name: &str) -> Option<String> {
    let value = response.headers().get(name)?.to_str().ok()?;
    (value.len() <= MAX_HEADER).then(|| value.to_owned())
}

impl Store for Https {
    fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<(u16, String), String> {
        let mut request = ureq::http::Request::builder().method(method).uri(url);
        for (name, value) in headers {
            request = request.header(name.as_str(), value.as_str());
        }
        let request = request.body(body.to_vec()).map_err(|e| e.to_string())?;
        #[allow(
            clippy::disallowed_methods,
            reason = "the one place DriveBy sends a request to a bucket (spec 12 §7)"
        )]
        let response = self.agent.run(request).map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        let mut text = String::new();
        let _ = response
            .into_body()
            .into_reader()
            .take(MAX_ERROR_BODY)
            .read_to_string(&mut text);
        Ok((status, text))
    }
}

impl Network for Https {
    fn get(&self, url: &str, validators: &Validators) -> Result<Reply, String> {
        #[allow(
            clippy::disallowed_methods,
            reason = "the one place DriveBy sends a request (spec 10 §5)"
        )]
        let mut request = self.agent.get(url);
        if let Some(etag) = &validators.etag {
            request = request.header("If-None-Match", etag);
        }
        if let Some(modified) = &validators.last_modified {
            request = request.header("If-Modified-Since", modified);
        }
        let response = request.call().map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        let location = header(&response, "location");
        let validators = Validators {
            etag: header(&response, "etag"),
            last_modified: header(&response, "last-modified"),
        };
        Ok(Reply {
            status,
            location,
            validators,
            body: Box::new(response.into_body().into_reader()),
        })
    }
}

#[cfg(test)]
pub mod fake {
    //! A recording fake network for tests: it serves what it was given and remembers every URL it
    //! was asked for.

    use std::cell::RefCell;
    use std::collections::BTreeMap;

    use super::{Network, Reply, Validators};

    /// What the fake answers for a URL.
    #[derive(Clone, Debug)]
    pub enum Answer {
        /// 200 with this body and `ETag`.
        Body(Vec<u8>, Option<String>),
        /// A redirect.
        Redirect(u16, String),
        /// Another status.
        Status(u16),
    }

    /// The fake.
    #[derive(Default)]
    pub struct Fake {
        /// The answers, by URL; anything else is a 404.
        pub answers: BTreeMap<String, Answer>,
        /// Every URL asked for, in order.
        pub asked: RefCell<Vec<String>>,
    }

    impl Network for Fake {
        fn get(&self, url: &str, validators: &Validators) -> Result<Reply, String> {
            self.asked.borrow_mut().push(url.to_owned());
            let empty = || Box::new(std::io::empty()) as Box<dyn std::io::Read>;
            Ok(match self.answers.get(url) {
                Some(Answer::Body(_, Some(etag))) if validators.etag.as_ref() == Some(etag) => {
                    Reply {
                        status: 304,
                        location: None,
                        validators: Validators::default(),
                        body: empty(),
                    }
                }
                Some(Answer::Body(bytes, etag)) => Reply {
                    status: 200,
                    location: None,
                    validators: Validators {
                        etag: etag.clone(),
                        last_modified: None,
                    },
                    body: Box::new(std::io::Cursor::new(bytes.clone())),
                },
                Some(Answer::Redirect(status, to)) => Reply {
                    status: *status,
                    location: Some(to.clone()),
                    validators: Validators::default(),
                    body: empty(),
                },
                Some(Answer::Status(status)) => Reply {
                    status: *status,
                    location: None,
                    validators: Validators::default(),
                    body: empty(),
                },
                None => Reply {
                    status: 404,
                    location: None,
                    validators: Validators::default(),
                    body: empty(),
                },
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use driveby_config::file::FeedsConfig;

    use super::fake::{Answer, Fake};
    use super::*;
    use crate::feeds::catalog;

    fn source(name: &str) -> SourceUrl {
        let (feeds, _) = catalog::all(&FeedsConfig::default());
        let feed = feeds.into_iter().find(|f| f.name == name).unwrap();
        feed.sources(0).remove(0)
    }

    fn get(fake: &Fake, src: &SourceUrl, cap: u64) -> Result<(Fetched, Vec<u8>), Error> {
        let mut out = Vec::new();
        fetch(fake, src, &Validators::default(), cap, &mut out).map(|f| (f, out))
    }

    #[test]
    fn downloads_and_follows_allowed_redirects() {
        let src = source("digitalocean");
        let mut fake = Fake::default();
        fake.answers.insert(
            "https://digitalocean.com/geo/google.csv".into(),
            Answer::Redirect(301, "https://www.digitalocean.com/geo/google.csv".into()),
        );
        fake.answers.insert(
            "https://www.digitalocean.com/geo/google.csv".into(),
            Answer::Redirect(302, "/geo/v2.csv".into()),
        );
        fake.answers.insert(
            "https://www.digitalocean.com/geo/v2.csv".into(),
            Answer::Body(b"192.0.2.0/24,NL,,,\n".to_vec(), Some("\"e1\"".into())),
        );
        let (fetched, body) = get(&fake, &src, 1000).unwrap();
        assert_eq!(body, b"192.0.2.0/24,NL,,,\n");
        assert_eq!(
            fetched,
            Fetched::Body {
                bytes: 19,
                validators: Validators {
                    etag: Some("\"e1\"".into()),
                    last_modified: None
                },
                url: "https://www.digitalocean.com/geo/v2.csv".into()
            }
        );
        // The validators come back: unchanged.
        let mut out = Vec::new();
        let again = Validators {
            etag: Some("\"e1\"".into()),
            last_modified: None,
        };
        assert_eq!(
            fetch(&fake, &src, &again, 1000, &mut out),
            Ok(Fetched::NotModified)
        );
    }

    #[test]
    fn refuses_redirects_elsewhere_and_never_asks_there() {
        let src = source("tor-exits");
        for location in [
            "https://evil.example/x",
            "http://check.torproject.org/plain",
            "//evil.example/x",
            "https://check.torproject.org@evil.example/",
            "ftp://check.torproject.org/",
            "relative/path",
            "https://check.torproject.org\r\nHost: evil.example/",
        ] {
            let mut fake = Fake::default();
            fake.answers
                .insert(src.as_str().into(), Answer::Redirect(302, location.into()));
            assert!(get(&fake, &src, 100).is_err(), "{location}");
            assert_eq!(fake.asked.borrow().as_slice(), [src.as_str()], "{location}");
        }
        let mut fake = Fake::default();
        fake.answers.insert(
            src.as_str().into(),
            Answer::Redirect(302, "https://evil.example/x".into()),
        );
        assert_eq!(
            get(&fake, &src, 100).unwrap_err(),
            Error::NotAllowed("evil.example".into())
        );
    }

    #[test]
    fn redirect_loops_and_large_bodies_stop() {
        let src = source("tor-exits");
        let mut fake = Fake::default();
        fake.answers.insert(
            src.as_str().into(),
            Answer::Redirect(307, src.as_str().into()),
        );
        assert_eq!(get(&fake, &src, 100).unwrap_err(), Error::TooManyRedirects);
        assert_eq!(fake.asked.borrow().len(), MAX_REDIRECTS + 1);
        let mut fake = Fake::default();
        fake.answers
            .insert(src.as_str().into(), Answer::Body(vec![b'1'; 101], None));
        assert_eq!(get(&fake, &src, 100).unwrap_err(), Error::TooLarge(100));
        assert!(get(&fake, &src, 101).is_ok());
        let mut fake = Fake::default();
        fake.answers
            .insert(src.as_str().into(), Answer::Status(503));
        assert_eq!(get(&fake, &src, 100).unwrap_err(), Error::Status(503));
    }

    #[test]
    fn the_client_builds_with_the_system_roots() {
        // No request is sent: building the client only reads the CA bundle.
        if system_roots().is_ok() {
            assert!(Https::new("").is_ok());
            assert!(Https::new("lab-sensor/1").is_ok());
        }
    }
}
