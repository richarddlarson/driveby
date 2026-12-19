//! Publishing to an S3-compatible bucket (spec 12 §7, D-075): Amazon S3, Cloudflare R2, Backblaze
//! B2, `MinIO`. Requests are signed with AWS Signature Version 4, written here with `sha2` (HMAC is
//! a few lines), and sent through [`crate::egress::Store`].
//!
//! What was uploaded is remembered in `state/publish/s3.json` (each key's SHA-256), so a run sends
//! only the files that changed, and deletes from the bucket only the keys DriveBy put there. The
//! bucket is never listed. UI files go first and the index and manifest last, so a page is never
//! there before what it loads.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use driveby_config::file::S3Config;
use driveby_record::Micros;
use sha2::{Digest as _, Sha256};

use crate::egress::Store;
use crate::rawdir::hex;

/// HMAC-SHA256 (RFC 2104).
pub fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block.map(|b| b ^ 0x36));
    inner.update(message);
    let mut outer = Sha256::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

/// A key's path in a URL: every byte but the unreserved ones and `/` percent-encoded.
pub fn uri_encode(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// The credentials: an access key id and its secret.
pub struct Credentials {
    /// The access key id.
    pub id: String,
    /// The secret.
    pub secret: String,
}

impl Credentials {
    /// From a key file: the id on the first line, the secret on the second.
    pub fn read(path: &Path) -> Result<Credentials, String> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            format!(
                "{}: {e}",
                driveby_config::escape(&path.display().to_string())
            )
        })?;
        let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
        let (Some(id), Some(secret)) = (lines.next(), lines.next()) else {
            return Err(
                "the key file needs the access key id and the secret, one per line".to_owned(),
            );
        };
        let plain =
            |s: &str| (1..=256).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic());
        if !plain(id) || !plain(secret) {
            return Err("the key file's lines are not an access key id and a secret".to_owned());
        }
        Ok(Credentials {
            id: id.to_owned(),
            secret: secret.to_owned(),
        })
    }
}

/// One request to sign.
pub struct Request<'a> {
    /// `PUT`, `DELETE`, `GET`.
    pub method: &'a str,
    /// The path, already encoded.
    pub path: &'a str,
    /// The headers to sign besides `host`, `x-amz-content-sha256`, and `x-amz-date`: lower-case
    /// names.
    pub headers: &'a [(&'a str, &'a str)],
    /// The host.
    pub host: &'a str,
    /// The body's SHA-256, in hex.
    pub body_hash: &'a str,
    /// `YYYYMMDDTHHMMSSZ`.
    pub date: &'a str,
    /// The region.
    pub region: &'a str,
}

/// The `Authorization` header for `request` (AWS Signature Version 4, service `s3`, no query).
pub fn authorization(request: &Request<'_>, credentials: &Credentials) -> String {
    let mut headers: Vec<(&str, &str)> = vec![
        ("host", request.host),
        ("x-amz-content-sha256", request.body_hash),
        ("x-amz-date", request.date),
    ];
    headers.extend_from_slice(request.headers);
    headers.sort_unstable();
    let canonical_headers = headers.iter().fold(String::new(), |mut s, (n, v)| {
        let _ = writeln!(s, "{n}:{}", v.trim());
        s
    });
    let signed: Vec<&str> = headers.iter().map(|(n, _)| *n).collect();
    let signed = signed.join(";");
    let canonical = format!(
        "{}\n{}\n\n{canonical_headers}\n{signed}\n{}",
        request.method, request.path, request.body_hash
    );
    let day = request.date.get(..8).unwrap_or_default();
    let scope = format!("{day}/{}/s3/aws4_request", request.region);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        request.date,
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let key = [day, request.region, "s3", "aws4_request"].iter().fold(
        format!("AWS4{}", credentials.secret).into_bytes(),
        |k, part| hmac(&k, part.as_bytes()).to_vec(),
    );
    let signature = hex(&hmac(&key, to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",
        credentials.id
    )
}

/// The content type a file is served with.
fn content_type(key: &str) -> &'static str {
    match Path::new(key).extension().and_then(|e| e.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json",
        _ => "application/octet-stream",
    }
}

/// How long a file may be cached: the UI's files never change under their names.
fn cache_control(key: &str) -> &'static str {
    if key.contains("/assets/") || key.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    }
}

/// The order files are sent in: UI files, then pages, then the index and manifest.
fn rank(key: &str) -> u8 {
    if key.starts_with("assets/") {
        0
    } else if key == "index.html" || key == "manifest.json" {
        2
    } else {
        1
    }
}

/// The files below `dir`, as `(key, path)`.
fn files(dir: &Path, prefix: &str, out: &mut Vec<(String, PathBuf)>, depth: usize) {
    if depth > 8 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let key = format!("{prefix}{name}");
        if kind.is_dir() {
            files(&entry.path(), &format!("{key}/"), out, depth + 1);
        } else if kind.is_file() {
            out.push((key, entry.path()));
        }
    }
}

fn amz_date(now: Micros) -> String {
    let t = jiff::Timestamp::from_microsecond(i64::try_from(now).unwrap_or(0))
        .unwrap_or(jiff::Timestamp::UNIX_EPOCH);
    t.strftime("%Y%m%dT%H%M%SZ").to_string()
}

/// Where `key` is, as `(url, host, signed path)`.
fn locate(s3: &S3Config, key: &str) -> (String, String, String) {
    let host = s3
        .endpoint
        .trim_start_matches("https://")
        .trim_end_matches('/')
        .to_owned();
    let object = uri_encode(&format!("{}{key}", s3.prefix));
    if s3.path_style {
        let path = format!("/{}/{object}", s3.bucket);
        (format!("https://{host}{path}"), host, path)
    } else {
        let host = format!("{}.{host}", s3.bucket);
        let path = format!("/{object}");
        (format!("https://{host}{path}"), host, path)
    }
}

fn send(
    store: &dyn Store,
    s3: &S3Config,
    credentials: &Credentials,
    method: &str,
    key: &str,
    body: &[u8],
    now: Micros,
) -> Result<(), String> {
    let (url, host, path) = locate(s3, key);
    let body_hash = hex(&Sha256::digest(body));
    let date = amz_date(now);
    let mut headers: Vec<(&str, &str)> = Vec::new();
    if method == "PUT" {
        headers.push(("cache-control", cache_control(key)));
        headers.push(("content-type", content_type(key)));
    }
    let auth = authorization(
        &Request {
            method,
            path: &path,
            headers: &headers,
            host: &host,
            body_hash: &body_hash,
            date: &date,
            region: &s3.region,
        },
        credentials,
    );
    let mut sent: Vec<(String, String)> = headers
        .iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect();
    sent.push(("x-amz-content-sha256".to_owned(), body_hash));
    sent.push(("x-amz-date".to_owned(), date));
    sent.push(("authorization".to_owned(), auth));
    let (status, text) = store.send(method, &url, &sent, body)?;
    if (200..300).contains(&status) || (method == "DELETE" && status == 404) {
        Ok(())
    } else {
        let code = text
            .split("<Code>")
            .nth(1)
            .and_then(|t| t.split("</Code>").next())
            .unwrap_or_default();
        Err(format!(
            "{method} {key}: the bucket answered {status} {}",
            driveby_config::escape(code.get(..code.len().min(64)).unwrap_or_default())
        ))
    }
}

/// Uploads what changed in `snapshot` since the state in `state_file`, then deletes the keys no
/// longer there.
pub fn sync(
    s3: &S3Config,
    snapshot: &Path,
    state_file: &Path,
    store: &dyn Store,
    now: Micros,
) -> Result<String, String> {
    let key_file = s3
        .key_file
        .as_ref()
        .ok_or("publish.s3.key_file is not set")?;
    let credentials = Credentials::read(key_file)?;
    let mut sent: BTreeMap<String, String> = std::fs::read(state_file)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let mut found = Vec::new();
    files(snapshot, "", &mut found, 0);
    found.sort_by(|a, b| rank(&a.0).cmp(&rank(&b.0)).then_with(|| a.0.cmp(&b.0)));
    let save = |sent: &BTreeMap<String, String>| {
        serde_json::to_vec(sent)
            .map_err(|e| e.to_string())
            .and_then(|json| {
                crate::report::write_file(state_file, &json).map_err(|e| e.to_string())
            })
    };
    let (mut uploaded, mut deleted) = (0, 0);
    let mut result = Ok(());
    for (key, path) in &found {
        let body = std::fs::read(path).map_err(|e| format!("{key}: {e}"))?;
        let hash = hex(&Sha256::digest(&body));
        if sent.get(key) == Some(&hash) {
            continue;
        }
        if let Err(e) = send(store, s3, &credentials, "PUT", key, &body, now) {
            result = Err(e);
            break;
        }
        sent.insert(key.clone(), hash);
        uploaded += 1;
    }
    if result.is_ok() {
        let present: std::collections::BTreeSet<&str> =
            found.iter().map(|(k, _)| k.as_str()).collect();
        let gone: Vec<String> = sent
            .keys()
            .filter(|k| !present.contains(k.as_str()))
            .cloned()
            .collect();
        for key in gone {
            if let Err(e) = send(store, s3, &credentials, "DELETE", &key, b"", now) {
                result = Err(e);
                break;
            }
            sent.remove(&key);
            deleted += 1;
        }
    }
    save(&sent)?;
    result.map(|()| format!("{uploaded} files uploaded, {deleted} deleted"))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    #[test]
    fn hmac_matches_rfc_4231() {
        // Test case 2.
        assert_eq!(
            hex(&hmac(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test case 6: a key longer than a block.
        assert_eq!(
            hex(&hmac(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    fn example() -> Credentials {
        Credentials {
            id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
            secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
        }
    }

    #[test]
    fn signatures_match_the_s3_documentation() {
        // "Example: GET Object" in Amazon S3's Signature Version 4 documentation.
        let empty = hex(&Sha256::digest(b""));
        let get = authorization(
            &Request {
                method: "GET",
                path: "/test.txt",
                headers: &[("range", "bytes=0-9")],
                host: "examplebucket.s3.amazonaws.com",
                body_hash: &empty,
                date: "20130524T000000Z",
                region: "us-east-1",
            },
            &example(),
        );
        assert_eq!(
            get,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
        // "Example: PUT Object".
        let body = b"Welcome to Amazon S3.";
        let hash = hex(&Sha256::digest(body));
        assert_eq!(
            hash,
            "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"
        );
        let put = authorization(
            &Request {
                method: "PUT",
                path: &uri_encode("/test$file.text"),
                headers: &[
                    ("date", "Fri, 24 May 2013 00:00:00 GMT"),
                    ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
                ],
                host: "examplebucket.s3.amazonaws.com",
                body_hash: &hash,
                date: "20130524T000000Z",
                region: "us-east-1",
            },
            &example(),
        );
        assert!(
            put.ends_with(
                "SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class, \
                 Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
            ),
            "{put}"
        );
    }

    /// A request: method, URL, headers.
    type Sent = (String, String, Vec<(String, String)>);

    /// Records each request and answers 200.
    #[derive(Default)]
    struct Fake {
        sent: RefCell<Vec<Sent>>,
    }

    impl Store for Fake {
        fn send(
            &self,
            method: &str,
            url: &str,
            headers: &[(String, String)],
            _body: &[u8],
        ) -> Result<(u16, String), String> {
            self.sent
                .borrow_mut()
                .push((method.to_owned(), url.to_owned(), headers.to_vec()));
            Ok((200, String::new()))
        }
    }

    #[test]
    fn only_what_changed_is_sent() {
        let dir = std::env::temp_dir().join(format!("driveby-s3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap = dir.join("snap");
        std::fs::create_dir_all(snap.join("assets")).unwrap();
        std::fs::create_dir_all(snap.join("runs")).unwrap();
        std::fs::write(snap.join("index.html"), "i").unwrap();
        std::fs::write(snap.join("runs/a b.html"), "a").unwrap();
        std::fs::write(snap.join("assets/app-0123456789ab.js"), "js").unwrap();
        std::fs::write(dir.join("key"), "AKID\nsecret\n").unwrap();
        let s3 = S3Config {
            endpoint: "https://s3.example.org".to_owned(),
            bucket: "reports".to_owned(),
            prefix: "driveby/".to_owned(),
            key_file: Some(dir.join("key")),
            ..S3Config::default()
        };
        let state = dir.join("s3.json");
        let fake = Fake::default();
        assert_eq!(
            sync(&s3, &snap, &state, &fake, 1_797_552_000_000_000).unwrap(),
            "3 files uploaded, 0 deleted"
        );
        let urls: Vec<String> = fake.sent.borrow().iter().map(|s| s.1.clone()).collect();
        assert_eq!(
            urls,
            [
                "https://reports.s3.example.org/driveby/assets/app-0123456789ab.js",
                "https://reports.s3.example.org/driveby/runs/a%20b.html",
                "https://reports.s3.example.org/driveby/index.html",
            ]
        );
        let first = &fake.sent.borrow()[0].2;
        assert!(
            first
                .iter()
                .any(|(n, v)| n == "content-type" && v.starts_with("text/javascript"))
        );
        assert!(first.iter().any(|(n, v)| n == "authorization"
            && v.starts_with(
                "AWS4-HMAC-SHA256 Credential=AKID/20261218/us-east-1/s3/aws4_request"
            )));

        // The index changed and a page went: one upload, one delete.
        std::fs::write(snap.join("index.html"), "j").unwrap();
        std::fs::remove_file(snap.join("runs/a b.html")).unwrap();
        let fake = Fake::default();
        let path_style = S3Config {
            path_style: true,
            ..s3
        };
        assert_eq!(
            sync(&path_style, &snap, &state, &fake, 1_797_552_000_000_000).unwrap(),
            "1 files uploaded, 1 deleted"
        );
        let sent: Vec<(String, String)> = fake
            .sent
            .borrow()
            .iter()
            .map(|s| (s.0.clone(), s.1.clone()))
            .collect();
        assert_eq!(
            sent,
            [
                (
                    "PUT".to_owned(),
                    "https://s3.example.org/reports/driveby/index.html".to_owned()
                ),
                (
                    "DELETE".to_owned(),
                    "https://s3.example.org/reports/driveby/runs/a%20b.html".to_owned()
                ),
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
