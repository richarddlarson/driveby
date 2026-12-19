//! `driveby feeds update` and `driveby feeds list` (spec 10 §2, spec 13 §2, D-071). Each enabled
//! feed is downloaded through `egress` when it is due (or when named), decompressed, checked (it
//! must parse and have a minimum number of entries), and installed as a new version; a feed that
//! fails keeps its last good version.

pub mod agents;
pub mod catalog;
pub mod derive;
pub mod store;
pub mod tables;
#[cfg(test)]
pub mod testdb;

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::process::ExitCode;

use driveby_config::file::FeedsConfig;
use driveby_config::{Config, escape};
use driveby_record::{Micros, now_micros};
use sha2::{Digest as _, Sha256};

use crate::egress::{self, Fetched, Network};
use catalog::Feed;
use store::Meta;

const HOUR: Micros = 3_600_000_000;
/// The most a gzip feed may grow to when decompressed.
const MAX_DECOMPRESSED: u64 = 1024 * 1024 * 1024;

/// What happened to one feed.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// A new version was installed.
    Downloaded {
        /// Its name.
        version: String,
        /// Its size.
        bytes: u64,
        /// Its entries.
        entries: u64,
    },
    /// The publisher's copy is the one already kept.
    Unchanged,
    /// Checked recently enough.
    NotDue,
    /// Turned off in the configuration (named anyway).
    Disabled,
    /// The download or its check failed; the last good version stays.
    Failed(String),
}

/// The configuration's feed names that match no feed, and custom feeds named like built-in ones.
pub fn warnings(config: &FeedsConfig) -> Vec<String> {
    let (feeds, clashes) = catalog::all(config);
    let mut out: Vec<String> = clashes
        .into_iter()
        .map(|n| {
            format!(
                "feeds.custom: \"{}\" is a built-in feed's name; the custom one is ignored",
                escape(&n)
            )
        })
        .collect();
    for (key, names) in [("disabled", &config.disabled), ("enabled", &config.enabled)] {
        for name in names {
            if !feeds.iter().any(|f| f.name == *name) {
                out.push(format!(
                    "feeds.{key}: no feed is called \"{}\" (see `driveby feeds list`)",
                    escape(name)
                ));
            }
        }
    }
    out
}

/// Downloads the feeds that are due (or those in `names`, due or not).
pub fn update(
    data_dir: &Path,
    config: &FeedsConfig,
    names: &[String],
    net: &dyn Network,
    now: Micros,
) -> Vec<(String, Outcome)> {
    let (feeds, _) = catalog::all(config);
    let mut out = Vec::new();
    for f in &feeds {
        let asked = names.contains(&f.name);
        if !names.is_empty() && !asked {
            continue;
        }
        let outcome = if f.enabled(config) {
            one(data_dir, f, net, now, asked)
        } else if asked {
            Outcome::Disabled
        } else {
            continue;
        };
        out.push((f.name.clone(), outcome));
    }
    for name in names {
        if !feeds.iter().any(|f| f.name == *name) {
            out.push((
                name.clone(),
                Outcome::Failed("no feed has this name (see `driveby feeds list`)".to_owned()),
            ));
        }
    }
    out
}

fn new_file(path: &Path) -> io::Result<File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)
}

fn one(data_dir: &Path, f: &Feed, net: &dyn Network, now: Micros, force: bool) -> Outcome {
    let newest = store::versions(data_dir, &f.name)
        .into_iter()
        .next()
        .and_then(|(_, dir)| store::read_meta(&dir).map(|m| (dir, m)));
    if !force && let Some((_, meta)) = &newest {
        let every = u64::from(f.refresh_hours).saturating_mul(HOUR);
        // An hour's slack, so a daily timer at a random minute doesn't skip a day.
        if now < meta.checked.saturating_add(every).saturating_sub(HOUR) {
            return Outcome::NotDue;
        }
    }
    let temp = store::feed_dir(data_dir, &f.name).join(format!(".new-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp);
    let result = download(data_dir, f, net, now, newest.as_ref(), &temp);
    let _ = std::fs::remove_dir_all(&temp);
    match result {
        Ok(outcome) => outcome,
        Err(e) => Outcome::Failed(e),
    }
}

/// Marks the newest version as checked at `now`.
fn touch(newest: Option<&(std::path::PathBuf, Meta)>, now: Micros) -> Outcome {
    if let Some((dir, meta)) = newest {
        let mut meta = meta.clone();
        meta.checked = now;
        let _ = store::write_meta(dir, &meta);
    }
    Outcome::Unchanged
}

fn download(
    data_dir: &Path,
    f: &Feed,
    net: &dyn Network,
    now: Micros,
    newest: Option<&(std::path::PathBuf, Meta)>,
    temp: &Path,
) -> Result<Outcome, String> {
    store::make_dir(temp).map_err(|e| format!("can't make {}: {e}", temp.display()))?;
    let raw = temp.join("download");
    let sources = f.sources(now);
    let mut got = None;
    for (i, source) in sources.iter().enumerate() {
        let validators = match newest {
            Some((_, meta)) if meta.url == source.as_str() => meta.validators(),
            _ => egress::Validators::default(),
        };
        let _ = std::fs::remove_file(&raw);
        let mut file = new_file(&raw).map_err(|e| e.to_string())?;
        match egress::fetch(net, source, &validators, f.max_bytes, &mut file) {
            Ok(Fetched::NotModified) => return Ok(touch(newest, now)),
            Ok(Fetched::Body {
                validators, url, ..
            }) => {
                got = Some((validators, url));
                break;
            }
            // A monthly file not out yet: try last month's.
            Err(egress::Error::Status(404)) if i.saturating_add(1) < sources.len() => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    let (validators, url) = got.ok_or("no address to download from")?;
    let data_path = temp.join(store::DATA);
    if f.format.archive() {
        let cap = f.max_bytes.saturating_mul(8).min(MAX_DECOMPRESSED);
        let input = File::open(&raw).map_err(|e| e.to_string())?;
        let derived = derive::archive(f.format, io::BufReader::new(input), cap)?;
        let mut out = new_file(&data_path).map_err(|e| e.to_string())?;
        out.write_all(&derived).map_err(|e| e.to_string())?;
        std::fs::remove_file(&raw).map_err(|e| e.to_string())?;
    } else if f.format.gzip() {
        let cap = f.max_bytes.saturating_mul(8).min(MAX_DECOMPRESSED);
        let input = File::open(&raw).map_err(|e| e.to_string())?;
        let mut decoder = flate2::read::GzDecoder::new(io::BufReader::new(input)).take(cap + 1);
        let mut out = new_file(&data_path).map_err(|e| e.to_string())?;
        let n = io::copy(&mut decoder, &mut out).map_err(|e| format!("not valid gzip: {e}"))?;
        if n > cap {
            return Err(format!("larger than {cap} bytes uncompressed"));
        }
        std::fs::remove_file(&raw).map_err(|e| e.to_string())?;
    } else {
        std::fs::rename(&raw, &data_path).map_err(|e| e.to_string())?;
    }
    let data = std::fs::read(&data_path).map_err(|e| e.to_string())?;
    let entries = tables::check(f.format, &data).map_err(|e| format!("unreadable: {e}"))?;
    if entries < f.min_entries {
        return Err(format!(
            "only {entries} entries (a good copy has at least {}); kept the last version",
            f.min_entries
        ));
    }
    let sha256 = hex(&Sha256::digest(&data));
    if let Some((_, meta)) = newest
        && meta.sha256 == sha256
    {
        return Ok(touch(newest, now));
    }
    let bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
    drop(data);
    let entries = u64::try_from(entries).unwrap_or(u64::MAX);
    let meta = Meta {
        feed: f.name.clone(),
        url,
        fetched: now,
        checked: now,
        sha256,
        bytes,
        entries,
        license: f.license.clone(),
        etag: validators.etag,
        last_modified: validators.last_modified,
    };
    store::write_meta(temp, &meta).map_err(|e| e.to_string())?;
    let version = store::install(data_dir, &f.name, temp, now).map_err(|e| e.to_string())?;
    store::prune(data_dir, &f.name).map_err(|e| e.to_string())?;
    Ok(Outcome::Downloaded {
        version,
        bytes,
        entries,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// A size for people: `125.3 MB`.
#[allow(
    clippy::cast_precision_loss,
    reason = "a size shown to one decimal place"
)]
fn size(bytes: u64) -> String {
    match bytes {
        0..1_000 => format!("{bytes} B"),
        1_000..1_000_000 => format!("{:.1} kB", bytes as f64 / 1e3),
        _ => format!("{:.1} MB", bytes as f64 / 1e6),
    }
}

/// An age for people: `3 h`, `12 d`.
fn age(now: Micros, then: Micros) -> String {
    let hours = now.saturating_sub(then) / HOUR;
    if hours < 48 {
        format!("{hours} h")
    } else {
        format!("{} d", hours / 24)
    }
}

/// `driveby feeds update [NAME…]`.
pub fn run_update(config: &Config, names: &[String]) -> ExitCode {
    for w in warnings(&config.feeds) {
        eprintln!("driveby: warning: {w}");
    }
    let data_dir = &config.storage.data_dir;
    let _lock = match crate::pipeline::lock_named(data_dir, "feeds.lock") {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            eprintln!("driveby: another `driveby feeds update` is running");
            return ExitCode::from(3);
        }
        Err(e) => {
            eprintln!("driveby: can't take the feeds lock: {e}");
            return ExitCode::FAILURE;
        }
    };
    let net = match egress::Https::new(&config.feeds.user_agent) {
        Ok(net) => net,
        Err(e) => {
            eprintln!("driveby: {}", escape(&e));
            return ExitCode::FAILURE;
        }
    };
    let mut failed = false;
    for (name, outcome) in update(data_dir, &config.feeds, names, &net, now_micros()) {
        let text = match outcome {
            Outcome::Downloaded {
                version,
                bytes,
                entries,
            } => format!("downloaded {version} ({}, {entries} entries)", size(bytes)),
            Outcome::Unchanged => "unchanged".to_owned(),
            Outcome::NotDue => "not due".to_owned(),
            Outcome::Disabled => "turned off in the configuration".to_owned(),
            Outcome::Failed(e) => {
                failed = true;
                format!("failed: {}", escape(&e))
            }
        };
        println!("{:<18} {text}", escape(&name));
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// The lines of `driveby feeds list`.
pub fn list_lines(data_dir: &Path, config: &FeedsConfig, now: Micros) -> Vec<String> {
    let (feeds, _) = catalog::all(config);
    let mut lines = vec![format!(
        "{:<18} {:<3} {:<18} {:>6} {:>10} {:>9}  {}",
        "FEED", "ON", "VERSION", "AGE", "SIZE", "ENTRIES", "LICENSE"
    )];
    for f in &feeds {
        let on = if f.enabled(config) { "yes" } else { "no" };
        let newest = store::versions(data_dir, &f.name)
            .into_iter()
            .next()
            .and_then(|(v, dir)| store::read_meta(&dir).map(|m| (v, m)));
        let (version, age, bytes, entries) = match &newest {
            Some((v, m)) => (
                v.clone(),
                age(now, m.fetched),
                size(m.bytes),
                m.entries.to_string(),
            ),
            None => ("-".into(), "-".into(), "-".into(), "-".into()),
        };
        lines.push(format!(
            "{:<18} {on:<3} {version:<18} {age:>6} {bytes:>10} {entries:>9}  {}",
            escape(&f.name),
            escape(&f.license)
        ));
    }
    lines
}

/// `driveby feeds list`.
pub fn run_list(config: &Config) -> ExitCode {
    for w in warnings(&config.feeds) {
        eprintln!("driveby: warning: {w}");
    }
    for line in list_lines(&config.storage.data_dir, &config.feeds, now_micros()) {
        println!("{line}");
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::egress::fake::{Answer, Fake};

    fn temp(test: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("driveby-feeds-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(bytes).unwrap();
        e.finish().unwrap()
    }

    /// One thousand lines of addresses, enough for any list's minimum.
    fn list(prefix: &str) -> Vec<u8> {
        let mut text = String::new();
        for i in 0..1000u32 {
            let _ = writeln!(text, "{prefix}.{}.{}", i / 250, i % 250);
        }
        text.into_bytes()
    }

    #[test]
    fn every_request_goes_only_to_the_catalog() {
        let dir = temp("allowlist");
        let fake = Fake::default();
        // Nothing answers: every feed fails, and nothing is installed.
        let config = FeedsConfig {
            enabled: vec!["oui".into()],
            ..FeedsConfig::default()
        };
        let out = update(&dir, &config, &[], &fake, 1_766_000_000_000_000);
        let (feeds, _) = catalog::all(&config);
        assert_eq!(out.len(), feeds.len());
        assert!(out.iter().all(|(_, o)| matches!(o, Outcome::Failed(_))));
        let allowed: Vec<String> = feeds
            .iter()
            .flat_map(|f| f.sources(1_766_000_000_000_000))
            .map(|s| s.as_str().to_owned())
            .collect();
        for url in fake.asked.borrow().iter() {
            assert!(allowed.contains(url), "{url}");
        }
        // Each monthly feed tried this month, then last month.
        let asked = fake.asked.borrow();
        assert!(
            asked
                .iter()
                .any(|u| u.ends_with("dbip-city-lite-2025-12.mmdb.gz"))
        );
        assert!(
            asked
                .iter()
                .any(|u| u.ends_with("dbip-city-lite-2025-11.mmdb.gz"))
        );
        assert_eq!(store::versions(&dir, "tor-exits"), []);
    }

    #[test]
    fn downloads_checks_installs_and_keeps_the_last_good_copy() {
        let dir = temp("install");
        let config = FeedsConfig::default();
        let tor = vec!["tor-exits".to_owned()];
        let url = "https://check.torproject.org/torbulkexitlist";
        let t0 = 1_766_000_000_000_000;
        let mut fake = Fake::default();
        fake.answers.insert(
            url.into(),
            Answer::Body(list("10.0"), Some("\"v1\"".into())),
        );
        let out = update(&dir, &config, &tor, &fake, t0);
        assert!(
            matches!(&out[0].1, Outcome::Downloaded { entries: 1000, .. }),
            "{out:?}"
        );
        // Not due an hour later, unless named.
        let out = update(&dir, &config, &[], &Fake::default(), t0 + HOUR);
        assert!(
            out.iter()
                .any(|(n, o)| n == "tor-exits" && *o == Outcome::NotDue)
        );
        // Same ETag: unchanged, nothing new installed.
        assert_eq!(
            update(&dir, &config, &tor, &fake, t0 + 2 * HOUR)[0].1,
            Outcome::Unchanged
        );
        // A copy too small to be right is refused and the old one stays.
        fake.answers.insert(
            url.into(),
            Answer::Body(b"10.0.0.1\n".to_vec(), Some("\"v2\"".into())),
        );
        let out = update(&dir, &config, &tor, &fake, t0 + 3 * HOUR);
        assert!(
            matches!(&out[0].1, Outcome::Failed(e) if e.contains("only 1 entries")),
            "{out:?}"
        );
        // A good new copy is installed; three in all would leave two.
        for (i, prefix) in ["10.1", "10.2"].iter().enumerate() {
            fake.answers
                .insert(url.into(), Answer::Body(list(prefix), None));
            let t = t0 + (4 + u64::try_from(i).unwrap()) * HOUR;
            assert!(matches!(
                update(&dir, &config, &tor, &fake, t)[0].1,
                Outcome::Downloaded { .. }
            ));
        }
        let versions = store::versions(&dir, "tor-exits");
        assert_eq!(versions.len(), 2);
        let meta = store::read_meta(&versions[0].1).unwrap();
        assert_eq!(meta.url, url);
        assert_eq!(meta.entries, 1000);
        assert!(
            !store::feed_dir(&dir, "tor-exits")
                .read_dir()
                .unwrap()
                .any(|e| e.unwrap().file_name().to_string_lossy().starts_with(".new"))
        );
        // Turned off: named anyway, it says so.
        let off = FeedsConfig {
            disabled: tor.clone(),
            ..FeedsConfig::default()
        };
        assert_eq!(update(&dir, &off, &tor, &fake, t0)[0].1, Outcome::Disabled);
        let lines = list_lines(&dir, &config, t0 + 50 * HOUR);
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("tor-exits") && l.contains(" 45 h ")),
            "{lines:?}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn gzip_mmdb_feeds_are_decompressed_and_checked() {
        let dir = temp("mmdb");
        let config = FeedsConfig::default();
        let t0 = 1_766_000_000_000_000;
        let asn = testdb::build(
            "DBIP-ASN-Lite",
            &[("192.0.2.0/24", testdb::asn(64500, "Example"))],
        );
        let mut fake = Fake::default();
        fake.answers.insert(
            "https://download.db-ip.com/free/dbip-asn-lite-2025-11.mmdb.gz".into(),
            Answer::Body(gzip(&asn), None),
        );
        // This month's isn't out (404); last month's is, but has too few networks for a real one.
        let out = update(&dir, &config, &["dbip-asn".to_owned()], &fake, t0);
        assert!(
            matches!(&out[0].1, Outcome::Failed(e) if e.contains("entries")),
            "{out:?}"
        );
        // Not gzip at all.
        fake.answers.insert(
            "https://download.db-ip.com/free/dbip-asn-lite-2025-12.mmdb.gz".into(),
            Answer::Body(asn.clone(), None),
        );
        let out = update(&dir, &config, &["dbip-asn".to_owned()], &fake, t0);
        assert!(
            matches!(&out[0].1, Outcome::Failed(e) if e.contains("gzip")),
            "{out:?}"
        );
        // A custom feed with a low minimum installs, and the tables load it.
        let custom: FeedsConfig = toml::from_str(
            "[[custom]]\nname = \"mine\"\nurl = \"https://example.org/l\"\nformat = \"address-list\"\nkind = \"blocklist\"\n",
        )
        .unwrap();
        fake.answers.insert(
            "https://example.org/l".into(),
            Answer::Body(b"192.0.2.0/24\n".to_vec(), None),
        );
        let out = update(&dir, &custom, &["mine".to_owned()], &fake, t0);
        assert!(matches!(out[0].1, Outcome::Downloaded { .. }), "{out:?}");
        let t = tables::Tables::load(&dir, &custom);
        assert_eq!(t.lookup("192.0.2.9".parse().unwrap()).lists, ["mine"]);
        assert!(t.versions.contains_key("mine"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn configuration_mistakes_are_named() {
        let config: FeedsConfig = toml::from_str(
            "disabled = [\"nope\"]\n[[custom]]\nname = \"aws\"\nurl = \"https://e.org/\"\nformat = \"geofeed\"\nkind = \"cloud\"\n",
        )
        .unwrap();
        let w = warnings(&config);
        assert_eq!(w.len(), 2, "{w:?}");
        let out = update(
            &temp("names"),
            &config,
            &["nope".to_owned()],
            &Fake::default(),
            0,
        );
        assert!(matches!(&out[0].1, Outcome::Failed(_)));
    }
}
