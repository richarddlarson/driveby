//! Where feeds are kept (spec 09 §1, spec 10 §2): `<data_dir>/feeds/<feed>/<version>/` holding
//! `data` (uncompressed) and `meta.json`. A version is the UTC time it was downloaded
//! (`20261219T101500Z`); a new one is written in a temporary folder, checked, and renamed into
//! place, and the newest two are kept, so a bad download never replaces a good copy.

use std::io;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};

use driveby_record::Micros;
use driveby_record::time::UtcMinute;
use serde::{Deserialize, Serialize};

use crate::egress::Validators;

/// The data file's name.
pub const DATA: &str = "data";
/// The metadata file's name.
pub const META: &str = "meta.json";
/// Versions kept per feed.
pub const KEEP: usize = 2;

/// A version's `meta.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Meta {
    /// The feed.
    pub feed: String,
    /// Where it finally came from.
    pub url: String,
    /// When it was downloaded.
    pub fetched: Micros,
    /// When the publisher was last asked (an unchanged file only moves this).
    pub checked: Micros,
    /// The SHA-256 of `data`.
    pub sha256: String,
    /// The size of `data`.
    pub bytes: u64,
    /// Entries the check counted.
    pub entries: u64,
    /// The license or terms when it was downloaded.
    pub license: String,
    /// The `ETag` it came with.
    pub etag: Option<String>,
    /// The `Last-Modified` it came with.
    pub last_modified: Option<String>,
}

impl Meta {
    /// The validators to send next time.
    pub fn validators(&self) -> Validators {
        Validators {
            etag: self.etag.clone(),
            last_modified: self.last_modified.clone(),
        }
    }
}

/// A feed's folder.
pub fn feed_dir(data_dir: &Path, feed: &str) -> PathBuf {
    data_dir.join("feeds").join(feed)
}

/// Whether `name` is a version's name: `YYYYMMDDTHHMMSSZ`, perhaps with `-N`.
fn is_version(name: &str) -> bool {
    let (stamp, suffix) = name.split_once('-').unwrap_or((name, "1"));
    let b = stamp.as_bytes();
    b.len() == 16
        && b.get(8) == Some(&b'T')
        && b.get(15) == Some(&b'Z')
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 8 || i == 15 || c.is_ascii_digit())
        && !suffix.is_empty()
        && suffix.len() <= 3
        && suffix.bytes().all(|c| c.is_ascii_digit())
}

/// A version's name for a download at `now`.
pub fn version_name(now: Micros) -> String {
    let m = UtcMinute::from_micros(now);
    let seconds = (now.rem_euclid(60_000_000)) / 1_000_000;
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{seconds:02}Z",
        m.year, m.month, m.day, m.hour, m.minute
    )
}

/// A feed's versions that have a `meta.json`, newest first.
pub fn versions(data_dir: &Path, feed: &str) -> Vec<(String, PathBuf)> {
    let Ok(entries) = std::fs::read_dir(feed_dir(data_dir, feed)) else {
        return Vec::new();
    };
    let mut found: Vec<(String, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            (is_version(&name) && e.path().join(META).is_file()).then(|| (name, e.path()))
        })
        .collect();
    found.sort_by(|a, b| sort_key(&b.0).cmp(&sort_key(&a.0)));
    found
}

fn sort_key(version: &str) -> (&str, u32) {
    match version.split_once('-') {
        Some((stamp, n)) => (stamp, n.parse().unwrap_or(0)),
        None => (version, 0),
    }
}

/// A version's metadata.
pub fn read_meta(dir: &Path) -> Option<Meta> {
    let bytes = std::fs::read(dir.join(META)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Writes `meta` to `dir/meta.json` through a temporary file.
pub fn write_meta(dir: &Path, meta: &Meta) -> io::Result<()> {
    let temp = dir.join("meta.json.tmp");
    let text = serde_json::to_vec_pretty(meta).map_err(io::Error::other)?;
    std::fs::write(&temp, text)?;
    std::fs::rename(&temp, dir.join(META))
}

/// Makes a folder (and its parents) with mode 0750.
pub fn make_dir(path: &Path) -> io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(path)
}

/// Renames the checked temporary folder `temp` into place as the version for `now`; returns its
/// name.
pub fn install(data_dir: &Path, feed: &str, temp: &Path, now: Micros) -> io::Result<String> {
    let base = version_name(now);
    let dir = feed_dir(data_dir, feed);
    for n in 1..100u32 {
        let name = if n == 1 {
            base.clone()
        } else {
            format!("{base}-{n}")
        };
        let target = dir.join(&name);
        if target.exists() {
            continue;
        }
        std::fs::rename(temp, &target)?;
        return Ok(name);
    }
    Err(io::Error::other("too many versions in one second"))
}

/// Deletes all but the newest [`KEEP`] versions, and temporary folders left by a crash.
pub fn prune(data_dir: &Path, feed: &str) -> io::Result<()> {
    for (_, dir) in versions(data_dir, feed).into_iter().skip(KEEP) {
        std::fs::remove_dir_all(dir)?;
    }
    if let Ok(entries) = std::fs::read_dir(feed_dir(data_dir, feed)) {
        for e in entries.filter_map(Result::ok) {
            if e.file_name().to_string_lossy().starts_with(".new-") {
                std::fs::remove_dir_all(e.path())?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_names() {
        let t = UtcMinute {
            year: 2026,
            month: 12,
            day: 19,
            hour: 10,
            minute: 15,
        }
        .to_micros()
        .unwrap()
            + 7_500_000;
        assert_eq!(version_name(t), "20261219T101507Z");
        assert!(is_version("20261219T101507Z"));
        assert!(is_version("20261219T101507Z-2"));
        assert!(!is_version("20261219T101507"));
        assert!(!is_version("../etc"));
        assert!(!is_version(".new-1"));
        assert!(!is_version("20261219T101507Z-"));
    }

    #[test]
    fn newest_first_and_only_two_kept() {
        let dir = std::env::temp_dir().join(format!("driveby-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for v in [
            "20261201T000000Z",
            "20261219T000000Z",
            "20261219T000000Z-2",
            "20261210T000000Z",
            "junk",
            ".new-5",
        ] {
            let d = feed_dir(&dir, "f").join(v);
            make_dir(&d).unwrap();
            write_meta(&d, &Meta::default()).unwrap();
        }
        // No meta.json: not a version.
        make_dir(&feed_dir(&dir, "f").join("20261230T000000Z")).unwrap();
        let names: Vec<String> = versions(&dir, "f").into_iter().map(|v| v.0).collect();
        assert_eq!(
            names,
            [
                "20261219T000000Z-2",
                "20261219T000000Z",
                "20261210T000000Z",
                "20261201T000000Z"
            ]
        );
        prune(&dir, "f").unwrap();
        let names: Vec<String> = versions(&dir, "f").into_iter().map(|v| v.0).collect();
        assert_eq!(names, ["20261219T000000Z-2", "20261219T000000Z"]);
        assert!(!feed_dir(&dir, "f").join(".new-5").exists());
        assert!(feed_dir(&dir, "f").join("junk").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
