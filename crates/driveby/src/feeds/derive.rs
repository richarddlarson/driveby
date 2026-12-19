//! Feeds DriveBy keeps in its own form (D-072): a gzip tar archive is read once, at download, and
//! only what DriveBy uses is stored, so a run never reads the archive.

use std::io::Read;

use driveby_parse::{feed, nuclei, tar};

use super::catalog::Format;

/// The largest file read from an archive; larger ones are skipped.
const MAX_FILE: u64 = 4 * 1024 * 1024;
/// The most files read from an archive.
const MAX_FILES: usize = 100_000;

/// The stored form of an archive feed: `input` is the gzip tar, at most `cap` bytes decompressed.
pub fn archive(format: Format, input: impl Read, cap: u64) -> Result<Vec<u8>, String> {
    let decoder = flate2::read::GzDecoder::new(input).take(cap);
    let mut reader = tar::Reader::new(decoder);
    let mut files = 0usize;
    let mut scanners = String::new();
    let mut templates = Vec::new();
    while let Some(f) = reader
        .next_file(MAX_FILE)
        .map_err(|e| format!("not a readable archive (or larger than {cap} bytes): {e}"))?
    {
        files = files.saturating_add(1);
        if files > MAX_FILES {
            return Err(format!("more than {MAX_FILES} files"));
        }
        match format {
            Format::ScannersTarGz => {
                if let Some(name) = scanner_name(&f.path) {
                    // Each line of `cidr/<scanner>_v4.txt` is a network.
                    let nets = feed::address_list(&f.data).map_err(|e| e.to_string())?;
                    for (net, _) in nets.entries {
                        scanners.push_str(&net_text(net));
                        scanners.push(' ');
                        scanners.push_str(&name);
                        scanners.push('\n');
                    }
                }
            }
            Format::NucleiTarGz => {
                if nuclei_template_path(&f.path)
                    && let Ok(text) = std::str::from_utf8(&f.data)
                    && let Some(t) = nuclei::template(text)
                    && !t.paths.is_empty()
                {
                    templates.push(t);
                }
            }
            _ => return Err("not an archive feed".to_owned()),
        }
    }
    Ok(match format {
        Format::ScannersTarGz => scanners.into_bytes(),
        _ => nuclei::index(&templates).into_bytes(),
    })
}

/// `repo-main/cidr/censys_v4.txt` → `censys`; the combined lists (`scanners_v4.txt`) are left
/// out, since every scanner's own list is there.
fn scanner_name(path: &str) -> Option<String> {
    let mut parts = path.split('/');
    let (_, dir, file) = (parts.next()?, parts.next()?, parts.next()?);
    if dir != "cidr" || parts.next().is_some() {
        return None;
    }
    let name = file
        .strip_suffix("_v4.txt")
        .or_else(|| file.strip_suffix("_v6.txt"))?;
    (name != "scanners" && feed::label_ok(name)).then(|| name.to_owned())
}

/// An HTTP template: `repo-main/http/…/x.yaml` (not the fuzzing ones).
fn nuclei_template_path(path: &str) -> bool {
    let mut parts = path.split('/');
    let _ = parts.next();
    parts.next() == Some("http")
        && std::path::Path::new(path)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("yaml"))
}

/// A network as text: `192.0.2.0/24`, `2001:db8::/32`.
fn net_text(net: feed::Net) -> String {
    let v6 = std::net::Ipv6Addr::from(net.addr);
    match v6.to_ipv4_mapped() {
        Some(v4) if net.len >= 96 => format!("{v4}/{}", net.len.saturating_sub(96)),
        _ => format!("{v6}/{}", net.len),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tar_gz(files: &[(&str, &str)]) -> Vec<u8> {
        let mut t = Vec::new();
        for (path, body) in files {
            let mut h = vec![0u8; 512];
            h[..path.len()].copy_from_slice(path.as_bytes());
            h[100..108].copy_from_slice(b"0000644\0");
            let size = format!("{:011o}\0", body.len());
            h[124..136].copy_from_slice(size.as_bytes());
            h[156] = b'0';
            h[257..263].copy_from_slice(b"ustar\0");
            h[148..156].copy_from_slice(b"        ");
            let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
            h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            t.extend_from_slice(&h);
            t.extend_from_slice(body.as_bytes());
            t.resize(t.len().div_ceil(512) * 512, 0);
        }
        t.extend_from_slice(&[0u8; 1024]);
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut e, &t).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn scanner_archives_become_labeled_lists() {
        let gz = tar_gz(&[
            ("x-main/README.md", "hello"),
            (
                "x-main/cidr/censys_v4.txt",
                "192.0.2.0/24\n# note\n198.51.100.7\n",
            ),
            ("x-main/cidr/censys_v6.txt", "2001:db8::/32\n"),
            ("x-main/cidr/scanners_v4.txt", "203.0.113.0/24\n"),
            ("x-main/cidr/Bad Name_v4.txt", "203.0.113.0/24\n"),
        ]);
        let out = archive(Format::ScannersTarGz, gz.as_slice(), 1 << 20).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(
            text,
            "192.0.2.0/24 censys\n198.51.100.7/32 censys\n2001:db8::/32 censys\n"
        );
        assert_eq!(
            feed::labeled_list(text.as_bytes()).unwrap().entries.len(),
            3
        );
    }

    #[test]
    fn nuclei_archives_become_an_index() {
        let gz = tar_gz(&[
            (
                "t-main/http/cves/2017/CVE-2017-9841.yaml",
                "id: CVE-2017-9841\ninfo:\n  severity: critical\n  classification:\n    cve-id: CVE-2017-9841\nhttp:\n  - path:\n      - \"{{BaseURL}}/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php\"\n",
            ),
            (
                "t-main/dast/x.yaml",
                "id: x\nhttp:\n  - path:\n      - \"{{BaseURL}}/x\"\n",
            ),
            ("t-main/http/a.json", "id: y\n"),
        ]);
        let out = archive(Format::NucleiTarGz, gz.as_slice(), 1 << 20).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php\tCVE-2017-9841\tcritical\tCVE-2017-9841\n"
        );
        // Too large decompressed, or not gzip: errors.
        assert!(archive(Format::NucleiTarGz, gz.as_slice(), 600).is_err());
        assert!(archive(Format::NucleiTarGz, b"plain".as_slice(), 1 << 20).is_err());
    }
}
