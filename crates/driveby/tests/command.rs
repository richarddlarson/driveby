//! `driveby config`, `status`, and `dump` run as a program against a synthetic data folder (spec 18
//! §5): what a sender put in a record reaches the terminal escaped, and JSON output is ASCII.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use driveby_record::event::{Bytes, Close, Conn, ConnId, ListenStats, Mode, Stats, Tls};
use driveby_record::{Event, JsonlWriter, SegmentFiles, SegmentLength, Source, now_micros};

#[path = "../src/feeds/testdb.rs"]
mod testdb;

fn temp(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("driveby-command-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A configuration whose data folder is `dir/data`; the TLS files are wherever `tls` says.
fn write_config(dir: &Path, tls: &Path) -> PathBuf {
    let path = dir.join("driveby.toml");
    let text = format!(
        "[sensor]\nid = \"test1\"\n[storage]\ndata_dir = \"{d}/data\"\n[listen]\n\
         tls_certificate = \"{t}/cert.pem\"\ntls_key = \"{t}/key.pem\"\n[[listen.port]]\n\
         port = 443\n[capture]\nenabled = false\n[reports]\ndir = \"{d}/reports\"\n\
         time_zone = \"America/Chicago\"\n[retention]\nsoft_limit = \"1TiB\"\n\
         hard_limit = \"2TiB\"\n",
        d = dir.display(),
        t = tls.display()
    );
    std::fs::write(&path, text).unwrap();
    path
}

fn driveby(config: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_driveby"))
        .arg("--config")
        .arg(config)
        .args(args)
        .env_remove("DRIVEBY_CONFIG")
        .output()
        .unwrap()
}

/// One connection whose payload and SNI are hostile, then a minute's counters.
fn record(dir: &Path) {
    let sensor = dir.join("data/raw/test1");
    std::fs::create_dir_all(&sensor).unwrap();
    let mut writer = JsonlWriter::new(sensor, Source::Listen, SegmentLength::M5);
    let now = now_micros();
    let conn = Conn {
        v: 1,
        ts: now - 2_000_000,
        seq: 0,
        id: ConnId([1; 16]),
        start: now - 3_000_000,
        end: now - 2_000_000,
        src: "203.0.113.9".parse().unwrap(),
        sport: 40000,
        dst: "198.51.100.2".parse().unwrap(),
        dport: 443,
        orig_dport: None,
        mode: Mode::Banner,
        preset: Some("https".to_owned()),
        tls: Some(Tls {
            sni: Some("\u{1b}]0;owned\u{7}\u{202e}x".to_owned()),
            ..Tls::default()
        }),
        rx: Bytes(b"GET /\x1b[2J\xff\xfe HTTP/1.1\r\n\r\n".to_vec()),
        rx_len: 25,
        rx_truncated: false,
        rx_omitted: None,
        chunks: Vec::new(),
        tx_len: 0,
        replies: 0,
        greeted: false,
        close: Close::PeerClosed,
    };
    writer.write(&mut Event::Conn(conn), now).unwrap();
    let stats = Stats {
        v: 1,
        ts: now - 1_000_000,
        seq: 0,
        period: 60_000_000,
        listen: Some(ListenStats {
            accepted: 1,
            ..ListenStats::default()
        }),
        capture: None,
    };
    writer.write(&mut Event::Stats(stats), now).unwrap();
    writer.flush().unwrap();
}

/// The start of a capture file: a section and one raw-IP interface, microsecond timestamps.
fn pcapng_header() -> Vec<u8> {
    let mut out = Vec::new();
    let mut shb = 0x1A2B_3C4Du32.to_le_bytes().to_vec();
    shb.extend_from_slice(&[1, 0, 0, 0]);
    shb.extend_from_slice(&u64::MAX.to_le_bytes());
    shb.extend_from_slice(&[0, 0, 0, 0]);
    block(&mut out, 0x0A0D_0D0A, &shb);
    let mut idb = 101u16.to_le_bytes().to_vec();
    idb.extend_from_slice(&[0, 0]);
    idb.extend_from_slice(&256u32.to_le_bytes());
    idb.extend_from_slice(&[9, 0, 1, 0, 6, 0, 0, 0, 0, 0, 0, 0]);
    block(&mut out, 1, &idb);
    out
}

fn block(out: &mut Vec<u8>, kind: u32, body: &[u8]) {
    let total = u32::try_from(body.len() + 12).unwrap();
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&total.to_le_bytes());
}

/// An Enhanced Packet Block with a SYN from 203.0.113.9 to `dport`, with `ZMap`'s IP id.
fn syn_block(at: u64, dport: u16) -> Vec<u8> {
    let mut ip = vec![
        0x45, 0, 0, 40, 0xd4, 0x31, 0, 0, 50, 6, 0, 0, 203, 0, 113, 9, 198, 51, 100, 2,
    ];
    ip.extend_from_slice(&51000u16.to_be_bytes());
    ip.extend_from_slice(&dport.to_be_bytes());
    ip.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0x04, 0x00, 0, 0, 0, 0]);
    let mut epb = 0u32.to_le_bytes().to_vec();
    epb.extend_from_slice(&u32::try_from(at >> 32).unwrap().to_le_bytes());
    epb.extend_from_slice(&u32::try_from(at & 0xffff_ffff).unwrap().to_le_bytes());
    epb.extend_from_slice(&40u32.to_le_bytes());
    epb.extend_from_slice(&40u32.to_le_bytes());
    epb.extend(ip);
    let mut out = Vec::new();
    block(&mut out, 6, &epb);
    out
}

/// Capture files with one SYN at each of `times`.
fn record_packets(dir: &Path, times: &[u64]) {
    use std::io::Write as _;
    let sensor = dir.join("data/raw/test1");
    std::fs::create_dir_all(&sensor).unwrap();
    let mut files = SegmentFiles::new(sensor, Source::Capture, SegmentLength::M5);
    files.set_header(pcapng_header());
    for (i, &at) in times.iter().enumerate() {
        let (file, _) = files.file_for(at).unwrap();
        file.write_all(&syn_block(at, 23 + u16::try_from(i).unwrap()))
            .unwrap();
    }
    files.close().unwrap();
}

/// Valid UTF-8 with no control characters but line ends and no bidirectional overrides.
fn assert_safe(bytes: &[u8]) {
    let text = std::str::from_utf8(bytes).unwrap();
    for c in text.chars() {
        let bidi = matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        assert!(
            c == '\n' || !(c.is_control() || bidi),
            "unsafe {c:?} in {text}"
        );
    }
}

#[test]
fn records_are_shown_safely() {
    let dir = temp("dump");
    let config = write_config(&dir, &dir);
    record(&dir);

    let text = driveby(&config, &["dump"]);
    assert!(
        text.status.success(),
        "{}",
        String::from_utf8_lossy(&text.stderr)
    );
    assert_safe(&text.stdout);
    let shown = String::from_utf8(text.stdout).unwrap();
    assert!(shown.contains("test1  "), "{shown}");
    assert!(
        shown.contains("GET /\\x1b[2J\\xff\\xfe HTTP/1.1\\r\\n"),
        "{shown}"
    );
    assert!(shown.contains("\\u{1b}]0;owned\\u{7}\\u{202e}x"), "{shown}");
    assert!(
        shown.contains(" CST  ") || shown.contains(" CDT  "),
        "in the report time zone: {shown}"
    );
    let stderr = String::from_utf8(text.stderr).unwrap();
    assert!(stderr.contains("2 events from 1 files"), "{stderr}");

    let json = driveby(&config, &["dump", "--json", "--last", "1h"]);
    assert!(json.status.success());
    assert!(json.stdout.is_ascii());
    let lines: Vec<serde_json::Value> = String::from_utf8(json.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["sensor"], "test1");
    assert_eq!(lines[0]["t"], "conn");
    assert_eq!(lines[0]["tls"]["sni"], "\u{1b}]0;owned\u{7}\u{202e}x");

    let old = driveby(
        &config,
        &["dump", "--from", "2020-01-01", "--to", "2020-01-02"],
    );
    assert!(old.status.success());
    assert_eq!(old.stdout, b"");
    let bad = driveby(&config, &["dump", "--last", "\u{1b}[31m"]);
    assert_eq!(bad.status.code(), Some(2));
    assert_safe(&bad.stderr);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn records_and_packets_are_decoded() {
    let dir = temp("decode");
    let config = write_config(&dir, &dir);
    record(&dir);
    record_packets(&dir, &[now_micros() - 1_000_000]);

    let plain = driveby(&config, &["dump"]);
    let stderr = String::from_utf8(plain.stderr).unwrap();
    assert!(
        stderr.contains("1 packet capture files not shown"),
        "{stderr}"
    );

    let text = driveby(&config, &["dump", "--decode"]);
    let stderr = String::from_utf8_lossy(&text.stderr);
    assert!(text.status.success(), "{stderr}");
    assert_safe(&text.stdout);
    let shown = String::from_utf8(text.stdout).unwrap();
    assert!(shown.contains("protocol tls/http"), "{shown}");
    assert!(shown.contains("http GET /\\u{1b}[2J"), "{shown}");
    assert!(
        shown.contains("packet tcp  203.0.113.9:51000 -> 198.51.100.2:23 [S] win 1024"),
        "{shown}"
    );
    assert!(shown.contains("tells zmap,no-tcp-options"), "{shown}");
    assert!(stderr.contains("3 events from 2 files"), "{stderr}");

    let json = driveby(&config, &["dump", "--decode", "--json"]);
    assert!(json.status.success());
    assert!(json.stdout.is_ascii());
    let lines: Vec<serde_json::Value> = String::from_utf8(json.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let conn = lines.iter().find(|l| l["t"] == "conn").unwrap();
    assert_eq!(conn["decoded"]["protocol"], "tls/http");
    assert_eq!(conn["decoded"]["http"]["method"], "GET");
    let packet = lines.iter().find(|l| l.get("packet").is_some()).unwrap();
    assert_eq!(packet["sensor"], "test1");
    assert_eq!(packet["packet"]["headers"]["ip"]["ttl"], 50);
    assert_eq!(packet["packet"]["tells"][0], "zmap");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn status_reports_the_sensor() {
    let dir = temp("status");
    let config = write_config(&dir, &dir);
    record(&dir);
    let out = driveby(&config, &["status", "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let status: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let source = &status["sensors"][0]["sources"][0];
    assert_eq!(status["sensors"][0]["id"], "test1");
    assert_eq!(source["state"], "recording");
    assert_eq!(source["listen"]["accepted"], 1);
    let text = driveby(&config, &["status"]);
    let shown = String::from_utf8(text.stdout).unwrap();
    assert!(shown.contains("listen   recording"), "{shown}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_configuration_is_shown_and_checked() {
    let dir = temp("config");
    let config = write_config(&dir, &dir.join("tls"));
    let show = driveby(&config, &["config", "show"]);
    assert!(show.status.success());
    let shown = String::from_utf8(show.stdout).unwrap();
    let original = driveby_config::load(&config).unwrap().config;
    assert_eq!(
        driveby_config::parse(shown.as_bytes()).unwrap().config,
        original
    );

    let check = driveby(&config, &["config", "check"]);
    assert_eq!(check.status.code(), Some(2));
    let stderr = String::from_utf8(check.stderr).unwrap();
    assert!(stderr.contains("error: listen.tls_certificate"), "{stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Connections from three hours ago, closed as a sensor closes its segments.
fn record_past(dir: &Path) -> u64 {
    let sensor = dir.join("data/raw/test1");
    std::fs::create_dir_all(&sensor).unwrap();
    let mut writer = JsonlWriter::new(sensor, Source::Listen, SegmentLength::M5);
    let start = now_micros() - 3 * 3_600_000_000;
    let mut n = 0;
    for i in 0..20u64 {
        let at = start + i * 60_000_000;
        let conn = Conn {
            v: 1,
            ts: at + 1_000_000,
            seq: 0,
            id: ConnId([u8::try_from(i).unwrap(); 16]),
            start: at,
            end: at + 1_000_000,
            src: format!("203.0.113.{}", i % 4 + 1).parse().unwrap(),
            sport: 40000,
            dst: "198.51.100.2".parse().unwrap(),
            dport: 22,
            orig_dport: None,
            mode: Mode::Banner,
            preset: Some("ssh".to_owned()),
            tls: None,
            rx: Bytes(b"SSH-2.0-libssh\r\n".to_vec()),
            rx_len: 16,
            rx_truncated: false,
            rx_omitted: None,
            chunks: Vec::new(),
            tx_len: 0,
            replies: 0,
            greeted: true,
            close: Close::PeerClosed,
        };
        writer
            .write(&mut Event::Conn(conn), at + 1_000_000)
            .unwrap();
        n += 1;
    }
    writer.close().unwrap();
    n
}

fn files_named(dir: &Path, suffix: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.to_string_lossy().ends_with(suffix) {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

#[test]
fn a_run_seals_and_summarizes() {
    let dir = temp("run");
    let config = write_config(&dir, &dir);
    let recorded = record_past(&dir);
    let three_hours_ago = now_micros() - 3 * 3_600_000_000;
    let syns: Vec<u64> = (0..10).map(|i| three_hours_ago + i * 60_000_000).collect();
    record_packets(&dir, &syns);

    let run = driveby(&config, &["run"]);
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "{stderr}");
    let stdout = String::from_utf8(run.stdout).unwrap();
    assert!(stdout.starts_with("driveby run: sealed "), "{stdout}");
    let sealed = files_named(&dir.join("data/raw"), ".jsonl.zst");
    assert!(sealed.len() >= 4, "{sealed:?}");
    assert_eq!(
        files_named(&dir.join("data/raw"), ".jsonl"),
        Vec::<PathBuf>::new()
    );
    assert_eq!(
        files_named(&dir.join("data/summary"), ".summary.json.zst").len(),
        sealed.len()
    );
    assert!(
        !files_named(&dir.join("data/rollup"), ".json.zst").is_empty(),
        "an hour rollup"
    );
    // The packets were read: every SYN is a SYN-only scan in its segment's summary.
    let scans: u64 = files_named(&dir.join("data/summary"), ".summary.json.zst")
        .iter()
        .map(|path| {
            let bytes = zstd::decode_all(std::fs::File::open(path).unwrap()).unwrap();
            let summary: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            summary["totals"]["syn_only_scans"].as_u64().unwrap_or(0)
        })
        .sum();
    assert_eq!(scans, syns.len() as u64);

    // dump reads the sealed files.
    let dump = driveby(&config, &["dump", "--json", "--last", "4h"]);
    assert!(dump.status.success());
    assert_eq!(
        String::from_utf8(dump.stdout).unwrap().lines().count() as u64,
        recorded
    );

    let status = driveby(&config, &["status", "--json"]);
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    let sealed_packets = files_named(&dir.join("data/raw"), ".pcapng.zst");
    assert_ne!(sealed_packets.len(), 0, "the capture files were sealed");
    assert_eq!(
        status["last_run"]["sealed"],
        sealed.len() + sealed_packets.len()
    );

    // A second run at once has nothing to do; a sealed file changed afterwards is reported.
    let again = driveby(&config, &["run"]);
    assert!(again.status.success());
    let target = &sealed[0];
    let other = zstd::encode_all(&b"{}\n"[..], 3).unwrap();
    std::fs::remove_file(target).unwrap();
    std::fs::write(target, other).unwrap();
    for summary in files_named(&dir.join("data/summary"), ".summary.json.zst") {
        std::fs::remove_file(summary).unwrap();
    }
    let tampered = driveby(&config, &["run"]);
    assert_eq!(tampered.status.code(), Some(1));
    let stderr = String::from_utf8(tampered.stderr).unwrap();
    assert!(stderr.contains("doesn't match the seal log"), "{stderr}");
    let status = driveby(&config, &["status"]);
    let shown = String::from_utf8(status.stdout).unwrap();
    assert!(shown.contains("changed after sealing"), "{shown}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Puts `data` in place as `feed`'s version `version`, as `driveby feeds update` would.
fn install_feed(dir: &Path, feed: &str, version: &str, data: &[u8]) {
    let folder = dir.join("data/feeds").join(feed).join(version);
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("data"), data).unwrap();
    std::fs::write(folder.join("meta.json"), "{}").unwrap();
}

fn summaries(dir: &Path) -> Vec<serde_json::Value> {
    files_named(&dir.join("data/summary"), ".summary.json.zst")
        .iter()
        .map(|path| {
            let bytes = zstd::decode_all(std::fs::File::open(path).unwrap()).unwrap();
            serde_json::from_slice(&bytes).unwrap()
        })
        .collect()
}

/// The sum of `key`'s counts in `dimension` over every summary.
fn counted(summaries: &[serde_json::Value], dimension: &str, key: &str) -> u64 {
    summaries
        .iter()
        .filter_map(|s| s["dimensions"][dimension]["rows"].as_array())
        .flatten()
        .filter(|row| row["key"] == key)
        .filter_map(|row| row["count"].as_u64())
        .sum()
}

#[test]
fn a_run_enriches_sources_with_the_feeds() {
    let dir = temp("enrich");
    let config = write_config(&dir, &dir);
    let recorded = record_past(&dir);
    let three_hours_ago = now_micros() - 3 * 3_600_000_000;
    record_packets(&dir, &[three_hours_ago]);
    let city = testdb::build(
        "DBIP-City-Lite",
        &[(
            "203.0.113.0/24",
            testdb::city("NL", "North Holland", "Amsterdam", 52.37, 4.89),
        )],
    );
    install_feed(&dir, "dbip-city", "20261201T000000Z", &city);
    // The newest city database is unreadable: the one before it is used, and nothing is reported.
    install_feed(
        &dir,
        "dbip-city",
        "20261202T000000Z",
        &city[..city.len() / 2],
    );
    let asn = testdb::build(
        "DBIP-ASN-Lite",
        &[("203.0.113.0/24", testdb::asn(64500, "Example Hosting"))],
    );
    install_feed(&dir, "dbip-asn", "20261201T000000Z", &asn);
    install_feed(&dir, "tor-exits", "20261201T000000Z", b"203.0.113.1\n");
    install_feed(&dir, "cins-army", "20261201T000000Z", b"203.0.113.2\n");
    install_feed(
        &dir,
        "p0f",
        "20261201T000000Z",
        b"[tcp:request]\nlabel = s:!:Test scanner:\nsig = *:64:0:*:1024,*::0:0\n",
    );

    let run = driveby(&config, &["run"]);
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let all = summaries(&dir);
    let feeds = &all[0]["meta"]["feeds"];
    assert_eq!(feeds["tor-exits"], "20261201T000000Z", "{feeds}");
    assert_eq!(feeds["dbip-city"], "20261201T000000Z");
    assert_eq!(counted(&all, "country", "NL"), recorded);
    assert_eq!(
        counted(&all, "city", "Amsterdam, North Holland, NL"),
        recorded
    );
    assert_eq!(counted(&all, "asn", "AS64500 Example Hosting"), recorded);
    // Sources 203.0.113.1 to .4 take turns.
    assert_eq!(counted(&all, "source_type", "tor"), recorded / 4);
    assert_eq!(counted(&all, "source_type", "other"), recorded * 3 / 4);
    assert_eq!(counted(&all, "list", "cins-army"), recorded / 4);
    assert_eq!(counted(&all, "os_guess", "Test scanner"), 1);
    let row = all
        .iter()
        .flat_map(|s| s["sources"].as_array().unwrap().iter())
        .find(|r| r["address"] == "203.0.113.1")
        .unwrap();
    assert_eq!(row["enrichment"]["types"][0], "tor");
    assert_eq!(row["enrichment"]["coordinates"][0], 5237);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_run_classifies_and_finds_whats_new() {
    let dir = temp("classify");
    let config = write_config(&dir, &dir);
    let recorded = record_past(&dir);
    install_feed(
        &dir,
        "scanners",
        "20261201T000000Z",
        b"203.0.113.2/32 censys\n",
    );
    let run = driveby(&config, &["run"]);
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let all = summaries(&dir);
    assert!(
        all[0]["meta"]["rules_version"]
            .as_str()
            .unwrap()
            .starts_with("builtin-")
    );
    // libssh is a brute-force client; the scanner's address outranks the rule.
    assert_eq!(counted(&all, "category", "credential"), recorded * 3 / 4);
    assert_eq!(counted(&all, "category", "research-scan"), recorded / 4);
    assert_eq!(
        counted(&all, "rule", "credential.ssh-brute-force-client"),
        recorded
    );
    assert_eq!(counted(&all, "source_type", "scanner:censys"), recorded / 4);
    // Each source is new once, in whichever segment it first appeared.
    let mut new: Vec<String> = all
        .iter()
        .filter_map(|s| s["novelty"]["source"].as_array())
        .flatten()
        .map(|k| k.as_str().unwrap().to_owned())
        .collect();
    new.sort();
    assert_eq!(
        new,
        ["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"]
    );
    assert!(dir.join("data/state/seen/test1/source.bin").exists());

    // Records that match a filter, and none that don't.
    let dump = driveby(
        &config,
        &[
            "dump",
            "--last",
            "4h",
            "--filter",
            "ssh_client_matches: '^libssh'",
        ],
    );
    let stderr = String::from_utf8(dump.stderr).unwrap();
    assert!(stderr.contains(&format!("{recorded} events")), "{stderr}");
    let dump = driveby(
        &config,
        &["dump", "--last", "4h", "--filter", "{port: [80, 443]}"],
    );
    let stderr = String::from_utf8(dump.stderr).unwrap();
    assert!(stderr.contains("0 events"), "{stderr}");
    let bad = driveby(&config, &["dump", "--filter", "colour: red"]);
    assert_eq!(bad.status.code(), Some(2));

    // The rule pack's commands.
    let list = driveby(&config, &["rules", "list"]);
    assert!(list.status.success());
    let stdout = String::from_utf8(list.stdout).unwrap();
    assert!(stdout.contains("exploit.log4shell"), "{stdout}");
    let file = dir.join("mine.yaml");
    std::fs::write(
        &file,
        "- id: local.ssh\n  title: SSH\n  category: recon\n  severity: low\n  when:\n    protocol: ssh\n  examples:\n    - payload: \"SSH-2.0-x\\r\\n\"\n      port: 22\n",
    )
    .unwrap();
    assert!(
        driveby(&config, &["rules", "test", file.to_str().unwrap()])
            .status
            .success()
    );
    std::fs::write(&file, "- id: local.ssh\n").unwrap();
    assert_eq!(
        driveby(&config, &["rules", "test", file.to_str().unwrap()])
            .status
            .code(),
        Some(1)
    );
    let coverage = driveby(&config, &["rules", "coverage"]);
    assert!(coverage.status.success());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_report_is_written_from_the_summaries() {
    let dir = temp("report");
    let config = write_config(&dir, &dir);
    // Before anything is summarized there is nothing to report.
    let empty = driveby(&config, &["report", "--last", "6h"]);
    assert_eq!(empty.status.code(), Some(1));
    record_past(&dir);
    let run = driveby(&config, &["run"]);
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );

    let report = driveby(&config, &["report", "--last", "6h"]);
    let stderr = String::from_utf8_lossy(&report.stderr);
    assert!(report.status.success(), "{stderr}");
    let path = PathBuf::from(String::from_utf8(report.stdout).unwrap().trim());
    assert!(path.starts_with(dir.join("reports/custom")), "{path:?}");
    let page = std::fs::read_to_string(&path).unwrap();
    assert!(page.starts_with("<!DOCTYPE html>"));
    assert!(page.contains("script-src 'self'"));
    assert!(page.contains("\"schema\":1"));
    assert!(page.contains("libssh"));
    let assets = files_named(&dir.join("reports/assets"), "");
    assert_eq!(assets.len(), 2, "{assets:?}");

    // A standalone page carries its UI, named by hash in its policy.
    let out = dir.join("one.html");
    let standalone = driveby(
        &config,
        &[
            "report",
            "--last",
            "6h",
            "--standalone",
            "--out",
            out.to_str().unwrap(),
        ],
    );
    assert!(standalone.status.success());
    let page = std::fs::read_to_string(&out).unwrap();
    assert!(page.contains("script-src 'sha256-"));
    assert!(!page.contains("src=\""));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_run_writes_the_reports_that_are_due() {
    let dir = temp("periodic");
    let config = write_config(&dir, &dir);
    record_past(&dir);
    let run = driveby(&config, &["run"]);
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "{stderr}");
    let stdout = String::from_utf8(run.stdout).unwrap();
    assert!(!stdout.contains(" 0 reports"), "{stdout}");

    let reports = dir.join("reports");
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(reports.join("manifest.json")).unwrap()).unwrap();
    let entries = manifest["reports"].as_array().unwrap();
    let kinds: Vec<(&str, &str)> = entries
        .iter()
        .map(|e| {
            (
                e["kind"].as_str().unwrap(),
                e["unit"].as_str().unwrap_or(""),
            )
        })
        .collect();
    // The hour three hours ago is closed and complete; every rolling window has data.
    assert!(kinds.contains(&("calendar", "1h")), "{kinds:?}");
    for window in ["1h", "24h", "7d", "30d", "all"] {
        let expected = window != "1h";
        assert_eq!(
            kinds.contains(&("rolling", window)),
            expected,
            "{window}: {kinds:?}"
        );
    }
    for entry in entries {
        let path = reports.join(entry["path"].as_str().unwrap());
        let page = std::fs::read_to_string(&path).unwrap();
        assert!(page.contains("\"links\":{\"index\":\"../"), "{path:?}");
    }
    let index = std::fs::read_to_string(reports.join("index.html")).unwrap();
    assert!(index.contains("\"page\":\"index\""));
    assert!(index.contains("src=\"assets/app-"));
    assert_eq!(files_named(&reports.join("assets"), "").len(), 2);

    // Nothing new: nothing written.
    let again = driveby(&config, &["run"]);
    let stdout = String::from_utf8(again.stdout).unwrap();
    assert!(stdout.contains(" 0 reports"), "{stdout}");

    // A calendar period on request goes where the run would put it, and in the manifest.
    let hour = entries.iter().find(|e| e["unit"] == "1h").unwrap()["path"]
        .as_str()
        .unwrap()
        .to_owned();
    std::fs::remove_file(reports.join(&hour)).unwrap();
    let start = entries.iter().find(|e| e["unit"] == "1h").unwrap()["start"]
        .as_u64()
        .unwrap();
    let at = jiff::Timestamp::from_microsecond(i64::try_from(start).unwrap())
        .unwrap()
        .to_string();
    let one = driveby(&config, &["report", "--period", "1h", "--at", &at]);
    assert!(
        one.status.success(),
        "{}",
        String::from_utf8_lossy(&one.stderr)
    );
    assert_eq!(
        PathBuf::from(String::from_utf8(one.stdout).unwrap().trim()),
        reports.join(&hour)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The data a report page embeds.
fn page_data(page: &str) -> serde_json::Value {
    let start = page.find("id=\"driveby-data\">").unwrap() + "id=\"driveby-data\">".len();
    let end = start + page[start..].find("</script>").unwrap();
    serde_json::from_str(&page[start..end]).unwrap()
}

/// Every sample's payload in a page's data, decoded.
fn payloads(data: &serde_json::Value) -> Vec<String> {
    use base64::Engine as _;
    data["samples"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(s["payload"].as_str().unwrap())
                .unwrap();
            String::from_utf8_lossy(&bytes).into_owned()
        })
        .collect()
}

/// One request carrying a password, sent to the sensor's own address.
fn record_password(dir: &Path) {
    let sensor = dir.join("data/raw/test1");
    let mut writer = JsonlWriter::new(sensor, Source::Listen, SegmentLength::M5);
    let at = now_micros() - 3 * 3_600_000_000 + 30 * 60_000_000;
    let payload = b"GET /cgi-bin/x?u=http://192.0.2.50/a.sh HTTP/1.1\r\nHost: 198.51.100.2\r\n\
        Authorization: Basic cm9vdDpodW50ZXIy\r\n\r\n";
    let conn = Conn {
        v: 1,
        ts: at + 1_000_000,
        seq: 0,
        id: ConnId([99; 16]),
        start: at,
        end: at + 1_000_000,
        src: "203.0.113.77".parse().unwrap(),
        sport: 40000,
        dst: "198.51.100.2".parse().unwrap(),
        dport: 80,
        orig_dport: None,
        mode: Mode::Banner,
        preset: Some("http".to_owned()),
        tls: None,
        rx: Bytes(payload.to_vec()),
        rx_len: payload.len() as u64,
        rx_truncated: false,
        rx_omitted: None,
        chunks: Vec::new(),
        tx_len: 0,
        replies: 0,
        greeted: true,
        close: Close::PeerClosed,
    };
    writer
        .write(&mut Event::Conn(conn), at + 1_000_000)
        .unwrap();
    writer.close().unwrap();
}

/// The local report shows everything; its published copy leaves out what the defaults hide.
fn assert_redacted(local: &str, published: &str) {
    // The local report shows everything.
    let data = page_data(local);
    assert!(!local.contains("noindex"));
    assert!(data["tables"].get("password").is_some());
    assert!(
        data["sources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["address"] == "203.0.113.77")
    );
    assert!(
        payloads(&data)
            .iter()
            .any(|p| p.contains("cm9vdDpodW50ZXIy"))
    );

    // The published copy doesn't.
    assert!(published.contains("<meta name=\"robots\" content=\"noindex, nofollow\">"));
    let data = page_data(published);
    for table in ["username", "password", "credential"] {
        assert!(data["tables"].get(table).is_none(), "{table}");
    }
    let addresses: Vec<&str> = data["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["address"].as_str().unwrap())
        .collect();
    assert_eq!(
        addresses,
        ["203.0.113.0/24"],
        "the five sources are one network"
    );
    assert!(!published.contains("203.0.113.77"));
    assert!(!published.contains("198.51.100.2"), "the sensor's address");
    let http = payloads(&data)
        .into_iter()
        .find(|p| p.starts_with("GET /cgi-bin"))
        .unwrap();
    assert!(http.contains("Host: sensor\r\n"), "{http}");
    assert!(http.contains("Authorization: [hidden]\r\n"), "{http}");
    assert!(http.contains("hxxp[://]192[.]0[.]2[.]50/a.sh"), "{http}");
    let sample = data["samples"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["port"] == 80)
        .unwrap();
    assert_eq!(sample["source"], "203.0.113.0/24");
    assert_eq!(sample["destination"], "sensor");
    assert_eq!(
        sample["edited"],
        serde_json::json!(["sensor", "credentials", "links"])
    );
    assert!(
        data["notes"][0]
            .as_str()
            .unwrap()
            .starts_with("This is the published copy")
    );
}

#[test]
fn published_copies_leave_out_what_they_should() {
    let dir = temp("publish");
    let config = write_config(&dir, &dir);
    let www = dir.join("www");
    let mut text = std::fs::read_to_string(&config).unwrap();
    writeln!(
        text,
        "[publish]\ntarget = \"rsync\"\n[publish.rsync]\ndestination = \"{}\"",
        www.display()
    )
    .unwrap();
    std::fs::write(&config, text).unwrap();
    record_past(&dir);
    record_password(&dir);

    let run = driveby(&config, &["run"]);
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let local = std::fs::read_to_string(dir.join("reports/latest/24h.html")).unwrap();
    let published_dir = dir.join("data/published");
    let published = std::fs::read_to_string(published_dir.join("latest/24h.html")).unwrap();

    assert_redacted(&local, &published);
    let index = std::fs::read_to_string(published_dir.join("index.html")).unwrap();
    assert!(index.contains("noindex"));
    assert!(!published_dir.join("custom").exists());

    // Sent: the destination is the published folder.
    let publish = driveby(&config, &["publish"]);
    assert!(
        publish.status.success(),
        "{}",
        String::from_utf8_lossy(&publish.stderr)
    );
    assert!(String::from_utf8_lossy(&publish.stdout).starts_with("driveby publish: rsync: "));
    assert_eq!(
        std::fs::read_to_string(www.join("latest/24h.html")).unwrap(),
        published
    );
    assert!(www.join("index.html").is_file() && www.join("manifest.json").is_file());
    let status = driveby(&config, &["status"]);
    assert!(String::from_utf8_lossy(&status.stdout).contains("Last publish: "));

    // New settings: every copy is made again with them.
    let mut text = std::fs::read_to_string(&config).unwrap();
    text = text.replace("[publish]\n", "[publish]\nsource_addresses = \"hide\"\n");
    std::fs::write(&config, text).unwrap();
    let again = driveby(&config, &["run"]);
    assert!(
        again.status.success(),
        "{}",
        String::from_utf8_lossy(&again.stderr)
    );
    let republished = std::fs::read_to_string(published_dir.join("latest/24h.html")).unwrap();
    let data = page_data(&republished);
    assert_eq!(data["sources"].as_array().unwrap().len(), 0);
    assert!(!republished.contains("203.0.113.0/24"));
    let hours: Vec<PathBuf> = files_named(&published_dir.join("periods"), ".html");
    assert!(!hours.is_empty(), "the calendar reports were copied again");
    for hour in hours {
        assert!(
            !std::fs::read_to_string(&hour)
                .unwrap()
                .contains("203.0.113.0/24")
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The novelty lists of every summary, in file order.
fn novelties(dir: &Path) -> Vec<serde_json::Value> {
    summaries(dir)
        .iter()
        .map(|s| s["novelty"].clone())
        .collect()
}

#[test]
fn reprocessing_uses_new_feeds_and_pruning_keeps_the_summaries() {
    let dir = temp("prune");
    let config = write_config(&dir, &dir);
    let recorded = record_past(&dir);
    let run = driveby(&config, &["run"]);
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let first = novelties(&dir);
    assert!(
        first
            .iter()
            .any(|n| n.as_object().is_some_and(|o| !o.is_empty()))
    );
    assert_eq!(counted(&summaries(&dir), "country", "NL"), 0);

    // A country database arrives: reprocessing the period applies it and keeps what was new.
    let city = testdb::build(
        "DBIP-City-Lite",
        &[(
            "203.0.113.0/24",
            testdb::city("NL", "North Holland", "Amsterdam", 52.37, 4.89),
        )],
    );
    install_feed(&dir, "dbip-city", "20261201T000000Z", &city);
    let from =
        jiff::Timestamp::from_microsecond(i64::try_from(now_micros() - 4 * 3_600_000_000).unwrap())
            .unwrap()
            .to_string();
    let again = driveby(
        &config,
        &["reprocess", "--from", &from, "--to", "2099-01-01"],
    );
    let stdout = String::from_utf8_lossy(&again.stdout);
    assert!(
        again.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&again.stderr)
    );
    assert!(stdout.contains("(0 kept as they were"), "{stdout}");
    assert!(
        !stdout.contains(" 0 reports"),
        "the rolling reports are written again: {stdout}"
    );
    assert_eq!(counted(&summaries(&dir), "country", "NL"), recorded);
    assert_eq!(novelties(&dir), first, "what was new stays new");
    let day = std::fs::read_to_string(dir.join("reports/latest/24h.html")).unwrap();
    assert!(day.contains("\"NL\""), "the report shows the country");

    // Nothing is old enough or over the budget: nothing goes.
    let dry = driveby(&config, &["prune", "--dry-run"]);
    let shown = String::from_utf8_lossy(&dry.stdout);
    assert!(shown.contains("would delete 0 raw hours"), "{shown}");

    // Raw data older than an hour: every hour folder goes, the summaries stay.
    let text = std::fs::read_to_string(&config).unwrap();
    let text = text.replace("[retention]\n", "[retention]\nraw = \"1h\"\n");
    std::fs::write(&config, text).unwrap();
    let sealed = files_named(&dir.join("data/raw"), ".jsonl.zst").len();
    let summarized = files_named(&dir.join("data/summary"), ".summary.json.zst").len();
    let dry = driveby(&config, &["prune", "--dry-run"]);
    let shown = String::from_utf8_lossy(&dry.stdout);
    assert!(shown.contains("older than retention.raw"), "{shown}");
    assert_eq!(
        files_named(&dir.join("data/raw"), ".jsonl.zst").len(),
        sealed
    );
    let prune = driveby(&config, &["prune"]);
    let shown = String::from_utf8_lossy(&prune.stdout);
    assert!(
        prune.status.success(),
        "{shown}{}",
        String::from_utf8_lossy(&prune.stderr)
    );
    assert!(shown.contains("driveby prune: deleted "), "{shown}");
    assert_eq!(
        files_named(&dir.join("data/raw"), ".jsonl.zst"),
        Vec::<PathBuf>::new()
    );
    assert_eq!(
        std::fs::read_dir(dir.join("data/raw/test1"))
            .unwrap()
            .count(),
        0,
        "the empty folders went too"
    );
    assert_eq!(
        files_named(&dir.join("data/summary"), ".summary.json.zst").len(),
        summarized
    );

    // Reprocessing now keeps the summaries as they are.
    let again = driveby(
        &config,
        &["reprocess", "--from", &from, "--to", "2099-01-01"],
    );
    let stdout = String::from_utf8_lossy(&again.stdout);
    assert!(again.status.success(), "{stdout}");
    assert!(
        stdout.starts_with(&format!(
            "driveby reprocess: 0 segments summarized again ({summarized} kept"
        )),
        "{stdout}"
    );
    assert_eq!(counted(&summaries(&dir), "country", "NL"), recorded);
    let _ = std::fs::remove_dir_all(&dir);
}
