//! `driveby config`, `status`, and `dump` run as a program against a synthetic data folder (spec 18
//! §5): what a sender put in a record reaches the terminal escaped, and JSON output is ASCII.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use driveby_record::event::{Bytes, Close, Conn, ConnId, ListenStats, Mode, Stats, Tls};
use driveby_record::{Event, JsonlWriter, SegmentLength, Source, now_micros};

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
         time_zone = \"America/Chicago\"\n",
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

    // dump reads the sealed files.
    let dump = driveby(&config, &["dump", "--json", "--last", "4h"]);
    assert!(dump.status.success());
    assert_eq!(
        String::from_utf8(dump.stdout).unwrap().lines().count() as u64,
        recorded
    );

    let status = driveby(&config, &["status", "--json"]);
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["last_run"]["sealed"], sealed.len());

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
