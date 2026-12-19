//! The JSON Schema of record version 1 (spec 09 §2), generated here and checked in as
//! `crates/record/schema/v1.json`. A test proves that every field the Rust types write is in the
//! schema with the right type, and that the checked-in file is current
//! (`DRIVEBY_BLESS=1 cargo test -p driveby-record` rewrites it).

use serde_json::{Map, Value, json};

fn int() -> Value {
    json!({"type": "integer", "minimum": 0})
}
fn port() -> Value {
    json!({"type": "integer", "minimum": 0, "maximum": 65535})
}
fn text() -> Value {
    json!({"type": "string"})
}
fn base64() -> Value {
    json!({"type": "string", "contentEncoding": "base64"})
}
fn address() -> Value {
    json!({"type": "string", "description": "an IPv4 or IPv6 address; ::ffff:-mapped IPv4 is written as IPv4"})
}
fn boolean() -> Value {
    json!({"type": "boolean"})
}
fn nullable(schema: &Value) -> Value {
    json!({"anyOf": [schema, {"type": "null"}]})
}
fn words(words: &[&str]) -> Value {
    json!({"type": "string", "enum": words})
}

/// An object whose every property is required unless listed in `optional`.
fn object(properties: &[(&str, Value)], optional: &[&str]) -> Value {
    let mut props = Map::new();
    let mut required = Vec::new();
    for (name, schema) in properties {
        props.insert((*name).to_owned(), schema.clone());
        if !optional.contains(name) {
            required.push(Value::from(*name));
        }
    }
    json!({"type": "object", "properties": props, "required": required, "additionalProperties": false})
}

fn event(kind: &str, fields: &[(&str, Value)], optional: &[&str]) -> Value {
    let mut all = vec![
        ("v", json!({"const": crate::SCHEMA_VERSION})),
        ("t", json!({"const": kind})),
        ("ts", int()),
        ("seq", int()),
    ];
    all.extend(fields.iter().cloned());
    object(&all, optional)
}

fn counters(names: &[&str]) -> Value {
    let fields: Vec<(&str, Value)> = names.iter().map(|n| (*n, int())).collect();
    object(&fields, names)
}

const CLOSE: [&str; 10] = [
    "peer_closed",
    "peer_reset",
    "idle",
    "total",
    "rx_cap",
    "memory",
    "tls",
    "replied",
    "shutdown",
    "error",
];

/// The schema of record version 1.
#[allow(clippy::too_many_lines, reason = "one table, read top to bottom")]
pub fn v1() -> Value {
    let mode = words(&["silent", "banner", "emulate"]);
    let tls = object(
        &[
            ("hello", base64()),
            ("hello_len", int()),
            ("established", boolean()),
            ("version", nullable(&text())),
            ("cipher", nullable(&text())),
            ("alpn", nullable(&text())),
            ("sni", nullable(&text())),
            (
                "error",
                nullable(&words(&[
                    "hello_too_large",
                    "bad_hello",
                    "no_shared_cipher",
                    "peer_closed",
                    "timeout",
                    "alert",
                    "other",
                ])),
            ),
        ],
        &[],
    );
    let conn = event(
        "conn",
        &[
            ("id", json!({"type": "string", "pattern": "^[0-9a-f]{32}$"})),
            ("start", int()),
            ("end", int()),
            ("src", address()),
            ("sport", port()),
            ("dst", address()),
            ("dport", port()),
            ("orig_dport", nullable(&port())),
            ("mode", mode.clone()),
            ("preset", nullable(&text())),
            ("tls", nullable(&tls)),
            ("rx", base64()),
            ("rx_len", int()),
            ("rx_truncated", boolean()),
            ("rx_omitted", nullable(&words(&["disk"]))),
            (
                "chunks",
                json!({"type": "array", "items": {"type": "array", "items": int(), "minItems": 2, "maxItems": 2}}),
            ),
            ("tx_len", int()),
            ("replies", int()),
            ("greeted", boolean()),
            ("close", words(&CLOSE)),
        ],
        &["greeted"],
    );
    let dgram = event(
        "dgram",
        &[
            ("src", address()),
            ("sport", port()),
            ("dst", address()),
            ("dport", port()),
            ("data", base64()),
            ("len", int()),
            ("truncated", boolean()),
            ("omitted", nullable(&words(&["disk"]))),
        ],
        &["omitted"],
    );
    let port_info = object(
        &[
            ("port", port()),
            ("protocol", words(&["tcp", "udp"])),
            ("mode", mode),
            ("preset", nullable(&text())),
        ],
        &[],
    );
    let sensor = event(
        "sensor",
        &[
            ("kind", words(&["start", "stop"])),
            ("program", text()),
            ("version", text()),
            (
                "config_sha256",
                json!({"type": "string", "pattern": "^[0-9a-f]{64}$"}),
            ),
            ("capture_level", text()),
            ("ports", json!({"type": "array", "items": port_info})),
            ("interfaces", json!({"type": "array", "items": text()})),
        ],
        &["interfaces"],
    );
    let listen = {
        let mut fields: Vec<(&str, Value)> = [
            "open",
            "accepted",
            "rx_bytes",
            "tx_bytes",
            "dgrams",
            "refused_max_connections",
            "refused_per_source",
            "refused_accept_rate",
            "dropped_udp_rate",
            "dropped_queue",
            "dropped_write",
            "omitted_disk",
            "accept_errors",
            "queue_depth",
            "buffered_bytes",
            "sources_tracked",
        ]
        .iter()
        .map(|n| (*n, int()))
        .collect();
        fields.push(("closed", counters(&CLOSE)));
        let names: Vec<&str> = fields.iter().map(|(n, _)| *n).collect();
        object(&fields, &names)
    };
    let capture = counters(&[
        "packets",
        "bytes",
        "kernel_packets",
        "kernel_drops",
        "rate_drops",
        "write_drops",
        "disk_drops",
    ]);
    let stats = event(
        "stats",
        &[("period", int()), ("listen", listen), ("capture", capture)],
        &["listen", "capture"],
    );
    let limits_fields = ["max_connections", "per_source", "accept_rate", "udp_rate"];
    let mut fields: Vec<(&str, Value)> = vec![("src", text())];
    fields.extend(limits_fields.iter().map(|n| (*n, int())));
    let limits = event("limits", &fields, &limits_fields);

    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://github.com/richarddlarson/driveby/blob/main/crates/record/schema/v1.json",
        "title": "DriveBy record, schema version 1",
        "description": "One line of a DriveBy JSON Lines segment (spec 09 §2). Generated from crates/record/src/schema.rs.",
        "oneOf": [conn, dgram, sensor, stats, limits],
    })
}

/// The schema as the checked-in file holds it: pretty-printed, with a final newline.
pub fn v1_text() -> String {
    let mut text = serde_json::to_string_pretty(&v1()).unwrap_or_default();
    text.push('\n');
    text
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;
    use crate::event::*;

    /// A small validator for the subset of JSON Schema that [`v1`] uses.
    fn check(schema: &Value, value: &Value, path: &str) -> Result<(), String> {
        if let Some(options) = schema.get("anyOf").or_else(|| schema.get("oneOf")) {
            let matches = options
                .as_array()
                .unwrap()
                .iter()
                .filter(|s| check(s, value, path).is_ok())
                .count();
            return if (schema.get("oneOf").is_some() && matches == 1)
                || (schema.get("anyOf").is_some() && matches >= 1)
            {
                Ok(())
            } else {
                Err(format!("{path}: {matches} alternatives match"))
            };
        }
        if let Some(c) = schema.get("const") {
            return if c == value {
                Ok(())
            } else {
                Err(format!("{path}: not {c}"))
            };
        }
        if let Some(e) = schema.get("enum")
            && !e.as_array().unwrap().contains(value)
        {
            return Err(format!("{path}: {value} not in {e}"));
        }
        match (schema["type"].as_str().unwrap(), value) {
            ("integer", Value::Number(n)) if n.is_u64() => {
                if let Some(max) = schema.get("maximum") {
                    assert!(n.as_u64() <= max.as_u64(), "{path}");
                }
                Ok(())
            }
            ("string", Value::String(_)) | ("boolean", Value::Bool(_)) | ("null", Value::Null) => {
                Ok(())
            }
            ("array", Value::Array(items)) => {
                for (i, item) in items.iter().enumerate() {
                    check(&schema["items"], item, &format!("{path}[{i}]"))?;
                }
                if let Some(n) = schema.get("minItems") {
                    assert!(items.len() as u64 >= n.as_u64().unwrap(), "{path}");
                }
                Ok(())
            }
            ("object", Value::Object(map)) => {
                let props = schema["properties"].as_object().unwrap();
                for (key, item) in map {
                    let Some(s) = props.get(key) else {
                        return Err(format!("{path}.{key}: not in the schema"));
                    };
                    check(s, item, &format!("{path}.{key}"))?;
                }
                for key in schema["required"].as_array().unwrap() {
                    if !map.contains_key(key.as_str().unwrap()) {
                        return Err(format!("{path}.{key}: missing"));
                    }
                }
                Ok(())
            }
            (t, v) => Err(format!("{path}: {v} is not {t}")),
        }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// One of each event, with every optional field filled, and one with every one empty.
    #[allow(clippy::too_many_lines, reason = "one example per event type")]
    fn examples() -> Vec<Event> {
        let conn = Conn {
            v: 1,
            ts: 2,
            seq: 3,
            id: ConnId([7; 16]),
            start: 1,
            end: 2,
            src: ip("203.0.113.45"),
            sport: 51234,
            dst: ip("2001:db8::7"),
            dport: 443,
            orig_dport: Some(8443),
            mode: Mode::Banner,
            preset: Some("https".into()),
            tls: Some(Tls {
                hello: Bytes(vec![0x16, 3, 1]),
                hello_len: 517,
                established: true,
                version: Some("TLSv1_3".into()),
                cipher: Some("TLS13_AES_128_GCM_SHA256".into()),
                alpn: Some("http/1.1".into()),
                sni: Some("example.com".into()),
                error: Some(TlsError::Alert),
            }),
            rx: Bytes(b"GET / HTTP/1.1\r\n\r\n".to_vec()),
            rx_len: 18,
            rx_truncated: false,
            rx_omitted: Some(Omitted::Disk),
            chunks: vec![[0, 18]],
            tx_len: 75,
            replies: 1,
            greeted: true,
            close: Close::RxCap,
        };
        let bare = Conn {
            orig_dport: None,
            preset: None,
            tls: None,
            rx_omitted: None,
            mode: Mode::Silent,
            ..conn.clone()
        };
        let mut closed = CloseCounts::default();
        for reason in Close::ALL {
            closed.add(reason, 1);
        }
        vec![
            Event::Conn(conn),
            Event::Conn(bare),
            Event::Dgram(Dgram {
                v: 1,
                ts: 1,
                seq: 0,
                src: ip("192.0.2.1"),
                sport: 5353,
                dst: ip("198.51.100.7"),
                dport: 123,
                data: Bytes(vec![0x17, 0, 3, 0x2a]),
                len: 4,
                truncated: false,
                omitted: Some(Omitted::Disk),
            }),
            Event::Sensor(SensorEvent {
                v: 1,
                ts: 1,
                seq: 0,
                kind: SensorKind::Start,
                program: "driveby-listen".into(),
                version: "0.1.0".into(),
                config_sha256: "0".repeat(64),
                capture_level: "ports-and-capture".into(),
                ports: vec![PortInfo {
                    port: 23,
                    protocol: Protocol::Tcp,
                    mode: Mode::Banner,
                    preset: Some("telnet".into()),
                }],
                interfaces: vec!["eth0".into()],
            }),
            Event::Stats(Stats {
                v: 1,
                ts: 1,
                seq: 0,
                period: 60_000_000,
                listen: Some(ListenStats {
                    closed,
                    ..ListenStats::default()
                }),
                capture: Some(CaptureStats::default()),
            }),
            Event::Limits(Limits {
                v: 1,
                ts: 1,
                seq: 0,
                src: "2001:db8:1:2::/64".into(),
                max_connections: 1,
                per_source: 2,
                accept_rate: 3,
                udp_rate: 4,
            }),
        ]
    }

    #[test]
    fn every_field_written_is_in_the_schema() {
        let schema = v1();
        for event in examples() {
            let value = serde_json::to_value(&event).unwrap();
            check(&schema, &value, event.kind()).unwrap();
            let back: Event = serde_json::from_value(value).unwrap();
            assert_eq!(back, event);
        }
    }

    #[test]
    fn the_schema_refuses_what_readers_refuse() {
        let schema = v1();
        let mut value = serde_json::to_value(&examples()[2]).unwrap();
        value["extra"] = json!(1);
        assert!(check(&schema, &value, "dgram").is_err());
    }

    #[test]
    fn the_checked_in_schema_is_current() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/schema/v1.json");
        if std::env::var_os("DRIVEBY_BLESS").is_some() {
            std::fs::write(path, v1_text()).unwrap();
        }
        let file = std::fs::read_to_string(path).unwrap_or_default();
        assert!(
            file == v1_text(),
            "crates/record/schema/v1.json is out of date: run DRIVEBY_BLESS=1 cargo test -p driveby-record"
        );
    }
}
