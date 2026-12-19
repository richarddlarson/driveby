//! A small MMDB writer for tests: synthetic City and ASN databases, so no test needs a downloaded
//! one (spec 18 §5). IPv6 trees, 24-bit records; IPv4 networks sit at `::a.b.c.d`, as in real
//! databases. Nested networks aren't supported.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    reason = "test code"
)]

use std::net::IpAddr;

/// A value in the data section.
pub enum Value {
    /// A UTF-8 string.
    Str(String),
    /// An unsigned 32-bit number.
    U32(u32),
    /// A double.
    F64(f64),
    /// A map.
    Map(Vec<(String, Value)>),
}

fn control(out: &mut Vec<u8>, kind: u8, size: usize) {
    // Sizes 29 to 284 take one more byte.
    assert!(size < 285);
    let small = size.min(29) as u8;
    if kind <= 7 {
        out.push((kind << 5) | small);
    } else {
        out.push(small);
        out.push(kind - 7);
    }
    if size >= 29 {
        out.push((size - 29) as u8);
    }
}

fn encode(out: &mut Vec<u8>, value: &Value) {
    match value {
        Value::Str(s) => {
            control(out, 2, s.len());
            out.extend_from_slice(s.as_bytes());
        }
        Value::U32(n) => {
            let bytes = n.to_be_bytes();
            let skip = bytes.iter().take_while(|&&b| b == 0).count();
            control(out, 6, 4 - skip);
            out.extend_from_slice(&bytes[skip..]);
        }
        Value::F64(x) => {
            control(out, 3, 8);
            out.extend_from_slice(&x.to_be_bytes());
        }
        Value::Map(entries) => {
            control(out, 7, entries.len());
            for (k, v) in entries {
                encode(out, &Value::Str(k.clone()));
                encode(out, v);
            }
        }
    }
}

/// A map from pairs.
pub fn map(entries: Vec<(&str, Value)>) -> Value {
    Value::Map(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    )
}

/// A string.
pub fn s(text: &str) -> Value {
    Value::Str(text.to_owned())
}

/// A City record.
pub fn city(country: &str, region: &str, city_name: &str, lat: f64, lon: f64) -> Value {
    let names = |n: &str| map(vec![("en", s(n))]);
    Value::Map(vec![
        ("city".into(), map(vec![("names", names(city_name))])),
        (
            "country".into(),
            map(vec![("iso_code", s(country)), ("names", names(country))]),
        ),
        (
            "location".into(),
            map(vec![
                ("latitude", Value::F64(lat)),
                ("longitude", Value::F64(lon)),
            ]),
        ),
        (
            "subdivisions".into(),
            // An array: extended type 11, one element.
            Value::Map(vec![(
                "__array__".into(),
                map(vec![("names", names(region))]),
            )]),
        ),
    ])
}

/// An ASN record.
pub fn asn(number: u32, org: &str) -> Value {
    map(vec![
        ("autonomous_system_number", Value::U32(number)),
        ("autonomous_system_organization", s(org)),
    ])
}

fn encode_record(out: &mut Vec<u8>, value: &Value) {
    // `subdivisions` is an array; the writer spells it as a map with one `__array__` key.
    match value {
        Value::Map(entries) => {
            control(out, 7, entries.len());
            for (k, v) in entries {
                encode(out, &Value::Str(k.clone()));
                match v {
                    Value::Map(inner) if inner.len() == 1 && inner[0].0 == "__array__" => {
                        control(out, 11, 1);
                        encode(out, &inner[0].1);
                    }
                    other => encode(out, other),
                }
            }
        }
        other => encode(out, other),
    }
}

#[derive(Clone, Copy)]
enum Rec {
    Empty,
    Node(usize),
    Data(usize),
}

/// Builds a database of `database_type` holding `networks` (`"192.0.2.0/24"`) and their records.
pub fn build(database_type: &str, networks: &[(&str, Value)]) -> Vec<u8> {
    let mut data = Vec::new();
    let mut nodes: Vec<[Rec; 2]> = vec![[Rec::Empty, Rec::Empty]];
    for (net, value) in networks {
        let (addr, len) = net.split_once('/').unwrap();
        let addr: IpAddr = addr.parse().unwrap();
        let (bits, len) = match addr {
            IpAddr::V4(v4) => (u128::from(u32::from(v4)), len.parse::<u32>().unwrap() + 96),
            IpAddr::V6(v6) => (u128::from(v6), len.parse::<u32>().unwrap()),
        };
        let offset = data.len();
        encode_record(&mut data, value);
        let mut node = 0;
        for depth in 0..len {
            let bit = ((bits >> (127 - depth)) & 1) as usize;
            if depth + 1 == len {
                nodes[node][bit] = Rec::Data(offset);
            } else {
                node = if let Rec::Node(n) = nodes[node][bit] {
                    n
                } else {
                    nodes.push([Rec::Empty, Rec::Empty]);
                    let n = nodes.len() - 1;
                    nodes[node][bit] = Rec::Node(n);
                    n
                };
            }
        }
    }
    let count = nodes.len();
    let mut out = Vec::new();
    for pair in &nodes {
        for rec in pair {
            let v = match *rec {
                Rec::Empty => count,
                Rec::Node(n) => n,
                Rec::Data(off) => count + 16 + off,
            } as u32;
            out.extend_from_slice(&v.to_be_bytes()[1..]);
        }
    }
    out.extend_from_slice(&[0; 16]);
    out.extend_from_slice(&data);
    out.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");
    let mut meta = Vec::new();
    control(&mut meta, 7, 9);
    let u16v = |m: &mut Vec<u8>, n: u16| {
        let b = n.to_be_bytes();
        let skip = b.iter().take_while(|&&x| x == 0).count();
        control(m, 5, 2 - skip);
        m.extend_from_slice(&b[skip..]);
    };
    encode(&mut meta, &s("node_count"));
    encode(&mut meta, &Value::U32(count as u32));
    encode(&mut meta, &s("record_size"));
    u16v(&mut meta, 24);
    encode(&mut meta, &s("ip_version"));
    u16v(&mut meta, 6);
    encode(&mut meta, &s("database_type"));
    encode(&mut meta, &s(database_type));
    encode(&mut meta, &s("languages"));
    control(&mut meta, 11, 1);
    encode(&mut meta, &s("en"));
    encode(&mut meta, &s("binary_format_major_version"));
    u16v(&mut meta, 2);
    encode(&mut meta, &s("binary_format_minor_version"));
    u16v(&mut meta, 0);
    encode(&mut meta, &s("build_epoch"));
    // uint64: extended type 9, 4 bytes.
    control(&mut meta, 9, 4);
    meta.extend_from_slice(&1_766_000_000u32.to_be_bytes());
    encode(&mut meta, &s("description"));
    encode(&mut meta, &map(vec![("en", s("DriveBy test database"))]));
    out.extend_from_slice(&meta);
    out
}
