//! The rule format and its matcher (spec 11 §6, D-030, D-072). A rule's `when` is a mapping of
//! conditions, all of which must hold, with `all`, `any`, and `not` to combine them. Text
//! conditions come in three forms: the field itself (`path: /x`, exact), `_contains` (ASCII
//! case-insensitive substrings, by Aho–Corasick), and `_matches` (a regular expression, by the
//! `regex` crate: linear time, no backtracking, compiled with a size limit). A condition on a field
//! the record doesn't have is false. Payload conditions look at the first [`MAX_SCAN`] bytes.

use std::collections::BTreeMap;

use aho_corasick::AhoCorasick;
use serde::Deserialize;

use crate::analyze::Fields;

/// Payload bytes a rule looks at.
pub const MAX_SCAN: usize = 64 * 1024;
/// The largest compiled regular expression.
const REGEX_SIZE: usize = 1 << 20;
/// The deepest nesting of `all`, `any`, and `not`.
const MAX_DEPTH: usize = 16;

/// What a record is about, its main story (spec 11 §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    /// Malware: dropper commands, botnet propagation.
    Malware,
    /// An attempt to exploit a vulnerability.
    Exploit,
    /// Logins and brute force.
    Credential,
    /// Using the host as a proxy or relay.
    ProxyAbuse,
    /// UDP probes for reflection services.
    AmplificationProbe,
    /// Vulnerability scanning, fingerprinting, path enumeration.
    Recon,
    /// Identified research and measurement scanners.
    ResearchScan,
    /// Search engines, AI crawlers, SEO and archive bots.
    Crawler,
    /// Traffic meant for someone else.
    Misdirected,
    /// Monitoring and plain checks.
    Benign,
    /// Packets or connections without a payload.
    ScanOnly,
    /// Nothing recognized it.
    Unknown,
}

impl Category {
    /// Its name, as in rules and summaries.
    pub fn name(self) -> &'static str {
        match self {
            Category::Malware => "malware",
            Category::Exploit => "exploit",
            Category::Credential => "credential",
            Category::ProxyAbuse => "proxy-abuse",
            Category::AmplificationProbe => "amplification-probe",
            Category::Recon => "recon",
            Category::ResearchScan => "research-scan",
            Category::Crawler => "crawler",
            Category::Misdirected => "misdirected",
            Category::Benign => "benign",
            Category::ScanOnly => "scan-only",
            Category::Unknown => "unknown",
        }
    }

    /// Every category, most telling first (their order as declared): when several rules match,
    /// the first wins.
    #[cfg(test)]
    pub const ALL: [Category; 12] = [
        Category::Malware,
        Category::Exploit,
        Category::Credential,
        Category::ProxyAbuse,
        Category::AmplificationProbe,
        Category::Recon,
        Category::ResearchScan,
        Category::Crawler,
        Category::Misdirected,
        Category::Benign,
        Category::ScanOnly,
        Category::Unknown,
    ];
}

/// How much a match matters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    /// Worth knowing.
    Info,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Critical.
    Critical,
}

impl Severity {
    /// Its name.
    pub fn name(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// One value or a list.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum OneOrMany<T> {
    /// One.
    One(T),
    /// A list.
    Many(Vec<T>),
}

impl<T> OneOrMany<T> {
    fn into_vec(self) -> Vec<T> {
        match self {
            OneOrMany::One(v) => vec![v],
            OneOrMany::Many(v) => v,
        }
    }
}

/// A rule's conditions, as written.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct When {
    /// All of these.
    pub all: Option<Vec<When>>,
    /// Any of these.
    pub any: Option<Vec<When>>,
    /// Not this.
    pub not: Option<Box<When>>,
    /// `tcp` or `udp`.
    pub transport: Option<String>,
    /// Destination ports.
    pub port: Option<OneOrMany<u16>>,
    /// Protocol keys (`http` also matches `tls/http`).
    pub protocol: Option<OneOrMany<String>>,
    /// HTTP methods.
    pub method: Option<OneOrMany<String>>,
    /// Exact paths.
    pub path: Option<OneOrMany<String>>,
    /// Path substrings.
    pub path_contains: Option<OneOrMany<String>>,
    /// A path pattern.
    pub path_matches: Option<String>,
    /// Query substrings.
    pub query_contains: Option<OneOrMany<String>>,
    /// A query pattern.
    pub query_matches: Option<String>,
    /// A `Host` pattern.
    pub host_matches: Option<String>,
    /// User-agent substrings.
    pub user_agent_contains: Option<OneOrMany<String>>,
    /// A user-agent pattern.
    pub user_agent_matches: Option<String>,
    /// Headers present (names, any case).
    pub header: Option<OneOrMany<String>>,
    /// Header patterns, by name.
    pub header_matches: Option<BTreeMap<String, String>>,
    /// A server-name pattern.
    pub sni_matches: Option<String>,
    /// JA4 values.
    pub ja4: Option<OneOrMany<String>>,
    /// HASSH values.
    pub hassh: Option<OneOrMany<String>>,
    /// An SSH client pattern.
    pub ssh_client_matches: Option<String>,
    /// A user-name pattern.
    pub username_matches: Option<String>,
    /// A password pattern.
    pub password_matches: Option<String>,
    /// Payload substrings, exact bytes (UTF-8 of the text).
    pub payload_contains: Option<OneOrMany<String>>,
    /// Payload substrings, ASCII case ignored.
    pub payload_icontains: Option<OneOrMany<String>>,
    /// A payload pattern (bytes; `(?-u)` for binary).
    pub payload_matches: Option<String>,
    /// Payload prefixes, as hex.
    pub payload_hex_starts_with: Option<OneOrMany<String>>,
    /// Whether the payload is empty.
    pub payload_empty: Option<bool>,
}

/// A text field of a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Text {
    Method,
    Path,
    Query,
    Host,
    UserAgent,
    Sni,
    Ja4,
    Hassh,
    SshClient,
    Username,
    Password,
    Header(String),
}

impl Text {
    fn get<'a>(&self, f: &'a Fields) -> Option<&'a str> {
        match self {
            Text::Method => f.method.as_deref(),
            Text::Path => f.path.as_deref(),
            Text::Query => f.query.as_deref(),
            Text::Host => f.host.as_deref(),
            Text::UserAgent => f.user_agent.as_deref(),
            Text::Sni => f.sni.as_deref(),
            Text::Ja4 => f.ja4.as_deref(),
            Text::Hassh => f.hassh.as_deref(),
            Text::SshClient => f.ssh_client.as_deref(),
            Text::Username => f.username.as_deref(),
            Text::Password => f.password.as_deref(),
            Text::Header(name) => f
                .headers
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str()),
        }
    }
}

#[derive(Debug)]
pub enum Leaf {
    Transport(String),
    Port(Vec<u16>),
    Protocol(Vec<String>),
    Equals(Text, Vec<String>),
    Present(Text),
    Contains(Text, AhoCorasick),
    Matches(Text, regex::Regex),
    PayloadEmpty(bool),
    PayloadPrefix(Vec<Vec<u8>>),
    PayloadContains(AhoCorasick),
    PayloadMatches(regex::bytes::Regex),
}

impl Leaf {
    /// The order conditions are tried in within `all` and `any`: cheapest first.
    fn cost(&self) -> u8 {
        match self {
            Leaf::Transport(_)
            | Leaf::Port(_)
            | Leaf::Protocol(_)
            | Leaf::Equals(..)
            | Leaf::Present(_)
            | Leaf::PayloadEmpty(_) => 0,
            Leaf::PayloadPrefix(_) => 1,
            Leaf::Contains(..) => 2,
            Leaf::Matches(..) => 3,
            Leaf::PayloadContains(_) => 4,
            Leaf::PayloadMatches(_) => 5,
        }
    }

    fn eval(&self, f: &Fields, payload: &[u8]) -> bool {
        match self {
            Leaf::Transport(t) => f.transport == t,
            Leaf::Port(ports) => ports.contains(&f.port),
            Leaf::Protocol(names) => names.iter().any(|n| {
                f.protocol == *n
                    || f.protocol
                        .strip_suffix(n.as_str())
                        .is_some_and(|rest| rest.ends_with('/'))
            }),
            Leaf::Equals(text, values) => text
                .get(f)
                .is_some_and(|v| values.iter().any(|want| want == v)),
            Leaf::Present(text) => text.get(f).is_some(),
            Leaf::Contains(text, ac) => text.get(f).is_some_and(|v| ac.is_match(v)),
            Leaf::Matches(text, re) => text.get(f).is_some_and(|v| re.is_match(v)),
            Leaf::PayloadEmpty(empty) => payload.is_empty() == *empty,
            Leaf::PayloadPrefix(prefixes) => prefixes.iter().any(|p| payload.starts_with(p)),
            Leaf::PayloadContains(ac) => ac.is_match(payload),
            Leaf::PayloadMatches(re) => re.is_match(payload),
        }
    }
}

/// A compiled condition.
#[derive(Debug)]
pub enum Node {
    /// Every child holds (an empty list holds).
    All(Vec<Node>),
    /// Some child holds.
    Any(Vec<Node>),
    /// The child doesn't hold.
    Not(Box<Node>),
    /// One condition.
    Leaf(Leaf),
}

impl Node {
    fn cost(&self) -> u8 {
        match self {
            Node::Leaf(l) => l.cost(),
            Node::All(c) | Node::Any(c) => c.iter().map(Node::cost).max().unwrap_or(0),
            Node::Not(c) => c.cost(),
        }
    }

    /// Whether the record matches.
    pub fn eval(&self, f: &Fields, payload: &[u8]) -> bool {
        let payload = payload.get(..MAX_SCAN).unwrap_or(payload);
        self.eval_scanned(f, payload)
    }

    fn eval_scanned(&self, f: &Fields, payload: &[u8]) -> bool {
        match self {
            Node::All(c) => c.iter().all(|n| n.eval_scanned(f, payload)),
            Node::Any(c) => c.iter().any(|n| n.eval_scanned(f, payload)),
            Node::Not(c) => !c.eval_scanned(f, payload),
            Node::Leaf(l) => l.eval(f, payload),
        }
    }
}

fn regex(key: &str, pattern: &str) -> Result<regex::Regex, String> {
    regex::RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE)
        .dfa_size_limit(REGEX_SIZE)
        .build()
        .map_err(|e| format!("{key}: {}", regex_error(&e)))
}

/// A regular expression's error, without the pattern it repeats.
fn regex_error(e: &regex::Error) -> String {
    let text = e.to_string();
    text.lines()
        .rev()
        .find(|l| l.starts_with("error:"))
        .map_or_else(
            || super::one_line(&text),
            |l| l.trim_start_matches("error: ").to_owned(),
        )
}

fn bytes_regex(key: &str, pattern: &str) -> Result<regex::bytes::Regex, String> {
    regex::bytes::RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE)
        .dfa_size_limit(REGEX_SIZE)
        .build()
        .map_err(|e| format!("{key}: {}", regex_error(&e)))
}

fn substrings(key: &str, words: Vec<String>, nocase: bool) -> Result<AhoCorasick, String> {
    if words.is_empty() || words.iter().any(String::is_empty) {
        return Err(format!("{key}: give at least one non-empty string"));
    }
    AhoCorasick::builder()
        .ascii_case_insensitive(nocase)
        .build(words)
        .map_err(|e| format!("{key}: {e}"))
}

/// Hex digits (spaces allowed) as bytes.
pub(crate) fn hex(key: &str, text: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = text.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    if digits.is_empty() || !digits.len().is_multiple_of(2) {
        return Err(format!("{key}: an even number of hex digits"));
    }
    let (pairs, _) = digits.as_chunks::<2>();
    pairs
        .iter()
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|p| u8::from_str_radix(p, 16).ok())
                .ok_or_else(|| format!("{key}: not hex"))
        })
        .collect()
}

/// Compiles a `when`.
pub fn compile(when: When) -> Result<Node, String> {
    compile_at(when, 0)
}

#[expect(clippy::too_many_lines, reason = "one kind of condition after another")]
fn compile_at(when: When, depth: usize) -> Result<Node, String> {
    if depth > MAX_DEPTH {
        return Err(format!("nested more than {MAX_DEPTH} deep"));
    }
    let mut nodes: Vec<Node> = Vec::new();
    let mut leaf = |l: Leaf| nodes.push(Node::Leaf(l));
    if let Some(t) = when.transport {
        if t != "tcp" && t != "udp" {
            return Err("transport: tcp or udp".to_owned());
        }
        leaf(Leaf::Transport(t));
    }
    if let Some(p) = when.port {
        leaf(Leaf::Port(p.into_vec()));
    }
    if let Some(p) = when.protocol {
        leaf(Leaf::Protocol(p.into_vec()));
    }
    let equals = [
        (when.method, Text::Method),
        (when.path, Text::Path),
        (when.ja4, Text::Ja4),
        (when.hassh, Text::Hassh),
    ];
    for (value, text) in equals {
        if let Some(v) = value {
            leaf(Leaf::Equals(text, v.into_vec()));
        }
    }
    let contains = [
        ("path_contains", when.path_contains, Text::Path),
        ("query_contains", when.query_contains, Text::Query),
        (
            "user_agent_contains",
            when.user_agent_contains,
            Text::UserAgent,
        ),
    ];
    for (key, value, text) in contains {
        if let Some(v) = value {
            leaf(Leaf::Contains(text, substrings(key, v.into_vec(), true)?));
        }
    }
    let matches = [
        ("path_matches", when.path_matches, Text::Path),
        ("query_matches", when.query_matches, Text::Query),
        ("host_matches", when.host_matches, Text::Host),
        (
            "user_agent_matches",
            when.user_agent_matches,
            Text::UserAgent,
        ),
        ("sni_matches", when.sni_matches, Text::Sni),
        (
            "ssh_client_matches",
            when.ssh_client_matches,
            Text::SshClient,
        ),
        ("username_matches", when.username_matches, Text::Username),
        ("password_matches", when.password_matches, Text::Password),
    ];
    for (key, value, text) in matches {
        if let Some(p) = value {
            leaf(Leaf::Matches(text, regex(key, &p)?));
        }
    }
    if let Some(names) = when.header {
        for n in names.into_vec() {
            leaf(Leaf::Present(Text::Header(n.to_ascii_lowercase())));
        }
    }
    if let Some(map) = when.header_matches {
        for (n, p) in map {
            let key = format!("header_matches.{n}");
            leaf(Leaf::Matches(
                Text::Header(n.to_ascii_lowercase()),
                regex(&key, &p)?,
            ));
        }
    }
    if let Some(e) = when.payload_empty {
        leaf(Leaf::PayloadEmpty(e));
    }
    if let Some(prefixes) = when.payload_hex_starts_with {
        let prefixes = prefixes
            .into_vec()
            .iter()
            .map(|p| hex("payload_hex_starts_with", p))
            .collect::<Result<Vec<_>, _>>()?;
        leaf(Leaf::PayloadPrefix(prefixes));
    }
    if let Some(v) = when.payload_contains {
        leaf(Leaf::PayloadContains(substrings(
            "payload_contains",
            v.into_vec(),
            false,
        )?));
    }
    if let Some(v) = when.payload_icontains {
        leaf(Leaf::PayloadContains(substrings(
            "payload_icontains",
            v.into_vec(),
            true,
        )?));
    }
    if let Some(p) = when.payload_matches {
        leaf(Leaf::PayloadMatches(bytes_regex("payload_matches", &p)?));
    }
    if let Some(children) = when.all {
        let mut c = children
            .into_iter()
            .map(|w| compile_at(w, depth.saturating_add(1)))
            .collect::<Result<Vec<_>, _>>()?;
        c.sort_by_key(Node::cost);
        nodes.push(Node::All(c));
    }
    if let Some(children) = when.any {
        if children.is_empty() {
            return Err("any: give at least one condition".to_owned());
        }
        let mut c = children
            .into_iter()
            .map(|w| compile_at(w, depth.saturating_add(1)))
            .collect::<Result<Vec<_>, _>>()?;
        c.sort_by_key(Node::cost);
        nodes.push(Node::Any(c));
    }
    if let Some(child) = when.not {
        nodes.push(Node::Not(Box::new(compile_at(
            *child,
            depth.saturating_add(1),
        )?)));
    }
    if nodes.is_empty() {
        return Err("a condition with nothing in it".to_owned());
    }
    nodes.sort_by_key(Node::cost);
    Ok(if nodes.len() == 1 {
        nodes.remove(0)
    } else {
        Node::All(nodes)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn when(yaml: &str) -> Result<Node, String> {
        let w: When = serde_saphyr::from_str(yaml).map_err(|e| e.to_string())?;
        compile(w)
    }

    fn http(path: &str, ua: Option<&str>) -> Fields {
        Fields {
            transport: "tcp",
            port: 80,
            protocol: "http".into(),
            method: Some("GET".into()),
            path: Some(path.into()),
            user_agent: ua.map(str::to_owned),
            headers: vec![("x-forwarded-for".into(), "1.2.3.4".into())],
            ..Fields::default()
        }
    }

    #[test]
    fn conditions_combine() {
        let n = when(
            "protocol: http\npath_matches: '(?i)/vendor/phpunit/.*eval-stdin\\.php$'\nnot:\n  user_agent_contains: [googlebot]\n",
        )
        .unwrap();
        let f = http(
            "/lib/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
            None,
        );
        assert!(n.eval(&f, b""));
        let bot = http(f.path.as_deref().unwrap(), Some("Mozilla (GoogleBot)"));
        assert!(!n.eval(&bot, b""));
        let mut tls = f.clone();
        tls.protocol = "tls/http".into();
        assert!(n.eval(&tls, b""));
        let mut other = f;
        other.protocol = "xhttp".into();
        assert!(!n.eval(&other, b""));
    }

    #[test]
    fn payload_conditions() {
        let n = when(
            "any:\n  - payload_icontains: ['${jndi:']\n  - payload_hex_starts_with: '16 03 01'\n  - payload_matches: '(?-u)\\x00\\x01X'\n",
        )
        .unwrap();
        let f = Fields::default();
        assert!(n.eval(&f, b"GET /?x=${JNDI:ldap://a} HTTP/1.1"));
        assert!(n.eval(&f, &[0x16, 3, 1, 0]));
        assert!(n.eval(&f, b"ab\x00\x01X"));
        assert!(!n.eval(&f, b"plain"));
        let empty = when("payload_empty: true").unwrap();
        assert!(empty.eval(&f, b""));
        assert!(!empty.eval(&f, b"x"));
        // Past MAX_SCAN is not looked at.
        let mut far = vec![b'a'; MAX_SCAN];
        far.extend_from_slice(b"${jndi:");
        assert!(!n.eval(&f, &far));
    }

    #[test]
    fn headers_and_ports() {
        let n = when("port: [80, 8080]\nheader: X-Forwarded-For\nheader_matches:\n  X-Forwarded-For: '^1\\.'\n").unwrap();
        assert!(n.eval(&http("/", None), b""));
        let mut f = http("/", None);
        f.port = 81;
        assert!(!n.eval(&f, b""));
    }

    #[test]
    fn mistakes_are_named() {
        // The failure message names the case by number only: CodeQL treats text that passes
        // through a rule's `password_matches` as a secret (rust/cleartext-logging).
        for (case, (yaml, want)) in [
            ("path_matches: '(unclosed'", "path_matches"),
            ("transport: sctp", "transport"),
            ("payload_contains: ['']", "payload_contains"),
            ("payload_hex_starts_with: 'abc'", "hex"),
            ("any: []", "any"),
            ("{}", "nothing"),
            ("path_matches: '(a)\\1'", "path_matches"),
            ("pathh: /x", "pathh"),
        ]
        .into_iter()
        .enumerate()
        {
            let named = when(yaml).is_err_and(|e| e.contains(want));
            assert!(named, "case {case}");
        }
        // A pattern too large to compile is refused, not built.
        let huge = format!("path_matches: '{}'", "(a|b|c|d){1000}".repeat(20));
        assert!(when(&huge).is_err());
        let nest = |levels: usize| {
            let mut yaml = "path: /x".to_owned();
            for _ in 0..levels {
                yaml = format!("not:\n  {}", yaml.replace('\n', "\n  "));
            }
            yaml
        };
        assert!(when(&nest(3)).is_ok());
        assert!(when(&nest(MAX_DEPTH + 2)).unwrap_err().contains("nested"));
    }
}
