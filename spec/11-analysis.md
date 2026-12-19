# 11 — Analysis: Understanding the Traffic

Decisions: D-030 (classification), D-031 (Suricata), D-039 (traffic data is never interpreted),
D-011 (network context).

All of this runs in the reporter, over sealed segments, never in a sensor (D-008).

## 1. The pipeline for one segment
1. **Read** the segment's records (§2) and packets.
2. **Join** packets to connections (§3).
3. **Identify** each connection's protocol from its bytes (§4) and **parse** it (§5).
4. **Enrich** every source (spec 10).
5. **Classify** each connection, datagram, and scan (§6).
6. **Find what's new** (§7) and apply the **network context** (§8).
7. Write the summary (spec 09 §6).

## 2. Reading safely
Every parser is in `driveby-parse` (spec 05 §5): a pure function over a byte slice that returns a
typed result or a typed error, never panics (`#![deny(clippy::unwrap_used, clippy::expect_used,
clippy::indexing_slicing)]` in that crate), bounds every loop and allocation by the input length and
a fixed maximum, and has a fuzz target (spec 18 §3). A record that fails to parse is counted and
kept as "unparsed" with its raw bytes; it never stops the run.

## 3. Joining packets and connections
For each listener connection, the capture's packets with the same address and port pair within the
connection's time window supply what the listener can't see: TTL and hop-count estimate, TCP window
size, TCP options and their order, MSS, IP ID behavior, and the SYN's timing. These feed the OS
guess (p0f signatures) and tool fingerprints (masscan and ZMap set telltale fields: a fixed IP ID,
a SYN with no options, a window of 1024). Packets with no matching connection are **scans**: grouped
by source into scan events (ports touched, rate, pattern: sequential, random, a fixed port list) and
classified like connections.

## 4. Protocol identification
The protocol actually spoken is identified from the first bytes, independent of the port (so HTTP on
port 22 or TLS on port 8080 are recognized). The identifiers are ordered byte-pattern tests in
`driveby-parse::ident`, each tested on fixtures: TLS (record type 0x16 + version), HTTP/1.x (method
token + space + request target + ` HTTP/`), HTTP/2 preface, SSH (`SSH-`), RDP (TPKT + X.224 connection
request, with the `mstshash` cookie), SMB1/SMB2/SMB3, Telnet (IAC negotiation), Redis (RESP or inline
commands), MySQL, PostgreSQL (startup message or SSLRequest), MSSQL (TDS prelogin), MongoDB (OP_MSG /
OP_QUERY), Memcached, VNC (RFB), SIP, DNS, NTP, SNMP, SSDP, mDNS, CoAP, MQTT, AMQP, Modbus/TCP, S7comm,
BACnet, DNP3, IPP, Android Debug Bridge, Docker API, Kubernetes API, Elasticsearch, Hadoop/YARN,
SOCKS4/5, HTTP proxy `CONNECT`, and more over time. Anything else is `unknown`, with a byte-pattern
hash so identical unknown payloads are grouped. A port's "expected" protocol (by IANA registration
and the preset) is compared with what was actually spoken; mismatches are interesting in themselves.

## 5. Parsers and fingerprints
| Protocol | Parsed fields | Fingerprints |
|----------|---------------|--------------|
| HTTP/1.x | method, target (path, query, fragment), version, headers in order (names and values), body up to the cap, `Host`, `User-Agent`, `Authorization` (decoded basic credentials), cookies (names only), content type | header-order hash; user-agent family (uap-core) |
| TLS | ClientHello: versions, cipher suites, extensions in order, SNI, ALPN, supported groups, signature algorithms, GREASE handling | **JA4** (FoxIO, BSD-3-Clause method; computed by DriveBy's own code) |
| SSH | client identification string, KEXINIT algorithm lists | **HASSH** (Salesforce, BSD-3-Clause method) |
| RDP | cookie (`mstshash=` user name), requested protocols | — |
| SMB | dialects offered, client GUID, NTLMSSP negotiate flags and the client's OS version if sent | — |
| Telnet, FTP, SMTP, Redis, MySQL, … | the lines or commands sent, and credentials in the protocol's own fields | — |
| TCP/IP (from capture) | TTL, window, MSS, options order, IP ID | p0f-style OS guess; scanner-tool tells |

**As built (R-012, D-070).** `driveby-parse` identifies 35 protocols (TLS and SSL 2.0, HTTP/1.x and
HTTP/2, HTTP `CONNECT`, RTSP, SSDP, SIP, SSH, RDP, S7, SMB 1 and 2/3, Telnet, Redis, memcached over
TCP and UDP, MySQL, PostgreSQL, MSSQL, MongoDB, VNC, DNS over UDP and TCP, NTP including mode 7,
SNMP, CoAP, MQTT, AMQP, Modbus/TCP, BACnet, DNP3, ADB, SOCKS 4 and 5, JDWP, SMTP) and parsers for
HTTP request heads, the TLS `ClientHello` with JA4, SSH with HASSH, pcapng, packet headers with
scanner tells (ZMap's and masscan's IP ids, SYNs without options), and payload extraction. JA4 and
HASSH match their authors' published examples. Not yet: the RDP cookie and SMB fields, the p0f OS
guess and user-agent families (R-013), fuzzy hashes and the join of §3 (R-014).

Payload analysis on every protocol: decode common encodings where obvious (URL encoding, base64 in
known places, `${jndi:…}` forms), extract **URLs, IP addresses, domains, and shell commands**
(`wget`, `curl`, `tftp`, `busybox`, `chmod`, `sh`), and hash the payload (SHA-256 and a fuzzy hash
of the normalized payload, so near-identical exploit variants group together). Extracted URLs and
names are recorded and shown **defanged**; they are never fetched or resolved (spec 10 §5).

## 6. Classification (D-030)
Each event gets one **category** (the main story) and any number of **tags** and **rule matches**,
from these sources, in order of authority:
1. **Address identity** (spec 10): verified crawler (by published range), research scanner (by
   published range or a scanner's own identifying user-agent or payload), cloud or hosting provider,
   Tor exit, blocklisted, residential (by ASN type), LAN host.
2. **The rule pack** (`rules/*.yaml`): DriveBy's own rules, each with an id, a category, a
   severity, tags, references (CVE, vendor advisory, MITRE ATT&CK technique), and conditions over
   parsed fields (protocol, port, path, header, user-agent, payload contains or matches, JA4, HASSH),
   combined with `all`/`any`/`not`. Patterns use the `regex` crate (linear time, no backtracking) and
   Aho–Corasick, so no rule and no input can make matching slow. Example:

   ```yaml
   - id: http.phpunit-eval-stdin
     title: PHPUnit eval-stdin remote code execution probe
     category: exploit
     severity: high
     cve: [CVE-2017-9841]
     attack: [T1190]
     when:
       protocol: http
       path_matches: '(?i)/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin\.php$'
   ```
3. **Nuclei templates** (spec 10 §2): requested paths and distinctive request parts are matched to
   templates, giving the CVE and product a scanner was testing for, even when no rule exists yet.
4. **CISA KEV** marks CVEs known to be exploited in the wild.
5. **Suricata alerts** (optional, D-031).

**Categories:** `exploit` (attempt to exploit a vulnerability), `credential` (login and brute-force
attempts, credential stuffing), `malware` (dropper commands, botnet propagation such as Mirai or
Mozi patterns), `recon` (vulnerability scanning, fingerprinting, path enumeration such as `/.env`,
`/.git/config`, `/wp-login.php`), `research-scan` (identified research and measurement scanners),
`crawler` (search engines, AI crawlers, SEO and archive bots), `proxy-abuse` (attempts to use the
host as a proxy or relay), `amplification-probe` (UDP probes for reflection services),
`misdirected` (traffic meant for someone else: stale DNS, wrong `Host`), `benign` (monitoring,
plain connection checks), `scan-only` (packets without payload), and `unknown`. The rule pack ships
with rules for every category, and a classification report (`driveby rules coverage`) shows which
unknown payloads are most common, so new rules can be written for them.

**Rule pack versions** are part of each summary's meta; the owner can add local rules in
`<data_dir>/rules/` (loaded after the built-in ones, never replacing them silently: a local rule with
a built-in id is an error unless it says `override: true`).

**As built (R-014, D-072).**
- **Rule pack:** 88 rules in `rules/*.yaml`, with rules for every category a rule can give. Every
  rule's examples run in `cargo test`.
- **Conditions:**
  - exact values: `transport`, `port`, `protocol`, `method`, `path`, `ja4`, `hassh`;
  - case-insensitive substrings: `path_contains`, `query_contains`, `user_agent_contains`;
  - regular expressions: `*_matches` on the path, query, host, user-agent, SNI, SSH client,
    username, and password;
  - headers: `header`, `header_matches`;
  - the payload's first 64 KiB: `payload_contains`, `payload_icontains`, `payload_matches`,
    `payload_hex_starts_with`, `payload_empty`.
- **Category order:** identity first (a crawler's or research scanner's published range, or a
  scanner's own user agent). Then the rules' most telling category, in the order malware,
  exploit, credential, proxy-abuse, amplification-probe, recon, research-scan, crawler,
  misdirected, benign. Then a Nuclei template's CVE (exploit) or a CVE-less template (recon). Then
  an AI agent named by ai.robots.txt (crawler). Otherwise `scan-only` or `unknown`.
- **Kept with the category:** rule matches, tags, CVEs, and KEV marks.
- **Not categories:** cloud, Tor, and blocklists stay enrichment.
- **Not built:** Suricata.

## 7. What's new
`state/seen/` keeps compact sets (hashes) of every key ever seen per dimension: source addresses,
ASNs, paths, user-agents, JA4s, HASSHs, payload hashes, URLs, rule ids, CVEs. A key not in the set is
**new on this sensor** and recorded in the summary's novelty list with its first event. On top,
simple **anomaly** checks compare each dimension's count in the segment with the same hour's
median over the past 4 weeks (when that much history exists) and flag large bursts. The report's
"What's new" section lists them, newest and rarest first (spec 12 §3).

**As built (R-014, D-072).**
- **First-seen sets:** `state/seen/<sensor>/<dimension>.bin`, for source, ASN, HTTP path,
  user-agent, JA4, HASSH, payload hash, rule, and CVE. A set holds sorted hashes, at most 8 million.
- **Novelty:** a segment's new keys, at most 200 per dimension, go in its summary's `novelty`.
- **Bursts:** found as each hour rollup is built, comparing the hour with the same hour of the four
  weeks before. A key is a burst at 20 events or more and at least 10 times the median; all four
  weeks' rollups must exist. The dimensions checked are port, protocol, category, rule, CVE, ASN,
  country, JA4, and HASSH.

## 8. Network context (D-011)
- **`internet` and `forwarded`:** as above; in `forwarded`, the source-rewriting check of spec 07 §5.
- **`lan`:** every source is internal or external by `lan_ranges`; internal sources are named by
  `[[network.host]]`, by MAC address and OUI vendor, and by what they announce (mDNS, SSDP, NetBIOS,
  DHCP host names, which are traffic data and shown as such). Additional analysis:
  - **lateral movement:** an internal host contacting many ports or many hosts, internal hosts
    trying credentials, SMB or RDP between workstations, and exploit rules matched on internal
    traffic are raised to high severity;
  - **unexpected services:** internal hosts probing for or announcing services new to the LAN;
  - **chatter:** broadcast and multicast discovery traffic summarized per host, so normal noise is
    visible as normal;
  - **outside in:** external sources reaching the sensor, which in a LAN means a port forward or a
    hole in the perimeter, shown first.

**As built (R-019, D-077).**
- The report's "The LAN" section comes right after the overview. A note at the top counts the
  records from outside, and the outside sources come first.
- **Lateral movement** is raised for a host that touched 10 or more ports, tried logins, reached
  for SMB or RDP (445, 139, 3389), or sent exploits or malware. Only the sensor's view exists, so
  "many hosts" can't be seen.
- **Unexpected services**: a new host, or a host announcing a new service, is listed in "What's
  new" (`lan_host` and `lan_chatter` are first-seen dimensions).
- **Chatter** is listed by host and protocol.
- Names come from `[[network.host]]`. Names the hosts announce aren't read.
- Published copies keep the counts and leave out the hosts and the chatter.
