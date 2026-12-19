# 01 — Requirements

What DriveBy must do. Each requirement has an id (`F-` functional, `N-` non-functional) that tests,
decisions, and roadmap items refer to. The detailed behavior lives in the documents linked from each
section.

## 1. Purpose
DriveBy answers one question, for any period from five minutes to all time: **who and what is
knocking on this machine's ports, and what are they trying to do?** It records drive-by traffic in
full detail, then tells its story in reports that are useful at a glance and deep on demand.

## 2. Users and deployments
- **Users:** people who run servers or networks and want to see the background noise of the
  internet (or of their own LAN): security-minded administrators, home-lab owners, researchers, and
  teachers. They are comfortable on a Linux command line.
- **Platform (D-003):** Linux only, x86_64 and ARM64 (including 64-bit Raspberry Pi OS).
- **Deployments (D-012):** a Linux server with a public address (a VPS) run by systemd; an OCI
  container (Docker, Podman); a home server or Raspberry Pi behind a router with forwarded ports;
  and a machine inside a LAN watching local traffic. Every deployment runs the same programs with
  the same configuration file.

## 3. Functional requirements

### Recording (spec 06–09)
- **F-1** Listen on each configured TCP and UDP port and record every connection or datagram in full
  detail: times, addresses, ports, every byte received (up to a configured cap per connection, with
  the true total), the timing of what arrived, what was sent back, and how it ended (spec 06).
- **F-2** **Response modes, per port (D-010):** `banner` (default) sends only fixed, configured bytes
  (a protocol banner when the client stays silent, a fixed reply after a request) and completes TLS
  handshakes with a self-signed certificate so the request inside is recorded; `silent` never sends
  a byte; `emulate` hands the port to a low-interaction emulator (spec 08). Nothing sent is ever
  derived from what was received.
- **F-3** **Capture levels (D-009):** `ports-and-capture` (default) adds passive packet capture,
  which also records scans that never complete a handshake, probes to closed ports, UDP, and ICMP;
  `ports-only` records the listening ports alone; `all-ports-and-capture` also accepts connections
  on every TCP port (except excluded administration ports) through a firewall redirect (spec 07).
- **F-4** **Network context (D-011):** each instance declares whether it faces the internet
  directly, sits behind a router with forwarded ports, or watches a LAN; the reports interpret the
  traffic in that context (spec 07 §5, 11 §8).
- **F-5** Store everything in a time-partitioned folder schema of segments (default five minutes,
  configurable), so reports can cover any span aligned to the segment length (spec 09).
- **F-6** Keep the raw records forever by default, compressed once each segment closes, within a
  disk budget: warn at a soft limit and, at the hard limit, delete the oldest raw segments while
  keeping their summaries (D-015, spec 09 §7).

### Understanding (spec 10, 11)
- **F-10** Identify the protocol actually spoken on each connection, regardless of port (HTTP, TLS,
  SSH, RDP, SMB, Telnet, Redis, databases, IoT and industrial protocols, and more), and parse the
  common ones into fields (HTTP request lines and headers, TLS ClientHello and its JA4 fingerprint,
  SSH banners and HASSH, and others in spec 11).
- **F-11** Enrich every source address with location, network owner (ASN and organization), and
  type (cloud or hosting provider, residential, Tor exit, known research scanner, search or AI
  crawler, listed on public blocklists), using **free, offline datasets** by default (D-014,
  spec 10).
- **F-12** Optionally use free services that need a key (MaxMind GeoLite2, IPinfo Lite, AbuseIPDB,
  GreyNoise Community, abuse.ch) and **active lookups** (RDAP at the regional internet registries,
  Team Cymru's IP-to-ASN service), only through services that the senders of the traffic cannot
  control (D-014, spec 10 §4).
- **F-13** **Never contact anything the traffic names or controls:** no connections, DNS lookups,
  or downloads involving source addresses, host names, URLs, or domains found in traffic data
  (D-028, spec 10 §5).
- **F-14** Classify traffic into categories (research scanning, search and AI crawling, vulnerability
  exploitation with the CVE where known, credential attacks, brute force, malware droppers,
  reconnaissance, misdirected or benign traffic, and the unknown), using open rule sets and the
  project's own rule pack (spec 11).
- **F-15** Notice what is **new or unusual**: sources, paths, payloads, fingerprints, and exploit
  attempts never seen before on this sensor, and bursts above the usual level (spec 11 §7).

### Reporting (spec 12)
- **F-20** Generate static HTML reports at regular intervals (by default after each segment closes)
  covering the time since the last report, closed calendar periods (hour, day, week, month, year),
  rolling windows (the last hour, 24 hours, 7 days, 30 days, all time), and any span on request.
- **F-21** Each report tells the tale: a plain-language summary, volume over time, a world map,
  top sources, networks, countries, ports and protocols, attack types and CVEs, bots and crawlers,
  fingerprints, credentials (when emulation is on), and what was new, with drill-down from any
  summary to the individual records (spec 12 §3).
- **F-22** Reports are interactive (filter, search, zoom in time, drill down, sort, export CSV),
  beautiful, readable in light and dark mode, work offline from a plain folder (`file://`) and from
  any static web host, and never load anything from the internet.
- **F-23** Reports go to a local folder, and optionally are published to a static host (rsync, a git
  repository such as GitHub Pages, S3-compatible storage) and served by a separate, optional viewer
  on the box (D-013, spec 12 §7–8).
- **F-24** A `driveby` command for everything that isn't capturing: setup, configuration checks,
  sealing, feeds, reports, publishing, pruning, status, and re-processing history with newer
  datasets (spec 13).

## 4. Non-functional requirements
- **N-1 Security first:** the sensors do nothing but accept, record, and (in banner mode) send fixed
  bytes. Memory-safe code, least privilege, sandboxing, strict limits on everything an attacker can
  make bigger, no outbound connections from the sensors, and a hardened supply chain (spec 17).
- **N-2 Robustness:** no input from the network can crash, hang, or exhaust a sensor; under overload
  the sensors drop and count, never block or grow without bound (spec 06 §5, 17 §2).
- **N-3 Safe reports:** no traffic data can run code or load anything in a report viewer's browser
  (spec 12 §6).
- **N-4 Light footprint:** the sensors run comfortably on a 1 vCPU, 512 MiB VPS or a Raspberry Pi 4
  (spec 19).
- **N-5 Fidelity:** the raw record is complete enough that every report can be regenerated from it,
  and history can be re-analyzed with newer datasets and rules (spec 09).
- **N-6 Easy install:** static executables with no runtime to install; `.deb` packages, tarballs, and
  a container image, for x86_64 and ARM64 (spec 16).
- **N-7 Lean:** few, well-maintained, permissively licensed dependencies (spec 05 §6, 15).
- **N-8 Maintainable:** the spec is complete enough to rebuild from (spec 04); code is formatted,
  lint-clean, fuzzed where it parses outside data, tested in CI, and every change goes through a
  pull request.
- **N-9 Accessible reports:** never rely on color alone, keyboard navigable, readable contrast,
  tables behind every chart (spec 12 §5).
- **N-10 Respect for others:** the reporter's lookups are rate-limited and cached, honor each data
  source's terms, and credit each source where its license asks (spec 15 §3).

## 5. Out of scope for 1.0
- Serving real content, or acting as a proxy or relay (never).
- Answering UDP (never: spoofed sources would make DriveBy a reflector, D-010).
- Blocking or firewalling the senders (DriveBy observes; an export for blocklists is R-033).
- Real-time alerting (R-030).
- Combining several sensors in one report (R-031; the folder schema already names each sensor).
- High-interaction honeypots (real operating systems or shells for attackers to use).
- Windows and macOS.
