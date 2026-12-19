# 02 — Decision Log

One entry per decision, numbered `D-NNN`, newest at the bottom. Entries are never deleted. When a later
decision overrides one, the earlier entry is marked **Superseded by D-xxx**.

Status values: **Accepted** (the owner chose it, or it follows directly from the brief) ·
**Proposed** (the assistant chose a sensible default; the owner may change it) · **Superseded by
D-xxx**.

Template:

```
## D-NNN — Title
- Date: YYYY-MM-DD
- Status: Accepted | Proposed | Superseded by D-xxx
- Decision: what was decided
- Why: the reasoning and the alternatives considered
```

---

## Index

<!-- index:start -->
- [D-001](#d-001--project-name-location-and-version-control) Project name, location, and version control
- [D-002](#d-002--the-spec-folder-is-the-source-of-truth) The spec folder is the source of truth
- [D-003](#d-003--linux-only-x86_64-and-arm64) Linux only, x86_64 and ARM64
- [D-004](#d-004--rust-with-a-pinned-toolchain-for-every-program) Rust, with a pinned toolchain, for every program
- [D-005](#d-005--public-github-repository-and-commit-identity) Public GitHub repository and commit identity
- [D-006](#d-006--mit-license-permissive-code-data-downloaded-at-runtime) MIT license, permissive code, data downloaded at runtime
- [D-007](#d-007--a-monorepo-a-cargo-workspace-and-a-typescript-report-ui) A monorepo: a Cargo workspace and a TypeScript report UI
- [D-008](#d-008--the-sensors-only-record) The sensors only record
- [D-009](#d-009--capture-levels-configurable-ports-and-capture-by-default) Capture levels, configurable; ports and capture by default
- [D-010](#d-010--response-modes-per-port-banner-by-default-never-answer-udp) Response modes per port; banner by default; never answer UDP
- [D-011](#d-011--network-context-internet-forwarded-or-lan) Network context: internet, forwarded, or LAN
- [D-012](#d-012--deployments-vps-container-home-server-and-raspberry-pi) Deployments: VPS, container, home server, and Raspberry Pi
- [D-013](#d-013--report-destinations-local-folder-publishing-and-a-separate-viewer) Report destinations: local folder, publishing, and a separate viewer
- [D-014](#d-014--enrichment-sources-offline-first-keyed-and-active-only-through-neutral-services) Enrichment sources: offline first; keyed and active only through neutral services
- [D-015](#d-015--keep-raw-data-forever-within-a-disk-budget-segment-length-configurable) Keep raw data forever within a disk budget; segment length configurable
- [D-016](#d-016--record-format-json-lines-with-the-raw-bytes) Record format: JSON Lines with the raw bytes
- [D-017](#d-017--the-folder-schema) The folder schema
- [D-018](#d-018--sealing-and-compression-happen-in-the-reporter) Sealing and compression happen in the reporter
- [D-019](#d-019--summaries-enriched-once-mergeable-rebuildable) Summaries: enriched once, mergeable, rebuildable
- [D-020](#d-020--report-periods) Report periods
- [D-021](#d-021--reports-are-static-offline-and-safe) Reports are static, offline, and safe
- [D-022](#d-022--report-ui-typescript-svelte-echarts-vite-built-bundle-committed) Report UI: TypeScript, Svelte, ECharts, Vite; built bundle committed
- [D-023](#d-023--listener-internals-tokio-rustls-and-hard-limits) Listener internals: tokio, rustls, and hard limits
- [D-024](#d-024--packet-capture-af_packet-a-kernel-filter-pcapng-no-parsing) Packet capture: AF_PACKET, a kernel filter, pcapng, no parsing
- [D-025](#d-025--all-ports-mode-nftables-redirect-and-so_original_dst) All-ports mode: nftables redirect and `SO_ORIGINAL_DST`
- [D-026](#d-026--emulation-runs-in-its-own-process) Emulation runs in its own process
- [D-027](#d-027--process-hardening-in-depth) Process hardening in depth
- [D-028](#d-028--egress-control-in-the-reporter) Egress control in the reporter
- [D-029](#d-029--one-toml-configuration-file-strictly-parsed) One TOML configuration file, strictly parsed
- [D-030](#d-030--classification-the-projects-rule-pack-plus-open-datasets) Classification: the project's rule pack plus open datasets
- [D-031](#d-031--suricata-as-an-optional-offline-analyzer) Suricata as an optional offline analyzer
- [D-032](#d-032--scheduling-a-systemd-timer-runs-driveby-run) Scheduling: a systemd timer runs `driveby run`
- [D-033](#d-033--supply-chain-and-repository-protection) Supply-chain and repository protection
- [D-034](#d-034--development-process) Development process
- [D-035](#d-035--developer-tasks-in-cargo-xtask) Developer tasks in `cargo xtask`
- [D-036](#d-036--test-strategy) Test strategy
- [D-037](#d-037--release-artifacts-and-versioning) Release artifacts and versioning
- [D-038](#d-038--bootstrap-the-first-commit-goes-directly-to-main) Bootstrap: the first commit goes directly to `main`
- [D-039](#d-039--traffic-data-is-never-interpreted-as-code-or-markup) Traffic data is never interpreted as code or markup
- [D-040](#d-040--time-utc-on-disk-a-chosen-time-zone-in-reports) Time: UTC on disk, a chosen time zone in reports
- [D-041](#d-041--the-reports-narrative-is-built-from-templates) The report's narrative is built from templates
- [D-042](#d-042--default-ports-and-banners) Default ports and banners
- [D-043](#d-043--the-viewer-is-caddy-not-driveby-code) The viewer is Caddy, not DriveBy code
- [D-044](#d-044--nodejs-pinned-for-building-the-report-ui-only) Node.js pinned, for building the report UI only
- [D-045](#d-045--initial-dependency-set) Initial dependency set
- [D-046](#d-046--two-users-sensors-write-raw-data-only) Two users: sensors write raw data only
- [D-047](#d-047--workspace-layout-lints-and-the-release-profile) Workspace layout, lints, and the release profile
- [D-048](#d-048--the-sensors-parse-their-options-with-the-standard-library) The sensors parse their options with the standard library
- [D-049](#d-049--how-the-report-ui-is-built) How the report UI is built
- [D-050](#d-050--cargo-xtask-gate-and-cargo-xtask-ui) `cargo xtask gate` and `cargo xtask ui`
- [D-051](#d-051--nodejs-on-the-owners-machine) Node.js on the owner's machine
- [D-052](#d-052--continuous-integration-on-linux-x86_64-and-arm64) Continuous integration on Linux x86_64 and ARM64
- [D-053](#d-053--the-record-format-as-built-events-names-and-the-writer) The record format as built: events, names, and the writer
- [D-054](#d-054--the-configuration-file-as-built) The configuration file as built
- [D-055](#d-055--fuzzing-with-cargo-fuzz-in-a-standalone-crate) Fuzzing with cargo-fuzz in a standalone crate
- [D-056](#d-056--the-listener-as-built-sockets-tasks-the-writer-thread-and-memory) The listener as built: sockets, tasks, the writer thread, and memory
- [D-057](#d-057--banner-mode-and-tls-termination-as-built) Banner mode and TLS termination as built
- [D-058](#d-058--sensor-hardening-and-the-listener-unit-as-built) Sensor hardening and the listener unit as built
- [D-059](#d-059--packet-capture-as-built) Packet capture as built
- [D-060](#d-060--all-ports-mode-as-built-the-table-its-guards-and-its-unit) All-ports mode as built: the table, its guards, and its unit
- [D-061](#d-061--the-driveby-commands-first-commands-as-built-init-config-status-dump) The `driveby` command's first commands as built: init, config, status, dump
- [D-062](#d-062--sealing-summaries-and-rollups-as-built) Sealing, summaries, and rollups as built
- [D-063](#d-063--reverse-dns-opt-in-through-a-public-resolver-as-claimed-names-q1) Reverse DNS: opt-in, through a public resolver, as claimed names (Q1)
- [D-064](#d-064--sharing-data-with-the-community-opt-in-later-q2) Sharing data with the community: opt-in, later (Q2)
- [D-065](#d-065--emulators-ssh-and-telnet-first-logins-fail-a-fake-shell-is-an-option-q3) Emulators: SSH and Telnet first; logins fail, a fake shell is an option (Q3)
- [D-066](#d-066--what-published-reports-show-configurable-redacted-by-default-q4) What published reports show: configurable, redacted by default (Q4)
- [D-067](#d-067--32-bit-arm-not-until-someone-asks-q5) 32-bit ARM: not until someone asks (Q5)
- [D-068](#d-068--no-apt-repository-yet-q6) No apt repository yet (Q6)
- [D-069](#d-069--a-project-website-later-with-the-demo-report-q7) A project website later, with the demo report (Q7)
- [D-070](#d-070--parsers-and-protocol-identification-as-built-r-012) Parsers and protocol identification as built (R-012)
- [D-071](#d-071--feeds-and-offline-enrichment-as-built-r-013) Feeds and offline enrichment as built (R-013)
- [D-072](#d-072--rule-pack-classification-and-whats-new-as-built-r-014) Rule pack, classification, and what's new as built (R-014)
- [D-073](#d-073--the-report-ui-and-driveby-report-as-built-r-015) The report UI and `driveby report` as built (R-015)
- [D-074](#d-074--report-periods-the-index-and-scheduling-as-built-r-016) Report periods, the index, and scheduling as built (R-016)
- [D-075](#d-075--publishing-and-the-viewer-as-built-r-017) Publishing and the viewer as built (R-017)
- [D-076](#d-076--retention-the-disk-budget-and-reprocessing-as-built-r-018) Retention, the disk budget, and reprocessing as built (R-018)
- [D-077](#d-077--network-context-and-the-lan-as-built-r-019) Network context and the LAN as built (R-019)
- [D-078](#d-078--port-forwards-public-and-local-ports) Port forwards: public and local ports
<!-- index:end -->

---

## D-001 — Project name, location, and version control
- Date: 2026-12-18
- Status: Accepted
- Decision: The project is **DriveBy** (capital D and B in prose); its programs and packages are
  lowercase: `driveby` (the reporter and administration command), `driveby-listen`,
  `driveby-capture`, and `driveby-emulate`. The files live in `~/dev/proj/driveby`, a git
  repository with `main` as the default branch. The workspace's crates are never published to
  crates.io (`publish = false`), so the crates.io name `driveby` (taken on 2026-12-18 by an
  unrelated "debug counter" crate) doesn't matter.
- Why: The owner named it in the brief. DriveBy is distributed as packages and a container image
  (D-037), not as a library.

## D-002 — The spec folder is the source of truth
- Date: 2026-12-18
- Status: Accepted
- Decision: `/spec` holds every decision, in Markdown, organized as in `spec/README.md`, following
  the patterns of the owner's tmdu project: provenance, requirements, decision log, open questions,
  process, topic documents, roadmap with "Where we left off", and a session log. Code and spec
  change in the same commit.
- Why: The owner asked for spec-based design using "all the patterns and practices" of tmdu as the
  template for the repository's shape.

## D-003 — Linux only, x86_64 and ARM64
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: DriveBy runs on Linux 5.10 or later on x86_64 and ARM64 (aarch64). Tested
  distributions: Debian 12 and 13, Ubuntu 22.04 and 24.04, and 64-bit Raspberry Pi OS (Bookworm or
  later). Landlock (Linux 5.13+) is used when the kernel has it; on older kernels the sensors log a
  warning and rely on the other layers (D-027). 32-bit ARM is not supported until someone asks (D-067).
- Why: The brief asks for a Linux-compatible stack; the owner chose VPS, container, and Raspberry Pi
  deployments (D-012). 5.10 is the oldest long-term kernel still widely deployed.

## D-004 — Rust, with a pinned toolchain, for every program
- Date: 2026-12-18
- Status: Accepted (the owner chose Rust for the reporter; the sensors follow the brief)
- Decision: All four programs are written in Rust, in one Cargo workspace, with the toolchain pinned
  in `rust-toolchain.toml` (1.100.1, the version tmdu uses; moved forward by its own commit after
  the gate passes). Edition 2024.
- Why: The brief asks for the stack "known to be the most secure from known vulnerabilities" that
  protects against bad inputs and RCEs. Rust gives memory safety without a garbage collector or a
  runtime to install, so whole classes of remote-code-execution bugs (buffer overflows,
  use-after-free) can't happen in safe code. Go was the alternative (also memory-safe); Rust matches
  tmdu's tooling and gives smaller, static binaries. For the reporter the owner chose "Rust +
  TypeScript UI" over Python and Go.

## D-005 — Public GitHub repository and commit identity
- Date: 2026-12-18
- Status: Accepted
- Decision: The repository is `https://github.com/richarddlarson/driveby`, remote `origin`, branch
  `main`. It was created private and empty by the owner; it becomes **public** when R-001 publishes
  it. Commits use the owner's GitHub no-reply address
  (`49679068+richarddlarson@users.noreply.github.com`), set in the repository's git config, so no
  personal email appears in public history.
- Why: The owner chose "Public, MIT" at kick-off. The identity follows tmdu (its D-005).

## D-006 — MIT license, permissive code, data downloaded at runtime
- Date: 2026-12-18
- Status: Accepted
- Decision: DriveBy is MIT-licensed. Code compiled or bundled into DriveBy (Rust crates, npm
  packages in the report UI) must be permissively licensed (the list in spec 15 §2, enforced by
  `cargo deny` and a license check of the UI's dependencies). Datasets and rule sets under other
  licenses (CC BY-SA, GPL rule sets, vendor terms) are **never bundled**: the reporter downloads
  them on the user's machine, and the reports credit each source as its license asks (spec 15 §3).
- Why: The owner chose MIT. Downloading data at runtime keeps the distributed project MIT-clean
  while letting each user use every free source.

## D-007 — A monorepo: a Cargo workspace and a TypeScript report UI
- Date: 2026-12-18
- Status: Accepted (structure: the owner's brief and choice; the layout: the owner, 2026-12-19)
- Decision: One repository holds every part: the Cargo workspace under `crates/` (one crate per
  program plus shared libraries, spec 05 §1), the report UI under `ui/` (a TypeScript app built into
  static assets), the classification rule pack under `rules/`, deployment files under `deploy/`,
  developer tasks in `xtask/`, fuzz targets in `fuzz/`, and the spec.
- Why: The brief asks to "consider making this a monorepo to handle both parts as separate apps".
  The sensors and the reporter share the record format (one crate), so a format change is one
  commit with its tests. The UI is the one place a second language pays off: modern interactive
  charts and maps are a TypeScript strength.

## D-008 — The sensors only record
- Date: 2026-12-18
- Status: Accepted
- Decision: The internet-facing programs accept traffic, record it, and, in banner mode, send fixed
  bytes. They do **not** parse protocols (beyond what TLS termination requires, done by `rustls`),
  enrich, classify, compress, prune, serve reports, resolve names, or open outbound connections.
  Everything else is the reporter's job, in a separate process with no listening sockets.
- Why: The brief: "the internet-facing portion of the app that opens the port(s) and writes the logs
  should do nothing more than that." The less code that touches hostile input in the exposed
  process, the less there is to exploit.

## D-009 — Capture levels, configurable; ports and capture by default
- Date: 2026-12-18
- Status: Accepted
- Decision: Each instance chooses one capture level (spec 07 §1):
  `ports-and-capture` (**default**): the listener on the configured ports plus the passive packet
  capture process, which can be turned off on its own; `ports-only`: the listener alone;
  `all-ports-and-capture`: every TCP port (except excluded administration ports) is redirected to
  the listener by an nftables rule, plus capture.
- Why: The owner: "the answer is all 3, but with the options to configure what levels of monitoring
  are available on any given instance. Option 1 should be the default settings." and "allow the
  separate minimal capture process to be enabled or disabled via configuration. Often this app will
  be running behind a firewall with port-forwarding enabled for specific ports, and in that case the
  secondary process on all ports won't be useful."

## D-010 — Response modes per port; banner by default; never answer UDP
- Date: 2026-12-18
- Status: Accepted (the modes and the default; never answering UDP: the owner, 2026-12-19)
- Decision: Each port has a response mode (spec 06 §3): `banner` (**default**): fixed, configured
  bytes only (a banner sent if the client stays silent, a fixed reply after a request), and TLS
  handshakes completed with a self-signed certificate so the request inside is recorded; `silent`:
  never sends a byte; `emulate`: the port belongs to `driveby-emulate` (D-026, spec 08). Whatever
  the mode, **UDP is never answered**: datagrams are recorded only.
- Why: The owner: "all three options should be available, via configuration, with option 1 being
  the default." UDP source addresses are trivially spoofed, so any UDP reply could be aimed at a
  victim, making the honeypot a reflection-attack amplifier.

## D-011 — Network context: internet, forwarded, or LAN
- Date: 2026-12-18
- Status: Accepted
- Decision: Each instance declares its network context (spec 07 §5): `internet` (a public address
  on the machine), `forwarded` (behind a router or firewall that forwards chosen ports), or `lan`
  (inside a network perimeter, watching local traffic), with the LAN's address ranges and optional
  names for known hosts. The reporter interprets the traffic with that context (spec 11 §8).
- Why: The owner: "Sometimes this app will be run completely inside a firewall perimiter and will
  be used to report on the LAN-based actvity as well, so in that case option 1 or 3 makes full sense
  and the reporting portion of the app would know that this is inside a LAN and would then be able
  to further characterize traffic with that context in mind."

## D-012 — Deployments: VPS, container, home server, and Raspberry Pi
- Date: 2026-12-18
- Status: Accepted
- Decision: Supported deployments: a Linux VPS with systemd units hardened per D-027; an OCI
  container image (Docker, Podman) with a compose file; a home server or Raspberry Pi (ARM64)
  behind a router with forwarded ports. Details in spec 16.
- Why: The owner chose all three at kick-off.

## D-013 — Report destinations: local folder, publishing, and a separate viewer
- Date: 2026-12-18
- Status: Accepted
- Decision: Reports are always written to a local folder. Optionally, after each run they are
  published to a static host (rsync over SSH, a git repository such as GitHub Pages, or
  S3-compatible storage), and optionally served on the box by a separate viewer that is never part
  of a sensor process (D-043). Spec 12 §7–8.
- Why: The owner chose all three options.

## D-014 — Enrichment sources: offline first; keyed and active only through neutral services
- Date: 2026-12-18
- Status: Accepted
- Decision: The reporter uses three kinds of sources (spec 10):
  1. **Free offline datasets** (default, no account): downloaded on a schedule and looked up
     locally, so lookups never leave the box.
  2. **Free sources that need a key** (MaxMind GeoLite2, IPinfo Lite, AbuseIPDB, GreyNoise
     Community, abuse.ch), each used only when the owner adds its key.
  3. **Active lookups**, only through services the senders of the traffic don't control: RDAP at
     the five regional internet registries, Team Cymru's IP-to-ASN DNS service, and reputation APIs
     of established third parties. Never anything that reaches infrastructure the traffic names or
     controls (D-028).
  Reverse DNS (PTR) lookups are opt-in, through a public resolver, as claimed names (D-063).
- Why: The owner chose the first two and, for active lookups: "If available, active lookups using
  source tools that the original senders don't control, such as public DNS services, known-safe
  WHOIS services, etc. Do some research to see what other security tools may use if possible. We
  definitely do not want to be reaching out to any domains, IP addresses, or other services that the
  traffic itself may control." The research (2026-12-18) is in spec 10 §4: honeypot operators
  commonly use RIR RDAP/WHOIS, Team Cymru IP-to-ASN, GreyNoise, AbuseIPDB, Shodan InternetDB,
  URLhaus and ThreatFox, and VirusTotal for file hashes. A PTR query, even through a public
  resolver, is answered by the reverse zone's own name servers, which the sender's network often
  runs; that is why it waited for the owner (Q1, answered by D-063).

## D-015 — Keep raw data forever within a disk budget; segment length configurable
- Date: 2026-12-18
- Status: Accepted
- Decision: Raw records are kept forever by default, in segments compressed once they close. Each
  connection's received bytes are capped (default 64 KiB; the true total is still recorded). A soft
  disk budget warns; at the hard limit the reporter deletes the oldest raw segments and keeps their
  summaries. The **segment length** is configurable: 1, 5 (**default**), 10, 15, 30, or 60 minutes
  (divisors of an hour, so segments align to clock time). The shortest report is one segment.
- Why: The owner chose "Forever, with a disk budget", adding: "allow the user to decide at what
  interval to compress, default of 5 minutes should be fine." Keeping raw data lets history be
  re-analyzed with newer datasets (N-5).

## D-016 — Record format: JSON Lines with the raw bytes
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: The listener and emulator write **JSON Lines**: one JSON object per event, with a
  schema version, an event type, and the raw received bytes in base64 (spec 09 §2). The capture
  process writes **pcapng** (D-024). The record format lives in the `driveby-record` crate, used by
  every writer and reader. Unknown fields are rejected by readers of the same major schema
  version; schema changes are additive within a major version.
- Why: JSON Lines is append-only, crash-tolerant (a torn last line is detected and skipped),
  readable with standard tools (`jq`, `zstdcat`), and trivial to write correctly. Base64 keeps raw
  bytes exact without any escaping questions. Alternatives: a binary format (smaller, but opaque
  and with more code in the sensor), SQLite (a C library and a write lock in the exposed process).

## D-017 — The folder schema
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: All data lives under one data folder (default `/var/lib/driveby`), partitioned by sensor
  and UTC time: `raw/<sensor>/<YYYY>/<MM>/<DD>/<HH>/<start>_<length>_<source>.<ext>`, with
  summaries, rollups, state, feeds, and reports beside it (spec 09 §3). Every file's name carries
  its start time and length, so a mix of segment lengths (after the owner changes the setting) is
  read correctly.
- Why: The brief asks for "a folder schema that allows for the reports to be generated at different
  time intervals from 5 minutes on up to the total time". Partitioning by hour makes any window a
  cheap directory walk, keeps folders small, and makes pruning, backup, and rsync simple. The sensor
  name in the path makes combining sensors (R-031) a copy.

## D-018 — Sealing and compression happen in the reporter
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: A sensor writes each segment to a `.part` file and renames it when the segment closes.
  The reporter (`driveby seal`) compresses closed segments with zstd (level 9), checks the
  compressed copy reads back identically, then deletes the uncompressed file (spec 09 §5).
- Why: D-008 keeps compression (and its C library) out of the exposed process. Renaming on close
  gives a crash-safe "this file is complete" signal without locks.

## D-019 — Summaries: enriched once, mergeable, rebuildable
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: The reporter turns each sealed segment into a **summary**: enriched with the datasets
  current at sealing time, classified, and reduced to mergeable counters (counts by dimension with
  a bounded top-K, HyperLogLog distinct counts, per-minute time series, and a bounded sample of full
  records per category). Hour, day, and month **rollups** merge summaries, so a report over all time
  reads a few hundred files, not millions of records. `driveby reprocess` rebuilds summaries from raw
  data with current datasets and rules (spec 09 §6).
- Why: Enriching at sealing time records what an address was at the time (owners and locations
  change). Mergeable summaries make any report period cheap, including on a Raspberry Pi.

## D-020 — Report periods
- Date: 2026-12-18
- Status: Accepted (the brief's increments; the rest: the owner, 2026-12-19)
- Decision: Four kinds of report (spec 12 §2): **run** reports (the time since the last run; by
  default every segment), **calendar** reports (closed periods aligned to the report time zone:
  15 and 30 minutes, 1, 2, 3, 4, 6, and 12 hours, day, ISO week, month, quarter, and year; which
  ones are generated is configurable, default hour, day, week, month, and year), **rolling**
  reports (the last 1 hour, 24 hours, 7 days, 30 days, and all time, rebuilt every run), and
  **custom** reports for any span on request (`driveby report --from --to`, or `--last 3d`).
- Why: The brief: "during the time since the last report", "from 5 minutes on up to the total time
  the data has been collected", "in logical increments (5, 15, 30 minutes, N hours, N days, N
  weeks, or N months. etc.)".

## D-021 — Reports are static, offline, and safe
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: Each report is one HTML file with its data embedded as JSON in a non-executing
  `<script type="application/json">` element (with `<`, `>`, `&`, U+2028, and U+2029 escaped), and
  the app's script and styles in a shared, content-hashed `assets/` folder. No report ever loads
  anything from the internet: no CDNs, web fonts, map tiles, or analytics. A strict Content
  Security Policy forbids inline script, `eval`, and every remote source. `driveby report
  --standalone` inlines the assets into one file for sharing (spec 12 §6).
- Why: The brief asks for static HTML reports. Reports display attacker-controlled text, so they
  must be immune to cross-site scripting; working from `file://` and any static host keeps them
  simple and private. Shared assets keep thousands of reports small.

## D-022 — Report UI: TypeScript, Svelte, ECharts, Vite; built bundle committed
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: The report UI is a TypeScript app built with Vite, using Svelte 5 (MIT) for the
  interface and Apache ECharts (Apache-2.0) for charts and the world map, with country shapes from
  Natural Earth (public domain). Svelte's `{@html}` is forbidden by a lint rule. The built bundle
  (`ui/dist/`) is committed, and the reporter embeds it in its binary, so building DriveBy needs no
  Node.js; CI rebuilds it and fails if the committed bundle differs (spec 12 §5, 16 §5).
- Why: The owner asked for reports with "all the visual an interactive bells and whistles that
  modern websites can provide". ECharts covers time series, maps, heatmaps, Sankey diagrams, and
  calendars with one well-maintained library; Svelte compiles to small code and escapes text by
  default. Committing the bundle keeps the Rust build hermetic and lets reviewers see exactly what
  ships.

## D-023 — Listener internals: tokio, rustls, and hard limits
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: `driveby-listen` uses `tokio` (async I/O on one or a few threads), `rustls` with the
  `ring` crypto provider for TLS termination, and hard limits on everything an attacker controls:
  connections in total and per source, accept rate per source, bytes kept per connection, total
  buffered bytes, idle and total time per connection, and the queue to the record writer. When a
  limit is hit it closes, drops, and counts; it never blocks or grows (spec 06 §5).
- Why: An async listener handles thousands of slow or idle connections cheaply. `rustls` is a
  memory-safe TLS implementation (no OpenSSL). `ring` cross-compiles to musl targets more simply
  than `aws-lc-rs`. Limits make denial of service against the sensor a bounded, counted event.

## D-024 — Packet capture: AF_PACKET, a kernel filter, pcapng, no parsing
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: `driveby-capture` opens an `AF_PACKET` socket, attaches a classic BPF filter built by
  DriveBy's own small filter builder (incoming packets only, excluding administration ports and the
  box's own outbound traffic), and writes the packets, truncated to a snap length (default 256
  bytes), to pcapng segment files. It parses nothing; the reporter parses the pcapng files. Its only
  `unsafe` code is the socket-option calls in one module (spec 07 §2).
- Why: D-008. Writing pcapng instead of parsing keeps the exposed process minimal, and pcapng opens
  in Wireshark and `tcpdump`. Building the filter ourselves avoids linking libpcap (a C library)
  into a privileged process.

## D-025 — All-ports mode: nftables redirect and `SO_ORIGINAL_DST`
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: In `all-ports-and-capture`, an nftables table owned by DriveBy (`inet driveby`) redirects
  new inbound TCP connections on every port except the configured listening ports and the excluded
  administration ports to one catch-all port of the listener, which reads each connection's
  original destination with `SO_ORIGINAL_DST`. `driveby firewall apply|remove|show` manages the
  table; the listener never touches the firewall (spec 07 §3).
- Why: A redirect needs no extra privilege in the listener (TPROXY needs `CAP_NET_ADMIN`). Keeping
  the rule in its own table makes it easy to inspect and remove, and the exclusion list protects
  the owner's SSH access.

## D-026 — Emulation runs in its own process
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: Low-interaction emulators (login prompts that record credentials and first commands,
  spec 08) live in `driveby-emulate`, a separate program with its own sandbox. A port in `emulate`
  mode is bound by that program, not by the listener. It is built in a later phase (R-025).
- Why: Emulation must parse client input, which is exactly the attack surface D-008 keeps out of the
  listener. A separate process keeps the listener minimal and lets the owner run emulation or not.

## D-027 — Process hardening in depth
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: Every sensor: runs as an unprivileged user (`driveby`); binds its ports and opens its
  socket using only the one capability it needs (`CAP_NET_BIND_SERVICE` for the listener and
  emulator, `CAP_NET_RAW` for capture), then drops all capabilities; sets `no_new_privs`; restricts
  its own filesystem access with Landlock to its output folder; installs a seccomp filter that
  allows only the system calls it uses (no `execve`, no `connect`, no `ptrace`); and is started by a
  systemd unit with the full sandbox (spec 16 §2, 17 §3). The container image is distroless, runs as
  non-root, and has a read-only root filesystem.
- Why: The brief: "let's write the code using all possible protections that make sense." Each layer
  covers a failure of the others: even an exploited sensor can't run programs, connect out, or read
  anything but its own output.

## D-028 — Egress control in the reporter
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: Every network request the reporter makes goes through one module, `egress`, which
  accepts only a `SourceUrl` built from the compiled-in source catalog or the owner's configuration,
  never from traffic data (the type cannot be constructed from a string at run time). HTTPS only,
  redirects only to allowlisted hosts, a size cap and timeout per source, rate limits, and caching.
  DNS queries go only to allowlisted zones (for example `origin.asn.cymru.com`) through the
  configured resolver. Spec 10 §5.
- Why: The owner: "We definitely do not want to be reaching out to any domains, IP addresses, or
  other services that the traffic itself may control." Making the rule a type the compiler checks is
  stronger than a code-review rule.

## D-029 — One TOML configuration file, strictly parsed
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: One file, `/etc/driveby/driveby.toml`, configures every program; each reads only its own
  sections. Unknown keys are errors. `driveby config check` validates it, and every program refuses
  to start with an invalid file. API keys may be placed in separate files readable only by the
  reporter's user (spec 13 §3).
- Why: One file is easy to understand and back up; strict parsing catches typos that would silently
  change a security setting.

## D-030 — Classification: the project's rule pack plus open datasets
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: Classification combines the project's own **rule pack** (`rules/*.yaml`, MIT, versioned,
  compiled into the reporter and overridable by files in the data folder) with downloaded open
  datasets: uap-core and crawler user-agent lists, published crawler and cloud IP ranges, known
  research-scanner ranges, CISA's Known Exploited Vulnerabilities catalog, Nuclei templates (to map
  requested paths to CVEs), and JA4 and HASSH fingerprint lists (spec 11 §6).
- Why: The brief asks to use "all known free open-source internet traffic characterization
  patterns". No single source covers protocols, bots, exploits, and fingerprints; a small,
  reviewable rule format of our own ties them together and covers what they miss.

## D-031 — Suricata as an optional offline analyzer
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: If the owner installs Suricata, the reporter can run it offline (`suricata -r`) over the
  captured pcapng and over pcap files rebuilt from the listener's records, with the ET Open rule
  set, and add its alerts to the summaries. It is optional and comes later (R-028). Suricata and ET
  Open are GPL and are never bundled (D-006).
- Why: ET Open has tens of thousands of maintained attack signatures; re-implementing its rule
  language would be a project of its own. Running it as a separate program keeps DriveBy MIT and
  the dependency optional.

## D-032 — Scheduling: a systemd timer runs `driveby run`
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: A systemd timer (or the container's scheduler loop) runs `driveby run` shortly after
  each segment closes (by default every 5 minutes, 20 seconds after the boundary). `driveby run`
  takes a lock and does, in order: seal, summarize, roll up, report, publish, prune. Feeds update
  on their own timer (daily). A run that finds the previous one still holding the lock exits
  quietly (spec 13 §2).
- Why: The brief's "background process that runs at regular intervals". One idempotent command is
  easy to run by hand, from a timer, or in a container.

## D-033 — Supply-chain and repository protection
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: As in tmdu: every GitHub Action pinned to a commit SHA, read-only workflow tokens,
  `cargo deny` (licenses, advisories, bans, sources), Dependabot (Cargo, npm, Actions, Docker),
  CodeQL advanced setup (Rust, JavaScript/TypeScript, Actions, Python), OpenSSF Scorecard,
  ClusterFuzzLite, secret scanning with push protection, private vulnerability reporting, protected
  `main` and release tags, build-provenance attestations, and an SBOM per release. npm dependencies
  install with `npm ci --ignore-scripts` from a lockfile (spec 17 §5).
- Why: The brief asks for every protection that makes sense; a honeypot's own supply chain is an
  attractive target.

## D-034 — Development process
- Date: 2026-12-18
- Status: Accepted
- Decision: The process of spec 04, taken from tmdu: spec discipline, session branches, one pull
  request per session, merge commits only, the commit gate, and pushes and merges only through the
  background `ci-shipper` agent, guarded by a hook that recognizes the marker `DRIVEBY_CI_AGENT=1`.
- Why: The owner asked for tmdu's patterns and practices.

## D-035 — Developer tasks in `cargo xtask`
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: Developer tasks are subcommands of an `xtask` crate: `gate` (the commit gate), `ui`
  (rebuild the report UI bundle), `fixtures` (regenerate test traffic and golden reports), `fuzz`,
  `dist` (release archives and `.deb` packages), `demo` (a sample report from synthetic traffic),
  and `load` (the load generator for the measurements of spec 19 §3).
- Why: As in tmdu: tasks in Rust run the same everywhere and need no Makefile or shell scripts.

## D-036 — Test strategy
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: Unit and property tests; a fuzz target for every parser of outside data (records,
  pcapng, HTTP, TLS, SSH, feeds, configuration); integration tests that run the real sensors on
  local ports and attack them with a hostile-traffic corpus; golden summaries and reports
  (snapshot tests); a report-safety test that opens every report built from the hostile corpus in a
  headless browser and fails on any script execution, dialog, network request, or CSP violation;
  and limit tests that prove the sensors stay within their memory and descriptor budgets under
  flood (spec 18).
- Why: Hostile input is DriveBy's whole diet, so tests must feed it hostile input.

## D-037 — Release artifacts and versioning
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: Each release builds static musl binaries for x86_64 and aarch64, `.deb` packages for
  amd64 and arm64 (with the systemd units and the `driveby` user), tarballs with the same files, a
  multi-architecture OCI image on GitHub Container Registry, `SHA256SUMS`, build-provenance
  attestations, and an SBOM. Versions follow SemVer; `0.x` releases are betas, as in tmdu. The
  record schema has its own version (spec 09 §2).
- Why: Static binaries need no runtime (N-6); `.deb` covers Debian, Ubuntu, and Raspberry Pi OS; the
  image covers containers.

## D-038 — Bootstrap: the first commit goes directly to `main`
- Date: 2026-12-18
- Status: Accepted
- Decision: The first commit (this spec, the repository files, and the assistant's project setup) is
  made directly on `main` before the repository has any content on GitHub, and is pushed when R-001
  publishes it. Every later change follows the pull-request process in spec 04.
- Why: A repository needs a first commit on its default branch before branch protection and pull
  requests can exist (as tmdu's D-034).

## D-039 — Traffic data is never interpreted as code or markup
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: Traffic data is data everywhere: never put in a shell command, a file path, a format
  string, a regular expression, SQL, HTML, or a terminal without escaping. The reporter's terminal
  output strips control characters and bidirectional overrides; the report UI writes it as text,
  never as HTML; file names come only from times and fixed words; URLs from traffic are shown
  defanged (`hxxp://`, `example[.]com`) and never as links (spec 17 §4).
- Why: Honeypot traffic routinely contains escape sequences, script tags, shell commands, and
  log-injection payloads aimed at whoever reads the logs.

## D-040 — Time: UTC on disk, a chosen time zone in reports
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: Every timestamp on disk is UTC in microseconds since the Unix epoch; folder and file
  names use UTC. Reports display a configured IANA time zone (default UTC), and calendar periods
  (days, weeks, months) align to that zone, with daylight-saving days handled as 23 or 25 hours.
  The `jiff` crate does time-zone arithmetic.
- Why: UTC storage never repeats or skips an hour; readers think in their own zone.

## D-041 — The report's narrative is built from templates
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: The plain-language "tale" at the top of each report is generated by deterministic
  templates from the summary's numbers ("In the 24 hours since…, 4,213 connections arrived from
  1,032 addresses in 71 countries. Most came from research scanners…"). No language model and no
  network call is involved. An optional AI-written narrative is an idea for later (R-034).
- Why: Deterministic text is testable, reproducible, and private, and it can't be steered by
  traffic content (prompt injection).

## D-042 — Default ports and banners
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: The configuration that `driveby init` writes listens on TCP 21, 23, 25, 80, 443, 445,
  1433, 2323, 3306, 3389, 5432, 5900, 6379, 8080, 8443, and 9200, and UDP 123, 161, 1900, 5060, and
  11211, all in `banner` mode with the presets of spec 06 §4. Port 22 is left out unless the owner
  has moved the real SSH server elsewhere (`driveby init` asks).
- Why: These are the most-probed services on the internet and cover web, remote access, databases,
  IoT, and amplification probes. Leaving 22 out protects the owner's own access.

## D-043 — The viewer is Caddy, not DriveBy code
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: The optional on-box viewer is Caddy (Apache-2.0), installed by the owner, with a
  configuration DriveBy provides (`deploy/caddy/Caddyfile`): read-only file serving of the reports
  folder on its own port, HTTPS, basic authentication, and security headers (including the CSP of
  spec 12 §6 as a header). DriveBy ships no web server of its own (spec 12 §8).
- Why: The owner chose "Separate viewer on the box". A mature, memory-safe server is safer than new
  code, and keeping it outside DriveBy keeps the sensors' promise (D-008).

## D-044 — Node.js pinned, for building the report UI only
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: Building the report UI needs Node.js 24 LTS (pinned in `ui/.node-version` and checked by
  `cargo xtask ui`) and npm with a committed lockfile. Node.js is a development tool only: nothing in
  a DriveBy installation runs it. On the owner's machine it is installed in the owner's account (not
  system-wide), like Rust (R-002).
- Why: Vite and the TypeScript compiler run on Node.js. Because the built bundle is committed
  (D-022), only people changing the UI need it.

## D-045 — Initial dependency set
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: The dependencies listed in spec 05 §6: for the sensors, `serde`, `serde_json`, `toml`,
  `base64`, `tokio`, `rustls` (with `ring`), `rustix`, `landlock`, `seccompiler`, and `rand`; the
  reporter adds `clap`, `jiff`, `zstd`, `maxminddb`, `ipnet`, `regex`, `aho-corasick`, `ureq`,
  `sha2`, `pcap-parser`, `etherparse`, and `rcgen`. A YAML parser, a prefix-trie crate, and a DNS
  client are chosen later, each with a decision. Tests use `proptest` and `insta`.
- Why: Each is widely used, maintained, and permissively licensed (spec 15 §2). The sensors' list is
  kept short on purpose: every crate there is part of the attack surface. Deliberately absent:
  OpenSSL, libpcap, web frameworks, database engines.

## D-046 — Two users: sensors write raw data only
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: The sensors run as `driveby-sensor`, the reporter as `driveby`. `raw/` is owned by
  `driveby-sensor` with group `driveby` and mode `2770`; everything else in the data folder, the
  API key files, and the reports belong to `driveby`, which the sensors can't read or write. The TLS
  private key is readable only by `driveby-sensor` (spec 05 §2).
- Why: If a sensor were ever compromised, it could neither read the owner's API keys nor alter
  summaries and reports; it could only write raw records, which the reporter already treats as
  hostile and whose sealed copies are hashed.

## D-047 — Workspace layout, lints, and the release profile
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: The workspace (`Cargo.toml`, members `crates/*` and `xtask`) shares version `0.1.0`,
  edition 2024, `rust-version` 1.100, the MIT license, the repository URL, and `publish = false`.
  Packages are named `driveby-<crate>` (and `driveby` for the reporter); crates in the workspace use
  each other through `[workspace.dependencies]`, where an entry is added when a crate first uses it.
  Workspace lints: `unsafe_code = "deny"`; clippy `all` and `pedantic` (with four noisy pedantic lints
  allowed, as tmdu's D-035), `undocumented_unsafe_blocks`, `unwrap_used`, and `expect_used` denied.
  `driveby-record`, `driveby-parse`, and the sensors also deny `clippy::indexing_slicing`, and
  `driveby-parse` denies `clippy::arithmetic_side_effects` (spec 17 §2); tests may unwrap, expect, and
  index (`clippy.toml`). The sensors start as `#![forbid(unsafe_code)]`; `driveby-capture` relaxes
  that to the workspace's `deny` when its `sys.rs` arrives (R-008). One release profile for every
  program: `opt-level = 3`, fat LTO, one codegen unit, `panic = "abort"`, symbols stripped.
  `driveby-emulate` is not created until R-025.
- Why: tmdu's settings, proven over its life, plus the stricter rules spec 17 asks of code that
  touches traffic data. Aborting on panic in the reporter too is safe because its errors are values,
  and spec 17 §2 keeps one bad segment from stopping later runs. Measured 2026-12-18: the static
  (musl) skeleton binaries are 390 KB per sensor and 780 KB for `driveby`.

## D-048 — The sensors parse their options with the standard library
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: `driveby-config::sensor_args` parses the sensors' four options (`--config <path>` or
  `--config=<path>`, `--check`, `-V`/`--version`, `-h`/`--help`) with `std` only. `--help` and
  `--version` win wherever they appear; a repeated or unknown option is an error (exit code 2, spec
  06 §7), shown with control characters escaped. `$DRIVEBY_CONFIG` (if not empty) replaces the
  default path. Only the `driveby` command uses `clap` (with its `derive` and `string` features).
  Every program's `--version` prints `<program> <version> (<arch>-linux)`.
- Why: Spec 05 §6 keeps `clap` out of the sensors' dependencies; four options don't need it.

## D-049 — How the report UI is built
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: `ui/` is an npm package (`driveby-report-ui`, private) built by Vite in library mode
  into exactly two files: `dist/app.js`, one classic (IIFE) script, and `dist/app.css`. The reporter
  content-hashes their names when it writes them beside the reports (spec 12 §4). Runtime
  dependency: Svelte 5 (ECharts joins at R-015, D-022). Development dependencies: Vite 8 with
  `@sveltejs/vite-plugin-svelte`, TypeScript **6.0** (`~6.0.3`: typescript-eslint supports
  TypeScript only below 6.1, so TypeScript 7 waits for it), `svelte-check`, ESLint 10 with
  `@eslint/js`, `typescript-eslint` (strict), and `eslint-plugin-svelte`, `globals`, Prettier with
  `prettier-plugin-svelte`, and Vitest. TypeScript is strict with `noUncheckedIndexedAccess` and
  `exactOptionalPropertyTypes`. ESLint makes these errors: `{@html}`, `innerHTML`, `outerHTML`,
  `insertAdjacentHTML`, `createContextualFragment`, `parseFromString`, `document.write`/`writeln`,
  `eval`, implied eval, `new Function`, and `javascript:` URLs. `ui/.npmrc` sets `ignore-scripts`,
  `save-exact`, and `engine-strict`. `ui/index.html` is a development page only (`npm run dev`).
- Why: A classic script is the one kind browsers run from `file://` (spec 12 §6). Two fixed file
  names make the build easy to compare and embed. The lint rules turn spec 12 §6's "text only" into
  a check (tried 2026-12-18: a file using `{@html}` and `innerHTML` fails with both errors). Two
  builds of the skeleton gave identical bytes (`app.js` 31.5 KB, `app.css` 0.6 KB).

## D-050 — `cargo xtask gate` and `cargo xtask ui`
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: `cargo xtask gate` runs the commit gate of spec 04 in order, stopping at the first
  failure, then the UI checks when `ui/` differs from `origin/main` (committed or not; when git
  can't tell, they run), or always with `--ui`. `cargo xtask ui` runs the UI checks and rebuilds
  `ui/dist/`; `cargo xtask ui --check` builds into `target/ui-check/` instead and fails unless it
  matches the committed `ui/dist/` byte for byte. The UI checks: the Node.js major version in
  `ui/.node-version`, `npm ci --ignore-scripts`, `npm run check` (svelte-check), `npm run lint`
  (ESLint and Prettier), `npm test` (Vitest), and the license check, which reads the allow list
  from `deny.toml` (one list for Rust and npm) and checks every production package in
  `ui/package-lock.json`. `xtask` depends on `serde_json` (MIT OR Apache-2.0) for that.
- Why: One command for the whole gate, locally and in CI; the bundle comparison keeps the
  committed UI honest (D-022).

## D-051 — Node.js on the owner's machine
- Date: 2026-12-18
- Status: Accepted (the owner asked for it; the method: the owner, 2026-12-19)
- Decision: Node.js 24 LTS (v24.24.0, with npm 11.21.3) is installed in the owner's account from
  the official `nodejs.org` tarball, checked against the release's `SHASUMS256.txt`, unpacked to
  `~/.local/opt/node-v24.24.0-linux-x64/`, with `node`, `npm`, and `npx` linked into `~/.local/bin`
  (already on `PATH`). Moving to a newer 24.x is the same steps with the new version.
- Why: The owner asked to install Node (R-002). The official tarball needs no system-wide package
  or version manager, and nothing else on the machine changes.

## D-052 — Continuous integration on Linux x86_64 and ARM64
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19)
- Decision: `.github/workflows/ci.yml` runs on every pull request, on `main`, and by hand, with three
  jobs whose names are the required checks of spec 04: **`Check (format, policy, UI)`** (`cargo fmt
  --check`, `cargo deny check` with `cargo-deny` 0.22.3 built from source, Node.js from
  `ui/.node-version` through `actions/setup-node` with its cache off, and `cargo xtask ui --check`),
  and **`Test (Linux x86_64)`** and **`Test (Linux ARM64)`** (on `ubuntu-latest` and
  `ubuntu-24.04-arm`: clippy, tests, the release build, the static musl release build for that
  architecture, and a smoke test that each static binary is static and answers `--version` and
  `--help`, and that a bad option exits with 2). rustup comes from the runner or, where missing, from
  `.github/scripts/install-rustup.sh` (a pinned, checksummed `rustup-init`, as tmdu's D-062).
  `codeql.yml` analyzes Rust, JavaScript/TypeScript, Actions, and Python (build mode none) on pull
  requests, `main`, and weekly; `scorecard.yml` runs OpenSSF Scorecard on `main` and weekly.
  `dependabot.yml` covers Cargo, npm (`/ui`), and Actions, grouped weekly. The repository requires
  every action to be pinned to a full commit SHA (set 2026-12-18). Later items add their jobs: the
  `systemd-analyze security` check (R-007), fuzzing (R-020), the container image (R-022).
- Why: DriveBy is Linux-only (D-003), so CI covers its two architectures on native runners, which
  also proves the static builds that releases ship (D-037). Spec 04 and tmdu's CI are the pattern.

## D-053 — The record format as built: events, names, and the writer
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-18)
- Decision: `driveby-record` (R-004) implements spec 09 §2–4 with these details. **Events** are one
  Rust type each (`conn`, `dgram`, `sensor`, `stats`, `limits`), every one refusing unknown fields;
  raw bytes are base64, connection ids 32 hex digits, addresses canonical text. Added to spec 09's
  list: `conn.greeted`; the close reason `tls` (a failed handshake) and the `tls.error` classes;
  `dgram.omitted`; `sensor.interfaces`; the `stats` counters named in spec 09 §2 (grouped as
  `listen` or `capture`, with `period`); `tls.alpn` stays text because it is only ever the one
  protocol the listener offers. **The JSON Schema** (`crates/record/schema/v1.json`) is generated by
  hand-written code in `schema.rs`, not a schema-derive crate, and a test checks that every field
  the types write is in it with the right type and that the checked-in file is current. **Names:** a
  restart within a segment adds `_<n>` (2–99) before the extension, so a restarted sensor never
  touches an earlier file in any state; the name parser accepts only names the writer could write
  (proved by a fuzz target). **The writer** creates files with `O_EXCL`, `O_NOFOLLOW`, mode `0640`,
  and hour folders `0770`, which inherit setgid and the group from `raw/` (D-058); closes with
  `fsync`, `RENAME_NOREPLACE` (falling back to a check and a plain rename on filesystems without
  it), and an `fsync` of the folder; refuses an event whose line would pass 1 MiB; rotates when the
  wall clock reaches the segment's end (never early when the clock goes back). **The reader** holds
  one line at a time, skips and counts empty, over-long, invalid, and wrong-version lines, and
  counts a torn last line without failing.
- Why: Spec 09 left these open. The restart number closes a gap: without it a sensor restarted
  within a segment would reopen or rename over its earlier file, which the reporter might already
  have sealed. Hand-writing the schema avoids a dependency (`schemars`) for a file that changes
  rarely, and the test keeps it honest. The development machine's home folder is on eCryptfs, which
  lacks `RENAME_NOREPLACE`, and so may some deployments.

## D-054 — The configuration file as built
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-18, keeping `min_free_disk` 1 GiB and `rx_max` 4 MiB)
- Decision: `driveby-config` (R-004) holds every section of spec 13 §3 as types that refuse unknown
  keys, the value syntaxes of spec 13 §3 (sizes as text, durations, percentages, ranges with zero
  host bits), the validation listed there, the built-in presets of spec 06 §4 (as data, with the
  owner's `[listen.preset.<name>]` overriding or adding; byte strings take `\r \n \t \0 \\ \xNN`),
  and loading (at most 1 MiB, UTF-8, every message escaped for the terminal, D-039). New settings:
  `[storage] min_free_disk` (default `1GiB`; shared by the listener and the capture, replacing spec
  06's "2 % or 1 GiB"), `[listen] rx_max` (default 4 MiB: a connection that sends more is closed
  with `close = "rx_cap"`), `accept_burst_per_source` and `udp_burst_per_source` (the bursts of spec
  06 §5 as their own keys), `threads` (0: one per CPU, at most 4), and `[[listen.port]] optional`.
  The configuration's SHA-256 (in `sensor` events) uses `sha2`, which joins the sensors'
  dependencies. Without `[sensor] id`, the id comes from `uname` (D-058; it was
  `/proc/sys/kernel/hostname`, which systemd hides from the sensors). `deploy/config/driveby.toml`
  is the annotated template with the ports of D-042, and a test parses it.
- Why: Spec 13 named the sections but not every key the limits of spec 06 need. One
  `min_free_disk` for both sensors is simpler than two. A connection that streams forever would
  otherwise hold a slot for `total_timeout` at full bandwidth; `rx_max` bounds the bytes read too.
  `sha2` is already the reporter's and is small, pure Rust, and widely used.

## D-055 — Fuzzing with cargo-fuzz in a standalone crate
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-18)
- Decision: `fuzz/` is a `cargo-fuzz` crate outside the workspace (it needs nightly and its own
  build flags) with one target per parser of outside data, added with each parser: `record_reader`
  (any bytes: never panics, counts every line, and every event returned writes back to itself),
  `config` (any bytes through `driveby_config::parse`), and `segment_name` (whatever parses writes
  back to exactly the same name). It depends on `libfuzzer-sys` (`(MIT OR Apache-2.0) AND NCSA`;
  never shipped, so outside `deny.toml`'s policy) and commits its `Cargo.lock`; its outputs are
  ignored. Run locally with `cargo +nightly fuzz run <target>`; CI runs them from R-020.
- Why: Spec 18 §3. Measured 2026-12-18: 40 seconds each on the development machine ran 760,000
  (`record_reader`), 551,000 (`config`), and 11.2 million (`segment_name`) inputs with no failure.

## D-056 — The listener as built: sockets, tasks, the writer thread, and memory
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-18)
- Decision: `driveby-listen` (R-005) binds every socket with `rustix` before anything else runs
  (`SO_REUSEADDR`, `IPV6_V6ONLY`, non-blocking, backlog 4096), then starts a tokio runtime (features
  `net`, `rt-multi-thread`, `time`, `sync`, `macros`, and `signal`; not `io-util`: the code uses
  readiness and `try_read`/`try_write`, so the `bytes` crate isn't needed). One task per listening
  socket and per connection; one **writer thread** owns the files, fed through a bounded
  `std::sync::mpsc` queue of `record_queue` events that tasks never wait on (a full queue drops and
  counts). Payload bytes are reserved from a semaphore of `buffered_bytes_total` bytes before they
  are stored and released only once the writer has written the event, so the queue can't hold
  memory past the limit. The writer flushes every second, checks free disk space every 10 seconds,
  and writes `stats` and `limits` each minute (and at stop) with one line of counts to the log.
  UDP datagrams' destination addresses and true lengths come from `recvmsg` with `IP_PKTINFO` and
  `MSG_TRUNC`, in `harden::sys` (the only `unsafe` code the listener relies on; `libc` declares the
  calls). Connection ids come from `getrandom` through `rustix`, so `rand` is dropped from the
  sensors' dependencies. Shutdown: stop accepting, wait up to 5 s for connections to end, end the
  rest with `close = "shutdown"`, wait up to 2 s more, then let the writer finish and close the
  segment. Exit codes as spec 06 §7; an empty port list is a configuration error.
- Why: A dedicated thread keeps blocking file I/O (including `fsync` at rotation) off the runtime's
  workers. Counting memory until the write is the only way to make `buffered_bytes_total` a real
  bound under a flood: measured 2026-12-18, 800 hanging connections each sending 70 KiB peaked at
  37 MiB resident in a debug build (spec 19 §4). `getrandom` is one system call per connection,
  cheap at the rates of P-1, and one crate fewer in the exposed process.

## D-057 — Banner mode and TLS termination as built
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-18, keeping `ring`)
- Decision: Banner mode (R-006) is a pure `Script` per connection (framing counts messages: HTTP
  heads by `\r\n\r\n`, lines by `\n`, chunks by reads; reply *n* answers message *n*, the last
  repeats, at most `max_replies`), unit-tested apart from the sockets. The first byte is looked at
  with `peek`; the greeting goes out at once (`greet_after = 0`) or after that much silence, and
  never after the client has spoken. TLS is driven by hand with `rustls::ServerConnection`
  (`read_tls`/`process_new_packets`/`write_tls`), which lets the listener keep the handshake's raw
  bytes without an adapter crate (`tokio-rustls`). It uses `ring`'s provider even though rustls
  0.23.48 deprecated it for lacking post-quantum key exchange: D-023 chose `ring` because it
  cross-compiles to musl more simply than `aws-lc-rs` (it still compiles some C and assembly, so the
  static builds need a musl C compiler: CI installs `musl-tools` and sets `CC_<target>=musl-gcc`),
  and the handshake exists to see what clients send, not to protect
  anything; this is revisited if a rustls release removes it. Each TLS session reserves 32 KiB of
  `buffered_bytes_total` while it lasts. A failed handshake is `close = "tls"` with its class;
  idle or total timeouts during it are `timeout`. The new close reason `replied` marks presets
  that close after replying (`http`, `https`, `mysql`). The key must not be readable by group or
  others. Writing the certificate is `driveby init`'s job (R-010); the tests generate their own
  with `rcgen`, now also a dev-dependency of the listener.
- Why: Spec 06 §3 left these open. A script with no I/O is easy to test exhaustively. Counting TLS
  state is what keeps P-2 true under a handshake flood: measured 2026-12-18, 320 hanging TLS
  clients peaked at 29 MiB resident (spec 19 §4).

## D-058 — Sensor hardening and the listener unit as built
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-18, including `UMask=0007` for the sensors)
- Decision: `driveby-harden` (R-007) implements spec 17 §3 steps 3–6 as one call made between
  binding and starting the runtime, refusing to run with more than one thread. Choices beyond the
  spec: the account switch reads `/etc/passwd` and refuses uid or gid 0; the bounding set is emptied
  only when `CAP_SETPCAP` allows (otherwise `no_new_privs` makes it moot); `umask 0007`;
  `RLIMIT_FSIZE` is a fixed 64 GiB backstop with `SIGXFSZ` ignored, since no segment size exists;
  `RLIMIT_NPROC` is not set (it counts the whole account; seccomp forbids processes and `TasksMax=`
  bounds threads). Landlock (crate `landlock` 0.4) is best effort up to ABI 6 and grants only
  create, write, list, and rename under `raw/<sensor>/`, with TCP bind and connect and the scopes
  denied where the kernel has them; the sensors never read files after starting. Seccomp (crate
  `seccompiler` 0.5, filters built in Rust from `libc` call numbers, no JSON) kills the process on
  any call off its list; the list was found by tracing the integration tests with glibc and musl
  and is kept short (no `ioctl`, `setsockopt`, `sendmsg`, `getdents64`; `sendto` only without a
  destination, so the kernel itself enforces D-010). `restart_syscall` is on it: a signal during a
  timed wait needs it, which only tracing revealed. The writer now creates folders `0770` and
  relies on the setgid `raw/` for the bit and the group, because `RestrictSUIDSGID=yes` refuses a
  `mkdir` that asks for setgid. The default sensor id comes from `uname`, because `ProcSubset=pid`
  hides `/proc/sys/kernel/hostname` from the sensors. `deploy/systemd/driveby-listen.service`
  follows spec 16 §2 with `UMask=0007`, `@sandbox` and `capset` added to the call filter,
  `SystemCallErrorNumber=EPERM`, `SecureBits=noroot-locked`, `PrivateIPC`, `RemoveIPC`,
  `KeyringMode=private`, `DevicePolicy=closed`, `TasksMax=64`, `LimitNOFILE=8192`, and
  `RestartPreventExitStatus=2 4`; it rates 1.5. `cargo xtask units` checks every unit's exposure
  (at most 2.0) in the gate and CI. CI installs `musl-tools` for ring's C in the static builds and
  runs the listener's tests against those builds (`DRIVEBY_LISTEN_BIN`).
- Why: Spec 17 §3 named the steps; building them showed which details matter. Each deviation
  above was found by running the listener under the real filter or the real unit: the shutdown
  kill, musl's different calls, and the setgid refusal would each have stopped the sensor in
  production.

## D-059 — Packet capture as built
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-18, keeping non-first fragments and IPv6 extension
  headers dropped)
- Decision: `driveby-capture` (R-008) follows spec 07 §2 with these choices. One packet socket per
  interface, opened with protocol 0, filtered, then bound, so nothing is queued unfiltered; the
  original length comes from `PACKET_AUXDATA` and the time from `SO_TIMESTAMP`. Interfaces are
  recorded as Ethernet (link type 1) or, for `tun` and WireGuard, raw IP (101) instead of Linux
  cooked capture; other link types are refused. The filter drops TCP and UDP fragments after the
  first and IPv6 packets behind extension headers, because neither can be checked against
  `exclude_ports`; ARP is kept only in LAN context and other link-layer protocols never. At most
  64 `exclude_ports` and 64 `exclude_sources`. Threads: a reader per interface and a writer with a
  bounded queue; stop signals are blocked and taken with `sigtimedwait` (no handler). Its
  `capture-stats` file also holds its `sensor` start and stop events. Its seccomp list adds only
  `recvmsg`, `getsockopt` at `SOL_PACKET`, and `rt_sigtimedwait`. `rcvbuf` is capped by
  `net.core.rmem_max` (8 MiB needs that sysctl raised, which packaging can do; the capture logs
  the size it got). Its unit allows only `AF_PACKET` and omits `ProcSubset=pid` (exposure 1.4).
- Why: Each is the simplest form that keeps spec 07's promises (nothing parsed in userspace, the
  owner's administration traffic never recorded, nothing unfiltered ever queued) and can be
  proved: the filter is tested against a reference statement of the rules on random packets and
  against the kernel in a namespace.

## D-060 — All-ports mode as built: the table, its guards, and its unit
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-18; the boot unit and the refusal of hidden services were
  the owner's choices)
- Decision: R-009 builds spec 07 §3 with these choices. The table's rule adds `fib daddr type
  local` (only connections to this host) and runs at `priority dstnat + 10` (after other NAT, so
  Docker's published ports keep working); the script comes from `driveby_config::firewall`, so the
  tests apply exactly what the command applies. `apply` replaces the table in one transaction;
  `remove` is idempotent. `apply` refuses (exit 2) outside `all-ports-and-capture`; when the SSH
  session it runs in (its own `SSH_CONNECTION`, or the nearest parent's, since `sudo` clears it)
  arrived on a port that isn't kept; and, as the owner chose, when any service listens on a
  non-loopback address on a port the redirect would take over. `nft` is run from `/usr/sbin` or
  `/sbin` only, with an empty environment and fixed arguments. At boot, as the owner chose, a
  separate oneshot `driveby-firewall.service` applies the table: it runs as `driveby` with only
  `CAP_NET_ADMIN`, after and `PartOf=nftables.service`, before the listener, and removes the table
  when stopped (exposure 1.1). The listener binds the catch-all port only at this level, reads the
  original destination through `harden::sys`, records a different port as `orig_dport`, and picks
  the banner preset by it; its seccomp list gains `getsockopt` only at `SOL_IP`/`SOL_IPV6` with
  option 80. CI installs `nftables` and lifts Ubuntu's AppArmor restriction on unprivileged user
  namespaces, so the namespace tests (capture, all-ports, firewall) run instead of skipping.
- Why: Without `fib daddr type local`, a host that forwards traffic (a Docker host, a router)
  would have its forwarded connections taken over; at plain `dstnat` priority the order against
  Docker's own chain would be undefined. The SSH check alone misses sessions behind `sudo` and
  boot-time runs; the listening-service check also covers a socket-activated SSH on another port,
  VPNs, and control panels, which the redirect would otherwise make unreachable. nftables rules
  don't survive a reboot, and a separate unit keeps the listener's unit unprivileged. Running `nft`
  as `driveby` with one capability, instead of root, is enough (proved in a user namespace).

## D-061 — The `driveby` command's first commands as built: init, config, status, dump
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19; the questions `init` asks, its refusal without the
  accounts, and the certificate's generic name were the owner's choices on 2026-12-18; at the
  review the owner kept a size `soft_limit` measuring DriveBy's own data)
- Decision: R-010 builds spec 13 §2's `init`, `config check|show`, `status`, and `dump` with these
  choices.
  **`init`**, as the owner chose, asks three questions on standard input: the capture level, the
  network context, and the report time zone. The default time zone is the system's IANA name, or
  UTC. An empty answer or the end of input takes the default; `--yes` takes every default. As the
  owner chose, when `driveby-sensor` or `driveby` is missing, it refuses and prints the `useradd`
  commands the package would run: it never creates accounts, since spec 17 §2 limits the external
  programs DriveBy runs. It needs root to set owners. It writes the configuration from the shipped
  template, changing only the answered lines and their notes, plus the smaller limits of spec 19 §2
  under 2 GiB of memory. It validates the result before writing it, at mode 0644. It makes the
  folders of spec 09 §1 with spec 05 §2's owners and modes:
  - the data folder: `driveby:driveby` 0711;
  - `raw/` and `raw/<sensor id>`: `driveby-sensor:driveby` 2770;
  - `summary`, `rollup`, `state`, `feeds`, `cache`, and the reports folder: `driveby:driveby` 0750.

  An existing folder whose owner or mode differs is reported, never changed. Files are created with
  `O_EXCL` and `O_NOFOLLOW`, so nothing is overwritten or followed through a link. An existing
  configuration is used as it is.
  When the listener terminates TLS and neither file exists, `init` writes a certificate. As the
  owner chose, its only name is `localhost` (CN and SAN). It is ECDSA P-256 and self-signed, with a
  start 1 to 30 days back, a life of 397 days like a public certificate, and a positive 16-byte
  random serial. The key is mode 0600 and owned by `driveby-sensor`; the certificate is 0644 and
  owned by root. If only one of the two exists, `init` reports it and replaces neither. Matching
  `driveby-run.timer` to the segment length waits for that timer (R-016).
  **`config check`** loads the file (spec 13 §3), then checks this machine:
  - warnings: missing accounts, a missing `raw/`;
  - errors: a missing certificate or key, a key others can read or that isn't owned by
    `driveby-sensor`, a capture interface that doesn't exist, an unknown report time zone.

  Errors exit with 2. **`config show`** prints the effective configuration, defaults included, as
  TOML; a test checks that it parses back to the same settings. Keyed sources are file paths, so
  nothing needs masking.
  **`status`** reports, per sensor and source:
  - the newest file of the last seven days;
  - its state: `recording` (an open file written in the last 90 s), `stalled`, or `stopped`;
  - the last minute's counters, from the last `stats` event in the final 4 MiB of the file.

  It also shows disk use per data folder and free space. Its warnings are: stalled sources; this
  machine's sensor without data; free space below `min_free_disk`; usage above `soft_limit`; and,
  for spec 16 §3, the last 20 or more connections all from one address. A percentage soft limit
  measures how full the disk is; a size measures DriveBy's own data (spec 09 §7). `--json` gives the
  same fields. The last run and feed ages join with R-016 and R-013.
  **`dump`** shows the last 15 minutes unless given a period. It reads the JSON Lines files (open
  ones included) of the segments that overlap the period, keeps the events whose own time falls
  inside it, and so doesn't round. Text output gives one header line per event in the report time
  zone, then up to 512 payload bytes, escaped byte by byte (`\xNN`, `\r`, `\n`, `\t`, `\\`), with
  a line break after each `\n`. Strings a sender chose (the SNI, a limit's source key) go through
  the same sanitizer as everything else. `--json` prints every field, the sensor's id first, with
  everything outside printable ASCII as `\uXXXX`. Packet captures and sealed files are counted and
  named in the closing line: `--decode` arrives with the parsers (R-012), and until then it exits
  with 1; sealed files arrive with R-011; `--filter` waits for the parsers. A closed pipe ends it
  quietly.
  The configuration types gain `Serialize`; `jiff` uses the system's zone database with its bundled
  copy as the fallback (for containers built `FROM scratch`).
- Why: Three questions cover what differs between installations and can't be guessed; everything
  else is in the commented file. Creating accounts means running `useradd`, a program outside spec
  17 §2's list, and a package does it better. A certificate naming the host, or carrying a
  library's default dates or serial, would let scanners recognize the sensor; `localhost` with
  ordinary dates says nothing. `dump` filters by event time because, unlike a report, it has no
  summaries to align with. A size limit that counted other programs' files would make `prune`
  delete DriveBy's data for space it can't free.

## D-062 — Sealing, summaries, and rollups as built
- Date: 2026-12-18
- Status: Accepted (the owner, 2026-12-19; at the review the owner kept precision 10 for each
  row's distinct-source count and tamper checks as sealed files are read, with no separate
  re-check command)
- Decision: R-011 builds spec 09 §5–6 and the first three steps of `driveby run`.
  **Reading `raw/` safely.** The sensors' group can write to `raw/`, so a compromised sensor could
  put a symbolic link, a hard link, or a FIFO where a segment should be. The reporter therefore:
  - reaches each hour folder one plain name at a time, with `openat` and `O_NOFOLLOW |
    O_DIRECTORY`. `openat2` isn't used, because some container seccomp profiles refuse it;
  - works only with names relative to that folder;
  - opens only regular files with one link (`O_NONBLOCK`, so a FIFO can't stall it);
  - creates files with `O_EXCL | O_NOFOLLOW`, and renames with `RENAME_NOREPLACE`;
  - trusts a sealed file only if its owner is the data folder's owner (the account that seals).

  **Sealing.** A closed file is sealed at once. An open (`.part`) file is sealed as recovered once
  its segment ended a whole segment length ago and it hasn't been written for two minutes. The
  steps:
  1. zstd level 9 with a frame checksum and long-distance matching off, written to `.<sealed
     name>.tmp` (readers ignore other names) and made durable;
  2. decompressed (window limited to 32 MiB) and compared byte for byte with the original;
  3. logged to `state/seal/<YYYY>/<MM>.jsonl` by the segment's UTC month, before the rename, so a
     sealed file always has its hash;
  4. renamed into place, then the original deleted, with the folder synced after each.

  If a crash leaves both files, the next run deletes the original if the two match, and otherwise
  keeps both and reports it. The `zstd` crate is 0.14 without default features (no legacy formats,
  no dictionary builder).
  **Summaries** (format 1) are written per segment once the next segment has closed (plus one
  minute) and every file of the segment is sealed. Each reads the segment's files and the next
  segment's, and counts a connection where it began. Sealed files are hashed as they are read and
  compared with the seal log; a mismatch is reported as tampering by `run` (exit 1) and `status`.
  What each summary holds now:
  - totals, with distinct sources in a precision-14 sketch;
  - the dimensions `source` (IPv4-mapped addresses shown as IPv4), `port` (`tcp/22`, the
    original port in all-ports mode), `payload` (the first 16 bytes of the payload's SHA-256), and
    `sni`;
  - per-minute series by `transport` and `port` (the top 20 keys, then `(other)`);
  - the top 2,000 sources, each with up to 64 ports;
  - up to 20 samples per category, all `unclassified` until R-014: the lowest-ranked by a hash of
    the record, one per source, so merging keeps a fair choice; payloads cut to 16 KiB;
  - health: stats minutes per source, starts, stops, summed counters, the largest gauges, and
    what the limits refused.

  Protocols, enrichment, categories, rules, and novelty join with R-012 to R-014. Tables keep the
  top 5,000 keys per segment and 50,000 per rollup, adding the rest to an `other` row. Each row's
  distinct-source sketch has precision 10 (about 3 % error) and stays sparse until a quarter of its
  registers are set, so the long tail costs bytes, not kilobytes. Keys are cut to 1 KiB. Tables are
  stored as lists of rows, not JSON objects, because keys come from traffic. The `HyperLogLog`
  estimator is Ertl's (2017; no bias tables). Addresses are hashed with SHA-256, so sketches merge
  across versions.
  **Rollups**, in the same format:
  - an hour (UTC; series in 5-minute steps) is built once every segment in it is summarized and an
    hour has passed;
  - a day in the report time zone (hourly series) is built from the hour rollups inside it, plus
    the summaries of any part hours, for zones a half or quarter hour from UTC;
  - a month is built from its days.

  A rollup is rebuilt when an input is newer than it. When the time zone changes, the day and month
  rollups are deleted and rebuilt from the oldest hour.
  **`driveby run`** takes `state/run.lock` (another holder: exit 3, or 0 with
  `--quiet-if-locked`), seals, summarizes, and rolls up. It writes `state/last-run.json`, which
  `status` shows with every failure, and `state/progress.json`. Each run starts one day before the
  oldest segment still waiting, so it reads only recent folders. Reports, publishing, and pruning
  join with R-016 to R-018, and the systemd timer with R-016. **`driveby seal`** runs the seal step
  alone. **`dump`** now reads sealed files too.
- Why: The checks before deleting anything mean a bug or a full disk can lose time but never data.
  Treating `raw/` as hostile closes the one way a compromised sensor could reach beyond it: a link
  that makes the reporter seal, then expose or delete, a file the sensor couldn't read. Per-key
  sketches of precision 14 would take 16 KiB each, too much at 50,000 keys on a Raspberry Pi.
  Hashing sealed files as they are read catches tampering without re-reading years of data on every
  run.

## D-063 — Reverse DNS: opt-in, through a public resolver, as claimed names (Q1)
- Date: 2026-12-19
- Status: Accepted (the owner's answer to Q1)
- Decision: `[lookups] ptr` (default `false`) turns on reverse DNS (PTR) lookups of source
  addresses. They are allowed only through a public resolver: with `ptr` on, `lookups.resolver`
  must be the address of a public, routable resolver (for example `9.9.9.9`), not `system` and not
  a private, shared, loopback, link-local, unique-local, or documentation address; `config check`
  refuses anything else. Names are shown as **claimed names**, never as facts: whoever runs an
  address's reverse zone can answer with any name, and DriveBy never looks up a name it receives
  (no forward confirmation, D-028). Lookups share `top_sources_per_day` and the cache with the
  other active lookups. Built with R-036.
- Why: The owner chose this over never and over known ranges only. A host name is often the best
  clue to a sender, so it is worth having when the owner asks for it. A query from this machine, or
  from a LAN resolver that recurses itself, would reach the sender's name servers from the sensor's
  own address; a public resolver hides that, and calling the answer a claim keeps a hostile name
  from being taken at its word.

## D-064 — Sharing data with the community: opt-in, later (Q2)
- Date: 2026-12-19
- Status: Accepted (the owner's answer to Q2)
- Decision: DriveBy may offer submission to community projects (DShield, AbuseIPDB, GreyNoise),
  built as R-035. It is off by default; each destination is enabled on its own; the configuration
  and the documentation say exactly what each one is sent. Until then, nothing DriveBy records
  leaves the machine except in the reports the owner publishes.
- Why: The owner's choice. Contributing can unlock better free data, but it changes DriveBy's
  privacy promise, so it must be the owner's explicit act for each destination.

## D-065 — Emulators: SSH and Telnet first; logins fail, a fake shell is an option (Q3)
- Date: 2026-12-19
- Status: Accepted (the owner's answer to Q3)
- Decision: The first emulators (R-025) are SSH and Telnet login prompts, recording usernames,
  passwords, offered keys, and client fingerprints. By default every login fails. A fake shell is
  an option, **disabled by default**, per emulator: when the owner turns it on, some logins succeed
  into a shell that answers from a fixed table and records the first commands (within the limits
  of spec 08 §2), and never runs, opens, or fetches anything. HTTP authentication and Redis/MySQL
  handshakes stay candidates for later.
- Why: The owner's choice. Failing logins get the credentials, which are most of the value, with
  the least code facing attackers; the shell gives richer data for owners who want it, at their
  explicit choice.

## D-066 — What published reports show: configurable, redacted by default (Q4)
- Date: 2026-12-19
- Status: Accepted (the owner's answer to Q4)
- Decision: Local reports show everything. Published reports follow `[publish]` settings, one per
  item: `source_addresses` (`truncate` by default: IPv4 to its /24, IPv6 to its /48; or `full`, or
  `hide`), `credentials` (`hide` by default, or `show`), and `payloads` (`show` by default, always
  defanged, or `hide`). The sensor's own address is redacted as before (`redact_sensor`). The
  report is redacted when it is built for publishing, so a published copy never carries what it
  hides (R-017).
- Why: The owner chose per-item settings with redacted defaults. Published reports list other
  people's addresses (many are compromised home routers) and may hold real leaked passwords;
  truncating and hiding by default keeps the useful picture (networks, patterns, payloads) without
  naming individual machines or repeating credentials.

## D-067 — 32-bit ARM: not until someone asks (Q5)
- Date: 2026-12-19
- Status: Accepted (the owner's answer to Q5)
- Decision: DriveBy builds and tests x86_64 and ARM64 only (D-003). armv7 is added if a user
  needs it.
- Why: Each target adds a build and a test run to every change and release; 64-bit Raspberry Pi OS
  covers current Pi models.

## D-068 — No apt repository yet (Q6)
- Date: 2026-12-19
- Status: Accepted (the owner's answer to Q6)
- Decision: Releases ship `.deb` files on the GitHub release page and the container image
  (spec 16 §1). An apt repository is added once users want unattended upgrades.
- Why: A signed repository is infrastructure to run and keep secure; there are no users yet who
  need it.

## D-069 — A project website later, with the demo report (Q7)
- Date: 2026-12-19
- Status: Accepted (the owner's answer to Q7)
- Decision: A GitHub Pages site is built once reports exist, showing the demo report from synthetic
  traffic (R-032). Until then the README is the project's page.
- Why: The demo report is the site's reason to exist; without it the README says everything.

## D-070 — Parsers and protocol identification as built (R-012)
- Date: 2026-12-19
- Status: Accepted (the owner, 2026-12-19)
- Decision:
  1. **Dependencies.** `etherparse` 0.21 (MIT OR Apache-2.0; default features off, `std` on;
     brings `arrayvec`, MIT OR Apache-2.0) reads packet headers, leniently, so a packet cut at
     `snaplen` still gives its headers. `md-5` 0.11 (RustCrypto, MIT OR Apache-2.0, sharing
     `digest` with `sha2`) computes HASSH, which is defined as an MD5. `pcap-parser` is **not**
     used: DriveBy reads the three pcapng block types the capture writes with its own reader
     (about 300 lines, fuzzed), where `pcap-parser` would bring `nom` and two more crates.
  2. **`driveby-parse`** holds every parser of traffic bytes, each a pure function with fixed
     limits (no `unwrap`, no indexing, no unchecked arithmetic in the crate), a property test,
     and a fuzz target: `ident` (identifiers for 35 protocols, from the first bytes, never the port;
     `expected` gives a port's usual protocol), `http` (request heads: at most 64 KiB and 128
     headers; Basic credentials; cookie names only; a header-order fingerprint, the first 12 hex
     digits of the SHA-256 of the lower-case names joined by commas, DriveBy's own, not FoxIO's
     JA4H), `tls` (the `ClientHello`, joined across records up to 64 KiB, and JA4 for TLS over
     TCP), `ssh` (the identification line and `SSH_MSG_KEXINIT`, and HASSH), `pcapng`, `packet`
     (headers, TCP options in order, and scanner tells), and `extract` (URLs, IPv4 addresses,
     shell commands, and markers, searched as sent and percent-decoded; at most 256 KiB, 32 items
     of each kind, 512 bytes each; `defang` writes `hxxp[://]host[.]name`).
  3. **Checked against published vectors:** JA4 against FoxIO's worked example (with GREASE
     added) and its signature-less example; HASSH against Salesforce's Cyberduck example.
  4. **Summaries** gain the dimensions `protocol` (also a series: `http`, `tls`, `tls/http`,
     `unknown`, `none`), `unexpected` (a port's usual protocol differing from the one spoken:
     `tcp/22 http`), `ja4`, `sni` (also from hellos the listener didn't end), `http_method`,
     `http_path`, `http_host`, `http_headers`, `user_agent`, `username`, `password`, `credential`,
     `ssh_client`, `hassh`, `url` (defanged), and from packets `syn_fingerprint` (initial TTL,
     window, and option layout: `64:65535:mss,sok,ts,nop,ws`, the input of a later OS guess),
     `scanner_tell` (`zmap`: IP id 54321; `masscan`: IP id equal to the low 16 bits of
     destination address XOR destination port XOR sequence number; `no-tcp-options`), and
     `scan_port`. `totals.syn_only_scans` counts the TCP flows (source, source port, destination
     port) of a segment whose source sent a SYN and nothing after it but resets, following at
     most 200,000 flows per segment. `meta.read` gains `packets` and `bad_packet_files`. The
     format stays 1: fields were added, none changed meaning.
  5. **Capture files are read as pcapng** by the summary step. Before, they were read as JSON
     Lines and counted as invalid lines.
  6. **`dump --decode`** adds, under each connection and datagram, what the parsers found
     (protocol, JA4 and SNI, the HTTP request line and fields, Basic credentials, the SSH
     identification and HASSH, URLs defanged, commands, addresses, markers), every string escaped;
     with `--json`, a `decoded` object. Capture files are shown one packet per line (or as JSON
     with their headers and tells). `--filter` waits for the rule conditions (R-014), whose syntax
     it will share.
  7. **Left for later:** the OS guess from p0f-style signatures and user-agent families (data
     sets, R-013), fuzzy payload hashes and joining packets to connections (R-014), and JA4 for
     QUIC and DTLS (the listener speaks neither).
- Why: Spec 11 §2–5 and the roadmap's R-012. A hand-written pcapng reader for three block types
  is smaller than the dependency tree it replaces and is fuzzed like every other parser; packet
  headers, with IPv6 extension headers and VLAN tags, are where a maintained library earns its
  place. URLs are stored defanged so no summary, rollup, or report ever holds a live link from
  traffic. Building it found two parser bugs before they shipped (a URL in a query made the
  target look absolute; a greeting starting `hello` looked like Redis), a gap in R-011 (point 5),
  and, from the fuzzer's slow rate on `parse_extract`, a quadratic URL search: 270 KB of one
  repeated URL took 33 seconds, so a sender could have slowed every run. The search now scans once
  per scheme and examines at most 4,096 candidates of each kind (11 ms for the same payload), with
  a test that keeps it so.

## D-071 — Feeds and offline enrichment as built (R-013)
- Date: 2026-12-19
- Status: Accepted (the owner, 2026-12-19)
- Decision:
  1. **The owner's answers (2026-12-19).** Every free feed is on by default; the User-Agent is
     configurable (`[feeds] user_agent`) with a generic default (empty: the HTTP library's own,
     `ureq/<version>`, which says nothing about DriveBy); a daily timer downloads what is due; and
     each feed was downloaded once from the development machine to check its format and terms
     (kept outside the repository, never committed). Tests use synthetic files and a fake network.
  2. **The catalog** (`crates/driveby/src/feeds/catalog.rs`) has 33 feeds: `dbip-city`,
     `dbip-asn`, `iptoasn`, `tor-exits`; cloud ranges `aws`, `google-cloud`, `oracle-cloud`,
     `digitalocean`, `linode`, `cloudflare`, `cloudflare-v6`, `fastly`; crawlers `googlebot`,
     `google-special`, `google-fetchers`, `bingbot`, `applebot`, `duckduckbot`, `gptbot`,
     `oai-searchbot`, `chatgpt-user`, `ccbot`; blocklists `spamhaus-drop`, `spamhaus-drop-v6`,
     `firehol-level1`, `firehol-level2`, `blocklist-de`, `cins-army`, `et-compromised`, `feodo`;
     and `cisa-kev`, `p0f`, `oui`. Each entry has its URL, format, what it says, refresh
     interval, minimum entries, size cap, license, and attribution. All are on except `oui`.
     **Left out:** the JA4 database (`ja4db.com` is a web app behind a sign-in, and downloads are
     on its paid plans; nothing free to download); Azure's ranges (the file's address changes
     weekly and is found only through a web page); EDROP (Spamhaus merged it into DROP); and,
     for R-014, which needs them for classification and decides their YAML and pattern
     handling: the research-scanner ranges, Nuclei templates, `uap-core`, `crawler-user-agents`,
     and `ai.robots.txt`. ET Open waits for Suricata (D-031).
  3. **Findings from the downloads.** All 33 parse with no line skipped. Feodo Tracker's list
     had 5 entries and says it was last updated in March 2026, so its minimum is 0. IEEE refuses
     the default User-Agent (HTTP 418) and accepted one naming the project; `oui` is off by
     default, and nothing reads MAC addresses yet (LAN context comes later). `p0f` comes from the
     `p0f/p0f` GitHub repository (`master`), whose standing as p0f's official home isn't
     confirmed; the owner kept it as the source (2026-12-19).
  4. **Egress** (`crates/driveby/src/egress.rs`, D-028). `fetch` takes a `SourceUrl`, which only
     the catalog builds (from its own entries and `[[feeds.custom]]`); a `clippy.toml`
     `disallowed-methods` list keeps every `ureq` request and client constructor out of the rest
     of the code. HTTPS only, certificates checked against the system's CA bundle
     (`$SSL_CERT_FILE`, then the Debian, Fedora, openSUSE, and Alpine paths), no proxy (the
     environment's is ignored). Redirects are followed by `egress`, three at most, only to the
     URL's own host or hosts its catalog entry lists. A body larger than the feed's cap is an
     error. Timeouts: 30 s to connect, 60 s to the response, 20 minutes in all. `ETag` and
     `Last-Modified` are sent back, so an unchanged file isn't downloaded again.
  5. **Updating.** `driveby feeds update [NAME…]` takes `state/feeds.lock`. It downloads each
     enabled feed that is due (refresh minus an hour since it was last checked; named feeds
     always) into `feeds/<feed>/.new-<pid>/`. Gzip feeds are decompressed (at most 8 times the
     cap, and 1 GiB). Each download is checked: it must parse, an MMDB must be the right kind
     (City or ASN), and it must have the feed's minimum number of entries. If it matches the
     newest version's SHA-256, it is "unchanged". Otherwise it is renamed to
     `feeds/<feed>/<UTC time>/` with `data` and `meta.json` (URL, times, SHA-256, size, entries,
     license, validators), and the newest two versions are kept. Monthly files (DB-IP) are
     tried for this month, then last month. Refresh: DB-IP weekly, `p0f` and `oui` every 30
     days, `tor-exits` every 6 hours (so at each daily run), the rest daily.
     `driveby feeds list` shows each feed, whether it is on, its version, age, size, entries, and
     license.
  6. **Reading.** `driveby run` loads the feeds when its first summary needs them: the newest
     readable version of each enabled feed. An unreadable version falls back to the one before
     it, quietly; a feed with no readable version is an error of the run. MMDB files are read
     into memory (mapping them would need `unsafe` outside the two `sys.rs` modules, spec 17
     §3). Network lists are looked up by longest prefix through one hash table per prefix
     length, and iptoasn as sorted ranges with names shared per AS, so neither `ipnet` nor a
     prefix-trie crate is needed (both were in spec 05's plan).
  7. **Summaries.** Each kept source row gains `enrichment`:
     - location: country, region, city, and coordinates in hundredths of a degree;
     - network: AS number, organization, and the AS's country of registration (iptoasn);
     - `types`: `tor`, `crawler:<name>`, `scanner:<name>`, `cloud:<provider>`, and the cloud
       region;
     - `lists`: the blocklists listing it.

     New dimensions:
     - `country`, `city`, and `asn` (`AS64500 Example Hosting`);
     - `source_type`: one type per source, in the order Tor, crawler, scanner, cloud, `other`;
     - `list`;
     - `os_guess`: p0f's label for each SYN, matched on version, initial TTL, MSS, window, scale,
       option layout, and payload. p0f's quirks are not compared, because the capture's headers
       don't carry them all.

     `meta.feeds` records each feed's version. The format stays 1. A builder remembers the
     lookups of 65,536 addresses.
  8. **Configuration.** `[feeds]` gains `enabled` (for feeds that are off by default),
     `user_agent` (printable ASCII, at most 512 bytes), and `[[feeds.custom]]`. A custom feed has
     a name, an `https://` URL, a format (`address-list`, `geofeed`, or `prefix-json`), and a kind
     (`blocklist`, `cloud`, `crawler`, or `scanner`). A custom feed named like a built-in one is
     ignored, with a warning. Unknown names in `disabled` and `enabled` are warnings.
  9. **Dependencies.**
     - `ureq` 3.6 (MIT OR Apache-2.0): default features off, `rustls-no-provider`, and the ring
       provider D-023 chose. Mozilla's roots through `webpki-roots` are not used, because
       CDLA-Permissive-2.0 isn't on the allowed list.
     - `maxminddb` 0.34 (ISC): default features off, no mmap.
     - `flate2` 1.1 (MIT OR Apache-2.0): its pure-Rust `miniz_oxide` backend.

     They bring `ureq-proto`, `http`, `httparse`, `bytes`, `percent-encoding`, `utf8-zero`,
     `log`, `once_cell`, `rustls-webpki`, `subtle`, `thiserror`, `ipnetwork`, `miniz_oxide`,
     `adler2`, `crc32fast`, and `simd-adler32`. Their licenses are MIT, Apache-2.0, ISC,
     BSD-3-Clause, Zlib, or 0BSD, and `cargo deny` passes. The feed formats are parsed in
     `driveby-parse` (`feed`), which adds `serde_json` there, and are fuzzed by `parse_feed`.
  10. **systemd.** `driveby-feeds.service` runs as `driveby`, with no capabilities. It writes only
      `feeds/` and `state/`, may open Internet sockets (the only DriveBy unit that may), and has
      `MemoryMax=512M`; its exposure is 1.1. `driveby-feeds.timer` runs daily at a time picked once
      per machine at random (`RandomizedDelaySec=1d`, `FixedRandomDelay=yes`), so sensors don't
      ask the publishers at the same minute. It is `Persistent`.
  11. **Measured** (x86_64, release build, the real downloads of 2026-12-19):
      - loading every default feed takes 0.39 s and holds 184 MB resident, peaking at 226 MB;
        without `dbip-city`, 84 MB;
      - one uncached lookup takes about 8 µs;
      - installing all 33 from a local fake network took 2.3 s.

      This is within spec 19's 512 MiB for the reporter. On the smallest machines, turning off
      `dbip-city` is the lever.
- Why: Spec 10 §2 and §5 and the roadmap's R-013. Every lookup is local, and every request is
  checked twice: by type, and by host before it is sent. Keeping two checked versions means a
  publisher's bad day never empties a report. Three things in the plan didn't survive contact
  with the sources: the JA4 database has no free download, Azure has no stable address, and
  IEEE turns away a generic client. They are recorded here and not worked around.

## D-072 — Rule pack, classification, and what's new as built (R-014)
- Date: 2026-12-19
- Status: Accepted (the owner, 2026-12-19)
- Decision:
  1. **The owner's answers (2026-12-19).** The new feeds were downloaded once each from the
     development machine to check their formats and terms (kept outside the repository, never
     committed). The research-scanner ranges come from the OpenFilters `internet-scanners`
     repository, downloaded daily as a feed, not from a list DriveBy maintains
     (`rules/scanners.yaml` in the roadmap's plan).
  2. **The rule format** (spec 11 §6). A rule file is a YAML list. Each rule has:
     - `id` (lower case, digits, `.`, `_`, `-`; at most 80 bytes), `title`, `category`, and
       `severity` (`info` to `critical`);
     - optional `cve`, `attack` (ATT&CK technique ids), `tags`, and `references` (shown, never
       fetched);
     - `when`, its conditions;
     - `examples`: payloads it must or must not match (`payload` or `payload_hex`, and optionally
       `transport`, `port`, and `matches: false`).

     Unknown fields are errors. `scan-only` and `unknown` are given by DriveBy, never by a rule.

     Conditions under `when` must all hold. `all`, `any`, and `not` combine them, nested at most
     16 deep. The conditions are:
     - `transport`, `port`, `protocol` (`http` also matches `tls/http`), `method`, `path`, `ja4`,
       and `hassh`: one value or a list, exact;
     - `path_contains`, `query_contains`, and `user_agent_contains`: substrings, ASCII case
       ignored, by Aho–Corasick;
     - `*_matches` for `path`, `query`, `host`, `user_agent`, `sni`, `ssh_client`, `username`, and
       `password`: a regular expression;
     - `header` (present) and `header_matches` (by name);
     - for the payload: `payload_contains` (exact), `payload_icontains`, `payload_matches` (bytes;
       `(?-u)` for binary), `payload_hex_starts_with`, and `payload_empty`.

     A condition on a field the record lacks is false. Payload conditions look at the first
     64 KiB. Each regular expression is compiled by the `regex` crate with a 1 MiB size limit, so
     matching takes linear time and no rule can make it slow. Conditions are tried cheapest first.
  3. **The rule pack.** 88 rules in `rules/*.yaml`, one file per category, compiled into the
     reporter:

     | Category | Rules |
     |---|---|
     | exploit | 28 |
     | recon | 15 |
     | amplification-probe | 11 |
     | credential | 7 |
     | malware | 6 |
     | research-scan | 5 |
     | crawler | 5 |
     | misdirected | 5 |
     | proxy-abuse | 4 |
     | benign | 2 |

     Every rule has examples, synthetic and using documentation addresses. `cargo test` runs them
     all and checks that every category a rule can give has a rule.

     **Local rules.** The owner's rules are read from `<data_dir>/rules/*.yaml`: at most 64
     files of at most 1 MiB each, loaded after the built-in ones. A local rule with a built-in id
     is an error unless it says `override: true`, and then it replaces that rule. A local file's
     problems are errors of the run, and the rule in question is left out.

     **Version.** The pack's version is `builtin-<12 hex digits>` (a SHA-256 of the files), with
     `+local-<hex>` when local rules loaded. It goes in each summary's `meta.rules_version`.
  4. **Classification** (`crates/driveby/src/rules/classify.rs`). Every record gets one category.
     The sources, in order of authority:
     1. **Identity.** An address in a crawler's published range is `crawler`. An address in a
        research scanner's range, or a record matching a `research-scan` rule (a scanner's own
        user agent), is `research-scan`.
     2. **The rules.** Of the rules a record matches, the most telling category wins, in this
        order: malware, exploit, credential, proxy-abuse, amplification-probe, recon,
        research-scan, crawler, misdirected, benign.
     3. **Nuclei.** A request path that a Nuclei template with a CVE requests is `exploit`
        (unless a rule already said `malware`). A path that only CVE-less templates request is
        `recon` if no rule matched.
     4. **AI agents.** A user agent that ai.robots.txt names is `crawler` (a claim).
     5. **Otherwise** `scan-only` without a payload, else `unknown`.

     Every rule matched, every CVE (from rules and templates), and those in CISA's KEV catalog are
     kept whatever the category. Spec 11's other identities (cloud, Tor, blocklisted) stay
     enrichment, not categories.
  5. **Summaries.**
     - **New dimensions:** `category`, `rule`, `tag`, `cve`, `kev`, `nuclei`, and `ua_family`.
       `unknown_port` and `unknown_payload` count what nothing recognized, for `rules coverage`.
     - **A new series:** `category`.
     - **Samples:** kept per category (20) and per rule (`rule:<id>`, 5); the `unclassified` key
       is gone.
     - **Novelty and bursts:** `novelty` lists each dimension's new keys, and `bursts` lists
       bursts (item 8).
     - The format stays 1: every new field is new, and `samples` still means "by category".
     - A builder remembers the families of 65,536 user agents.
  6. **The new feeds** (38 in all). Archives are read with DriveBy's own tar reader, in
     `driveby-parse`, which keeps only regular files and never writes to disk.

     | Feed | Source | Refresh | What DriveBy keeps |
     |---|---|---|---|
     | `nuclei` | `projectdiscovery/nuclei-templates`, branch `main`, as a GitHub archive | weekly | an index built at download |
     | `scanners` | OpenFilters `internet-scanners`, as a GitHub archive | daily | `network scanner` lines |
     | `uap-core` | `regexes.yaml` | weekly | the file |
     | `crawler-agents` | `crawler-user-agents.json` | weekly | the file |
     | `ai-robots` | ai.robots.txt's `robots.json` | weekly | the file |

     The two archives redirect to `codeload.github.com`, the only redirect host they may use.

     - **`nuclei`.** HTTP templates only (`http/`, not `dast/`), read line by line rather than as
       YAML. The index keeps id, severity, CVEs, and the paths from `{{BaseURL}}` and raw request
       lines, without the query. It leaves out `/`, templated paths, and any path that more than
       3 templates request (`/login`, `/index.php`). The download of 2026-12-19 gave 7,829 paths
       and 8,748 entries, 4,072 with CVEs, in 0.28 s.
     - **`scanners`.** The scanner's name comes from each `cidr/<name>_v4.txt` and `_v6.txt` file;
       the combined `scanners_*` files are left out. The download gave 31,434 networks from 75
       scanners, as `scanner:<name>` types.
     - **`uap-core`.** Only `user_agent_parsers`. Each pattern is compiled alone with limits; 432
       of 433 compile (the rest are skipped).
     - **`crawler-agents`.** 1,530 patterns, in one set.
     - **`ai-robots`.** 215 names, matched as substrings.

     **User-agent families.** `ua_family` is found in this order:
     1. an AI agent (`ai:GPTBot`);
     2. uap-core's name (`Chrome`, `curl`);
     3. a crawler (`crawler:AhrefsBot`).

     `crawler-user-agents` also lists HTTP libraries such as curl and python-requests, so uap-core
     names those first, and only AI agents affect the category. A family is a claim, never proof.
  7. **First-seen sets.** `state/seen/<sensor>/<dimension>.bin` holds sorted 64-bit hashes (the
     first 8 bytes of SHA-256) of every key seen, for these dimensions: `source`, `asn`,
     `http_path`, `user_agent`, `ja4`, `hassh`, `payload`, `rule`, and `cve`. Spec 11's "URLs"
     are the paths.

     As each segment is summarized, the keys its summary keeps that aren't in the set become its
     novelty (at most 200 per dimension, oldest first) and join the set. A rollup keeps at most
     1,000 per dimension. A set stops growing at 8 million hashes (64 MiB). A damaged set is an
     error of the run, never read as empty.
  8. **Bursts** are found as each hour rollup is built, not per segment, so an hour is compared
     with hours whatever the segment length. A key is a burst when all of these hold:
     - its count in the hour is at least 20;
     - its count is at least 10 times the median of the same hour on each of the four weeks
       before;
     - all four of those hour rollups exist.

     The dimensions checked are `port`, `protocol`, `category`, `rule`, `cve`, `asn`, `country`,
     `ja4`, and `hassh`, each for its top 50 keys. Each burst records dimension, key, hour, count,
     and median. A summary lists at most 200, the largest jumps first.
  9. **Commands.**
     - `driveby rules list` shows every rule: id, category, severity, title, CVEs and ATT&CK, and
       where a local rule came from. It fails if a local file has problems.
     - `driveby rules test FILE` compiles each rule in a file and runs its examples. A rule
       without examples, or reusing a built-in id without `override`, fails.
     - `driveby rules coverage` reads the last week's hour rollups. It shows how many records were
       `unknown`, the ports with the most, and the 20 most common unknown payloads, each with an
       escaped sample when one was kept.
     - `driveby dump --filter EXPR` shows only the connections and datagrams that match rule
       conditions written as YAML (`'protocol: http'`, `'{port: [22, 2222]}'`); packets are then
       counted, not shown.
  10. **Dependencies.**
      - `regex` 1 (`std`, `perf`, `unicode`) and `aho-corasick` 1 (`std`, `perf-literal`), both
        MIT OR Apache-2.0 / Unlicense, already in spec 05's plan.
      - `serde-saphyr` 3.1 (MIT OR Apache-2.0), the YAML parser spec 05 left for this decision:
        - it reads into `serde` types directly, with a budget enforced as it parses: the rule
          files' limit is 1 MiB, 200,000 events, 64 anchors and aliases, depth 32, one document,
          100,000 nodes, and 2 MiB of scalars;
        - `serde_yaml` is unmaintained, and `yaml-rust2` and `saphyr` have no `serde` support.

      They bring `regex-automata`, `regex-syntax`, `granit-parser`, `annotate-snippets`,
      `anstyle`, `unicode-width`, `encoding_rs` (its data under BSD-3-Clause too), `encoding_rs_io`,
      `simdutf8`, `smallvec`, `scopeguard`, `num-traits`, `multiversion_no_op`, and `rustversion`.
      `cargo deny` passes. No `tar` crate: DriveBy's reader is about 200 lines and is fuzzed.
  11. **Fuzzing.** New `parse_tar` (the tar reader and the Nuclei template and index readers):
      2.0 million runs, no crash. `parse_feed` now covers the scanner, crawler, and AI agent
      lists: 412,000 runs, no crash.
  12. **Measured** (x86_64, release build):
      - matching the pack against an HTTP request takes about 6 µs, and against a 64 KiB unknown
        payload 43 µs;
      - compiling the pack takes 25 ms;
      - loading uap-core takes 33 ms, crawler-user-agents 20 ms;
      - building the Nuclei index takes 0.28 s.
- Why: Spec 11 §6–7 and the roadmap's R-014. Linear-time patterns and enforced YAML budgets
  mean neither a rule nor the traffic nor a feed can make a run slow. Matching the rules to every
  record, and keeping every match, CVE, and KEV mark beside the one category, lets reports filter by
  any of them. A record has one story: who sent it outranks what it sent, so a scanner's safe checks
  are never counted as attacks. Deriving the Nuclei index at download keeps 37 MB of templates out of
  every run.
- The owner accepted it as written (2026-12-19), the five new feeds and the category order
  included.

## D-073 — The report UI and `driveby report` as built (R-015)
- Date: 2026-12-19
- Status: Accepted (the owner, 2026-12-19)
- Decision:
  1. **The owner's answers (2026-12-19).**
     - The browser tests run in Chromium, Firefox, and WebKit. Playwright downloaded the three
       browsers (about 1.3 GB) to the development machine once; CI downloads them on each run.
     - R-015 builds a basic `driveby report`, so the UI has real data; R-016 adds the run,
       calendar, and rolling reports, the index, and the timers.
     - The report offers several styles, with dark and light selectors in the page itself; dark is
       the default.
     - A section or table with no data is left out.
  2. **`driveby report [PERIOD] [--standalone] [--out PATH]`** (spec 13 §2).
     - The period defaults to `--last 24h`. Every sensor in the data folder goes into one report;
       choosing sensors comes with R-016.
     - It reads, for each sensor, a month or day rollup where the whole month or day is in the
       period and its rollup exists, an hour rollup for a whole UTC hour, and segment summaries for
       the rest. The period widens to the whole segments that overlap it.
     - The timeline's step is the finest of 1 min, 5 min, 15 min, 1 h, 6 h, and 1 day that gives
       at most 1,500 steps, and never finer than the summaries read (rollups of days and months
       have hourly series).
     - It also reads the previous period of the same length, for comparisons.
     - It writes `<reports.dir>/custom/<from>_<to>.html` (times like `20261218T1400Z`) and the UI's
       two files in `<reports.dir>/assets/` as `app-<12 hex>.js` and `app-<12 hex>.css`, named by
       a SHA-256 of their content and written only if missing. With `--out`, the UI goes in
       `assets/` beside the page. Files are written mode 0640 through a temporary file and a
       rename, folders 0750.
     - It prints the page's path. Exit status 1 when nothing is summarized for the period yet, 2
       for a bad period or configuration.
  3. **The data** (`crates/driveby/src/report/data.rs`, read by `ui/src/lib/data.ts`).
     - The format is versioned (`schema: 1`). It holds:
       - totals, and the previous period's;
       - the series;
       - every table but `source` and `cube`, as rows `[key, count, bytes, sources, first, last]`
         with times in milliseconds;
       - the cube;
       - the busiest sources with their enrichment;
       - the samples, each record once, with the lists it is in, its payload in base64, its
         decoded fields, and its payload hash when the whole payload is kept;
       - the matched rules' metadata, novelty, bursts, health, the feeds used, and the rule
         pack's version.
     - The UI checks the shape and drops a row that doesn't fit rather than the whole report. Maps
       keyed by data are read into objects without a prototype.
     - **The size budget** (`[reports] max_data`, 2 MB) is met by trying five levels, fullest first,
       until one fits:

       | Level | Table rows | Cube cells | Sources | Samples per list | Payload bytes per sample |
       |---|---|---|---|---|---|
       | 1 | 200 | 5,000 | 500 | 20 | 4,096 |
       | 2 | 100 | 2,000 | 250 | 10 | 2,048 |
       | 3 | 50 | 1,000 | 100 | 5 | 1,024 |
       | 4 | 25 | 500 | 50 | 3 | 512 |
       | 5 | 10 | 200 | 20 | 1 | 256 |

       A cut report says so at the top.
  4. **Summaries** (format still 1; older summaries read as before).
     - A new dimension, `cube`, counts records by category, country, network, port, protocol, and
       source type together; the key's fields are joined by U+001F, which no field can hold. Like
       every table, it is bounded (5,000 keys a segment, 50,000 a rollup, the rest counted as
       other).
     - Source rows count their records by category.
     - `crawler_verified` and `crawler_unverified` count crawlers named by a user agent or a
       crawler rule. A crawler is verified when its address is in a crawler's published ranges;
       otherwise it only claims to be one (spec 12 §3.7).
  5. **Filters.** A report holds counts, not records, so each filter applies only where the data
     answers it exactly (`ui/src/lib/filters.ts`):
     - category, country, network, port, protocol, and source type recompute the cube's six
       tables, the headline numbers, the map, and the Sankey diagram. A table's own filter leaves
       its other keys in view, so values can be added. These filters also narrow the sources and
       the samples;
     - rule narrows the samples and the rule table;
     - text search narrows every table's rows, the sources, and the samples;
     - the time selection (the timeline's zoom) narrows the timeline, samples, sources, and table
       rows seen in it. The headline counts by category within it are exact; they come from the
       category series.

     A table the cube doesn't hold says, while such a filter is on, that it counts the whole
     period. The filters live in the URL fragment (`#category=exploit&q=wp-login`). A fragment is
     read only as filter values, at most 20 per field and 200 characters each.
  6. **The page and its Content Security Policy** (spec 12 §6, settled here as it asks):

     ```
     default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:;
     font-src 'none'; connect-src 'none'; media-src 'none'; object-src 'none'; frame-src 'none';
     worker-src 'none'; manifest-src 'none'; form-action 'none'; base-uri 'none'
     ```

     - `'self'` lets a page load its UI from `file://` and over HTTPS. This is tested in Chromium
       and Firefox; WebKit waits on one system library on the development machine (see the
       roadmap).
     - A standalone page inlines the UI. Its policy names the script and the stylesheet by
       SHA-256 instead of `'self'`.
     - A test checks that the bundle holds no `</script`, `<script`, NUL, or CR. Any of them would
       end the inlined script early or change its hash as the HTML parser reads it.
     - A standalone page is for sending, not for the viewer's folder: the viewer's header policy
       allows only `'self'` and would block its inline script.
     - The page also carries `<meta name="referrer" content="no-referrer">`, and a `noscript`
       line. ECharts' tooltips draw on the canvas (`renderMode: 'richText'`).
     - Every label a chart shows passes through one helper (`chartText`). It escapes the label
       and breaks ECharts' rich-text markup (`{name|text}`) with a zero-width space, so a label
       can't restyle itself.
     - Styles set from code use the CSS object model (Svelte's `style:` directives), which the
       policy allows; no style attribute is parsed.
  7. **The UI** (spec 12 §3, §5).
     - Sections, in spec 12's order, each collapsible:
       - the tale (D-041's templates, unit-tested) and the headline numbers, with the change from
         the previous period;
       - the timeline: categories stacked, zoomable. An hour × weekday heatmap is added for a
         week or more of hourly steps, and a calendar for a month or more;
       - the world map: shaded by country, dots for the busiest sources' cities, category
         switches; selecting a country filters by it;
       - Who: sources, networks, countries, source types, blocklists, and cities. A source opens
         its profile;
       - What: category bars, the rules with severity, CVE, KEV, and ATT&CK, a Sankey diagram
         from source type to category to port, tags, CVEs, Nuclei templates, and examples;
       - where they knocked, Web, fingerprints, credentials, payloads, what's new, health, and
         sources and credits.
     - The request viewer and the source profile open in a side panel (Escape closes it; focus
       returns). The viewer shows decoded fields, and the bytes as escaped text or hex.
     - Tables sort, page, and export CSV. CSV text is escaped as shown, and a cell starting with
       `=`, `+`, `-`, `@`, a tab, or a CR gets a leading `'`.
     - **Looks.** Three styles:
       - Dashboard: neutral cards;
       - Console: dense, monospace headings and figures, sharp corners;
       - Editorial: a narrow column, a serif for headings, the story first.

       Each style is dark or light, and the page's header has both selectors. Dark Dashboard is
       the default, as the page is written; the browser remembers the reader's choice in local
       storage.
     - **Category colors.** The eight telling categories take the eight hues of a palette checked
       for color-vision deficiencies. They are in an order whose neighbors (as stacked) pass in
       both modes: adjacent ΔE at least 11.8 light and 10.1 dark under simulation. The four quiet
       categories (misdirected, benign, scan-only, unknown) are grays. A color always comes with
       its label, and every chart has a table view.
  8. **Dependencies** (the npm production tree passes the license check).
     - `echarts` 6.1.0 (Apache-2.0), with `zrender` 6.1.0 (BSD-3-Clause) and `tslib` 2.3.0
       (0BSD). Only the charts and components used are bundled.
     - Development only: `@playwright/test` 1.66.1 (Apache-2.0) and `@axe-core/playwright`
       4.14.1 (MPL-2.0, OSI-approved; never shipped).
     - Country shapes: Natural Earth 1:110m Admin 0 Countries, version 5.1.2, downloaded once
       from its GitHub repository. `ui/scripts/world.mjs` converts it into `ui/src/lib/world.json`
       (177 countries, 149 KB, 43 KB gzipped): it checks every value, rounds coordinates to 0.1°,
       and keys shapes by ISO code.
     - The bundle is 965 KB, 325 KB gzipped (the budget is 1 MB gzipped).
     - Vite now defines `process.env.NODE_ENV` as `production`. ECharts checks it, and only
       Node.js has it.
  9. **Tests** (spec 18 §5–6).
     - The report corpus is an ignored test, `report_corpus`. It records synthetic traffic into a
       data folder: research scans, SSH and Telnet logins, exploits, recon, amplification probes,
       verified and false crawlers, unknown bytes, and strings aimed at the report in every field,
       plus feed labels aimed at it. It installs synthetic feeds, runs `driveby run`, and writes a
       linked, a standalone, and a deliberately cut report.
     - Playwright opens them from `file://` and, through a server on 127.0.0.1 with an openssl
       certificate made for the run and the viewer's headers, over HTTPS. It fails on any call to
       the corpus's canary, any dialog, page error, console error, request off the page's origin,
       navigation other than the fragment, CSP violation, or element the corpus could have
       injected.
     - It also checks that every section renders, that filters, the viewer, the profile, the
       look, and links with filters work, and keyboard reach.
     - axe-core checks WCAG 2.1 AA in each of the six looks (in Chromium).
     - `cargo xtask ui` now ends with these tests, building the corpus in a new folder in the
       system's temporary folder. The gate runs it when `ui/` or
       `crates/driveby/src/report/` changed. `DRIVEBY_E2E_BROWSERS` picks fewer browsers. CI
       installs the three browsers with their system libraries.
  10. **Not yet:**
      - per-source sparklines and an address's history on the sensor (the summaries don't keep
        them);
      - scans per port;
      - names for JA4 fingerprints (no free database, D-071);
      - payload fuzzy hashes;
      - the LAN section (R-019);
      - links to the previous and next periods (R-016).
- Why: Spec 12 and the roadmap's R-015, with the owner's answers. Pre-counted data keeps a report
  small and fast, but filters can only be exact where the counts allow. The cube makes the six
  filters most readers want exact, and each table says when a filter doesn't apply. The policy is
  the strictest that works from `file://` and over HTTPS, and the browser tests prove it on every
  change to the UI or to report generation.
- The owner accepted it as written (2026-12-19).

## D-074 — Report periods, the index, and scheduling as built (R-016)
- Date: 2026-12-19
- Status: Accepted (the owner, 2026-12-19)
- Decision:
  1. **The owner's answers (2026-12-19).**
     - Run reports are written only by runs that saw something new, and deleted after 7 days
       (`[reports] keep_runs`, a duration). Calendar, rolling, and custom reports are never
       deleted by DriveBy.
     - The index is built by the report's own UI and shares its looks.
  2. **`driveby run` writes the reports that are due** (spec 12 §2), after sealing, summarizing,
     and rolling up. It holds `state/reports.lock` while it writes; `driveby report` takes the
     same lock and waits up to two minutes for it (a run waits up to one).
     - **Complete through.** A report covers only data whose summaries are complete. For each
       sensor that is the start of its oldest segment still waiting to be summarized, or else the
       end of the last segment whose summary is due (a quiet or stopped sensor doesn't hold
       reports back). The run uses the earliest of these over the sensors.
     - **Run report:** from where the last one ended to "complete through", at most a day
       (after a long pause the calendar reports cover the rest). The first covers the last
       segment. It is named by its start in UTC: `runs/2026/12/18/20261218T1400Z.html`.
     - **Calendar reports:** every closed period of each configured unit whose data is complete,
       oldest first across the units, at most 100 a run, so a first run over a long history
       catches up over several runs. A period with no summary at all gets no report. A period is
       written once; `driveby reprocess` (R-018) writes it again.
     - **Names** (spec 12 §4): `periods/day/2026/12/18.html`, `periods/week/2026-W51.html` (ISO
       week and its year), `periods/month/2026-12.html`, `periods/quarter/2026-Q4.html`,
       `periods/year/2026.html`. Shorter periods are named by their local start,
       `periods/1h/2026/12/18/1400.html`. In the hour a clock is turned back, the name also
       carries the offset (`0100-0500`), so the two hours don't share a file.
     - **Labels:** `Friday 18 December 2026`, `Week 51 of 2026`, `December 2026`, `Q4 2026`,
       `2026`, and `2026-12-18 14:00 to 15:00 CST` for shorter periods.
     - **Rolling reports:** rebuilt when "complete through" has moved, ending there. `all`
       starts at the oldest hour of data.
     - **Comparisons:** a calendar period with the one before it (a 30-day November with a
       31-day October); the others with the same length before them; `all` with nothing.
     - `driveby report --period UNIT --at TIME` writes that calendar period's report where the
       run would. `--last` and `--from --to` write `custom/`, and `--out` writes outside the
       reports folder, out of the manifest.
  3. **`reports/manifest.json`** lists every report in the reports folder with its kind, unit,
     path, period, label, numbers, and the UI files it loads. It also records how far each kind
     has got, and every UI file a report has loaded.
     - A manifest that can't be read, or that names a path DriveBy couldn't have written, is
       started again. It is never trusted in part.
     - **Deleting:** run reports past `keep_runs`, then UI files that no report loads any more
       (only names `app-<12 hex>.js|css` that the manifest has seen). Empty folders below `runs/`
       go too.
  4. **Links between reports.** Each report in the reports folder carries an "All reports" link
     to the index, and a "Previous" link to the report before it of the same kind and unit.
     "Next" is shown only when the next report already exists when the page is written: pages
     are written once, and a page never links to a file that may not come.
     - Links are relative paths DriveBy writes. The UI accepts only plain names ending in `.html`
       after any `../` (no scheme, query, fragment, or absolute path), and drops anything else.
       The browser tests check every link on every page against the same pattern.
  5. **The index** (`reports/index.html`) is the report UI on data drawn from the manifest:
     - a card for each rolling report: arrivals, sources, countries, its main categories, and a
       trend line in at most 48 steps;
     - a month calendar of day reports, where each day is a link and a bar shows its arrivals
       against the busiest day;
     - tables of the other calendar units (newest first, 25 at a time), the newest 100 run
       reports, and reports made on request.

     Periods shorter than a day are listed for their last 7 days only, so the page stays small.
  6. **Outages** (spec 12 §2). Summaries gain a `sensor` series: minutes with a `stats` event, by
     source (format still 1).
     - A step with fewer than half its expected listener minutes is a gap. Gaps under five
       minutes are ignored, since a minute's event can fall on either side of a boundary.
     - The timeline shades the gaps and lists them. The tale says how long no sensor was
       recording when that is at least five minutes and 1% of the period, and a silent period
       caused by an outage doesn't call itself silent.
     - Older summaries, without the series, claim nothing.
  7. **`driveby schedule`** (containers): it runs `driveby run` 20 seconds after each segment
     boundary, and the feed update at start and then daily, at a minute of the UTC day fixed by
     the sensor's id.
     - It sleeps at most a minute at a time, so a clock that jumps is noticed.
     - As a container's PID 1 it would ignore SIGTERM, so the compose file (spec 16 §3) will run
       it with `init: true`.
  8. **`driveby-run.service` and `.timer`** (spec 16 §2):
     - `Type=oneshot`, as `driveby`, writing only `/var/lib/driveby`;
     - no network (`PrivateNetwork=yes`, `IPAddressDeny=any`, `AF_UNIX` only) until lookups or
       publishing need it;
     - `MemoryMax=1G`; exposure 0.2.

     The timer fires at `*:00/5:20` for every segment length: a run with nothing closed does
     nothing, so `driveby init` doesn't need to change it. Running the unit's settings under the
     user manager, a run wrote 25 reports.
  9. **Configuration checks:** `[reports] calendar` must name units from spec 12 §2, `rolling`
     durations or `all`, and `keep_runs` a duration.
  10. **Found:** a run that writes rolling reports rewrites them every few minutes, up to 2 MB
      each. With the five default windows that is at most 10 MB of writes every 5 minutes.
- Why: Spec 12 §2 and §4 and the roadmap's R-016, with the owner's answers. Writing only what is
  complete means a report never changes once written. The catch-up limit keeps a run short. The
  manifest makes the index and the deletions exact without reading the reports back. Links are
  data DriveBy writes, checked twice, so a report can only lead to another report.
- The owner accepted it as written (2026-12-19).

## D-075 — Publishing and the viewer as built (R-017)
- Date: 2026-12-19
- Status: Accepted (the owner, 2026-12-19)
- Decision:
  1. **The owner asked for R-017 to R-019 to be finished while away** (2026-12-19), with a report
     of the decisions made, to change afterwards if needed. Nothing here was asked of the owner
     first; every point is open to change.
  2. **Published copies are written by `driveby run`, sent by `driveby publish`.** When
     `[publish] target` is set, every run, calendar, and rolling report is also written,
     redacted (point 3), to `<data_dir>/published/` at the same path, with its own
     `manifest.json` and `index.html`. Custom reports stay local.
     - The run unit keeps no network. A separate `driveby-publish.service` with its timer
       (`*:03/5`, three minutes after each run; exposure 1.1) sends the folder. In containers,
       `driveby schedule` publishes right after each run.
     - The published folder follows the reports folder. A report written before publishing was
       turned on is copied over the next runs, at most 100 a run, newest first. A run report
       pruned from `reports/` is deleted here too. When the redaction settings change (their
       fingerprint is kept in the published manifest), every copy is deleted and made again with
       the new ones, so no copy shows what the settings now hide.
     - Published pages carry `<meta name="robots" content="noindex, nofollow">` while
       `[publish] noindex = true` (the default).
  3. **What a published copy leaves out** (D-066's settings, as built):
     - **The sensor's own addresses** become `sensor` in table keys, payloads, decoded fields,
       and the samples' destinations, in plain and defanged forms. They are the addresses the
       samples' connections arrived at (and unicast datagrams), the listener's addresses, and
       `[publish] sensor_addresses` (for a public address behind NAT). `[publish] sensor_names`
       hides host names that lead to the sensor, subdomains included.
     - **Source addresses** cut to /24 (IPv6 /48) merge the sources of one network into one row,
       which carries the busiest source's place and network. `hide` leaves out the source list,
       the samples' sources, and new sources.
     - **Credentials** hidden leave out the user name, password, and credential tables, and mask
       in payloads `Authorization` and `Proxy-Authorization` headers, FTP and POP3 `PASS` lines,
       IMAP `LOGIN` arguments, `AUTH PLAIN` tokens, and passwords in URLs. Credentials the
       parsers don't know (a telnet login, the lines after `AUTH LOGIN`) stay in the bytes;
       `payloads = "hide"` leaves out every payload.
     - **Payloads** shown have the URLs in them defanged.
     - Each sample lists what was edited, and the viewer says so ("Edited for publishing: …").
       The overview carries a note saying what the copy leaves out.
  4. **`driveby publish`** takes `state/publish.lock` (exit 3 if held), copies the published
     folder as hard links into `state/publish/` while holding the reports lock (so a run never
     changes what is being sent), then sends the copy. It writes `state/last-publish.json`;
     `driveby status` shows the last publish and warns when it failed or never ran. Every
     program runs from `/usr/bin`, `/bin`, or `/usr/local/bin` with a cleared environment and
     fixed arguments, never through a shell.
     - **rsync:** `--recursive --times --perms --chmod=D755,F644 --delete --delay-updates
       --protect-args --timeout=300`, over `ssh -F /dev/null -i KEY -o IdentitiesOnly=yes -o
       BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=KNOWN_HOSTS`. The
       destination is `user@host:path` or an absolute local path (a mounted share).
     - **git:** a clone in `state/publish/git/`, committed as `DriveBy <driveby@localhost>` with
       hooks and signing off. The first commit of a UTC day is new; later ones that day amend it,
       so the history has one commit a day, and the branch is pushed with `--force`. The
       repository should be DriveBy's alone. Only the SSH and local transports are allowed
       (`GIT_ALLOW_PROTOCOL=ssh:file`); a `.nojekyll` file lets GitHub Pages serve the files as
       they are.
     - **s3:** requests signed with AWS Signature Version 4, written here with `sha2` (no new
       dependency) and tested against the examples in Amazon's documentation and RFC 4231. They
       go through `egress::Store`: HTTPS only, the system's roots, no proxy, no redirects. The
       key hashes in `state/publish/s3.json` mean only changed files are sent and only keys
       DriveBy put there are deleted. The bucket is never listed. UI files go first and the
       index and manifest last. Addresses are virtual-hosted unless `path_style = true`.
  5. **Configuration.** `[publish]` gains `sensor_addresses`, `sensor_names`, `noindex`, and
     `[publish.rsync]` (`destination`, `key_file`, `known_hosts`), `[publish.git]` (`remote`,
     `branch`, `key_file`, `known_hosts`), and `[publish.s3]` (`endpoint`, `bucket`, `region`,
     `prefix`, `path_style`, `key_file`: the access key id, then the secret).
     - Key and host-key paths must be plain (letters, digits, `/._-+@`), because they go into an
       SSH command line that git runs through a shell. Destinations and remotes are checked:
       no leading `-`, no `ext::` or other transports.
     - `driveby config check` checks the key files: they must exist, be readable only by their
       owner (ssh refuses others), and belong to `driveby`.
     - `[retention] run_reports` is gone: `[reports] keep_runs` (D-074) is the one setting.
  6. **The viewer** (spec 12 §8): `deploy/caddy/Caddyfile`, for Caddy installed by the owner.
     - **The default port is 9443, not 8443.** The default configuration's listener records
       8443 (HTTPS, alternate), so the viewer couldn't use it. `[reports] viewer_port` (0: no
       viewer) is the port `config check` compares with the listener's, warning if the listener
       records it (in all-ports mode, unless it is in `exclude_ports`).
     - The Caddyfile serves the reports folder read-only: `tls internal` (a LAN certificate from
       Caddy's own CA; removed for a public name), basic authentication from
       `DRIVEBY_VIEWER_HASH` (Caddy won't start without it), the reports' CSP as a header with
       `frame-ancestors 'none'`, `nosniff`, `no-referrer`, no `Server` header, GET and HEAD only,
       hidden dotfiles, no listings, and no admin API. A test checks that its CSP is the reports'.
     - Caddy reads the reports folder through ACLs (spec 16 §2). It was not run here: Caddy isn't
       installed on the development machine.
- Why: Spec 12 §7–8 and D-013, D-043, and D-066, built. Writing the copies in the run and sending
  them from another unit keeps the run unit offline and makes the sending side small: it copies
  files and nothing else. Building the redacted copy from the summary (not by editing the local
  page) means a hidden value is never written to the published folder at all. Deleting every copy
  when the settings change is the only way to be sure no copy shows what the settings now hide.
  System `rsync`, `ssh`, and `git` are what owners already trust for this; S3 signing is a page
  of code checked against published examples, which is less than a new dependency.
- The owner accepted it as written (2026-12-19).

## D-076 — Retention, the disk budget, and reprocessing as built (R-018)
- Date: 2026-12-19
- Status: Accepted (the owner, 2026-12-19)
- Decision:
  1. **Made while the owner was away** (as D-075 point 1): every point is open to change.
  2. **Only raw data is ever deleted, an hour folder at a time,** and only an hour that is
     *ready*: over for two minutes, every file in it sealed, and every segment in it summarized.
     Summaries, rollups, seal logs, and reports are never pruned (run reports go by `keep_runs`,
     D-074). Deleting goes through folder descriptors reached one plain name at a time, like
     sealing (D-062). It removes only names the sensors could have written, then the hour folder,
     then the day, month, and year folders left empty. A folder holding anything else is kept
     and reported.
  3. **`[retention] raw`** (a duration) deletes every ready hour that ended longer ago. Hours
     that old but not ready are kept, with a warning.
  4. **The disk budget.** Above `hard_limit`, the oldest ready hours across the sensors go,
     oldest first, until usage is below `soft_limit`. A sensor gives no more hours after its
     first one that isn't ready, so its data is never deleted out of order.
     - **The newest day of raw data is never deleted for the budget.** Found while testing: on a
       development machine whose disk other programs had filled to 98 %, a run deleted every
       raw hour and still couldn't reach the limit. On a shared disk, deleting it all wouldn't
       help, and `dump` and `reprocess` would lose the recent past. The sensors'
       `min_free_disk` guard (spec 06 §5) remains the last line. `[retention] raw` may still be
       shorter than a day.
     - A percentage measures the file system (D-061) through `statvfs`; a size walks the data
       folder, and only when a limit is a size, so the usual run reads no folders at all. The
       space freed is counted as the files' sizes.
     - Still above the soft limit after all of that: a warning says what is left.
  5. **When.** `driveby run` prunes after it writes the reports, under the run lock, and keeps
     the counts in `state/last-run.json`; `driveby status` shows them. `driveby prune` takes the
     run lock (exit 3 if held). `--dry-run` lists each hour, its size, and why, and deletes
     nothing.
  6. **The soft limit warns** in `driveby status` (as before), as a warning line from `driveby run`
     (the journal), and as a note in the local run and rolling reports, which show the present.
     It isn't in calendar reports, which show the past, or in published copies, where it is the
     owner's business.
  7. **`driveby reprocess --from --to`** (times as for `report`, in the report time zone) takes
     the run lock.
     - It summarizes again every segment in the period that has a summary and still has its
       sealed raw data, with the current feeds and rules. Segments not yet summarized are left
       to the run; summaries whose raw data was pruned are kept and counted.
     - **Each new summary keeps the old one's novelty.** What was new when it arrived stays new,
       and nothing becomes new for having been read again. Keys only the new rules or feeds
       produce are added to the first-seen sets without being shown as new.
     - Rollups over the period are rebuilt by the run's own rule (a rollup older than its
       inputs), as far as the oldest segment not yet summarized.
     - Every run, calendar, and rolling report in the reports folder whose period overlaps is
       written again, at its path, with its comparison and links, and its published copy.
       Reports made on request are left: `driveby report` makes them again.
     - Its line: `driveby reprocess: 288 segments summarized again (12 kept as they were: their
       raw data was pruned), 30 rollups, 14 reports`.
  8. Every command is now built, so `driveby` no longer has a "not built yet" answer.
- Why: Spec 09 §6–7 and D-015, built. Deleting only summarized hours means pruning never loses
  anything a report needs. Going oldest first per sensor, and stopping at a sensor's first hour
  that isn't ready, keeps what is left a contiguous recent span. The one-day floor trades a little
  disk for not destroying data in the case where destroying it can't help. Keeping the old novelty
  is the only way reprocessing can't invent "new" findings in the past.
- The owner accepted it as written (2026-12-19).

## D-077 — Network context and the LAN as built (R-019)
- Date: 2026-12-19
- Status: Accepted (the owner, 2026-12-19)
- Decision:
  1. **Made while the owner was away** (as D-075 point 1): every point is open to change.
  2. **Summaries count what the context needs**, when they are made (like enrichment, they record
     the configuration of their time; `driveby reprocess` applies a new one). The format stays 1.
     - **`address_class`**, in every context: arrivals from addresses that can't be a real source
       on the internet, by class: private (RFC 1918, RFC 4193), shared (CGNAT), loopback,
       link-local, benchmarking, multicast, reserved, unspecified. **Documentation ranges (RFC
       5737, RFC 3849) aren't flagged.** Test data and examples use them, and a real one is as
       harmless as any other spoofed address.
     - In LAN context:
       - **`scope`** counts arrivals as internal or external by `lan_ranges`;
       - **`lan_host`** counts arrivals by internal address;
       - **`lan_mac`** counts the capture's Ethernet frames from internal hosts by MAC address,
         address, and the organization the IEEE registry gives the MAC's prefix (ARP gives the
         sender's address);
       - **`lan_chatter`** counts frames to a group (broadcast or multicast, by the Ethernet
         destination; by the IP destination on links without one) by host and protocol: mDNS,
         SSDP, NetBIOS, DHCP, DHCPv6, LLMNR, WS-Discovery, Ubiquiti and Tuya discovery, IPv6
         neighbor discovery, multicast listener reports, IGMP, ARP, else "UDP <port>".
     - `lan_host` and `lan_chatter` are first-seen dimensions, so a new host on the LAN, or a host
       announcing a new service, is listed in "What's new" (spec 11 §8's unexpected services).
  3. **The default `lan_ranges`** are 10/8, 172.16/12, 192.168/16, 169.254/16, fc00::/7, and
     fe80::/10. That is spec 07's list; the template had shown fd00::/8 and left out 169.254/16.
  4. **The report's network section**, read with `[network]` as it is when the report is
     written:
     - **internet:** a card of the address classes, "Sources that can't be real on the
       internet", near the end;
     - **forwarded:** the same card, and the SNAT check. When one private, shared, or link-local
       address sent at least 90 % of at least 20 arrivals, a note at the top of the report says the
       router is rewriting source addresses and nothing about the sources can be known;
     - **lan:** "The LAN", right after the overview (spec 11 §8: outside-in first). It shows
       internal and external counts; a card when hosts were raised; the outside sources (with
       their profiles); every host (name, MAC addresses, maker, arrivals, chatter, ports, and what
       was raised); and the chatter by host and protocol. A note at the top counts the records
       from outside.
  5. **Lateral movement** is raised for a LAN host, from its source row:
     - it touched 10 or more ports;
     - it was classified `credential` (logins);
     - it reached for 445, 139, or 3389 (SMB or RDP);
     - it was classified `exploit` or `malware`.

     Raised hosts sort first. Only the sensor's view exists, so "many hosts" and "between
     workstations" can't be seen; a host that reaches for the sensor's SMB is already one
     workstation reaching for another.
  6. **Names** come from `[[network.host]]` by address or by MAC address (in any letter case), as
     the configuration says when the report is written. Host names the hosts announce (mDNS,
     NetBIOS, DHCP) are **not read**: parsing them is more hostile input for little gain, and the
     owner's own names do the job. They can be added later.
  7. **Vendors need the `oui` feed**, which stays off by default (D-071): turning it on is a
     download from the IEEE, which is the owner's call. The LAN section says how to turn it on
     when a report has no vendors. The feed's parser existed; now the tables read it.
  8. **Published copies** keep the counts, the classes, the SNAT check (its address cut like any
     source), and the outside sources (redacted like the other sources). They leave out the LAN's
     hosts, MAC addresses, makers, names, and chatter, and `lan_host`, `lan_mac`, and
     `lan_chatter` in "What's new"; the section says so.
- Why: Spec 07 §5 and spec 11 §8, built, and the owner's word for R-019: "the reporting portion of
  the app would know that this is inside a LAN and would then be able to further characterize
  traffic with that context in mind." Counting in the summaries, as dimensions, means rollups and
  every report period get the LAN view at no extra cost, and the section reads only what the
  summary kept. A LAN's layout is the owner's private business, hence what published copies leave
  out.
- The owner accepted it as written (2026-12-19).

## D-078 — Port forwards: public and local ports
- Date: 2026-12-19
- Status: Accepted (the owner, 2026-12-19; they chose the names `public` and `local`, and listing
  the mapping once in the network section)
- Decision:
  1. **Configuration.** `[[network.forward]]` entries copy the router's port-forwarding table:
     `public` (the router's port), `local` (this machine's), and `protocol` (`tcp`, the default,
     `udp`, or `both`). A port is a number; a range is text such as `"10000-10100"`, mapped in
     order to a local range of the same length. It lives in `[network]`, not on `[[listen.port]]`,
     so it covers ports that only the capture or the catch-all records.
  2. **Checks.** At most 256 entries; port 0 refused; `public` and `local` must cover as many
     ports; no local port forwarded twice for one transport (DriveBy couldn't tell which public
     port was used) and no public port twice; the catch-all port isn't a forward's local port.
     Warnings: forwards in `internet` context; a local port in `sensor.exclude_ports`; a local port
     not in `[[listen.port]]` (with `ports-only`, nothing records it; otherwise only the capture
     does, TCP without payload, UDP its first 256 bytes; `all-ports-and-capture` covers TCP).
  3. **The sensors still record the local port** (D-008): raw data stays a true record. The one
     change on the sensor side is that the listener chooses a forwarded port's default preset by
     its public port, for a listed port and behind the catch-all alike, so 922 answers as SSH. It
     reads only the configuration.
  4. **The reporter translates before it counts.** An arrival at a forwarded local port (behind
     the catch-all, the original port) is taken as sent to the public port: the `port` dimension
     and series, source rows, the cube, SYN-only scans, the "unexpected protocol" check, the rules'
     `port` and `driveby rules coverage`, and `driveby dump`'s `--filter`. In `lan` context only
     arrivals from outside the LAN ranges are translated, since a LAN host reaches the local port
     directly; in `forwarded` (even when the router rewrites sources) and `internet`, all are.
  5. **Summaries keep the result.** Each translated arrival also counts in a `forward` dimension
     (`tcp 22 922`), and a sample keeps its public port beside the unchanged record. A later change
     to the table leaves past summaries as they were; `driveby reprocess` applies the current one.
  6. **Reports** use the public port everywhere, samples included (the viewer shows the public
     port and no "redirected from" for a forwarded one). The network section (the LAN section in
     `lan`) lists the forwards once: each configured forward with its arrivals, then any forward
     the summaries counted that the configuration no longer lists. The section now shows in any
     context when forwards exist.
  7. **Published copies** keep the public ports (they are public anyway) and leave out the forward
     table and its local ports, saying so.
- Why: The owner: "In some cases DriveBy is running on a machine that is having traffic forwarded
  to it from a gateway device such as a router (aka: port forwarding). In those cases the port(s)
  that we are monitoring on the DriveBy machine may be different than the actual port(s) exposed
  to the internet side of the gateway. … we will need to be able to indicate to DriveBy which
  internet-facing port each of those represents in order to accurately report on the traffic."
  Translating in the reporter keeps the sensors recorders and the raw data true, and doing it
  before anything counts means every view agrees. Copying the router's table makes it easy to
  check against the router. The owner chose `public` and `local` ("more descriptive … we can
  reapproach if this turns out to be too restrictive semantically") and a single listing in the
  network section.
- The owner accepted it as written (2026-12-19).
