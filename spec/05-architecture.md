# 05 — Architecture

## 1. Programs and source tree
DriveBy is four programs in one Cargo workspace (D-007), plus a TypeScript report UI.

| Program | Faces the network | Job | Spec |
|---------|-------------------|-----|------|
| `driveby-listen` | yes: accepts TCP connections and UDP datagrams | Record every connection and datagram on the configured ports; in banner mode send fixed bytes and terminate TLS. | 06 |
| `driveby-capture` | yes: reads raw packets | Write inbound packets (truncated) to pcapng segments. | 07 |
| `driveby-emulate` | yes: accepts TCP connections | Low-interaction protocol emulators for ports in `emulate` mode (later phase). | 08 |
| `driveby` | no listening sockets; outbound only to allowlisted sources | Everything else: init, config check, seal, summarize, enrich, classify, report, publish, prune, feeds, firewall, status. | 09–13 |

```
driveby/
├── Cargo.toml              # the workspace (members: crates/*, xtask), shared lints and profiles
├── rust-toolchain.toml     # pinned toolchain (D-004)
├── deny.toml               # cargo-deny policy (spec 15)
├── crates/
│   ├── record/             # driveby-record: event schema, segment names, writer, reader (lib)
│   ├── config/             # driveby-config: the configuration file's types and validation (lib)
│   ├── harden/             # driveby-harden: privilege drop, Landlock, seccomp, limits (lib)
│   ├── listen/             # driveby-listen (bin)
│   ├── capture/            # driveby-capture (bin)
│   ├── emulate/            # driveby-emulate (bin, later: R-025)
│   ├── parse/              # driveby-parse: protocol parsers and fingerprints (lib, fuzzed)
│   └── driveby/            # driveby (bin): the reporter and administration command
├── ui/                     # report UI: TypeScript + Svelte + ECharts, built by Vite (D-022)
│   └── dist/               # the committed, built bundle the reporter embeds
├── rules/                  # the classification rule pack (YAML, D-030, spec 11 §6)
├── deploy/
│   ├── systemd/            # hardened units and timers (spec 16 §2)
│   ├── docker/             # Dockerfile and compose.yaml (spec 16 §3)
│   ├── caddy/              # the optional viewer's Caddyfile (D-043)
│   └── config/             # driveby.toml template, annotated
├── fuzz/                   # cargo-fuzz targets (spec 18 §3)
├── xtask/                  # developer tasks (D-035)
└── spec/
```

## 2. Process boundaries and privileges
The design's core is a one-way flow from hostile input to reports, with a privilege boundary at
every step (D-008, D-027):

```
          internet / LAN
               │
   ┌───────────┼──────────────────────────┐
   │ driveby-listen   driveby-capture   driveby-emulate      user: driveby-sensor
   │ (sockets)        (AF_PACKET)       (sockets, later)     Landlock: write raw/ only
   │                                                         seccomp: no exec, no connect
   └───────────┬──────────────────────────┘
               │ append-only segment files (.part → closed)
               ▼
        /var/lib/driveby/raw/…          (dir: driveby-sensor:driveby 2770)
               │
               │ read, seal, verify hashes
               ▼
   ┌──────────────────────────────────────┐
   │ driveby run (timer)                  │                   user: driveby
   │ seal → summarize → roll up →         │                   no listening sockets
   │ report → publish → prune             │                   egress: allowlisted sources only (D-028)
   └───────────┬──────────────────────────┘
               ▼
   summary/ rollup/ state/ feeds/ reports/   (owned by driveby; sensors can't read them)
               │
               ▼
   local folder · publish target · Caddy viewer (separate, read-only)
```

- **Two users.** The sensors run as `driveby-sensor`; the reporter runs as `driveby`. The `raw/`
  folder is owned by `driveby-sensor` with group `driveby` and mode `2770` (setgid), so both can
  create and remove files there and nobody else can read it. Everything else in the data folder
  belongs to `driveby`, and the sensors can neither read nor write it (Unix permissions and
  Landlock).
- **A compromised sensor can only write raw data.** It cannot read the configuration's secrets
  (API keys live in files only `driveby` can read), cannot run programs, cannot connect anywhere,
  and cannot touch summaries or reports. It could write misleading raw records; the reporter
  treats raw files as hostile (fuzzed parsers, limits) and records each sealed file's SHA-256 in
  its summary so later tampering with sealed data is detected (spec 09 §5). It also can't use
  `raw/` to reach anything else: the reporter follows no links there, opens only regular files with
  one link, and trusts only sealed files it owns (D-062).
- **The reporter never listens.** It has no server sockets. Its outbound traffic is limited to the
  allowlisted data sources (D-028) and the configured publish target.

## 3. Data flow
1. **Record.** Sensors append events to the current segment file
   (`…/<start>_<length>_<source>.jsonl.part` or `.pcapng.part`), flushing at least once a second.
   At each segment boundary they close the file and rename it without `.part` (spec 09 §4).
2. **Seal.** `driveby seal` compresses each closed segment with zstd, verifies it, records its hash,
   and removes the uncompressed file (D-018).
3. **Summarize.** For each sealed segment: parse every record (spec 11 §2), join the capture's
   packets with the listener's connections (spec 11 §3), identify protocols, enrich addresses (spec
   10), classify (spec 11 §6), update the first-seen state (spec 11 §7), and write the segment
   summary (spec 09 §6).
4. **Roll up.** Merge summaries into hour, day, and month rollups as those periods close.
5. **Report.** Build each due report (spec 12 §2) from the fewest summaries and rollups that cover it;
   render HTML with the embedded UI bundle; update the index.
6. **Publish** (optional), then **prune** within the disk budget (spec 09 §7).

## 4. Threads and concurrency
- **Listener:** a tokio runtime with one worker thread per CPU, capped at 4 (configurable). One
  task per connection and one per listening socket; one writer **thread**, fed by a bounded queue
  that tasks never wait on (spec 06 §5), is the only code that touches the segment files (D-056).
- **Capture:** one thread reading the packet socket and appending to the segment file; a second
  thread reads kernel drop counters once a minute.
- **Reporter:** a work queue over segments (one thread per CPU, configurable) for summarizing;
  everything else is single-threaded. A lock file (`state/run.lock`, `flock`) ensures one `driveby
  run` at a time.

## 5. Shared crates
- **`driveby-record`** defines every event type, the schema version, segment names and time
  arithmetic (UTC, using only `std`, so the sensors don't need a time-zone library), a `SegmentWriter`
  (append, flush, rotate, rename on close, fsync on close), and a `SegmentReader` (streaming,
  bounded line length, tolerant of a torn last line). The writer side is part of the sensors'
  security surface and is kept minimal.
- **`driveby-config`** defines the configuration file (spec 13 §3) with `#[serde(deny_unknown_fields)]`
  everywhere, and the validation shared by `driveby config check` and every program at start. It
  also writes the all-ports redirect table's script from the configuration (`firewall`, D-060),
  pure text that only `driveby firewall` applies.
- **`driveby-harden`** wraps the start-up sequence of every sensor (spec 17 §3): bind first, then
  drop capabilities, set `no_new_privs`, apply resource limits, apply Landlock, apply seccomp, and
  only then start reading the network. Each step's failure is fatal unless the configuration
  explicitly allows running without it (for example Landlock on an old kernel), which is logged.
- **`driveby-parse`** contains every parser of traffic bytes (HTTP/1.x request heads, TLS
  ClientHello, SSH identification and KEXINIT, pcapng blocks, Ethernet/IP/TCP/UDP/ICMP headers, and
  the protocol identifiers), each a pure function over a byte slice with explicit limits and no
  panics, each with a fuzz target.

## 6. Dependencies (D-045)
Every dependency is a decision. These are the planned ones; versions are pinned by `Cargo.lock`, and
the exact list is enforced by review and `cargo deny`.

**The sensors** (`record`, `config`, `harden`, `listen`, `capture`):

| Crate | Why | License |
|-------|-----|---------|
| `serde`, `serde_json` | records and configuration | MIT / Apache-2.0 |
| `toml` | configuration file | MIT / Apache-2.0 |
| `base64` | raw bytes in records | MIT / Apache-2.0 |
| `tokio` (`net`, `time`, `rt-multi-thread`, `sync`, `macros`, `signal`) | async sockets (listener only) | MIT |
| `rustls` (features `ring`, `std`, `tls12`; no `aws-lc-rs`, no logging) | TLS termination (listener only; driven by hand, no adapter crate) | Apache-2.0 / MIT / ISC |
| `rustix` | system calls (capabilities, ids, limits, `prctl`, sockets, `AF_PACKET`, `uname` for the default sensor id) | Apache-2.0 WITH LLVM-exception / MIT |
| `landlock` | filesystem, TCP, and scope sandbox (best effort up to ABI 6) | MIT / Apache-2.0 |
| `seccompiler` (no default features: filters are built in Rust, not JSON) | seccomp filter | Apache-2.0 OR BSD-3-Clause |
| `libc` | the declarations `harden::sys` and `capture::sys` call (spec 17 §3; D-056) | MIT / Apache-2.0 |
| `sha2` | the configuration file's hash in `sensor` events (D-054) | MIT / Apache-2.0 |

**The reporter** (`parse`, `driveby`) adds:

| Crate | Why | License |
|-------|-----|---------|
| `clap` | command line | MIT / Apache-2.0 |
| `jiff` (`std`, `tz-system`, `tzdb-zoneinfo`, `tzdb-bundle-always`) | time zones and calendar periods (D-040): the system's zone database, with a bundled copy for containers (D-061) | MIT / Unlicense |
| `zstd` (no default features) | segment, summary, and rollup compression (D-018, D-062) | BSD-3-Clause (libzstd: BSD-3-Clause, built from the bundled source) |
| `maxminddb` (no default features: read into memory, no mmap) | reading MMDB geo and ASN databases (D-071) | ISC |
| `regex`, `aho-corasick` | rule matching in linear time (no backtracking) | MIT / Apache-2.0 |
| `serde-saphyr` (only `deserialize`) | the rule files and uap-core's `regexes.yaml`, read with enforced budgets (D-072) | MIT / Apache-2.0 |
| `ureq` (no default features, `rustls-no-provider`; ring, the system's CA bundle) | downloading feeds, keyed APIs, and S3 publishing (only through `egress`, D-071, D-075) | MIT / Apache-2.0 |
| `flate2` (no default features, `rust_backend`: `miniz_oxide`) | gzip-compressed feeds (D-071) | MIT / Apache-2.0 |
| `sha2` | file hashes, JA4, the HTTP header-order fingerprint | MIT / Apache-2.0 |
| `md-5` | HASSH, which is an MD5 (D-070) | MIT / Apache-2.0 |
| `etherparse` (no default features, `std`) | packet headers, read leniently (D-070); pcapng blocks are read by DriveBy's own code | MIT / Apache-2.0 |
| `rcgen` (`ring`, `pem`) | the self-signed certificate written by `driveby init` (also the listener's tests) | MIT / Apache-2.0 |

Connection ids come from the kernel's `getrandom` through `rustix`, so the sensors don't use
`rand` (D-056). `driveby` also uses the sensors' `rustls`, for `ureq`'s TLS. Address ranges are
looked up by DriveBy's own code (`driveby-parse`'s `feed` module and one hash table per prefix
length), so neither `ipnet` nor a prefix-trie crate is used (D-071). `driveby` uses `clap` with its `derive` and `string` features; the sensors parse their four
options with `std` (D-048). `xtask`, never shipped, uses `serde_json` for the UI's license check
(D-050). The fuzz targets in `fuzz/` (never shipped, not in the workspace) use `libfuzzer-sys`
(D-055).

Chosen later, each with its own decision: a DNS client for Team Cymru lookups (R-027). The YAML
parser is `serde-saphyr` (D-072); Nuclei templates are read line by line, and their GitHub archive
by DriveBy's own tar reader in `driveby-parse`, so no `tar` crate is used. Tests add `proptest` and `insta`. The report UI's npm dependencies are listed in spec 12 §5.

Not used, on purpose: OpenSSL (rustls instead), libpcap (D-024), any web framework or HTTP server
(D-008, D-043), any database engine (files, D-017).
