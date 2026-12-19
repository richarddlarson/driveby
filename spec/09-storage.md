# 09 — Storage: Records, the Folder Schema, Segments, and Summaries

Decisions: D-015 (retention, segment length), D-016 (record format), D-017 (folder schema), D-018
(sealing), D-019 (summaries), D-040 (time).

## 1. The data folder
Everything lives under `[storage] data_dir` (default `/var/lib/driveby`):

```
/var/lib/driveby/
├── raw/<sensor>/YYYY/MM/DD/HH/        # segments, written by the sensors (§3)
├── summary/<sensor>/YYYY/MM/DD/HH/    # one summary per segment (§6)
├── rollup/<sensor>/
│   ├── hour/YYYY/MM/DD/HH.json.zst    # UTC hours
│   ├── day/YYYY/MM/DD.json.zst        # days in the report time zone
│   └── month/YYYY/MM.json.zst         # months in the report time zone
├── state/                             # run lock, last run, first-seen sets, seal log
├── feeds/<feed>/<version>/            # downloaded datasets (spec 10 §2)
├── rules/                             # the owner's local rules (spec 11 §6)
├── cache/                             # lookup caches (spec 10 §4)
├── published/                         # redacted copies of the reports, sent by `driveby publish` (R-017)
└── reports/                           # default report output (spec 12 §4)
```

`<sensor>` is `[sensor] id` (default: the host name, reduced to `[a-z0-9-]`, at most 32
characters). Ownership and modes: spec 05 §2.

## 2. The record format (D-016)
Listener and emulator segments are **JSON Lines** (UTF-8, one object per line, `\n` endings, each
line at most 1 MiB; a reader skips longer lines and counts them). Every event has:

| Field | Type | Meaning |
|-------|------|---------|
| `v` | integer | record schema version (major), starting at `1` |
| `t` | string | event type: `conn`, `dgram`, `sensor`, `stats`, `limits` |
| `ts` | integer | event time, microseconds since the Unix epoch, UTC |
| `seq` | integer | sequence number within the segment file, from 0 |

A `conn` event (one per TCP connection, written when it ends) adds:

```json
{"v":1,"t":"conn","ts":1797603312480113,"seq":17,
 "id":"5f0c3e8a9b1d4c2e8f7a6b5c4d3e2f10",
 "start":1797603310112004,"end":1797603312480113,
 "src":"203.0.113.45","sport":51234,"dst":"198.51.100.7","dport":443,"orig_dport":null,
 "mode":"banner","preset":"https",
 "tls":{"hello":"FgMBAgAB…","hello_len":517,"established":true,"version":"TLSv1_3",
        "cipher":"TLS13_AES_128_GCM_SHA256","alpn":"http/1.1","sni":"198.51.100.7","error":null},
 "rx":"R0VUIC8uZW52IEhUVFAvMS4xDQpIb3N0OiAxOTguNTEuMTAwLjcNCg0K","rx_len":44,"rx_truncated":false,
 "rx_omitted":null,
 "chunks":[[1204,44]],
 "tx_len":75,"replies":1,"greeted":false,
 "close":"peer_closed"}
```

- `rx` is the received application bytes (decrypted, for TLS) as standard base64; `tls.hello` is
  the raw bytes received during the TLS handshake. `chunks` lists `[milliseconds since start,
  length]` per read. Addresses are text (`::ffff:`-mapped IPv4 is written as plain IPv4). `id` is
  32 lowercase hex digits. `replies` counts the preset's replies sent and `greeted` whether its
  greeting was. `close` is one of `peer_closed`, `peer_reset`, `idle`, `total`, `rx_cap`, `memory`,
  `tls` (the handshake failed; `tls.error` says why: `hello_too_large`, `bad_hello`,
  `no_shared_cipher`, `peer_closed`, `timeout`, `alert`, `other`), `replied` (the preset closes after
  its reply, `close_after_reply`), `shutdown`, `error`.
  `rx_omitted` is `"disk"` when payload bytes were left out under `min_free_disk`.
- A `dgram` event: `src`, `sport`, `dst`, `dport`, `data` (base64, up to `udp_keep`), `len` (true
  length), `truncated`, and `omitted` (`"disk"`) when the bytes were left out.
- `sensor` events: `kind` (`start`, `stop`), `program`, `version`, `config_sha256`, `capture_level`,
  `ports` (port, protocol, mode, preset), and, for the capture, `interfaces`.
- `stats` (each minute): `period` (microseconds covered) and either `listen` (`open`, `accepted`,
  `closed` by reason, `rx_bytes`, `tx_bytes`, `dgrams`, `refused_max_connections`,
  `refused_per_source`, `refused_accept_rate`, `dropped_udp_rate`, `dropped_queue`,
  `dropped_write`, `omitted_disk`, `accept_errors`, `queue_depth`, `buffered_bytes`,
  `sources_tracked`) or `capture` (`packets`, `bytes`, `kernel_packets`, `kernel_drops`,
  `rate_drops`, `write_drops`, `disk_drops`). `limits` (per source per minute with drops): `src` (an
  IPv4 address or an IPv6 /64), `max_connections`, `per_source`, `accept_rate`, `udp_rate`.
  Counters that are zero may be left out.
- The exact field list is `crates/record/schema/v1.json`, generated from `crates/record/src/schema.rs`
  and checked against the Rust types by a test (D-053).
- `seq` is set by the writer. A line is at most 1 MiB: the writer refuses a larger event whole and
  the listener counts it (`dropped_write`), so the configuration's caps keep every event well
  under it (spec 13 §3).

Capture segments are **pcapng**: a section header (naming the program and version), one interface
description block per interface (its name, link type Ethernet (1) for Ethernet and loopback or raw
IP (101) for `tun` and WireGuard, `snaplen`, microsecond timestamps), then one enhanced packet block
per packet with its kernel timestamp, captured length, and length on the wire (D-059). Every file
starts with the header blocks, so each segment reads on its own. `capture-stats` segments are JSON
Lines holding the capture's `sensor` start and stop events and its `stats` events (`t = "stats"`).

**Versioning.** Within a major version, fields are only ever added. Readers reject unknown fields,
so a reader must be at least as new as the writer; that always holds, because the sensors and the
reporter ship together. A breaking change bumps `v`, and the reporter keeps reading every older
major version. The JSON Schema for each version is generated from the Rust types into
`crates/record/schema/v1.json` and checked in CI.

## 3. The folder schema (D-017)
A segment file's path is:

```
raw/<sensor>/<YYYY>/<MM>/<DD>/<HH>/<YYYYMMDD>T<HHMM>Z_<length>_<source>[_<n>].<ext>[.part|.zst]
```

for example `raw/vps1/2026/12/18/14/20261218T1415Z_5m_listen.jsonl.zst`, where the time is the
segment's UTC start, `<length>` is `1m`, `5m`, `10m`, `15m`, `30m`, or `60m`, `<source>` is
`listen`, `capture`, `capture-stats`, or `emulate`, and the suffix shows the state: `.part` (being
written), none (closed), `.zst` (sealed). `_<n>` (2 to 99) appears only when a sensor restarted
within a segment whose file already existed in some state: the new file takes the next free
number, so a restart never appends to, renames over, or collides with an earlier file (D-053).
Readers accept exactly these names and nothing else. Names are built only from the clock and fixed words, never
from traffic data (D-039). Summaries follow the same pattern
(`summary/<sensor>/…/<YYYYMMDD>T<HHMM>Z_<length>.summary.json.zst`).

Any period can be found from the path alone: a report for 2026-12-18 14:00–16:00 UTC reads the hour
folders `…/18/14/` and `…/18/15/`.

## 4. Segments
- A segment is `[start, start + length)` with `start` a multiple of `length` since midnight UTC
  (D-015). Each sensor writes one file per segment per source.
- A sensor opens `….part` when its first event in the segment arrives (an idle segment has no file;
  the `stats` event each minute guarantees a file whenever the sensor ran), flushes at least once a
  second, and at the boundary closes, `fsync`s, and renames it (with `RENAME_NOREPLACE`, or a check
  first on filesystems without it, such as eCryptfs), then `fsync`s the folder. New files are
  created with `O_EXCL` and `O_NOFOLLOW`, mode `0640`; new folders `0770`, which inherit the setgid bit and the `driveby` group from `raw/` (D-053, D-058). Open `.part` files older than two
  segment lengths are left by a crash; `driveby seal` closes them as they are (the reader skips a
  torn last line) and records that they were recovered.
- A connection is written to the segment in which it **ends**. The reporter assigns each event to
  the segment containing its `start` (for `conn`) or `ts` (others), so a long connection that
  crosses a boundary is counted where it began; summaries for a segment are therefore built only
  once the **next** segment has also closed (connections last at most `total_timeout`, which must be
  shorter than one segment; `config check` enforces it).
- **Changing the segment length** takes effect at the next boundary that both lengths share. Files
  carry their length, so periods are read correctly across the change; the shortest report period is
  the longest segment length in it.

## 5. Sealing (D-018)
`driveby seal` (the first step of `driveby run`) takes every closed, unsealed segment and:
1. compresses it with zstd (level 9, a frame checksum, long-distance matching off so a Raspberry Pi
   can decompress it in little memory);
2. decompresses the result and compares it with the original byte for byte;
3. records the file's name, size, and SHA-256 (of the compressed file) in the seal log
   (`state/seal/<YYYY>/<MM>.jsonl`) and in the segment's summary;
4. renames the compressed file into place and deletes the original.

Any failure leaves the original in place and is reported by `driveby status`. A sealed file whose
hash no longer matches the seal log is reported as tampered (spec 05 §2).

**As built (R-011, D-062).** The compressed copy is written to `.<sealed name>.tmp` (a name readers
ignore) and logged before it is renamed into place. A crash that leaves both files is finished on
the next run if they match, and reported if they don't. An open file is sealed as recovered once
its segment ended a whole segment ago and it has been quiet for two minutes. The reporter reaches
hour folders one name at a time without following links, opens only regular files with one link,
and trusts a sealed file only if the data folder's owner owns it. Sealed files are hashed as they
are read (by summaries, and by `dump`'s reader); a mismatch with the log is reported by
`driveby run` and `driveby status`.

## 6. Summaries and rollups (D-019)
A **summary** is everything a report needs about one segment, enriched and classified once:
- **meta:** sensor, segment, record schema versions read, DriveBy version, rule pack version, the
  version of every feed used, the sealed files and their hashes, parse errors and recovered files.
- **totals:** connections, datagrams, packets, bytes, distinct sources (a HyperLogLog sketch,
  precision 14, about 0.8 % error), SYN-only scans.
- **series:** per-minute counts by category, by protocol, and by port group.
- **dimensions:** for each dimension (source address, ASN, country, city, source type, destination
  port, detected protocol, category, rule, CVE, HTTP method, path, host, user-agent and its family,
  TLS JA4 and SNI, SSH client and HASSH, TCP/IP OS guess, credentials, payload hash, URLs found in
  payloads, LAN host), a table of key → count, bytes, first and last time, and a distinct-sources
  sketch. Each table keeps its top `K` keys (default 5,000 per segment, 50,000 per rollup) and adds
  the rest to an `other` row, so totals stay exact and the long tail is bounded.
- **sources:** for the top `N` source addresses (default 2,000), the enrichment snapshot (location,
  network, types, list memberships as of sealing time), ports touched, categories, and counts.
- **samples:** up to 20 complete, decoded records per category and per rule (chosen to differ by
  source), so a report can show real examples even after the raw data is pruned.
- **novelty:** keys seen for the first time on this sensor (spec 11 §7).
- **health:** sensor uptime and gaps, every drop counter, kernel capture drops.

A **rollup** merges summaries: counts add, first and last times take the minimum and maximum,
sketches merge, top-K tables merge and truncate, samples are re-chosen. Hour rollups (UTC hours) are
built when an hour's last summary exists; day and month rollups use the report time zone (D-040)
and are rebuilt if the time zone changes. A report reads the largest rollups that fit its period and
summaries for the edges.

**As built (R-011, D-062).** Summary format 1 holds totals; the dimensions `source`, `port`,
`payload`, and `sni`; series by transport and port; the top sources; samples (all `unclassified`
until R-014, payloads cut to 16 KiB); and health. Parsers, feeds, and rules (R-012 to R-014) add
the other dimensions. A segment is summarized once the next segment has closed and its own files
are sealed. Each row's distinct-source sketch has precision 10 and is sparse while small; the
totals' has precision 14. Hour rollups are built once an hour has passed and every segment in them
is summarized. Days come from hours (and from summaries for part hours in zones a half or quarter
hour from UTC); months come from days. Series steps are 1 minute in summaries, 5 minutes in hours,
and 1 hour in days and months. Files are zstd-compressed JSON, written through a temporary file
and a rename. **R-012 (D-070)** added the protocol (a dimension and a series), the fields the
parsers read (JA4, HTTP method, path, host, header order, user-agent, Basic credentials, SSH client,
HASSH, URLs defanged, a port's unexpected protocol), and from the packets SYN fingerprints, scanner
tells, scanned ports, and `syn_only_scans`; the format stayed 1. **R-013 (D-071)** added each kept
source row's `enrichment` snapshot (location, network, types, lists), the dimensions `country`,
`city`, `asn`, `source_type`, `list`, and `os_guess`, and the feeds' versions in `meta.feeds`; the
format stayed 1. **R-014 (D-072)** classifies every record: the dimensions `category`, `rule`,
`tag`, `cve`, `kev`, `nuclei`, `ua_family`, `unknown_port`, and `unknown_payload`, a `category`
series, samples by category (20) and by rule (`rule:<id>`, 5) in place of `unclassified`,
`meta.rules_version`, `novelty` (each dimension's new keys, from `state/seen/<sensor>/`), and in
hour rollups and longer `bursts`; the format stayed 1. **R-015 (D-073)** added the `cube`
dimension (category, country, network, port, protocol, and source type together, for the report's
filters), each source row's counts by category, and the dimensions `crawler_verified` and
`crawler_unverified`; the format stayed 1. **R-016 (D-074)** added the `sensor` series: minutes
with a `stats` event, by source (`listen`, `capture`), from which reports find outages. **R-019
(D-077)** added `address_class` (sources that can't be real on the internet) in every context, and
in LAN context `scope`, `lan_host`, `lan_mac` (MAC, address, and registered maker), and
`lan_chatter` (host and discovery protocol); the format stayed 1. Feeds live in `feeds/<feed>/<UTC time>/` (`data`, uncompressed, and `meta.json`),
the newest two kept.

**Reprocessing.** `driveby reprocess --from … --to …` rebuilds summaries and rollups for a period
from raw data with the current feeds and rules (for example after adding a key for a better geo
database), and regenerates the affected reports. Where raw data was pruned, the old summaries stay.
As built (R-018, D-076):
- Only segments that already have a summary are summarized again; the run does the others.
- Each new summary keeps the old one's novelty, so nothing becomes "new" for having been read
  twice.
- Rollups are rebuilt by the run's rule (older than their inputs).
- Every run, calendar, and rolling report overlapping the period is written again, with its
  published copy.

## 7. Retention and the disk budget (D-015)
- `[retention] raw = "forever"` (default) or a duration such as `"400d"`.
- `[retention] soft_limit` (default `80%` of the data folder's filesystem, or a size such as
  `"200GiB"`): above it, `driveby status`, the reports' health panel, and the log warn. A
  percentage measures how full the filesystem is; a size measures DriveBy's own data folder, since
  other programs' files are not DriveBy's to prune (D-061).
- `[retention] hard_limit` (default `90%`): above it, `driveby prune` deletes the oldest sealed raw
  hours until usage is below the soft limit. Summaries and rollups are never pruned automatically
  (they are small: about 1 % of raw).
- Run reports (spec 12 §2) older than `[reports] keep_runs` (default `7d`, D-074) are deleted; they
  can be regenerated from summaries. Calendar, rolling, and custom reports are kept. (An earlier
  `[retention] run_reports` setting was dropped for it, D-075.)
- The sensors' own `min_free_disk` guard (spec 06 §5) is the last line: it keeps them recording
  metadata even if pruning falls behind.

**As built (R-018, D-076).**
- An hour folder is pruned only when it is *ready*: over, every file sealed, every segment
  summarized. Deleting goes through folder descriptors (D-062), removes only segment names, and
  then the folders left empty.
- `raw` deletes ready hours that ended longer ago.
- Above `hard_limit`, the oldest ready hours go across the sensors until below `soft_limit`. A
  sensor stops giving hours at its first one that isn't ready, and **the newest day of raw data
  is never deleted for the budget**. A size limit walks the data folder only when a limit is a
  size.
- `driveby run` prunes after writing its reports. `driveby prune [--dry-run]` does the same on
  request.
- The soft limit warns in `status`, in the run's log, and in the local run and rolling reports.

## 8. Reading data by hand
Everything is readable with standard tools:

```sh
zstdcat raw/vps1/2026/12/18/14/*_listen.jsonl.zst | jq -c 'select(.t=="conn") | {src, dport, close}'
zstdcat raw/vps1/2026/12/18/14/*_capture.pcapng.zst | tshark -r - -c 20
driveby dump --from 2026-12-18T14:00Z --last 15m --decode    # decoded, escaped, safe for a terminal
```

Raw files contain hostile bytes: `driveby dump` is the safe way to look at them in a terminal
(D-039).
