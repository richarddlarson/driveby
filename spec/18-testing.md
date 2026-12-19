# 18 — Testing

Decision: D-036 (test strategy). Every new behavior and every bug fix comes with tests in the same
pull request; every new parser of outside data comes with a fuzz target.

## 1. Unit tests
Next to the code (`#[cfg(test)]`), for every module: segment naming and time arithmetic (including
leap years, month ends, and time-zone transitions in reports), limits and counters, the BPF filter
builder (instruction by instruction), each parser and identifier on fixtures, JA4 and HASSH against
their published test vectors, rule matching, summary merging, the sanitizer, and the JSON escaping
of embedded report data.

## 2. Property tests (`proptest`)
- Summaries: merging is associative and commutative where it should be; totals are exact whatever
  the top-K truncation; HyperLogLog error stays within bounds.
- Records: writing then reading any sequence of events gives them back; a file cut at any byte reads
  back every complete line and counts the torn one.
- The sanitizer: its output never contains a control character or a bidirectional override, for any
  input.
- Periods: every report period rounds to segment boundaries and covers exactly the segments it says.

## 3. Fuzzing (`fuzz/`, ClusterFuzzLite in CI, R-020)
One `cargo-fuzz` target per parser of outside data: the record reader, pcapng and packet headers, the
HTTP head parser, the TLS ClientHello parser and JA4, SSH identification and KEXINIT, each protocol
identifier, payload extraction, the configuration file, each feed format, and the rule-pack loader.
Every target also asserts the parser's limits (no allocation beyond a fixed multiple of the input).
CI runs each target briefly on pull requests and longer nightly; crashes become regression fixtures.
`fuzz/` is a standalone `cargo-fuzz` crate (D-055): `cargo +nightly fuzz run <target>`. Targets so
far: `record_reader`, `config`, `segment_name` (R-004); `parse_ident`, `parse_http`, `parse_tls`,
`parse_ssh`, `parse_pcapng`, `parse_packet`, `parse_extract` (R-012), `parse_feed` (R-013, with the
scanner, crawler, and AI agent lists since R-014), and `parse_tar` (R-014: the tar reader and the
Nuclei template and index readers), each also covered by a `proptest` property in its module so
`cargo test` exercises it on stable. The rule-pack loader is tested by every built-in rule's
examples, which `cargo test` runs (D-072), and by `driveby rules test` for the owner's files.

## 4. Integration tests (`tests/`)
- **The sensors for real:** start `driveby-listen` (and, where the runner allows `CAP_NET_RAW`,
  `driveby-capture`) on local ports with a temporary data folder, replay the hostile-traffic corpus
  (§5) against them, and check the records: every connection recorded once, every byte where it
  should be, every limit honored, every close reason right, TLS handshakes completed and recorded,
  banners and replies exactly the configured bytes.
- **Never answering UDP:** send datagrams to every UDP port and assert nothing comes back.
- **Sandbox proof:** a test binary goes through `driveby-harden`'s start-up sequence, then tries
  `execve`, `connect`, opening a file outside `raw/`, and `ptrace`; each must fail (or the process
  must be killed, for seccomp). As built (`crates/harden/tests/sandbox.rs`, D-058): each probe is a
  child process that hardens and then execs, spawns, opens a socket, connects one opened before,
  answers UDP, reads or writes outside its folder, reads its own records, or hardens with a second
  thread or (as root in a user namespace, where allowed) without a usable account; seccomp's kills
  and Landlock's refusals are checked, and normal work (folders, files, renames, threads) must
  succeed. `ptrace` and the argument rules (`PROT_EXEC`, process `clone`, `sendto` with a
  destination, `tgkill` elsewhere, `clone3`) are proved by running the compiled filter in a small
  BPF interpreter, on any architecture. CI also runs the listener's tests against the static
  release build (`DRIVEBY_LISTEN_BIN`), so the allowlist is checked with musl on both
  architectures.
- **Capture (as built, D-059):** the kernel filter is checked three ways: hand-built packets for
  every rule; a property test comparing the program, run in a BPF interpreter, with a plain-Rust
  statement of the rules over random packets (and every truncation of them); and the real kernel,
  in an end-to-end test that runs `driveby-capture` in a private network namespace (an
  unprivileged user namespace with ambient capabilities, as systemd grants them) on loopback,
  sends traffic each rule should keep or drop, and reads the pcapng back (and with `tcpdump`,
  where installed). Systems without unprivileged user namespaces skip it, saying so; CI also runs
  it against the static build.
- **All-ports mode (as built, D-060):** `crates/listen/tests/all_ports.rs` joins a private network
  namespace to a second one with a veth pair, applies the table `driveby firewall apply` would
  write (from the same code), and starts the hardened listener; a client in the second namespace
  connects over IPv4 and IPv6 to ports nothing listens on, the listener's own port, and the
  excluded port, and the records must show each original port and the preset chosen for it (and
  that the seccomp filter let the lookup through). `crates/driveby/tests/firewall.rs` runs
  `driveby firewall show`, `apply`, and `remove` in a namespace, with both guards (a listening
  service; an SSH session in its own environment and in a parent's). Both skip without user
  namespaces or `nft`. CI installs `nftables` and lifts Ubuntu's AppArmor restriction on
  unprivileged user namespaces on its runners, so the namespace tests run there rather than skip.
- **The `driveby` command (as built, D-061):** `crates/driveby/tests/command.rs` runs `dump`,
  `status`, and `config show|check` on a synthetic data folder whose records hold escape
  sequences, invalid UTF-8, and a bidirectional override; nothing unescaped may reach the output,
  `--json` must be ASCII and parse back, and `config show` must parse back to the same settings.
  `init` is tested in-process against a stand-in `/etc/passwd` that names the current user, so it
  runs without root.
- **Sealing and summaries (as built, D-062):** property tests check that merged `HyperLogLog`
  sketches equal the sketch of the union, that sketches and tables survive storage, and that
  top-K tables keep totals exact through any truncation and merge order; the estimator is checked
  from 0 to 300,000 items at both precisions. The address hash is pinned to a value computed
  independently, so sketches stay mergeable across versions. A pipeline test seals, summarizes, and
  rolls up three hours of synthetic records (every connection counted once, including ones that
  cross a segment boundary), then rebuilds the days after a change to a time zone 5:30 from UTC.
  `rawdir` refuses links, hard links, FIFOs, linked folders, and `..`. The command test runs
  `driveby run` on records from three hours ago, reads them back through `dump`, and replaces a
  sealed file to see the change reported.
- **The reporter end to end:** `driveby run` over a corpus-built data folder with fixture feeds;
  golden summaries and report data compared as `insta` snapshots.
- **Egress:** the full run with a recording fake network layer; the test fails if any request goes to
  a destination outside the catalog (spec 10 §5), whatever the corpus contains. As built (R-013,
  D-071):
  - `driveby run` sends nothing yet, so the recording fake (`egress::fake`) runs
    `driveby feeds update` over every catalog feed and over hostile redirects;
  - a synthetic MMDB writer (`feeds/testdb.rs`) builds the City and ASN fixtures, so no test
    needs a downloaded database;
  - `a_run_enriches_sources_with_the_feeds` runs `driveby run` with fixture feeds installed.

  The active-lookup steps (R-027) bring the full-run version.

## 5. The hostile-traffic corpus
`tests/corpus/` holds **synthetic** traffic, never real captures (spec 04): generated by
`cargo xtask fixtures` from scripted clients that imitate what honeypots see (masscan and ZMap SYNs,
Mirai-style Telnet logins, `/.env` and `/wp-login.php` probes, Log4Shell strings, PHPUnit and
ThinkPHP exploits, RDP cookies, TLS ClientHellos from common clients and tools, SSH clients, UDP
amplification probes, LAN discovery chatter) plus adversarial cases aimed at DriveBy itself:
`</script>` and `<img onerror>` in every field, terminal escape sequences, bidirectional overrides,
invalid UTF-8, megabyte headers, slowloris, connection floods from many sources, IPv6, zero-length
and maximum-length datagrams, truncated and malformed TLS, and payloads designed to look like
DriveBy's own records. Addresses come from the documentation ranges (RFC 5737, RFC 3849).

**Flood and budget tests** run the listener under its limits (many sources, many connections,
slow readers, huge sends) and assert that resident memory, open descriptors, and queue depth stay
within the budgets of spec 19 §2 and that every drop is counted.

## 6. Report UI tests
- **Unit tests** (Vitest) for formatting, filters, and the text-only helpers.
- **Browser tests** (Playwright, headless Chromium, Firefox, and WebKit): open reports from the
  corpus over `file://` and over a local HTTPS server; check that every section renders, filters and
  drill-downs work, and keyboard navigation reaches everything.
- **The safety test:** for every report built from the corpus, fail on any JavaScript dialog, any
  script execution not from the bundle (detected by a canary the corpus tries to call), any network
  request, any navigation, and any CSP violation report. This test is required for every change to
  the UI or to report generation.
- **Accessibility:** an automated axe-core check on each section.

As built (R-015, D-073 point 9): the corpus's reports come from the ignored test `report_corpus`;
the HTTPS server is `ui/e2e/server.mjs` (127.0.0.1, an openssl certificate made for the run, the
viewer's headers); the tests are `ui/e2e/report.spec.ts`, and axe-core checks the whole page in each
of the six looks. `cargo xtask ui` runs them, so the gate does whenever `ui/` or
`crates/driveby/src/report/` changes.

R-016 (D-074) added the following:
- The corpus has a sensor's minutes with a 90-minute outage, and `driveby run` writes the index,
  hourly and daily reports, and the rolling windows from it.
- The browser tests open the index from `file://` and over HTTPS. They follow its links to a
  rolling report and back, to an hour and the hour before it, and to a day from the calendar.
  Navigation is allowed in these tests, but only to report pages of the same origin.
- Every link on every page must match the pattern DriveBy writes.
- A test checks that the outage is shaded and told, and axe-core checks the index in all six
  looks.

R-017 (D-075) added the following:
- The corpus is built with publishing on, and the browser tests open its published copy with the
  same safety and section tests. One test checks that it says what it leaves out, shows sources
  by network, and asks not to be indexed.
- `published_copies_leave_out_what_they_should` (a command test) runs `driveby run` on a request
  carrying a password to the sensor's own address. It checks the local report shows everything
  and the published copy doesn't, then sends it with `driveby publish` (rsync to a local folder),
  and checks that new settings make every copy again.
- Unit tests: the redaction (addresses at their boundaries, defanged forms, credentials in five
  protocols); rsync to a folder; git with a local bare repository (one commit a day, amended,
  force-pushed); S3 signatures against Amazon's documented examples and HMAC against RFC 4231,
  and a fake bucket that sees only changed files; the Caddyfile's CSP.

R-018 (D-076) added the following:
- `reprocessing_uses_new_feeds_and_pruning_keeps_the_summaries` (a command test) runs `driveby
  run`, installs a country database, and checks that `driveby reprocess` applies it to the
  summaries and the rolling reports while keeping each summary's novelty.
  - Then `driveby prune --dry-run` deletes nothing, and with `raw = "1h"` `driveby prune` deletes
    every raw hour and its empty folders while keeping every summary.
  - Then `reprocess` keeps the summaries as they are.
- Unit tests plan the deletions: ready old hours go; the budget takes the oldest across sensors,
  stops at a sensor's first hour that isn't ready, honors size limits by DriveBy's own data, and
  never takes the newest day.
- The command tests and the report corpus set size limits, so the disk of the machine that runs
  them can't change what they do.

R-019 (D-077) added the following:
- The corpus has a second sensor inside a LAN: a host scanning 24 ports, one reaching for SMB and
  RDP, chatter (ARP, mDNS, SSDP) in Ethernet capture frames, an `oui` feed, an outside source, and
  a host name that is markup. It writes `reports/lan.html`.
- A browser test checks that the LAN section comes before the timeline. It also checks that the
  outside source, the raised hosts, the names, the maker, and the chatter are shown, with the
  markup name as text. axe-core checks the page in all six looks.
- Unit tests:
  - address classes, LAN ranges, and Ethernet and ARP headers (cut short too);
  - the SNAT check;
  - the internet card;
  - hosts named by MAC address and raised for scanning and SMB;
  - the published copy, which leaves the hosts out;
  - the UI's reading of the section, with a default for older reports.

## 7. Packaging and deployment checks
- `systemd-analyze security` on each unit, with a maximum exposure score (spec 16 §2): `cargo xtask
  units`, in the gate (skipped without `systemd-analyze`) and in CI's check job.
- The `.deb` installs, starts, records a connection, and uninstalls cleanly in a Debian container.
- The container image runs as non-root with a read-only root filesystem and passes a scan (Trivy or
  Grype) with no known vulnerabilities above "low".
