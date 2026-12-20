# 14 — Roadmap and Backlog

The build plan and the to-do list. Each item has an id (`R-NNN`), a status, and the details known so
far. When work on an item starts, its design decisions go into `02-decisions.md` and the relevant
spec documents; here the item is marked **In progress** or **Done**, with links. The owner's
original wording is kept when an item comes from a request.

Status values: **Idea** (captured, not designed) · **Planned** (designed, scheduled) ·
**In progress** · **Done**.

## Where we left off (updated at the end of each working session)
**2026-12-18 to 19 (second session; PRs #5 to #14 merged):** At the owner's word, `ci-shipper` pushed R-003's branch and merged PR #2 once CI was
green, and the three rulesets of spec 04 were created ("Protect main" requiring the three CI checks;
release tags created only by the owner and never moved or deleted): **R-003 done**. Then the owner
asked for R-004 to R-008 while away, with a decision record at the end. **R-004 to R-008 done**,
one commit each, the gate passing before every one: `driveby-record` and `driveby-config` with
their fuzz targets (D-053 to D-055); `driveby-listen` in silent mode (D-056); banner mode and TLS
termination (D-057); `driveby-harden` and the systemd units (D-058); and `driveby-capture` (D-059).
Running the real code under the real sandbox changed the design in three places, each recorded in
D-058: a stop signal during a timed wait needs `restart_syscall` (the first allowlist would have
killed the listener on some shutdowns); musl makes different system calls (CI now runs the
listener's and the capture's tests against the static builds); and systemd's `RestrictSUIDSGID`
refuses setgid folders (they now inherit setgid from `raw/`). Also found: the static builds need a
musl C compiler for `ring` (CI installs `musl-tools`), and two parallel tests could be given the
same port (fixed). Not verified here: the seccomp lists on ARM64 (the first CI run tests them), the
units under the system manager with `User=` and ambient capabilities (tested under the user
manager without those), and Landlock ABI 5–6 (this kernel has 4).
Then, at the owner's word, `ci-shipper` pushed the branch as PR #5; CI passed on x86_64 and
ARM64 (the ARM64 seccomp lists and the static-build tests included), and the owner merged it.
Then the owner asked for **R-009, done** (D-060; PR #6, merged by `ci-shipper` once green): the
catch-all port with `SO_ORIGINAL_DST`, `driveby firewall apply|remove|show` with two lock-out
guards, and `driveby-firewall.service`, the boot unit and the refusal of hidden services being the
owner's choices. CI now installs `nftables` and lifts Ubuntu's AppArmor restriction on user
namespaces, so the capture, all-ports, and firewall namespace tests run there (confirmed on both
architectures). Then the owner reviewed D-053 to D-060 and accepted all of them as written,
keeping the 1 GiB and 4 MiB defaults, `ring`, and the dropped fragments.
Then, at the owner's word, **R-010, done** (D-061, Proposed): `driveby init`, `config
check|show`, `status`, and `dump`, with the owner's choices for `init` (three questions, a refusal
that prints the `useradd` commands, a `localhost` certificate). Also found: spec 09 §7 didn't say
what a size `soft_limit` measures (now DriveBy's own data; a percentage measures the disk).
Then, at the owner's word, PR #8 was merged by `ci-shipper` once green, and **R-011 is done**
(D-062, Proposed): sealing with a read-back check and a log written before the rename, summaries
and rollups, and `driveby run` for those steps. Found while building it: `raw/` is writable by the
sensors' group, so the reporter now treats its links and odd files as hostile; per-key sketches at
precision 14 would not fit a Raspberry Pi (precision 10, sparse); and the `zstd` crate is
BSD-3-Clause, not MIT (spec 05 corrected).
Then, at the owner's word, PR #9 was merged by `ci-shipper` once green (the static musl builds
compiled libzstd on both architectures). On 2026-12-19 the owner reviewed D-061 and D-062 and
accepted both, keeping a size `soft_limit` measuring DriveBy's own data, precision 10 for each
row's distinct-source count, and tamper checks as sealed files are read (no re-check command).
On 2026-12-19 the owner accepted every earlier Proposed decision (D-001 to D-052) and answered
Q1 to Q7 (D-063 to D-069): reverse DNS opt-in through a public resolver as claimed names; sharing
opt-in, later (R-035); SSH and Telnet emulators first with failing logins and an optional fake
shell; published reports configurable, truncating addresses and hiding credentials by default; no
armv7, apt repository, or website yet (the site comes with the demo report). `[lookups] ptr` and
`[publish] source_addresses`, `credentials`, and `payloads` were added to the configuration.
Then, at the owner's word, PRs #10 and #11 were merged by `ci-shipper` once green, and **R-012 is
done** (D-070, accepted by the owner the same day): `driveby-parse` with its identifiers, parsers, JA4 and HASSH (both
matching their published examples), seven fuzz targets, the summaries' new dimensions, and `dump
--decode`. Found while building it: the summary step read capture files as JSON Lines (they are
now read as pcapng), two identifier and parser bugs caught by the tests before they shipped, and
a quadratic URL search (33 seconds for 270 KB of repeated URLs; now 11 ms), found because its
fuzzer ran slowly.
Then, at the owner's word, PR #12 was merged by `ci-shipper` once green. The owner started R-013
and chose:
- every free feed on by default;
- a configurable User-Agent with a generic default;
- a daily timer;
- one download of each feed from the development machine, to check formats and terms.

Then, at the owner's word, PR #13 was merged by `ci-shipper` once green, and the owner accepted
D-071. **R-013 is done** (D-071):
- a catalog of 33 feeds;
- `egress`, whose only input is a catalog-built `SourceUrl`, tested with a recording fake network;
- `driveby feeds update|list`, with checked, versioned storage that keeps the last good copy;
- MMDB and range lookups;
- enriched summaries, with p0f OS guesses for captured SYNs;
- `driveby-feeds.service` (exposure 1.1) and its timer.

Found while building it:
- the JA4 database has no free download;
- Azure's ranges have no stable address;
- IEEE refuses a generic User-Agent, so `oui` is off by default;
- Feodo Tracker's list is nearly empty (last updated March 2026).

Every feed parses with no line skipped. Loading them all holds 184 MB (84 MB without the city
database).

The owner also kept the `p0f/p0f` GitHub repository as the source of p0f's signatures (D-071
point 3), and PR #14 recorded that and D-071's acceptance.

Then the owner started R-014. They chose one download of each new feed from the development
machine, and OpenFilters' `internet-scanners` repository, daily, for the research-scanner ranges.
**R-014 is done** (D-072, accepted by the owner the same day):
- a YAML rule format, matched in linear time (`regex`, Aho–Corasick), read with `serde-saphyr`
  under enforced budgets;
- 88 rules across every category a rule can give, each with examples that `cargo test` runs, and
  local rules in `<data_dir>/rules/` with `override: true`;
- one category per record, in the order identity, rules, Nuclei, AI agents, then `scan-only` or
  `unknown`; rule matches, tags, CVEs, and KEV marks are kept beside it;
- five new feeds (38 in all):
  - `nuclei`, an index of the HTTP templates' request paths, built at download;
  - `scanners`, from OpenFilters;
  - `uap-core`, `crawler-agents`, and `ai-robots`, for user-agent families;
- first-seen sets in `state/seen/`, and bursts in hour rollups;
- `driveby rules list|test|coverage` and `dump --filter`;
- DriveBy's own tar reader, with a new fuzz target (`parse_tar`).

Found while building it:
- `crawler-user-agents` lists HTTP libraries (curl, python-requests) as crawlers, so uap-core names
  families before it, and only ai.robots.txt's agents affect the category;
- 3 or fewer templates per path keeps Nuclei's generic paths (`/`, `/login`) out of the index;
- a rule costs little: about 6 µs per HTTP record for the whole pack.

Then the owner started R-015. They chose:
- browser tests in all three engines;
- a basic `driveby report` now;
- several styles with dark and light selectors in the report, dark the default;
- sections without data hidden.

**R-015 is done** (D-073, accepted by the owner the same day):
- `driveby report [PERIOD] [--standalone] [--out]`: it reads rollups where whole and segment
  summaries for the rest, compares with the previous period, and keeps the data under its budget;
- a summary `cube`, so the category, place, port, protocol, and source-type filters are exact;
- the report UI: every section of spec 12 that has data, the request viewer and source profiles
  in a side panel, filters in the URL fragment, CSV export, and three styles in dark and light;
- the CSP settled at `script-src 'self'` (hashes for standalone pages);
- the report corpus, and Playwright's safety, function, and axe-core tests, run by `cargo xtask ui`
  and CI.

Found while building it:
- the minifier wrote a NUL separator as a raw byte, which broke a standalone page's script hash;
  a test now refuses NUL, CR, and `<script` in the bundle;
- ECharts reads `process.env.NODE_ENV`, so the build defines it;
- the viewer's header policy would block a standalone page's inline script, so standalone pages
  are for sending, not for the served folder;
- ECharts' Apache-2.0 NOTICE text now travels in every report's credits;
- sealing fails with "Invalid argument" on ecryptfs, which has no no-replace rename (the corpus
  is now built in the temporary folder, not under `target/`). A data folder there would never
  seal; `driveby init` and `config check` could test for it (a candidate for R-016 or later).

At the owner's word, `ci-shipper` merged PR #16 once CI was green; WebKit passed its first
run there. Then the owner started R-016. They chose to keep run reports for 7 days, and an index
built by the report's own UI.

**R-016 is done** (D-074, accepted by the owner the same day):
- `driveby run` writes:
  - a run report when something new arrived;
  - closed calendar periods, oldest first, at most 100 a run;
  - the rolling windows;
  - the manifest and the index.

  It writes only what every sensor's summaries complete, then deletes old run reports and unused
  UI files.
- links from each report to the index and to the report before it, as relative paths checked
  twice;
- the index: rolling cards with trend lines, a month calendar of days, period tables, and recent
  runs;
- outages, from a new `sensor` series of minutes up: shaded on the timeline and told in the tale;
- `driveby schedule`, `driveby-run.service` and its timer (exposure 0.2), and checks for
  `[reports]` values.

Found while building it:
- the hour a clock is turned back happens twice, so hourly reports there carry the offset in
  their names;
- a page never links forward to a report that may not come, so "Next" appears only when that
  report already existed;
- as a container's PID 1, `driveby schedule` would ignore SIGTERM, so the compose file will set
  `init: true`.

At the owner's word, `ci-shipper` merged PR #17 once CI was green, and the owner installed
`libavif16`, so the local gate runs all three browsers again. Then the owner asked for R-017 to
R-019, to finish the reporting while away, with a report of the decisions at the end.

**R-017 is done** (D-075, accepted by the owner the same day):
- `driveby run` writes redacted copies of the run, calendar, and rolling reports to
  `published/`, without network: the sensor's addresses become `sensor`, sources are cut to their
  networks, credentials are masked, links defanged, and each edit is shown;
- `driveby publish` and `driveby-publish.service` send them with rsync over SSH, git (one commit a
  day), or S3 (DriveBy's own request signing, checked against Amazon's examples);
- the Caddyfile for the viewer, on port 9443.

Found while building it: the viewer's planned port, 8443, is one the default listener records,
so the default moved to 9443 and `config check` warns of a clash. Caddy isn't installed here, so
the Caddyfile is checked only by a test of its policy, and SSH publishing only up to the command
line (rsync and git were tested against local folders).

**R-018 is done** (D-076, accepted by the owner the same day):
- `driveby prune [--dry-run]`, run after every `driveby run`, deletes raw hours only once they
  are sealed and summarized: by `[retention] raw`, and above the hard limit, oldest first down to
  the soft limit, but never the newest day;
- the soft limit warns in the run's log and in the local run and rolling reports;
- `driveby reprocess --from --to` summarizes again with the current feeds and rules, keeping what
  was new, and rewrites the rollups and the reports over the period.

Found while building it: this machine's disk is 98 % full. The first test run deleted every raw
hour for the budget, which is why the budget now keeps the newest day, and why the tests set
size limits.

**R-019 is done** (D-077, accepted by the owner the same day):
- every context counts sources that can't be real on the internet; behind a router, a report
  says when the router rewrites source addresses;
- in LAN context, summaries count internal and external arrivals, the LAN's hosts with their MAC
  addresses and makers (the `oui` feed), and their discovery chatter;
- the report's "The LAN" section puts outside traffic first, raises hosts that scan, try logins,
  reach for SMB or RDP, or send exploits, and lists the chatter as the normal noise it is;
- new hosts and services appear in "What's new"; published copies leave the hosts out.

**With R-019, the reporting requirements (R-010 to R-019) are all built.**

The owner accepted D-075 to D-077, and `ci-shipper` merged PR #18 once CI was green. Before that,
the local gate's index test failed after 21:00 UTC: the corpus's twenty hours then all fell on the
open day, so no day had closed. The corpus now always starts before the last UTC midnight.

Then, before R-020, the owner raised routers that forward a public port to a different local one
(the internet's 22 to the sensor's 922). **Port forwards are done** (D-078, accepted; the owner
chose the names `public` and `local`, and one listing in the network section):
- `[[network.forward]]` (`public`, `local`, `protocol`; ports or ranges), checked by `config
  check`;
- the listener chooses a forwarded port's banner by its public port; the sensors still record the
  local one;
- the reporter counts what came through a forward at its public port before anything reads it
  (port tables, scans, the rules, the "unexpected protocol" check, samples, `dump --filter`); in
  LAN context only traffic from outside the LAN;
- the network section lists the forwards with their arrivals; published copies leave the local
  ports out.

Then GitHub turned off Actions for the owner's account ("Actions has been disabled for this
user", 2026-12-19, about 22:30 UTC, with no notice), so PR #19's CI never ran. At the owner's
word, PR #19 was merged into `main` with only the local gate (which passed on its last commit),
and Dependabot's PRs #3 (three Actions) and #4 (TypeScript 6.0.3 to 7.0.2 in `ui/`) were closed
untested; Dependabot opens them again on its next run. The local gate, run after 00:00 UTC, also
caught `publish` choosing whether to amend by the last commit's clock date while its test pinned
the day; it now goes by the day named in the commit's message, which DriveBy writes itself.

**First, when work resumes:** once GitHub turns Actions back on, run a full CI build of `main`
(both architectures, the static builds, CodeQL) before anything else, since port forwards (D-078)
reached `main` without one. Then take Dependabot's fresh PRs through CI.

**Next:** Phase 3 (release), starting with R-020 (fuzzing in CI), once Actions is back and GitHub
Support has said whether continuous fuzzing on a public repository is welcome.

Waiting on the owner:
- GitHub Support, to turn Actions back on for the account.
- Caddy was never run here (the viewer's Caddyfile is checked only by a test of its policy), and
  SSH publishing was tested only up to its command line; both want a try on a real host.

Earlier sessions are in [session-log.md](session-log.md). At the end of a session, the entry above
moves there (newest first) and is replaced by the new one.

---

## Phase 0: Bootstrap

### R-001 — Publish the repository on GitHub
- **Status:** Done (2026-12-18): <https://github.com/richarddlarson/driveby>, public, with the
  details, merge settings, and security settings of spec 04 applied.
- **Steps:**
  1. Add the remote (`git remote add origin https://github.com/richarddlarson/driveby.git`) and push
     `main` (with `DRIVEBY_CI_AGENT=1`, spec 04 §CI hand-off step 6).
  2. Make the repository public (`gh repo edit --visibility public --accept-visibility-change-consequences`),
     set the description and topics (spec 04 §Repository protection), turn off the wiki and projects,
     turn on discussions; merge commits only, delete merged branches automatically.
  3. Turn on private vulnerability reporting, Dependabot alerts and security updates, and secret
     scanning with push protection. (Rulesets wait for R-003, when CI check names exist.)
- **Done when:** the repository is public and shows the README, license, and community files.

### R-002 — Workspace skeleton and tooling
- **Status:** Done (2026-12-18; D-047 to D-051). The workspace, every crate of spec 05 §1 except
  `driveby-emulate` (R-025), the sensors' option parser, the `driveby` command with every command of
  spec 13 §2 (each says which roadmap item builds it), `cargo xtask gate` and `ui`, Node.js 24 LTS,
  and the report UI scaffold with its first committed bundle. No local git hook (step 4).
- **Steps:**
  1. `rust-toolchain.toml` (1.100.1; `rustfmt`, `clippy`; targets `x86_64-unknown-linux-musl` and
     `aarch64-unknown-linux-musl`), the workspace `Cargo.toml` (members `crates/*` and `xtask`;
     edition 2024; `publish = false`; shared lints as tmdu's D-035: `unsafe_code = "deny"` (allowed
     only in the `sys.rs` modules named in spec 17 §3), clippy `all` and `pedantic`,
     `unwrap_used = "deny"`), the release profile (LTO, one codegen unit, `panic = "abort"` for the
     sensors, stripped), `deny.toml`, `clippy.toml` (the disallowed methods of spec 10 §5 and 12 §6),
     `.cargo/config.toml` (`--remap-path-prefix`).
  2. Empty crates per spec 05 §1 with `--version`/`--help`, and `cargo xtask gate`.
  3. Install Node.js 24 LTS in the owner's account; scaffold `ui/` (Vite, Svelte, TypeScript, ESLint
     with the HTML ban, Vitest) and `cargo xtask ui`; commit the first `ui/dist/`.
  4. Add `.githooks/` only if a local hook proves useful (tmdu's installs its app; DriveBy's sensors
     aren't run locally, so none is planned).
- **Done when:** the gate passes locally with every crate present.

### R-003 — CI and repository protection
- **Status:** Done (2026-12-18; D-052). `ci.yml`, `codeql.yml`, `scorecard.yml`, and `dependabot.yml`
  merged as PR #2, all green on their first run (CI 0:43–1:49 per job). The rulesets of spec 04 are
  in place: "Protect main" (pull requests and merge commits only, the three checks of D-052
  required, no force-push or deletion, admin bypass only through a pull request), and the two
  release-tag rulesets. Actions must be pinned to commit SHAs.

### R-004 — `driveby-record` and `driveby-config`
- **Status:** Done (2026-12-18; D-053, D-054, D-055). Spec 09 §2–4, 13 §3. The event types and their
  generated JSON Schema, segment names (with restart numbers) and UTC time arithmetic, the writer
  and the reader, the configuration's types, presets, value syntaxes, and validation, the annotated
  template, and fuzz targets for the reader, the configuration, and segment names.

### R-005 — `driveby-listen`, silent mode
- **Status:** Done (2026-12-18; D-056). Spec 06 §1–2, §5–7. TCP and UDP ports, every limit,
  `conn`/`dgram`/`stats`/`limits`/`sensor` events, shutdown. Integration tests run the program on
  local ports with synthetic hostile traffic: exact bytes for every payload, close reasons, byte
  and time limits, per-source and rate limits, UDP never answered (including amplification probes),
  shutdown, exit codes, and a flood within memory (spec 19 §4). Banner ports behave as silent until
  R-006.

### R-006 — Banner mode and TLS termination
- **Status:** Done (2026-12-18; D-057). Spec 06 §3–4. Presets, framing-driven replies, greetings,
  TLS auto-detection with raw handshake capture, `rustls` termination with TLS state counted
  against memory. Tests: the scripts as unit tests; real plain and TLS 1.2/1.3 clients, broken and
  oversized handshakes, an ALPN mismatch, `tls = "off"`, certificate errors, and a TLS flood
  (spec 19 §4). Writing the certificate moved to `driveby init` (R-010); the tests make their own.

### R-007 — Hardening and systemd units
- **Status:** Done (2026-12-18; D-058). Spec 17 §3, 16 §2. `driveby-harden` (account switch,
  capabilities, `no_new_privs`, limits, Landlock, seccomp allowlists per program) applied by the
  listener after binding; `deploy/systemd/driveby-listen.service` (exposure 1.5) and `cargo xtask
  units`; the sandbox proof (12 probes) and the filter's rules run in a BPF interpreter; CI runs
  the listener's tests against the static musl builds. The capture unit and allowlist come with
  R-008, the reporter's units with its commands.

### R-008 — `driveby-capture`
- **Status:** Done (2026-12-18; D-059). Spec 07 §2. `AF_PACKET` sockets filtered before binding,
  the BPF filter builder (rule tests, a property test against a reference, and the kernel in a
  namespace), the pcapng writer, kernel drop statistics, `capture-stats`, the seccomp list, and
  `deploy/systemd/driveby-capture.service` (exposure 1.4).

### R-009 — All-ports mode and `driveby firewall`
- **Status:** Done (2026-12-18; D-060). Spec 07 §3. The nftables table (`driveby firewall
  apply|remove|show`), the catch-all port with `SO_ORIGINAL_DST` and presets by original port, the
  lock-out guards (the SSH session's port, and services the redirect would take over), and
  `deploy/systemd/driveby-firewall.service` (exposure 1.1).

## Phase 2: The reporter

### R-010 — `driveby` command skeleton: init, config, status, dump
- **Status:** Done (2026-12-18; D-061). Spec 13 §2. `driveby init` (three questions; refuses
  without the accounts and prints the commands; the configuration, the folders with their owners
  and modes, and a `localhost` ECDSA P-256 certificate whose key is `0600` and owned by
  `driveby-sensor`), `config check|show`, `status` (`--json`), and `dump` (`--json`; payloads
  escaped). Matching the run timer to the segment length moves to R-016; `dump --decode` and
  `--filter` to R-012.

### R-011 — Sealing, summaries, and rollups
- **Status:** Done (2026-12-18; D-062). Spec 09 §5–6. `driveby seal`, and `driveby run`'s first
  steps (seal, summarize, roll up) under the run lock; summary format 1 with what the raw records
  hold (protocols, enrichment, and categories join with R-012 to R-014); hour, day, and month
  rollups; the `HyperLogLog` and top-K types with property tests; safe handling of `raw/`; tamper
  detection as sealed files are read.

### R-012 — Parsers and protocol identification
- **Status:** Done (D-070). Spec 11 §2–5. HTTP, TLS and JA4, SSH and HASSH, pcapng and
  packet headers, identifiers for 35 protocols, payload extraction; a fuzz target and a property
  test each; JA4 and HASSH match their authors' published examples. Summaries gained the parsed
  dimensions, SYN-only scans, and scanner tells; `dump --decode` works. Left for later: the OS
  guess and user-agent families (R-013), fuzzy hashes and the packet-to-connection join (R-014),
  `dump --filter` (R-014).

### R-013 — Feeds and offline enrichment
- **Status:** Done (2026-12-19, D-071). Spec 10 §2, §5. The feed catalog, `egress`, MMDB and range
  lookups, the license and attribution data for each feed (spec 15 §3). The YAML and pattern
  feeds (research scanners, Nuclei, `uap-core`, crawler user-agents) moved to R-014.

### R-014 — Rule pack, classification, and novelty
- **Status:** Done (2026-12-19, D-072, accepted). Spec 11 §6–7; the research-scanner ranges come
  from the OpenFilters feed (the owner's choice), not `rules/scanners.yaml`. Planned as: the rule format and its YAML parser (a decision), the first rule
  pack (every category), Nuclei and KEV mapping, first-seen sets, burst detection,
  `driveby rules coverage`; and the feeds R-013 left for it (D-071): research-scanner ranges
  (`rules/scanners.yaml`), Nuclei templates, `uap-core`, `crawler-user-agents`, `ai.robots.txt`.

### R-015 — The report UI
- **Status:** Done (2026-12-19, D-073, accepted); with a basic `driveby report`. Spec 12 §3, §5–6. Every section, the request viewer, filters, the CSP settled
  with the browser tests, the safety test.

### R-016 — Report periods, the index, and scheduling
- **Status:** Done (2026-12-19, D-074, accepted); run reports kept 7 days and the index in the
  report's UI (the owner's choices). Spec 12 §2, §4; 13 §2. Run, calendar, rolling, and custom reports; the
  index; the timers; `driveby run`'s lock.

### R-017 — Publishing and the viewer
- **Status:** Done (2026-12-19, D-075, accepted). Spec 12 §7–8. rsync, git, and S3; the
  redacted copies; `driveby-publish.service`; the Caddyfile (port 9443).

### R-018 — Retention, the disk budget, and reprocessing
- **Status:** Done (2026-12-19, D-076, accepted). Spec 09 §7, §6. `driveby prune`, the prune step
  of `driveby run`, the soft-limit notes, and `driveby reprocess`.

### R-019 — LAN context
- **Status:** Done (2026-12-19, D-077, accepted). Spec 07 §5, 11 §8. The owner: "the reporting portion of the app would know
  that this is inside a LAN and would then be able to further characterize traffic with that context
  in mind." Address classes, the SNAT check, the LAN's hosts, makers, chatter, lateral movement,
  and outside-in first.

## Phase 3: Release

### R-020 — Fuzzing in CI (ClusterFuzzLite)
- **Status:** Planned. Spec 18 §3. Fuzz targets are written with each parser (R-004, R-012); this
  item runs them on every pull request (short) and in a nightly batch, as tmdu does.

### R-021 — `.deb` packages and tarballs
- **Status:** Planned. Spec 16 §1–2. The users, folders, units, and the config template; `amd64` and
  `arm64`.

### R-022 — Container image and compose file
- **Status:** Planned. Spec 16 §3.

### R-023 — Release pipeline and the first beta
- **Status:** Planned. Spec 16 §5–6. Tag-triggered builds, `SHA256SUMS`, attestations, SBOM, GHCR
  image, a draft release whose notes come from the CHANGELOG (as tmdu's D-082).

### R-024 — Raspberry Pi and small-VPS validation
- **Status:** Planned. Spec 19. Measure the targets on a Raspberry Pi 4 and a 1 vCPU / 512 MiB VPS.

## Phase 4: Depth

### R-025 — `driveby-emulate`
- **Status:** Planned (D-065). Spec 08. SSH and Telnet login prompts first; logins fail by default,
  with a fake shell as an option per emulator, off by default.

### R-026 — Keyed sources
- **Status:** Planned. Spec 10 §3. MaxMind, IPinfo, GreyNoise, AbuseIPDB, abuse.ch; later
  VirusTotal and Spur.

### R-027 — Active lookups
- **Status:** Planned. Spec 10 §4. RDAP (on by default), Team Cymru, Shodan InternetDB; the DNS
  client decision.

### R-028 — Suricata as an offline analyzer
- **Status:** Idea. D-031.

### R-029 — Report comparisons and trends
- **Status:** Idea. Comparing any two periods side by side; long-term trends per source type and
  category on the all-time report.

## Backlog (ideas)

### R-030 — Alerts
- **Status:** Idea. Notify (email, ntfy, a webhook) when something new and severe appears. Out of
  scope for 1.0.

### R-031 — Several sensors in one report
- **Status:** Idea. Pull other sensors' summaries (rsync) and report across them; the folder schema
  already names each sensor (D-017).

### R-032 — Project website with a demo report
- **Status:** Planned (D-069). A GitHub Pages site once reports exist, showing the demo report
  built from synthetic traffic.

### R-033 — Blocklist export
- **Status:** Idea. Export the period's malicious sources as a plain list or nftables set for other
  machines to use.

### R-034 — AI-written narrative
- **Status:** Idea. An optional narrative from a language model, given only the summary's numbers
  (never raw traffic, which could carry prompt injection); D-041 keeps the template narrative as
  the default.

### R-035 — Sharing with the community
- **Status:** Planned (D-064). Opt-in submission to DShield, AbuseIPDB, or GreyNoise: off by
  default, each destination enabled on its own, with what it is sent documented.

### R-036 — Reverse DNS
- **Status:** Planned (D-063). `[lookups] ptr`, off by default; only through a public resolver;
  names shown as claimed. (The setting and its check exist; the lookups come with this item.)
