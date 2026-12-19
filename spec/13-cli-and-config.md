# 13 — Commands and Configuration

Decisions: D-029 (one TOML file), D-032 (scheduling), D-025 (firewall), D-039 (safe output).

## 1. The sensors
The sensors take almost no options; everything is in the configuration file.

```
driveby-listen  [--config <path>] [--check]
driveby-capture [--config <path>] [--check]
driveby-emulate [--config <path>] [--check]      (later, R-025)
```

`--config` defaults to `/etc/driveby/driveby.toml` (or `$DRIVEBY_CONFIG`). `--check` validates the
configuration for that program and exits. `--version` and `--help` as usual. Exit codes: spec 06 §7.

## 2. `driveby`
```
driveby init                      Create the configuration, folders, and TLS certificate (asks a few questions;
                                  --yes takes the defaults). Never overwrites an existing file.
driveby config check              Validate the configuration for every program; explain each problem.
driveby config show               Print the effective configuration, defaults included.

driveby run                       What the timer runs: seal → summarize → roll up → report → publish → prune.
driveby schedule                  A foreground loop that runs `driveby run` after each segment and the feed
                                  update daily (for containers, where there is no systemd timer).
driveby seal                      Compress and verify closed segments (spec 09 §5).
driveby report [PERIOD]           Build a report now. PERIOD is --last <duration> | --from <time> --to <time>
                                  | --period <unit> --at <time> (default --last 24h). Options:
                                  --standalone, --out <path>. Writes custom/<from>_<to>.html and
                                  prints its path; exit 1 if nothing is summarized yet (D-073).
driveby publish                   Send the published copies to the [publish] target (spec 12 §7).
driveby prune [--dry-run]         Apply retention and the disk budget (spec 09 §7).
driveby reprocess --from --to     Rebuild summaries and reports for a period with current feeds and rules.

driveby feeds update [NAME…]      Download feeds (the daily timer runs this).
driveby feeds list                Each feed: enabled, version, age, license, size.

driveby firewall apply|remove|show    Manage the all-ports redirect table (spec 07 §3). Needs root
                                      or CAP_NET_ADMIN; apply refuses (exit 2) what would lock
                                      the owner out.

driveby status                    Sensors running?, last segment per source, last run, drops, disk use,
                                  feed ages, warnings. --json for monitoring.
driveby dump [PERIOD] [--decode] [--json] [--filter <expr>]
                                  Print records safely (control characters escaped, D-039).
driveby rules list|test <file>|coverage
                                  The rule pack: list rules, test a rule file against fixtures,
                                  show the most common unclassified payloads.

driveby --credits                 Third-party licenses and data attributions (spec 15 §4).
driveby completions <shell>       Shell completions.   driveby --version, --help.
```

Times are RFC 3339 (`2026-12-18T14:00Z`) or a date in the report time zone (`2026-12-18`); durations
are `15m`, `6h`, `3d`, `2w`, `1mo`, `1y`. Every report period is rounded out to segment boundaries,
and the command says so if it rounded; `dump` instead keeps the events whose own time is inside the
period.

**As built (R-010, D-061).** `init` asks the capture level, the network context, and the report
time zone; refuses, printing the `useradd` commands, when an account is missing; and writes the
configuration, the folders, and a `localhost` certificate, never replacing a file or changing an
existing folder. `config check` adds this machine's checks to loading: the accounts, the TLS files
and the key's mode and owner, the capture's interfaces, and the time zone. `status` shows, per
sensor and source, whether it is recording, the last minute's counters, disk use, and warnings.
`dump` shows the last 15 minutes by default: one line per event in the report time zone, then the
first 512 payload bytes, escaped; `--json` shows everything, ASCII only. `--decode` (R-012, D-070)
adds what the parsers found under each connection and datagram (with `--json`, a `decoded` object)
and shows packet captures one packet per line; without it they are only counted. `--filter EXPR`
(R-014, D-072) keeps the connections and datagrams that match rule conditions written as YAML
(`'protocol: http'`, `'{port: [22, 2222], payload_empty: false}'`); packets are then counted, not
shown, and a filter that isn't valid is a configuration error (exit 2).

**As built (R-011, D-062).** `driveby run` takes the lock, seals, summarizes, and rolls up; it says
what it did, writes `state/last-run.json` for `status`, and exits with 1 if a file couldn't be
sealed or a sealed file was changed. Reports, publishing, and pruning join it with R-016 to R-018.
`driveby seal` runs the seal step alone. `dump` reads sealed files as well as open and closed
ones.

**As built (R-013, D-071).** `driveby feeds update [NAME…]` downloads what is due (or what is
named), one line per feed: `downloaded <version> (<size>, <entries> entries)`, `unchanged`, `not
due`, `turned off in the configuration`, or `failed: <why>`. It exits 1 if any failed, and 3 if
another update holds `state/feeds.lock`. `driveby feeds list` prints a table: feed, on, version,
age, size, entries, license. Both warn about unknown names in `[feeds] disabled` and `enabled`.

**As built (R-014, D-072).**
- **`driveby rules list`** prints one line per rule: id, category, severity, title, CVEs and
  ATT&CK techniques, and the file a local rule came from. Then it prints the count and the pack's
  version. It exits 1 if a file in `<data_dir>/rules/` has problems, and names them.
- **`driveby rules test FILE`** compiles each rule in the file and runs its examples (the
  fixtures). It prints `ok` or `FAIL` per rule, and exits 1 on any failure. A rule without
  examples fails, and so does one with a built-in rule's id unless it says `override: true`.
- **`driveby rules coverage`** reads the last week's hour rollups of every sensor. It prints how
  many records were `unknown`, the ports with the most, and the 20 most common unknown payloads by
  hash, each with an escaped sample when one was kept.

**As built (R-016, D-074).**
- **`driveby run`** now writes the reports that are due, the manifest, and the index, and deletes
  run reports older than `keep_runs`. Its line adds `N reports`, and the old run reports deleted.
- **`driveby report --period UNIT --at TIME`** writes that calendar period's report where the run
  would put it. The command adds what it writes in the reports folder to the manifest and the
  index. It waits up to two minutes for a run that is writing reports; after that it exits 3.
- **`driveby schedule`** runs `driveby run` 20 seconds after each segment boundary, and the feed
  update at start and then daily, at a minute fixed by the sensor's id.
- **Configuration:** `[reports] calendar`, `rolling`, and `keep_runs` are checked when the
  configuration is read.

**As built (R-017, D-075).**
- **`driveby run`** also writes the published copies when `[publish] target` is set (spec 12 §7),
  without any network.
- **`driveby publish`** sends them: `driveby publish: rsync: 12 files sent`, `git: committed and
  pushed to main`, or `s3: 3 files uploaded, 1 deleted`. It exits 2 when publishing is off, 3 when
  another publish holds `state/publish.lock`, and 1 when sending failed. `driveby status` shows the
  last publish.
- **`driveby schedule`** publishes after each run when a target is set.
- **`driveby config check`** checks the publishing key files (there, readable only by their
  owner, `driveby`'s), and warns when the listener records the viewer's port.

**As built (R-018, D-076).**
- **`driveby run`** prunes after writing its reports (spec 09 §7). Its line adds `N raw hours
  pruned (size)`, and the soft limit prints as `driveby run: warning: …` without failing the run.
- **`driveby prune [--dry-run]`** takes the run lock (exit 3 if held). It lists each hour deleted
  (or that would be): sensor, local start, size, and why. Then `driveby prune: deleted 12 raw
  hours (3.4 GiB): 4 older than retention.raw, 8 for the disk budget`.
- **`driveby reprocess --from TIME --to TIME`** takes the run lock (exit 3), and exits 2 for times
  it can't read or `--from` not before `--to`. It prints `driveby reprocess: N segments
  summarized again (M kept as they were: their raw data was pruned), R rollups, W reports`.
- `driveby status` adds `pruned N raw hours` to the last run's line.

**Output.** Everything printed to a terminal passes through one sanitizer that escapes control
characters, bidirectional overrides, and invalid UTF-8 (D-039). `--json` outputs are JSON with the
same escaping. Exit codes: 0 success; 1 failure; 2 configuration error; 3 another run holds the lock
(`driveby run` only: exits quietly with 0 when called by the timer with `--quiet-if-locked`).

**Scheduling (D-032).** systemd: `driveby-run.timer` fires at `*:00/5:20` (20 seconds after each
5-minute boundary; `driveby init` matches it to the segment length), `driveby-feeds.timer` daily at a
random minute. In containers, the reporter container runs `driveby schedule`, a foreground loop
doing the same (spec 16 §3).

## 3. The configuration file (D-029)
`/etc/driveby/driveby.toml`, owned by root, readable by both users (it contains no secrets: keys
live in `key_file`s). Unknown keys are errors. The annotated template is
`deploy/config/driveby.toml`; the main sections:

```toml
[sensor]
id = "vps1"                          # names the data folders (spec 09 §1)
capture_level = "ports-and-capture"  # ports-and-capture | ports-only | all-ports-and-capture (D-009)
exclude_ports = [22]                 # never captured or redirected (the owner's own access)
exclude_sources = []                 # addresses or ranges never captured (e.g. the owner's IP)

[network]
context = "internet"                 # internet | forwarded | lan (D-011)
# lan_ranges = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7",
#               "fe80::/10"]                    # the default (R-019)
# [[network.host]]
# name = "printer"
# mac = "00:11:22:33:44:55"           # or address = "192.168.1.20"
# [[network.forward]]                 # a router's port forward (D-078)
# public = 22                         # on the router; a range: "10000-10100"
# local = 922                         # on this machine; as many ports as public
# protocol = "tcp"                    # tcp | udp | both

[storage]
data_dir = "/var/lib/driveby"
segment = "5m"                       # 1m | 5m | 10m | 15m | 30m | 60m (D-015)
min_free_disk = "1GiB"               # or a percentage; below it, sensors drop payload bytes

[retention]
raw = "forever"
soft_limit = "80%"
hard_limit = "90%"

[listen]
addresses = ["0.0.0.0", "::"]
default_response = "banner"          # banner | silent (D-010)
tls_certificate = "/etc/driveby/tls/cert.pem"
tls_key = "/etc/driveby/tls/key.pem" # readable by driveby-sensor only
threads = 0                          # 0: one per CPU, at most 4
# Limits (spec 06 §5); defaults shown; the template lists every one
max_connections = 4096
max_connections_per_source = 32
rx_cap = "64KiB"
rx_max = "4MiB"
idle_timeout = "15s"
total_timeout = "60s"

[[listen.port]]
port = 80
protocol = "tcp"
# response = "silent"                # overrides default_response
# preset = "http"                    # default: by port number (spec 06 §4)
# optional = true                    # skip the port if it can't be bound

[[listen.port]]
port = 123
protocol = "udp"                     # recorded only, never answered

[listen.catch_all]                   # used only with all-ports-and-capture
port = 65000

[listen.preset.smtp]                 # define a preset or replace a built-in one (spec 06 §4)
greeting = '220 mail.example.org ESMTP\r\n'   # escapes: \r \n \t \0 \\ \xNN (single quotes)
framing = "line"                     # http_head | line | chunk
replies = ['250 mail.example.org\r\n', '250 2.0.0 Ok\r\n']
# greet_after = "0s", max_replies = 5, close_after_reply = false, tls = "auto" | "off"

[capture]
enabled = true                       # can be off even in ports-and-capture (D-009)
interfaces = []                      # empty: the default route's interface
snaplen = 256
max_packets_per_second = 20000
rcvbuf = "8MiB"

[reports]
dir = "/var/lib/driveby/reports"
time_zone = "UTC"                    # IANA name, e.g. "America/Chicago" (D-040)
calendar = ["1h", "day", "week", "month", "year"]
rolling = ["1h", "24h", "7d", "30d", "all"]
max_data = "2MB"
keep_runs = "7d"                     # run reports older than this are deleted (D-074)
viewer_port = 9443                   # the viewer's port (spec 12 §8); 0: no viewer

[feeds]
disabled = []                        # feed names from `driveby feeds list`
enabled = []                         # feeds that are off by default, such as "oui"
user_agent = ""                      # sent with downloads; empty: the HTTP library's own
# [[feeds.custom]]: name, url (https), format (address-list, geofeed, prefix-json),
#                   kind (blocklist, cloud, crawler, scanner)

[lookups]
rdap = true                          # spec 10 §4
cymru = false
shodan_internetdb = false
ptr = false                          # reverse DNS, shown as claimed names; needs a public resolver
resolver = "system"                  # or an address, e.g. "9.9.9.9"
top_sources_per_day = 500

[lookups.keys]                       # files readable only by the driveby user
# maxmind = { account_id = 123456, key_file = "/etc/driveby/keys/maxmind" }
# ipinfo = { key_file = "/etc/driveby/keys/ipinfo" }
# greynoise = { key_file = "/etc/driveby/keys/greynoise" }
# abuseipdb = { key_file = "/etc/driveby/keys/abuseipdb" }
# abusech = { key_file = "/etc/driveby/keys/abusech" }

[publish]
target = "none"                      # none | rsync | git | s3 (spec 12 §7)
redact_sensor = true
sensor_addresses = []                # the sensor's public address, if it sits behind NAT
sensor_names = []                    # host names that lead to it
source_addresses = "truncate"        # full | truncate (/24, /48) | hide, in published reports
credentials = "hide"                 # show | hide, in published reports
payloads = "show"                    # show (defanged) | hide, in published reports
noindex = true                       # published pages ask search engines not to index them
# [publish.rsync]: destination (user@host:path or a local path), key_file, known_hosts
# [publish.git]:   remote, branch ("main"), key_file, known_hosts
# [publish.s3]:    endpoint (https://…), bucket, region ("us-east-1"; "auto" for R2), prefix,
#                  path_style (false), key_file (the access key id, then the secret)
```

Sizes are text (`"512"`, `"64KiB"`, `"2MB"`: `KiB`, `MiB`, `GiB`, `TiB` are powers of 1024; `KB`,
`MB`, `GB`, `TB` of 1000), durations are `500ms`, `15s`, `5m`, `6h`, `14d`, `2w`, disk amounts a
percentage (1 % to 99 %) or a size, and ranges `192.0.2.0/24` (host bits must be zero) or a bare
address. `deploy/config/driveby.toml` is the annotated template; a test proves it valid (D-054).

Validation (`driveby-config::validate`, run by every program at start; errors stop it, warnings
are printed) includes: ports claimed once per protocol and not the catch-all port; UDP ports with
no `response` or `preset` (D-010); presets that exist and whose bytes parse (each at most 64 KiB,
at most 32 replies, `greet_after` at most 30 s); `total_timeout` shorter than one segment and
`idle_timeout` from 1 s to `total_timeout`; every limit within bounds (`rx_cap` 1–256 KiB,
`tls_hello_cap` 1–64 KiB, `udp_keep` up to 64 KiB, which keeps every record under the 1 MiB line
limit; `max_connections` up to 1,000,000, `threads` up to 64, `record_queue` 100 to 10,000,000,
`tracked_sources` 1,000 to 10,000,000; bursts at least their rates); a valid sensor id; an
absolute data folder without `.` or `..`; `hard_limit` above `soft_limit`; `snaplen` 64–65,535 and
valid interface names; at most 64 `exclude_ports` and 64 `exclude_sources` (each is a few
instructions of the capture's kernel filter, D-059); a resolver that is `system` or an address, and a
public resolver's address when `ptr` is on (D-063); a warning for
`all-ports-and-capture` in `forwarded` context; the viewer's port not recorded (R-017); publishing
destinations that rsync or git could take for an option or another transport, and key paths that
aren't plain (R-017, D-075); at most 256 `[[network.forward]]` entries, each mapping as many public
ports as local ones, no local or public port forwarded twice for one transport, and the catch-all
port not a forward's local port; warnings for forwards in `internet` context and for local ports
that are excluded or not in `[[listen.port]]` (D-078). Checked where they are used, later: key files existing with mode `0600` or `0640` and the right owner, and
the time zone known (R-010, R-016); the TLS key readable only by `driveby-sensor` (the listener, at
start).
