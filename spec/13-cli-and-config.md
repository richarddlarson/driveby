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
driveby config show               Print the effective configuration (secrets masked).

driveby run                       What the timer runs: seal → summarize → roll up → report → publish → prune.
driveby schedule                  A foreground loop that runs `driveby run` after each segment and the feed
                                  update daily (for containers, where there is no systemd timer).
driveby seal                      Compress and verify closed segments (spec 09 §5).
driveby report [PERIOD]           Build a report now. PERIOD is --last <duration> | --from <time> --to <time>
                                  | --period <unit> --at <time>. Options: --standalone, --out <path>.
driveby publish                   Run the publish step now.
driveby prune [--dry-run]         Apply retention and the disk budget (spec 09 §7).
driveby reprocess --from --to     Rebuild summaries and reports for a period with current feeds and rules.

driveby feeds update [NAME…]      Download feeds (the daily timer runs this).
driveby feeds list                Each feed: enabled, version, age, license, size.

driveby firewall apply|remove|show    Manage the all-ports redirect table (spec 07 §3). Needs root.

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
and the command says so if it rounded.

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
# lan_ranges = ["10.0.0.0/8", "192.168.0.0/16", "fd00::/8"]
# [[network.host]]
# name = "printer"
# mac = "00:11:22:33:44:55"

[storage]
data_dir = "/var/lib/driveby"
segment = "5m"                       # 1m | 5m | 10m | 15m | 30m | 60m (D-015)

[retention]
raw = "forever"
soft_limit = "80%"
hard_limit = "90%"
run_reports = "14d"

[listen]
addresses = ["0.0.0.0", "::"]
default_response = "banner"          # banner | silent (D-010)
tls_certificate = "/etc/driveby/tls/cert.pem"
tls_key = "/etc/driveby/tls/key.pem" # readable by driveby-sensor only
# Limits (spec 06 §5); defaults shown
max_connections = 4096
max_connections_per_source = 32
rx_cap = "64KiB"
idle_timeout = "15s"
total_timeout = "60s"

[[listen.port]]
port = 80
protocol = "tcp"
# response = "silent"                # overrides default_response
# preset = "http"                    # default: by port number (spec 06 §4)

[[listen.port]]
port = 123
protocol = "udp"                     # recorded only, never answered

[listen.catch_all]                   # used only with all-ports-and-capture
port = 65000

[capture]
enabled = true                       # can be off even in ports-and-capture (D-009)
interfaces = []                      # empty: the default route's interface
snaplen = 256
max_packets_per_second = 20000

[reports]
dir = "/var/lib/driveby/reports"
time_zone = "UTC"                    # IANA name, e.g. "America/Chicago" (D-040)
calendar = ["1h", "day", "week", "month", "year"]
rolling = ["1h", "24h", "7d", "30d", "all"]
max_data = "2MB"

[feeds]
disabled = []                        # feed names from `driveby feeds list`

[lookups]
rdap = true                          # spec 10 §4
cymru = false
shodan_internetdb = false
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
```

Validation includes: ports in range and claimed once; the catch-all port not also listed; the
viewer's port not recorded; `total_timeout` shorter than one segment; limits within sane bounds; the
segment length one of the allowed values; key files existing with mode `0600` or `0640` and the
right owner; the TLS key readable only by `driveby-sensor`; time zone known.
