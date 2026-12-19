# DriveBy

[![CI](https://github.com/richarddlarson/driveby/actions/workflows/ci.yml/badge.svg)](https://github.com/richarddlarson/driveby/actions/workflows/ci.yml)
[![CodeQL](https://github.com/richarddlarson/driveby/actions/workflows/codeql.yml/badge.svg)](https://github.com/richarddlarson/driveby/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/richarddlarson/driveby/badge)](https://scorecard.dev/viewer/?uri=github.com/richarddlarson/driveby)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A hardened honeypot sensor for Linux that records drive-by traffic and turns it into beautiful,
interactive reports.**

Put a server on the internet and, within minutes, strangers start knocking: research scanners,
search and AI crawlers, botnets trying default passwords, and exploit kits testing every
vulnerability ever published. DriveBy opens the ports you choose, **serves nothing**, and records
everything that arrives, in full detail. A separate reporter then works out who sent it (where in
the world, which network, which known scanner or crawler), what it was (which protocol, which
attack, which CVE, which tool), and what was new, and writes static HTML reports that tell the story
for any period from five minutes to everything ever collected.

> **Status: design stage.** The complete specification is in [`spec/`](spec/README.md); the code is
> being built in the order of the [roadmap](spec/14-roadmap.md). Nothing is ready to install yet.

## How it works

```
 internet / LAN ──▶ driveby-listen   (your chosen ports: records bytes, TLS handshakes, timing)
                    driveby-capture  (optional: every packet that knocks, including SYN-only scans)
                          │
                          ▼  time-partitioned segments, compressed every 5 minutes
                    /var/lib/driveby/raw/<sensor>/YYYY/MM/DD/HH/…
                          │
                          ▼  driveby run (every 5 minutes, on a timer)
          parse → identify protocols → enrich (geo, network, scanners, crawlers, blocklists)
                → classify (exploits + CVEs, credentials, malware, recon, bots) → what's new
                          │
                          ▼
                    reports/  ── static HTML: last hour, day, week, month, all time, any span
```

- **The internet-facing part does nothing but record.** It is written in Rust, parses nothing, never
  connects out, never answers UDP, and runs as an unprivileged user inside Landlock, seccomp, and
  systemd sandboxes, with a hard limit on everything an attacker can make bigger
  ([security](spec/17-security.md)).
- **Configurable depth.** Listen on chosen ports only, add passive packet capture (the default), or
  answer on every TCP port. Per port, stay silent, send realistic banners and complete TLS handshakes
  (the default), or (later) emulate a login.
- **Works where you put it.** A VPS with a public address, a container, a home server or Raspberry
  Pi behind port forwarding, or inside your LAN to watch local traffic, where the reports understand
  they are looking at a LAN.
- **Private by default.** Enrichment uses free datasets downloaded to the box. Optional services
  that need a key, and lookups at neutral services such as the regional internet registries, are
  your choice. DriveBy never contacts anything the traffic itself names or controls.
- **Reports that are safe to open.** Attackers' bytes are shown as text, never rendered; reports load
  nothing from the internet and work from a plain folder or any static web host.

## Running a honeypot responsibly
Use a dedicated machine or VM with nothing valuable on it. Recording traffic sent to your own machine
is generally lawful, but source addresses can be personal data in some places, so think before
publishing reports. DriveBy never "hacks back". More in [spec 17 §6](spec/17-security.md).

## Documentation
- [The specification](spec/README.md): requirements, decisions, and the design of every part.
- [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) ·
  [Code of conduct](CODE_OF_CONDUCT.md)

## License
[MIT](LICENSE). Datasets that DriveBy downloads on your machine have their own licenses, and the
reports credit them ([spec 15](spec/15-licensing-and-sbom.md)).
