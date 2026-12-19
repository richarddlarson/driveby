# DriveBy Specification

**DriveBy** is a free, open-source, low-interaction honeypot sensor and traffic reporter for Linux.
It opens one or more ports but serves nothing: it records everything that arrives at those ports
(and, if asked, everything that knocks on any other port) in as much detail as possible. A separate
command-line program then reads those records at regular intervals, characterizes the traffic with
free, open datasets (where in the world it came from, who owns the addresses, which scanners, bots,
crawlers, and attack tools sent it, which known vulnerabilities it tries to exploit), and writes
static, interactive HTML reports that tell the story of that traffic for any period from five
minutes to everything ever collected.

**The rule for this folder:** `/spec` is the single source of truth. If everything else in the
repository were lost, someone should be able to rebuild DriveBy from these documents alone. Every
decision about behavior, data, reports, build, packaging, deployment, security, or development
process is recorded here.

## Document index

| File | Purpose |
|------|---------|
| [00-provenance.md](00-provenance.md) | The project brief the owner gave at kick-off. Never edited. |
| [01-requirements.md](01-requirements.md) | What DriveBy must do: goals, deployments, features, quality targets, and what is out of scope. |
| [02-decisions.md](02-decisions.md) | Decision log: one numbered entry (D-NNN) per decision, with the reasoning. |
| [03-open-questions.md](03-open-questions.md) | Questions not yet answered. Each moves to the decision log once answered. |
| [04-process.md](04-process.md) | How work is done: spec discipline, git, pull requests, the commit gate, and the AI assistant's rules. |
| [05-architecture.md](05-architecture.md) | The programs, the source tree, data flow, process boundaries, and the dependency list. |
| [06-listener.md](06-listener.md) | `driveby-listen`: ports, response modes (silent, banner, TLS), connection limits, and what it records. |
| [07-capture.md](07-capture.md) | `driveby-capture` and the capture levels: passive packet capture, all-ports mode, and network context. |
| [08-emulation.md](08-emulation.md) | `driveby-emulate`: the optional low-interaction protocol emulators (later phase). |
| [09-storage.md](09-storage.md) | The record format, the folder schema, segments, sealing, summaries, and retention. |
| [10-enrichment.md](10-enrichment.md) | Data feeds, optional keyed services, active lookups, and the egress rules that keep the reporter from contacting traffic-controlled infrastructure. |
| [11-analysis.md](11-analysis.md) | How traffic is understood: protocol identification, parsers, fingerprints, classification, the rule pack, and LAN context. |
| [12-reports.md](12-reports.md) | Report periods, what a report shows, the report UI, output layout, publishing, and the viewer. |
| [13-cli-and-config.md](13-cli-and-config.md) | The `driveby` command, every program's options, and the configuration file. |
| [14-roadmap.md](14-roadmap.md) | "Where we left off", the build plan in phases, and the backlog (R-NNN items). |
| [15-licensing-and-sbom.md](15-licensing-and-sbom.md) | MIT license, third-party code and data licenses, attribution, SBOM, and notices. |
| [16-packaging-and-deployment.md](16-packaging-and-deployment.md) | Release artifacts, systemd, containers, Raspberry Pi, firewall setup, CI workflows, and versioning. |
| [17-security.md](17-security.md) | Threat model, process hardening, safe-code rules, supply chain, and responsible operation. |
| [18-testing.md](18-testing.md) | Test strategy: unit, property, parser fuzzing, hostile-traffic integration, report safety, and UI tests. |
| [19-performance.md](19-performance.md) | Performance and resource targets for the sensors and the reporter, and how they are measured. |
| [session-log.md](session-log.md) | What each working session did, newest first (the latest is at the top of 14-roadmap.md). |

## Reading order for a newcomer
1. This file, then [01-requirements.md](01-requirements.md) and [05-architecture.md](05-architecture.md).
2. The program you are working on: [06](06-listener.md), [07](07-capture.md), [08](08-emulation.md), or
   the reporter ([09](09-storage.md) → [10](10-enrichment.md) → [11](11-analysis.md) → [12](12-reports.md)).
3. [17-security.md](17-security.md) before touching anything that faces the network or handles
   captured data, which is everything.

## Conventions

- Markdown only, so the spec reads well as plain text and diffs cleanly in git.
- Numbered prefixes (`NN-name.md`) set the reading order. New documents take the next free number.
- When a decision overrides an earlier one, the earlier entry in `02-decisions.md` is marked
  **Superseded by D-xxx** and left in place rather than deleted.
- US English. "The owner" is the project owner; "the assistant" is the AI coding assistant
  (Claude Code). "The sensors" are the internet-facing programs (`driveby-listen`,
  `driveby-capture`, `driveby-emulate`); "the reporter" is the `driveby` command.
- "Traffic data" means anything that arrived from the network: bytes, addresses, ports, names,
  URLs, and anything derived from them. It is always hostile (spec 17).
- Requirement ids (`F-`, `N-`), decision ids (`D-`), question ids (`Q`), and roadmap ids (`R-`) are
  never reused.
