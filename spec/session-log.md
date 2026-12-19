# Session log

What each working session did, newest first. The latest session is at the top of
[14-roadmap.md](14-roadmap.md) ("Where we left off"); it moves here when the next session ends.
Never edited after the fact, like the decision log.

## 2026-12-18 — bootstrap
**2026-12-18 (bootstrap, on `main`, D-038):** The owner gave the brief (spec 00) and asked for tmdu's
repository shape and practices. At kick-off the owner answered eight questions: every capture level
and every response mode is configurable per instance, with ports-and-capture and banner-with-TLS as
the defaults (D-009, D-010); a network context so a LAN sensor is understood as one (D-011); VPS,
container, and Raspberry Pi deployments (D-012); reports to a local folder, optional publishing, and
an optional separate viewer (D-013); offline datasets, keyed sources, and active lookups only through
services the senders don't control (D-014, with research in spec 10 §4); raw data kept forever within
a disk budget, with the segment (compression) interval configurable, default 5 minutes (D-015); Rust
with a TypeScript report UI (D-004, D-007); public and MIT (D-005, D-006). The complete spec was
written (D-001 to D-046; Proposed decisions await the owner's review), with the repository files and
the Claude Code setup (`CLAUDE.md`, the `ci-shipper` agent, the guard hook with marker
`DRIVEBY_CI_AGENT=1`). Asked whether to wait before going public, the owner chose to go public with
the first push: **R-001 done**. The bootstrap commit was pushed to `main`, and the repository was made
public with its description, topics, merge settings (merge commits only, branches deleted on merge),
wiki and projects off, discussions on, private vulnerability reporting, Dependabot alerts and
security updates, and secret scanning with push protection. Then, at the owner's request, **R-002
done** (D-047 to D-051 Proposed, except D-051's installation, which the owner asked for): Node.js
24.24.0 installed in the owner's account (checked against the official checksums); the Cargo
workspace with `driveby-record`, `-config`, `-harden`, `-parse`, `-listen`, `-capture`, and
`driveby` (each sensor and command answers `--version`/`--help` and says which roadmap item builds
it), `cargo xtask gate` and `cargo xtask ui`, and the report UI scaffold (Svelte 5, Vite 8,
TypeScript 6.0, ESLint with the text-only rules, Vitest) with its first `ui/dist/`. The gate passes
with `--ui`; two UI builds are byte-identical; static musl binaries build. Both commits went
out as PR #1 (branch `session/2026-12-18-skeleton`, renamed from `-publish` before any push), which
`ci-shipper` merged at the owner's word (no CI existed yet). Then the owner asked for **R-003**
(in progress, D-052): `ci.yml` (format, policy, and UI checks; tests and static builds on Linux
x86_64 and ARM64), `codeql.yml`, `scorecard.yml`, and `dependabot.yml`, on
`session/2026-12-18-ci`; the repository now requires actions pinned to commit SHAs.
**Next:** push `session/2026-12-18-ci` and open its PR when the owner asks, so the workflows run for
the first time; fix what they find; then create the three rulesets of spec 04 and merge. Then R-004
(`driveby-record` and `driveby-config`). The owner reviews the Proposed decisions and Q1 to Q7
along the way.
Waiting on the owner: the go-ahead to push; the review.
