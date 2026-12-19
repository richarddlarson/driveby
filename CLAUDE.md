# DriveBy — a hardened honeypot sensor and traffic reporter

A Linux (x86_64, ARM64) low-interaction honeypot: sensors that record everything arriving at chosen
ports (and, optionally, every port) without serving anything, and a separate `driveby` command that
characterizes that traffic with free, open datasets and writes interactive static HTML reports for
any period from five minutes to all time. Rust (Cargo workspace) plus a TypeScript report UI.
MIT-licensed, at `github.com/richarddlarson/driveby`.

## Start every session here
1. Read `spec/README.md`, then `spec/04-process.md`.
2. Read **"Where we left off"** at the top of `spec/14-roadmap.md`: it says what is done, what is
   next, and what is waiting on the owner.
3. Read the spec documents the task touches before changing anything, and `spec/17-security.md`
   before touching anything that faces the network or handles traffic data (which is everything).

## The rules that matter most (full text in spec 04)
- **`/spec` is the source of truth.** Every decision goes in `spec/02-decisions.md` (and the
  documents it affects) **in the same commit** as the change. `spec/00-provenance.md` is never edited.
- **Ask the owner** about anything users see, anything DriveBy sends to the network or other
  services, and how it is distributed or deployed; choose technical defaults yourself and record them
  as **Proposed** decisions.
- **Git:** work on a `session/YYYY-MM-DD-<topic>` branch; never commit to `main` (the only exception
  was the bootstrap commit, D-038). Push, open PRs, and merge **only when the owner asks**, through
  the background `ci-shipper` agent (`.claude/agents/ci-shipper.md`); a hook blocks those commands
  in the main session (marker `DRIVEBY_CI_AGENT=1`). Merge commits only.
- **Commit gate** — run `cargo xtask gate` before every commit; commit only if it passes. It runs
  `cargo fmt --all --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked && cargo deny check && cargo build --release --locked`,
  then `cargo xtask units` (systemd exposure), then the report UI's checks when `ui/` changed
  (`--ui` forces them). After changing `ui/`, run
  `cargo xtask ui` and commit the rebuilt `ui/dist/` (D-022, D-050).
- **The sensors only record** (D-008): no parsing, enrichment, outbound connections, or serving in
  `driveby-listen`/`-capture`/`-emulate`. Every limit in spec 06 §5 holds; never answer UDP (D-010).
- **Traffic data is hostile and never interpreted** (D-039): never in a shell command, path, regex,
  format string, HTML, or terminal unescaped; never a network destination (D-028).
- **Lean:** only the dependencies in spec 05 §6; a new one is a recorded decision with its license
  checked (spec 15). `unsafe` only in the two `sys.rs` modules of spec 17 §3.
- Never run a sensor against the open internet from the development machine; test corpora are
  synthetic (spec 18 §5).
- Commits by the assistant end with its `Co-Authored-By` line.

## Toolchain
Rust is installed with `rustup` in the owner's account; the project pins its toolchain in
`rust-toolchain.toml` (1.100.1, R-002). If `cargo` isn't on `PATH` in a fresh shell, run
`. "$HOME/.cargo/env"`. Node.js 24 LTS (only for changing the report UI, D-044) is installed in the
owner's account at `~/.local/opt/node-v24.24.0-linux-x64/`, linked into `~/.local/bin` (D-051).
