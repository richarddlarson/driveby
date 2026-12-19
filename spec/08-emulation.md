# 08 — Emulation (`driveby-emulate`)

Decisions: D-010 (`emulate` mode), D-026 (own process), D-065 (which first; the fake shell).
Roadmap: R-025.

**Status: designed in outline; built in a later phase.** The listener's banner presets (spec 06 §4)
already collect Telnet and FTP usernames and passwords without interpreting input. Emulation is
for protocols where that isn't enough, above all SSH, whose credentials travel inside an encrypted
session.

## 1. Purpose
Speak just enough of a protocol to get an attacker to show their next step (credentials, client
fingerprints, and, with the fake shell on, first commands: D-065), and record it in the same `conn` events as the
listener (spec 09 §2) with an added `emulation` object.

## 2. Rules
- A separate program with the same hardening as the other sensors (spec 17 §3): its own seccomp
  filter, Landlock limited to `raw/`, no `execve`, no `connect`.
- **Nothing is real.** No emulator runs a command, opens a file, or makes a connection on the
  attacker's behalf. The fake shell (D-065: an option per emulator, off by default) answers from a fixed table and records the
  input; "downloads" are recorded as text and never fetched (spec 17 §1).
- Every emulator has the listener's limits (spec 06 §5) plus its own: login attempts per connection
  (default 6), commands per session (default 50), session length (default 5 minutes).
- Emulators use maintained, memory-safe protocol libraries where one exists (for SSH, `russh`,
  Apache-2.0, chosen with a decision at R-025), and every hand-written parser lives in
  `driveby-parse` with a fuzz target.

## 3. Candidates

SSH and Telnet come first (D-065); by default every login fails. With `fake_shell` on for an
emulator, some logins succeed into the fake shell of §2. The others are candidates for later.


| Emulator | Records | Notes |
|----------|---------|-------|
| `ssh` | client identification, KEXINIT (HASSH), usernames, passwords, public keys offered, optional first commands | the most valuable; needs a real SSH key exchange |
| `telnet` | as the banner preset, plus terminal-type negotiation | the preset covers most of it |
| `http-auth` | basic-auth credentials, login-form fields on common admin paths | fixed pages only |
| `redis`, `mysql` | AUTH attempts, first commands | handshake-level only |

## 4. Recording
Credentials are recorded as received (they are the attackers' guesses, not anyone's real secrets,
but they may include real leaked passwords). Reports show them with care (spec 12 §3) and the
published reports hide them unless `[publish] credentials = "show"` (D-066).
