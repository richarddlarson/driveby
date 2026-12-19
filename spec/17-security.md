# 17 — Security

Decisions: D-008 (sensors only record), D-010 (never answer UDP), D-023 (limits), D-024 (capture
parses nothing), D-027 (hardening), D-028 (egress), D-033 (supply chain), D-039 (traffic data is
never interpreted).

DriveBy invites attacks by design. Its security goal: **no input from the network can run code in,
take control of, exhaust, or escape from any DriveBy process, and nothing an attacker sends can
harm the person reading the results.**

## 1. Threat model
**Adversaries:** everyone on the internet (or the LAN): automated scanners and botnets sending
exploits for every known vulnerability, attackers who recognize a honeypot and target it
specifically, and anyone able to spoof source addresses.

| Attack surface | Threat | Defense |
|----------------|--------|---------|
| Sensor sockets | memory-corruption RCE; logic bugs; resource exhaustion (connection floods, slowloris, huge payloads, many sources) | Rust without `unsafe` in the listener; no protocol parsing in sensors (D-008); `rustls` for TLS; a limit on everything (spec 06 §5); sandbox (§3) |
| Packet capture | malformed packets; packet floods | nothing in the capture process parses packets (D-024); rate cap; kernel filter; sandbox |
| The sensor as a weapon | reflection and amplification (spoofed UDP); being used as a proxy or relay; banner used against third parties | UDP never answered (D-010); responses are fixed bytes; the sensors cannot `connect` (seccomp) |
| Raw data → reporter | malicious bytes aimed at the parsers (in records, pcapng, or planted by a compromised sensor) | parsers in `driveby-parse`: bounded, panic-free, fuzzed (spec 11 §2); the reporter has no listening sockets and its own sandbox; sealed files hashed (spec 09 §5) |
| Reporter → network | being steered into contacting attacker infrastructure (DNS, URLs, Host headers), SSRF-like abuse, revealing the sensor | egress allowlist enforced by type (D-028); PTR only if the owner enables it, through a public resolver, as claimed names (D-063) |
| Feeds | a compromised or malformed feed (huge files, parser attacks, poisoned data) | HTTPS, size caps, format and sanity checks, checksums where published, last good version kept (spec 10 §2) |
| Reports → reader | XSS, HTML injection, CSS injection, tracking pixels, malicious links, terminal escape injection in `dump` | text-only rendering, embedded-JSON escaping, strict CSP, no remote loads, defanged URLs, control-character escaping (spec 12 §6, D-039) |
| System logs | log injection through traffic content | sensors never log traffic data (spec 06 §7) |
| Rule pack and configuration | ReDoS, path traversal, unsafe settings | linear-time regex; paths only from fixed patterns; strict config validation (D-029) |
| Supply chain | compromised crate, npm package, Action, or build | §5 |
| The operator | legal and privacy exposure | §6 |

What DriveBy does **not** do, so there is nothing to attack: the sensors serve no content, run no
programs, open no outbound connections, and never act on what they receive. The reporter never
fetches, resolves, or connects to anything named in traffic. Nothing in DriveBy executes, evaluates,
or renders traffic data.

## 2. Robustness rules
- Every resource an attacker can grow has a fixed limit, and reaching it is counted, not fatal
  (spec 06 §5, 07 §2). Memory use of each sensor is bounded by its configuration, and a test proves
  it under flood (spec 18 §5).
- No recursion over input; every loop over input is bounded by the input's length and a fixed
  maximum; arithmetic on input-derived values is checked or saturating.
- No `unwrap`, `expect`, or slice indexing on input-derived data (clippy denies them in `parse`,
  `record`, `listen`, `capture`).
- A panic in a sensor aborts the process (`panic = "abort"`, D-047); systemd restarts it. A panic is
  a bug, never a defense.
- The reporter's errors are values: a segment that fails to read or parse is skipped and reported,
  and the run continues with the next. A panic (a bug) aborts the whole run, so before summarizing a
  segment the reporter writes its name to `state/in-progress`; a run that finds a segment left there
  by an aborted run **quarantines** it (skips it, keeps it, and reports it in `driveby status` and the
  health panel), so one bad segment can't stop every later run.
- Time is taken from the system clock only; nothing in traffic sets a time used for storage.

## 3. Process hardening (D-027)
**Start-up sequence of every sensor** (`driveby-harden`, in this order; each step's failure is fatal
unless noted):
1. Read and validate the configuration; open the TLS key (listener).
2. Bind every socket (listener: ports; capture: the packet socket; emulator: its ports).
Steps 3–6 are one call, `driveby_harden::harden`, made while the process still has a single thread
(it refuses otherwise): Landlock and seccomp bind the calling thread and the threads it starts
later, never threads that already exist. As built (D-058):
3. If started as root (a container without systemd), empty the bounding set, then switch to
   `driveby-sensor` (found in `/etc/passwd`; refused if missing or uid/gid 0): no supplementary
   groups, its gid, its uid. Then drop all capabilities: the ambient set, the bounding set when
   `CAP_SETPCAP` allows (otherwise `no_new_privs` makes it irrelevant), and the effective,
   permitted, and inheritable sets, checked empty afterwards.
4. Set `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`, `umask 0007`, and resource limits:
   `RLIMIT_NOFILE` (`max_connections` + sockets + 256, never above the hard limit),
   `RLIMIT_CORE=0`, and `RLIMIT_FSIZE` at 64 GiB with `SIGXFSZ` ignored (no segment size is
   configured, so this is a backstop: a runaway write fails with `EFBIG`, which the writer logs).
   `RLIMIT_NPROC` is not set: it counts every process of the account, and seccomp already refuses
   to create processes; systemd's `TasksMax=` bounds threads.
5. Apply **Landlock** (best effort, newest ABI the kernel has, up to 6): under `raw/<sensor>/` the
   process may create folders and regular files, write, list, and rename; nowhere may it read a
   file (not even its own records), execute, make devices, pipes, sockets, or links, or truncate.
   From ABI 4 it may not bind or connect TCP; from ABI 6 it may not signal or reach abstract
   sockets outside its sandbox. Everything else it needs (the TLS key, the configuration) was
   opened in step 1. Partial or missing enforcement (kernels before 5.13) is logged, not fatal.
6. Apply **seccomp** (`seccompiler`, an allowlist per program in `crates/harden/src/seccomp.rs`,
   default action `KILL_PROCESS`). The lists were found by tracing every code path the integration
   tests reach, with glibc and with the static musl builds, and are checked in CI by running the
   listener's tests against the static build on both architectures. Argument rules: `mmap` and
   `mprotect` only without `PROT_EXEC`; `clone` only with `CLONE_THREAD` (and `clone3` fails with
   `ENOSYS` through a second filter, so the C library falls back to `clone`); `sendto` only without
   a destination address (so even a bug can't answer UDP, D-010); `socketpair` only `AF_UNIX`;
   `prctl` only `PR_SET_NAME`; `tgkill` only this process. The listener's list adds `accept4`,
   `recvfrom`, `recvmsg`, `getsockname`, `epoll_*`, and `eventfd2` to the common file, memory,
   thread, and signal calls; the capture's adds only `recvmsg`, `getsockopt` at level `SOL_PACKET`
   (its kernel counters), and `rt_sigtimedwait` (D-059). **Not** allowed, among everything else: `execve`, `execveat`,
   `fork`/`vfork`/process `clone`, `socket`, `connect`, `bind`, `listen`, `sendmsg`,
   `setsockopt`, `ioctl`, `kill`, `ptrace`, `mount`, `bpf`, `io_uring_*`, `keyctl`,
   `memfd_create`, `userfaultfd`, `kexec_*`, `seccomp`, `unlink*`, `getdents64`. The listener's
   list also has `getsockopt`, only at `SOL_IP` or `SOL_IPV6` with option 80 (`SO_ORIGINAL_DST`,
   `IP6T_SO_ORIGINAL_DST`), for all-ports mode (R-009, D-060).
7. Start reading the network. A failure in steps 3–6 exits with code 4.

**`unsafe` code** is denied in every crate (`unsafe_code = "deny"`), with exactly two exceptions,
each a module named `sys.rs` whose every `unsafe` block has a `// SAFETY:` comment: `crates/harden`
(system calls not wrapped by `rustix` or `landlock`) and `crates/capture` (packet socket options).
`crates/listen` uses `#![forbid(unsafe_code)]`; `SO_ORIGINAL_DST` is read through `harden::sys`.

**The reporter** runs under the systemd sandbox of spec 16 §2 (no capabilities, no listening sockets,
network only as configured) and `no_new_privs`. It starts external programs in exactly four places,
always without a shell and with fixed arguments: `nft` (firewall, via `driveby firewall`, from a
fixed path with an empty environment, D-060),
`rsync`/`ssh` and `git` (publish, from fixed paths with a cleared environment, run by
`driveby-publish.service` and never by the run unit, D-075), and `suricata` (optional). No traffic
data is ever an argument. Publishing sends only the published folder, whose copies are redacted
when they are built (spec 12 §7).

## 4. Handling traffic data (D-039)
- **Terminals:** one sanitizer for everything `driveby` prints (spec 13 §2).
- **HTML:** spec 12 §6.
- **Files:** names are built from times and fixed words only (spec 09 §3). In `raw/`, which the
  sensors' group can write, the reporter follows no links, opens only regular files with one link
  (without blocking on a FIFO), creates with `O_EXCL`, renames without replacing, and trusts a
  sealed file only if the data folder's owner owns it (D-062).
- **Programs:** never an argument to an external program (§3).
- **Patterns:** traffic data is never compiled into a regex or used as a format string.
- **URLs and names:** defanged in every output; never followed (spec 10 §5).
- **Credentials** collected from attackers are displayed only in reports and `dump`, never logged.

## 5. Supply chain (D-033)
- Pinned Rust toolchain; `Cargo.lock` and `ui/package-lock.json` committed; `--locked` builds;
  `cargo deny` (advisories, licenses, bans, sources: crates.io only); `npm ci --ignore-scripts`; the
  UI bundle committed and verified by CI (D-022).
- GitHub: Actions pinned to SHAs, read-only tokens, Dependabot for every ecosystem, CodeQL, OpenSSF
  Scorecard, secret scanning with push protection, protected `main` and tags, build-provenance
  attestations, SBOMs (spec 04, 16).
- Few dependencies, especially in the sensors (spec 05 §6): every one is a decision.
- The container image has no shell or package manager, only the static binaries and CA certificates.

## 6. Responsible operation
The README and `driveby init` say this plainly:
- **Use a dedicated machine** (or VM) for an internet-facing sensor, with nothing valuable on it.
- **Banners imitate real servers** (spec 06 §4) so scanners proceed. They advertise software that
  isn't there, which harms no one; the owner can make them generic.
- **DriveBy never hacks back** and has no feature to do so.
- **Law and privacy:** source addresses can be personal data in some jurisdictions (for example the
  GDPR). Recording traffic sent to your own machine is generally lawful, but publishing it may not
  be. The owner decides what to publish (D-066); by default published reports hide the sensor's
  own address and credentials and truncate source addresses.
  Running a honeypot on a network you don't own or administer needs that network's permission.
- **Credentials** in reports are attackers' guesses, but may include real leaked passwords; treat
  reports with credentials as confidential.

## 7. Reporting vulnerabilities
Privately, through GitHub's private vulnerability reporting (`SECURITY.md`). Fixes go into the next
release; only the latest release is supported.
