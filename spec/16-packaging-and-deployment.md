# 16 — Packaging, Deployment, and Releases

Decisions: D-012 (deployments), D-027 (hardening), D-037 (artifacts and versioning), D-043 (viewer).

## 1. Release artifacts (D-037)
For each version `X.Y.Z`:

| Artifact | Contents |
|----------|----------|
| `driveby_X.Y.Z_amd64.deb`, `driveby_X.Y.Z_arm64.deb` | the four binaries in `/usr/bin`, systemd units and timers, the config template, `/usr/share/doc/driveby/` (notices, SBOM) |
| `driveby-X.Y.Z-x86_64-linux.tar.gz`, `driveby-X.Y.Z-aarch64-linux.tar.gz` | the same files, with an `install.sh` that creates the users and folders and installs the units |
| `ghcr.io/richarddlarson/driveby:X.Y.Z` (and `:latest`) | multi-architecture image (amd64, arm64) |
| `SHA256SUMS`, `*.cdx.json` (SBOMs), `THIRD-PARTY-NOTICES` | checks and notices |

Binaries are static (musl), built with the pinned toolchain in CI, with `--remap-path-prefix` and
`SOURCE_DATE_EPOCH` for reproducibility; each file gets a GitHub build-provenance attestation.

## 2. systemd (VPS, home server, Raspberry Pi)
The package creates two system users, `driveby-sensor` and `driveby` (spec 05 §2), the folders of
spec 09 §1 with their owners and modes, and these units:

| Unit | Runs as | Key settings |
|------|---------|--------------|
| `driveby-listen.service` | `driveby-sensor` | `AmbientCapabilities=CAP_NET_BIND_SERVICE` (dropped by the program after binding), `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` |
| `driveby-capture.service` | `driveby-sensor` | `AmbientCapabilities=CAP_NET_RAW` (dropped after the socket opens), `RestrictAddressFamilies=AF_PACKET AF_UNIX` |
| `driveby-firewall.service` | `driveby` | Only with `all-ports-and-capture`: `Type=oneshot`, `AmbientCapabilities=CAP_NET_ADMIN` (for `nft`), `RestrictAddressFamilies=AF_NETLINK AF_UNIX`, `IPAddressDeny=any`; after `nftables.service` and `PartOf=` it (spec 07 §3) |
| `driveby-run.service` + `.timer` | `driveby` | `Type=oneshot`; `IPAddressDeny=any` unless lookups or network publishing are configured (spec 10 §5) |
| `driveby-publish.service` + `.timer` | `driveby` | `Type=oneshot`; network allowed (`AF_INET AF_INET6 AF_UNIX`) to send the published copies (spec 12 §7); every 5 minutes, 3 minutes after the run; enabled only when `[publish] target` is set (D-075) |
| `driveby-feeds.service` + `.timer` | `driveby` | network allowed (`AF_INET AF_INET6 AF_UNIX`); writes only `feeds/` and `state/`; `MemoryMax=512M`; daily at a per-machine random time (D-071) |

Every unit also sets: `NoNewPrivileges=yes`, `ProtectSystem=strict` with `ReadWritePaths=` only its
folders, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernelTunables=yes`,
`ProtectKernelModules=yes`, `ProtectKernelLogs=yes`, `ProtectControlGroups=yes`, `ProtectClock=yes`,
`ProtectHostname=yes`, `ProtectProc=invisible`, `ProcSubset=pid`, `RestrictNamespaces=yes`,
`RestrictRealtime=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`,
`SystemCallArchitectures=native`, `SystemCallFilter=@system-service` minus `@privileged @resources
@mount @debug @cpu-emulation @obsolete` (the sensors add `@sandbox` and `capset`, which they need to
harden themselves; D-058), `CapabilityBoundingSet=` (only the one capability, or none),
`UMask=0027` (`0007` for the sensors, whose folders must stay group-writable for the reporter;
D-058), `MemoryMax=` (listener 256M, capture 128M by default), `TasksMax=`, `LimitNOFILE=`
(listener: `max_connections` + 256), and `Restart=on-failure` with a rate limit. `systemd-analyze
security` must rate every sensor unit "OK" or better (exposure ≤ 2.0), checked by `cargo xtask units`
in the gate and CI (spec 18 §7). The units live in `deploy/systemd/`: `driveby-listen.service`
(R-007, exposure 1.5) and `driveby-capture.service` (R-008, exposure 1.4; `RestrictAddressFamilies=
AF_PACKET` only, and no `ProcSubset=pid`, because the capture reads `ip_local_port_range` from
`/proc/sys` at start); `driveby-firewall.service` (R-009, exposure 1.1; spec 07 §3), for
all-ports mode only; `driveby-feeds.service` with its timer (R-013, exposure 1.1; D-071); and
`driveby-run.service` with its timer (R-016, exposure 0.2; D-074); and `driveby-publish.service`
with its timer (R-017, exposure 1.1; D-075), which may write the whole data folder because its copy
of the published folder is made of hard links, which need one mount. The run unit has no network
(`PrivateNetwork=yes`) until lookups or publishing need it. It writes only `/var/lib/driveby`, and
its timer fires at `*:00/5:20` whatever the segment length.

**The viewer** (spec 12 §8, D-075): Caddy runs as its own user and reads the reports folder
through ACLs, and nothing else of DriveBy's:

```sh
setfacl -m u:caddy:x /var/lib/driveby
setfacl -R -m u:caddy:rX -m d:u:caddy:rX /var/lib/driveby/reports
```

The default ACL makes new reports readable too; DriveBy's own modes (`0640`, folders `0750`) stay
as they are. The password hash and the site name go in Caddy's environment (`systemctl edit
caddy`), as the Caddyfile's comments say.

Raspberry Pi: the same `.deb` (arm64) on 64-bit Raspberry Pi OS. `driveby init` lowers the default
limits on machines with less than 2 GiB of memory (spec 19 §2).

## 3. Containers
- **Image:** built `FROM scratch` (static binaries) with `/etc/passwd` entries for the two users, CA
  certificates for the reporter, and the binaries; non-root; read-only root filesystem; no shell.
- **`deploy/docker/compose.yaml`:** three services sharing one data volume: `listen` (runs
  `driveby-listen`, `cap_add: [NET_BIND_SERVICE]`, `cap_drop: [ALL]`), `capture` (`driveby-capture`,
  `cap_add: [NET_RAW]`, `network_mode: host`), and `report` (`driveby schedule`, no ports, no added
  capabilities). Every service: `read_only: true`, `security_opt: [no-new-privileges:true]`, memory
  and PID limits, `tmpfs` for `/tmp`. `report` also sets `init: true`: as PID 1, `driveby
  schedule` would ignore SIGTERM (D-074).
- **Source addresses:** Docker's default port publishing (the userland proxy) replaces the source
  address with the bridge's. The listener therefore uses `network_mode: host` too (the default in
  the compose file); the documentation explains the alternative (`userland-proxy: false` in the
  daemon configuration) and that `driveby status` warns when every source looks the same.
- **All-ports mode** in containers: `driveby firewall apply` runs on the host (or in a one-shot
  privileged container the documentation shows), never in the long-running services.

## 4. Host preparation (documented in the README and `driveby init`)
- **Move the real SSH server** off port 22 if the sensor should record 22, and add its port to
  `exclude_ports`.
- **Firewall:** allow inbound to the listening ports (or everything, for all-ports mode); keep the
  admin port restricted to the owner's addresses where possible.
- **sysctl** (`deploy/sysctl/90-driveby.conf`): `net.ipv4.tcp_syncookies=1`, a larger
  `net.core.somaxconn` and `tcp_max_syn_backlog`, `net.ipv4.tcp_fin_timeout=15`.
- **Router port forwards** (forwarded context): forward the chosen ports to the sensor and keep
  source addresses (no SNAT/masquerade on the forward).
- **Egress rule** (optional, belt and braces): an nftables output rule that lets the `driveby` user
  reach only HTTPS and DNS, and drops all new outbound connections from `driveby-sensor`.

## 5. Workflows
In `.github/workflows/`, every action pinned to a commit SHA:
- `ci.yml` (D-052): `Check (format, policy, UI)` (`cargo fmt`, `cargo deny`, and `cargo xtask ui
  --check`: the UI's types, lint, tests, license check, and committed-bundle comparison), and
  `Test (Linux x86_64)` and `Test (Linux ARM64)` (clippy, tests, the release build, the static musl
  build, and a smoke test of the static binaries; the integration, sandbox, and report-safety tests
  join as they are written). `systemd-analyze security` on the units joins with R-007. The job names
  are the required checks of spec 04.
- `codeql.yml`, `scorecard.yml`, `fuzz.yml` (ClusterFuzzLite, R-020).
- `release.yml`: on a `v*` tag, build every artifact of §1, attest, and create a draft release whose
  notes are the CHANGELOG's section (as tmdu's D-082). The owner publishes it.

## 6. Versioning and the release process
SemVer. `0.x` releases are betas (published as normal releases, as tmdu's D-065). The record schema
version (spec 09 §2) and the summary format version are independent of the release version and
listed in the CHANGELOG when they change. A release: update `CHANGELOG.md` and the version in a
session PR, merge, then the owner tags `vX.Y.Z` (the `ci-shipper` agent pushes the tag on the owner's
request).
