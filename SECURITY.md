# Security

DriveBy is a honeypot: its sensors accept connections from anyone on purpose. They are built to
record and do nothing else, in memory-safe Rust, as an unprivileged user inside several sandboxes.
A way to make a sensor crash, hang, run code, connect out, or write outside its folder, or a way for
recorded traffic to run code in a report or a terminal, is a security problem we want to hear about.

## Reporting a problem

Please **don't** open a public issue for a security problem. Report it privately instead:
**[Report a vulnerability](https://github.com/richarddlarson/driveby/security/advisories/new)**
(GitHub's private vulnerability reporting). We'll reply as soon as we can, work on a fix with you, and
credit you in the release notes if you'd like.

## Supported versions

Only the [latest release](https://github.com/richarddlarson/driveby/releases/latest) gets fixes.

## Checking a download

Every release has a `SHA256SUMS` file listing each file's SHA-256 checksum. Put the download and
`SHA256SUMS` in one folder and run `sha256sum -c SHA256SUMS --ignore-missing`.

Every file and the container image also have a GitHub build-provenance attestation proving they were
built by this repository's release workflow from the release's tag. With the
[GitHub CLI](https://cli.github.com/):

```sh
gh attestation verify driveby_<version>_amd64.deb --repo richarddlarson/driveby
gh attestation verify oci://ghcr.io/richarddlarson/driveby:<version> --repo richarddlarson/driveby
```

## How DriveBy and this repository are protected

- **The sensors:** record only; no protocol parsing, no outbound connections, UDP never answered; a
  hard limit on everything an attacker controls; capabilities dropped after binding; Landlock,
  seccomp, and systemd sandboxing ([spec/17-security.md](spec/17-security.md)).
- **The reporter:** no listening sockets; every parser fuzzed; network access only to an allowlist of
  data sources, never to anything named in traffic.
- **The reports:** attacker data shown only as text, a strict Content Security Policy, nothing loaded
  from the internet.
- **The repository:** protected `main` branch and release tags, required CI checks, Actions pinned to
  commit SHAs, `cargo-deny` license and advisory checks, Dependabot, CodeQL, fuzzing, and secret
  scanning ([spec/04-process.md](spec/04-process.md) §Repository protection).

## Running DriveBy safely

Run internet-facing sensors on a dedicated machine or VM with nothing valuable on it, keep your real
SSH access out of the sensor's ports, and treat reports that contain credentials as confidential.
See [spec/17-security.md §6](spec/17-security.md).
