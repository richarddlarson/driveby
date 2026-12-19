# 03 — Open Questions

When a question is answered, the answer is recorded as a decision in `02-decisions.md` and the
question is removed from this list. Decisions marked **Proposed** in the decision log are also open
to the owner's review; they are not repeated here.

## Enrichment
- **Q1. Reverse DNS (PTR) lookups?** A host name for a source address ("scan-12.census.example",
  "crawl-66-249-66-1.googlebot.com") is often the best clue to who sent the traffic, and verifying a
  crawler's forward-confirmed name is how Google and Bing say to verify their bots. But a PTR query,
  even through a public resolver such as Quad9 or Cloudflare, is passed on to the name servers of the
  address's reverse zone, which the sender's network often runs. They learn that *someone* looked
  them up (from the resolver's address, not ours), and can answer with any name they like. Options:
  (a) never; (b) off by default, allowed only through a public resolver, with names shown as "claimed
  name"; (c) only for addresses already identified by a published IP range (where the answer adds
  little). Until answered, DriveBy does no PTR lookups (D-014). The published crawler IP ranges cover
  most of what forward-confirmed DNS is used for.
- **Q2. Sharing data back with the community?** Projects like DShield (SANS ISC), AbuseIPDB, and
  GreyNoise accept honeypot submissions, and contributing can unlock better free data. Sending data
  out changes what DriveBy promises about privacy. Should DriveBy offer opt-in submission (R-035)?

## Emulation (spec 08)
- **Q3. Which emulators first, and how deep?** Candidates: SSH and Telnet login prompts (usernames,
  passwords, client fingerprints), HTTP basic auth and common admin login pages, Redis and MySQL
  handshakes. Should an emulated login ever "succeed" and record the attacker's first commands in a
  fake shell (richer data, more code facing attackers), or always fail?

## Reports and publishing
- **Q4. What may a published report show?** A report published to the web reveals the sensor's own
  address (the default redacts it, spec 12 §7) and lists other people's addresses, some of them
  compromised home routers. Should published reports also truncate source addresses (for example to
  /24), hide credentials, or hide payloads? Possibly by audience: full detail locally, redacted when
  published.
- **Q5. 32-bit ARM?** Older Raspberry Pi models (and Pi OS 32-bit) use armv7. Supporting it adds a
  build target and a test target. Wait until someone asks?

## Distribution
- **Q6. An apt repository?** tmdu self-hosts one (its D-071). For DriveBy, `.deb` files on the
  release page plus the container image may be enough at first. Add an apt repository when there are
  users who want unattended upgrades?
- **Q7. A project website?** tmdu has one on GitHub Pages. A DriveBy site could show a live demo
  report built from synthetic traffic (R-032).
