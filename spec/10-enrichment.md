# 10 — Enrichment: Data Feeds, Keyed Services, Active Lookups, and Egress

Decisions: D-006 (data downloaded at runtime), D-014 (sources), D-028 (egress control), D-063
(reverse DNS). Licenses and attribution: spec 15 §3.

## 1. Principles
1. **Offline first.** Every lookup that can be done against a downloaded dataset is done locally,
   so looking up an address tells nobody anything.
2. **Neutral services only.** When a lookup must go out, it goes only to an established third
   party (a regional internet registry, Team Cymru, a reputation service), never to anything the
   traffic names or could control (§5).
3. **Each source credited and respected:** its license and terms are recorded (spec 15 §3), its rate
   limits honored, its answers cached.
4. **Reproducible:** every summary records which version of each feed it used (spec 09 §6).

## 2. Offline feeds (default, no account)
`driveby feeds update` (daily timer, spec 13 §2) downloads each enabled feed through `egress`,
checks it (size limits, format, a minimum number of entries, the publisher's checksum or signature
where one exists), and stores it as `feeds/<feed>/<version>/` with a `meta.json` (URL, time, SHA-256,
license). The previous version is kept until the new one has been used successfully once. A feed
that fails to download keeps its last good version; the reports show each feed's age.

| Feed | What it gives | Update | License or terms |
|------|---------------|--------|------------------|
| DB-IP IP to City Lite (MMDB) | country, region, city, coordinates | monthly | CC BY 4.0 (attribution required) |
| DB-IP IP to ASN Lite (MMDB) | ASN and organization | monthly | CC BY 4.0 |
| iptoasn.com (TSV) | ASN, organization, country of registration | hourly (fetched daily) | PDDL |
| Tor exit list (`check.torproject.org/torbulkexitlist`) | Tor exit addresses | hourly (fetched every run, cached) | public |
| Cloud provider ranges (AWS, Google Cloud, Azure, Oracle, DigitalOcean, Linode, Cloudflare, Fastly, …) | "hosted at provider X, region Y" | daily | each provider's published file |
| Crawler ranges (Googlebot, Bingbot, Applebot, DuckDuckBot, OpenAI GPTBot and friends, Common Crawl, …) | verified crawler identity by address | daily | each publisher's file |
| Research-scanner ranges (OpenFilters `internet-scanners`: Censys, Shadowserver, and 70 more) | "known research scanner" | daily | Unlicense |
| Spamhaus DROP and EDROP (JSON) | hijacked or criminal netblocks | daily | Spamhaus DROP terms (free use) |
| FireHOL `firehol_level1` / `level2`, blocklist.de, CINS Army, ET compromised IPs, abuse.ch Feodo Tracker | blocklist membership | daily | per list (recorded in spec 15 §3) |
| CISA Known Exploited Vulnerabilities (JSON) | "this CVE is exploited in the wild" | daily | public domain (U.S. government work) |
| Nuclei templates (projectdiscovery/nuclei-templates) | request paths and patterns → CVE and product | weekly | MIT |
| uap-core `regexes.yaml` | user-agent → browser, OS, device | weekly | Apache-2.0 |
| `crawler-user-agents` (monperrus) and `ai.robots.txt` lists | bot and AI-crawler user-agents | weekly | MIT |
| JA4 database (`ja4db.com`) | JA4 → known client or tool | weekly | the database's terms (checked at R-013) |
| p0f fingerprint file | TCP/IP header → OS guess | rarely | LGPL-2.1 (data, downloaded, never bundled) |
| IEEE OUI registry (LAN context) | MAC prefix → vendor | monthly | IEEE public listing |
| ET Open rules (only with Suricata, D-031) | attack signatures | daily | GPL-2.0 (downloaded, never bundled) |

The catalog of feeds (names, URLs, parsers, checks, licenses) is compiled into the reporter from
`crates/driveby/src/feeds/catalog.rs`; the owner can turn any feed off, and can add a feed only by
choosing one of the built-in formats (MMDB, CIDR list, JSON ranges of a known shape) with a URL in
the configuration (which `egress` then allowlists, §5).

**As built (R-013, D-071).**
- **The catalog** has the 33 feeds D-071 lists, all on by default except `oui`. Since R-019
  (D-077), LAN context reads `oui` for the makers of the LAN's network cards.
- **Left out:**
  - the JA4 database, which has no free download;
  - Azure's ranges, which have no stable address;
  - EDROP, which is now part of DROP.
- **Added by R-014 (D-072):** `scanners` (OpenFilters' research-scanner ranges, daily), `nuclei`,
  `uap-core`, `crawler-agents`, and `ai-robots` (weekly), for 38 feeds. The two GitHub archives are
  read at download, and DriveBy keeps only its own form: `network scanner` lines, and an index of
  the Nuclei HTTP templates' request paths with their ids, severities, and CVEs (generic paths
  left out). User-agent families come from ai.robots.txt, then uap-core, then
  `crawler-user-agents`.
- **Owner's feeds:** `[[feeds.custom]]` adds a feed in the `address-list`, `geofeed`, or
  `prefix-json` format.
- **Storage:**
  - a version is the UTC time of its download;
  - the newest two checked versions are kept;
  - readers fall back from an unreadable version to the one before it.
- **Summaries** gain:
  - an `enrichment` snapshot on each kept source row;
  - the dimensions `country`, `city`, `asn`, `source_type`, `list`, and `os_guess` (p0f
    signatures matched against captured SYNs, quirks aside).

## 3. Free sources that need a key (optional)
Each is used only when its key is configured (a file readable only by the `driveby` user, spec 13
§3). Lookups are made only for the report's top sources (default the top 500 per day), cached (§4),
and rate-limited below each service's free quota.

| Source | Kind | What it adds | Sends the address to |
|--------|------|--------------|----------------------|
| MaxMind GeoLite2 City and ASN | download (MMDB) | a second, often more accurate geo and ASN database | nobody (offline once downloaded) |
| IPinfo Lite | download (MMDB) | country and ASN, daily, CC BY-SA 4.0 | nobody |
| GreyNoise Community API | lookup | "internet background noise" / "benign" / "malicious" and the actor's name | GreyNoise |
| AbuseIPDB | lookup | abuse confidence score and report count | AbuseIPDB |
| abuse.ch URLhaus and ThreatFox | lookup by URL or hash string | whether a dropper URL or file hash is known malware | abuse.ch |

Downloads are preferred to lookups; when both a keyed and a free database exist for the same thing,
the report shows the keyed one and keeps the free one for comparison.

## 4. Active lookups (only through neutral services)
These go out to services the senders of the traffic don't control (D-014). Each is off until enabled
in the configuration, except RDAP, which is on by default for the top sources.

| Lookup | Service | What it adds | Notes |
|--------|---------|--------------|-------|
| **RDAP** | the five regional internet registries (ARIN, RIPE NCC, APNIC, LACNIC, AFRINIC), found through IANA's RDAP bootstrap file | the network's registered owner, name, country, and abuse contact | Referrals are followed only to the five registries' own RDAP servers (and the national registries IANA lists under them), never to a server named in traffic. Cached per network for 30 days. |
| **Team Cymru IP-to-ASN** | DNS TXT queries to `origin.asn.cymru.com` / `origin6.asn.cymru.com` and `asn.cymru.com` | ASN, prefix, registry, allocation date, AS name | Queries name only Cymru's zones, through the configured resolver. |
| **Shodan InternetDB** | `internetdb.shodan.io` (no key; non-commercial terms) | the source's own open ports, tags (for example `compromised`, `scanner`), and known vulnerabilities | Tells whether a source is itself a compromised device. |

**What other security tools use (research, 2026-12-18).** Honeypot operators enrich with RIR RDAP or
WHOIS, Team Cymru's IP-to-ASN service, GreyNoise, AbuseIPDB, Shodan, URLhaus and ThreatFox for dropper
URLs, VirusTotal for file hashes, and Spur for VPN and proxy detection (SANS Internet Storm Center
diaries on enriching Cowrie logs; GreyNoise's enrichment documentation). Spamhaus's DNS blocklists
refuse queries from public resolvers, so DriveBy uses the downloadable DROP lists instead. VirusTotal
and Spur may be added later as keyed sources (R-026).

**Reverse DNS (D-063, R-036):** off by default (`[lookups] ptr`). When on, PTR queries go only
through a public resolver (`config check` refuses `system` and private addresses), because the
reverse zone's name servers are often run by the sender's network and could otherwise see the
sensor's own address. Answers are shown as **claimed names**, never verified by a forward lookup.
No forward DNS lookup of any name found in traffic, ever (§5).

**Cache.** `cache/<lookup>/` stores answers keyed by network (RDAP, Cymru) or address (others) with
their time; entries expire per source (RDAP 30 days, reputation 1 day). The cache never stores keys.

## 5. Egress control (D-028)
The rule: **nothing the traffic contains ever becomes a destination.** That covers source addresses,
host names in `Host` headers or SNI, URLs and domains in payloads, addresses inside protocols, and
anything derived from them.

How it is enforced:
- All outbound requests go through `crates/driveby/src/egress.rs`. Its only entry point takes a
  `SourceUrl`, a type that can only be built from the compiled-in feed catalog or the owner's
  configuration file (its constructor is private to the catalog and configuration modules). There is
  no way to build one from a `String` at run time, and a lint (a `clippy.toml` disallowed-methods
  entry) keeps `ureq` from being called anywhere else.
- A lookup's **query** may contain a source address (for example the RDAP path `/ip/203.0.113.45`, or
  the Cymru query `45.113.0.203.origin.asn.cymru.com`), but its **host** is always fixed by the
  catalog. Addresses are formatted from parsed `IpAddr` values, never copied from traffic text.
- HTTPS only (except DNS to the configured resolver); certificates are verified against the system's
  roots; redirects are followed only to hosts in the same catalog entry; each response has a size cap
  and a timeout.
- The DNS client sends queries only for names under allowlisted zones (`cymru.com`).
- A test (spec 18 §4) runs a full `driveby run` over the hostile corpus with a recording fake
  network and fails if any request goes anywhere but the allowlist.
- As built (D-071): redirects are followed by `egress` itself (at most three), the environment's
  proxy is ignored, and the CA bundle is the system's (`$SSL_CERT_FILE` first). The test is
  `egress`'s and `feeds`' unit tests with a recording fake network. They cover every catalog
  feed and hostile redirects (other hosts, plain HTTP, user-info tricks, protocol-relative and
  relative paths, loops). `driveby run` itself sends nothing yet.
- Network access is split by systemd unit (spec 16 §2): `driveby-feeds.service` (downloads) may
  reach the network; `driveby-run.service` (seal, summarize, report) gets `IPAddressDeny=any` unless
  active or keyed lookups or a network publish target are enabled, in which case `driveby init`
  writes an allowance for exactly those. The documentation also shows an nftables output rule for
  the `driveby` user (spec 16 §4).
