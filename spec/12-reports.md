# 12 — Reports

Decisions: D-013 (destinations), D-020 (periods), D-021 (static, offline, safe), D-022 (UI stack),
D-041 (narrative), D-043 (viewer).

## 1. Goals
A report should let someone glance at it for ten seconds and know what happened ("quiet night; the
usual scanners; one new exploit attempt against Ivanti from a host in a residential network"), and
then dig as deep as they like, down to the exact bytes of a single request. It must be beautiful,
fast, offline, and impossible for the traffic it displays to attack the reader.

## 2. Report periods (D-020)

| Kind | Covers | Generated | File |
|------|--------|-----------|------|
| **Run** | the time since the previous run's report (normally one segment) | every `driveby run` | `runs/YYYY/MM/DD/<YYYYMMDD>T<HHMM>Z.html` |
| **Calendar** | a closed period in the report time zone: 15m, 30m, 1h, 2h, 3h, 4h, 6h, 12h, day, ISO week, month, quarter, year | once, when the period closes (and again on `reprocess`) | `periods/<unit>/…`, for example `periods/day/2026/12/18.html`, `periods/week/2026-W51.html`, `periods/month/2026-12.html` |
| **Rolling** | the last 1h, 24h, 7d, 30d, and all time (configurable) | rebuilt every run | `latest/1h.html`, `latest/24h.html`, …, `latest/all.html` |
| **Custom** | any span aligned to segments | on request: `driveby report --from … --to …` or `--last 3d` | `custom/<from>_<to>.html` |

Which calendar units are generated is `[reports] calendar` (default `["1h", "day", "week", "month",
"year"]`); rolling windows are `[reports] rolling`. A period that contains a sensor outage says so
(and shows the gap on its timeline). Each report also compares its period with the previous period
of the same length ("+38 % connections, 12 new countries").

**As built (R-016, D-074).**
- `driveby run` writes these once every sensor's summaries are complete for the period: a run
  report only when something new arrived; calendar periods oldest first, at most 100 a run; and
  rolling windows when the data has moved on.
- Run reports are deleted after `[reports] keep_runs` (7 days, the owner's choice); no other kind
  is deleted.
- Calendar reports of periods shorter than a day are named by their local start, with the offset
  added in the hour a clock is turned back. A week is named by its ISO week.
- A calendar period is compared with the one before it.
- Outages come from the minutes with a sensor `stats` event: gaps of at least five minutes are
  shaded on the timeline, and the tale says how long no sensor was recording.

## 3. What a report shows
Sections, in order; each can be collapsed, and each summary links to the detail behind it.
1. **The tale.** A plain-language summary built from templates (D-041): volume and change, where it
   came from, what it mostly was, the most serious thing that happened, and what was new. Plus
   headline numbers (connections, scans, sources, countries, networks, exploit attempts, credentials
   tried, new things).
2. **Timeline.** Volume over the period, stacked by category, with a brush to zoom (zooming filters
   every other section); a calendar heatmap for periods of a month or more; hour-of-day × weekday
   heatmap for periods of a week or more.
3. **World map.** Sources by country (choropleth) and by city (points sized by volume), with
   switches for "all", "exploit", "credential", "crawler", and so on. Country → networks → addresses
   drill-down.
4. **Who.** Top sources, networks (ASN and organization), countries, and source types (research
   scanners, crawlers, cloud, residential, Tor, blocklisted), each with sparkline, first and last seen,
   ports touched, and categories. Clicking a source opens its **profile**: everything it did in the
   period, its enrichment, list memberships, and the history of that address on this sensor.
5. **What.** Categories and rules (with severity, CVE and KEV badges, ATT&CK technique), a Sankey
   diagram from source type → category → targeted port; for each rule, sample requests.
6. **Where they knocked.** Ports and protocols: the expected vs. the actually-spoken protocol, scans
   vs. connections per port, and the "unexpected protocol on this port" list.
7. **Web.** HTTP methods, paths (grouped by pattern), hosts asked for, user-agents and their
   families, top exploit paths, and verified vs. claimed crawlers (a user-agent claiming Googlebot from
   an address outside Google's ranges is flagged).
8. **Fingerprints.** JA4 (with known client names), HASSH, SSH client strings, TCP/IP OS guesses,
   scanner-tool tells.
9. **Credentials** (when Telnet/FTP presets or emulation collected any): top usernames, passwords,
   and pairs; per source. Hidden in published reports unless `[publish] credentials = "show"`
   (D-066).
10. **Payloads.** Grouped by fuzzy hash; extracted dropper URLs, domains, and commands (defanged), with
    URLhaus or ThreatFox status if that key is set.
11. **What's new.** Everything seen for the first time on this sensor, and bursts (spec 11 §7).
12. **LAN** (LAN context only): internal hosts, lateral-movement findings, discovery chatter,
    outside-in traffic (spec 11 §8). As built (R-019, D-077): it comes right after the overview
    in LAN context. In the other contexts a "Network" section near the end shows sources that
    can't be real on the internet, and in `forwarded` a note at the top tells when the router
    rewrites sources. With `[[network.forward]]` set, both list the router's port forwards once,
    with their arrivals; every port elsewhere in the report is the public one (D-078). Published
    copies say there are forwards and leave the local ports out.
13. **Request viewer.** Any record can be opened: decoded fields, headers, and the raw bytes as an
    escaped text view and a hex view, never rendered.
14. **Health.** Sensor uptime and gaps, drops by reason, kernel capture drops, parse errors, feed
    ages, disk use, and the run's own timings.
15. **Sources and credits.** Each dataset used, with its version, date, license, and required
    attribution (spec 15 §3).

## 4. Output layout

```
reports/
├── index.html                 # the landing page: rolling reports, a calendar of periods, recent runs
├── assets/
│   ├── app-<hash>.js          # the UI bundle (D-022), content-hashed, shared by every report
│   └── app-<hash>.css
├── latest/  runs/  periods/  custom/
└── manifest.json              # every report, its period, and its summary numbers (for the index)
```

Every report page is one HTML file referencing the shared assets by relative path and containing
its own data (§6). As built (R-016, D-074):
- Each page links to the index ("All reports") and to the report before it of the same kind. The
  links are relative paths DriveBy writes, checked again by the UI.
- The index is the report UI on the manifest's data, in the reader's chosen look. It shows cards
  for the rolling reports with trend lines, a month calendar of days, tables of the other periods
  and recent runs, and reports made on request.
- `manifest.json` also records how far each kind of report has got, and the UI files reports
  have loaded, so that files no report loads can be deleted. Changing DriveBy's version adds new hashed assets; old reports keep working with
the old ones, which are deleted only when no report references them. `--standalone` writes a single
file with the assets inlined, for sending one report to someone.

Size budget: a report's embedded data is at most 2 MB by default (`[reports] max_data`); beyond
that, tables are cut to their top rows with a note pointing to `driveby dump` or a shorter period.

## 5. The UI (D-022)
- **Stack:** TypeScript (strict), Svelte 5, Apache ECharts 6 (charts, map, Sankey, heatmaps; added
  at R-015), Vite. Country shapes from Natural Earth (1:110m, public domain), simplified and bundled.
  No other runtime dependencies without a decision. Development dependencies and the build are in
  D-049 (TypeScript 6.0, Vite 8, svelte-check, ESLint with the text-only rules, Prettier, Vitest);
  Playwright joins for the browser tests (spec 18 §6). The build is two files, `app.js` (a classic
  script) and `app.css`. As built (R-015, D-073): ECharts 6.1 with only the charts used, axe-core
  for the accessibility check, and Natural Earth 5.1.2 converted by `ui/scripts/world.mjs`.
- **Look:** a clean dashboard layout with a sticky header (period, sensor, navigation to the
  previous and next period of the same kind), cards for the sections, dense but readable tables, and
  a color system that works in light and dark mode (follows the system, with a toggle). Category
  colors are a fixed, colorblind-safe palette, always paired with labels. As built (D-073): three
  styles (Dashboard, Console, Editorial), each dark or light, chosen in the page's header and
  remembered by the browser; dark Dashboard is the default (the owner's choice). Previous and next
  period links come with R-016.
- **Interaction:** global filters (category, country, ASN, port, protocol, source type, rule, text
  search over parsed fields) apply to every section; time brushing; sortable, paginated tables with
  CSV export; deep links (the URL fragment holds the filters, so a view can be bookmarked or shared);
  keyboard navigation; the request viewer as a side panel. A report holds counts, so each filter
  applies where the counts answer it exactly: a summary's `cube` makes the first six filters exact
  for the tables they name, and a table a filter can't narrow says so (D-073 point 5).
- **Accessibility (N-9):** semantic HTML, every chart has a table view and an `aria-label` summary,
  contrast at WCAG AA, focus visible, no information by color alone, motion reduced when the
  system asks.
- **Performance:** the bundle stays under 1 MB gzipped; a 2 MB data report is interactive in under
  a second on a mid-range laptop; tables virtualize long lists.

## 6. Safety (D-021, D-039)
Every string in a report from traffic data is hostile. The rules:
1. **Data is embedded as JSON**, in `<script type="application/json" id="driveby-data">`, serialized
   with `<`, `>`, `&`, U+2028, and U+2029 escaped as `\u003c` etc., so no content can close the
   element. The UI reads it with `JSON.parse(element.textContent)`.
2. **Text only.** The UI renders traffic strings as text nodes (Svelte's default); `{@html}`,
   `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, and
   string `setTimeout` are banned by lint rules. Chart labels and tooltips use ECharts' text
   rendering with HTML tooltips turned off (or given escaped text only, enforced by a single
   formatter helper).
3. **No live links from traffic data.** URLs and domains are defanged and shown as text; there is no
   link whose target comes from traffic data. Links within the report folder are built from fixed
   patterns.
4. **Control characters** and bidirectional overrides are shown as visible escapes (`\x1b`, `⟨U+202E⟩`)
   in all views.
5. **Content Security Policy** in a `<meta http-equiv>` on every page (and as a header from the
   viewer, D-043): `default-src 'none'`; scripts and styles only from the report's own assets (no
   `'unsafe-inline'`, no `'unsafe-eval'`); images only from the report itself and `data:`;
   `connect-src 'none'`; `form-action 'none'`; `base-uri 'none'`. The exact source expressions are
   the strictest that work both from `file://` and over HTTPS in current Chromium, Firefox, and
   Safari, settled and recorded when R-015 builds them, with a browser test proving it (spec 18 §6).
   Settled (D-073 point 6): `script-src 'self'; style-src 'self'` for linked pages, and the inlined
   script's and stylesheet's SHA-256 hashes for a standalone page; every other fetch directive is
   `'none'`, except `img-src 'self' data:`.
6. **Nothing remote:** no fonts, tiles, images, or scripts from anywhere else. The system font stack
   is used.
7. **The safety test** (spec 18 §6) opens reports built from the hostile corpus in headless browsers
   and fails on any script execution, dialog, navigation, network request, or CSP violation.

## 7. Publishing (D-013)
`[publish]` (off by default) copies the reports folder after each run to one target:
- **`rsync`**: to `user@host:path` over SSH, using the system's `rsync` and `ssh` with a dedicated key
  (`driveby` runs them with fixed arguments, without a shell, D-039).
- **`git`**: commits the folder to a local clone and pushes it (for GitHub Pages or any git host),
  with a dedicated deploy key; history is squashed to one commit per day to keep the repository small.
- **`s3`**: any S3-compatible store (Amazon S3, Cloudflare R2, Backblaze B2, MinIO), with credentials
  from a key file. (Built after rsync and git.)

**Redaction for published copies** (D-066): the sensor's own addresses are replaced by `sensor` by
default (`[publish] redact_sensor = true`). Source addresses are truncated by default
(`source_addresses = "truncate"`: IPv4 to /24, IPv6 to /48; or `full`, or `hide`); credentials are
hidden (`credentials = "hide"`); payloads are shown, defanged (`payloads = "show"`). The report is
redacted when it is built for publishing, so what it hides is never in the published copy. Local
reports show everything. Published reports carry a
`<meta name="robots" content="noindex">` unless the owner turns it off. Publishing never runs the
sensors' data through any outside service.

**The disk (R-018, D-076).** Above `[retention] soft_limit`, the local run and rolling reports
carry a note saying so; calendar reports and published copies don't.

**As built (R-017, D-075).**
- `driveby run` writes the published copies, without any network, to `<data_dir>/published/`:
  every run, calendar, and rolling report at its own path, with its own manifest and index.
  Custom reports stay local. A copy is built from the summary with the redaction, never by
  editing the local page. When the redaction settings change, every copy is made again.
- What a copy leaves out: the sensor's addresses (those connections arrived at, the listener's,
  and `sensor_addresses`) and `sensor_names` become `sensor` everywhere; truncated sources merge
  by network; hidden credentials drop the user name, password, and credential tables and are
  masked in payloads (`Authorization`, `PASS`, IMAP `LOGIN`, `AUTH PLAIN`, passwords in URLs);
  URLs in payloads are defanged. Each sample lists its edits, and the viewer shows them.
- `driveby publish` (and `driveby-publish.service`, every 5 minutes) sends that folder. It is
  first copied as hard links under the reports lock. Then rsync runs over SSH with a key and
  `known_hosts` file of its own (or to a local path); git commits in `state/publish/git/`, one
  commit a day, and pushes with `--force`; S3 uploads changed files with requests signed by
  DriveBy's own Signature Version 4 code, and deletes the keys it put there that are gone.

## 8. The viewer (D-043)
DriveBy ships `deploy/caddy/Caddyfile`, a configuration for Caddy (installed by the owner) that
serves the reports folder read-only on its own port (default 9443) with automatic HTTPS (or a
self-signed certificate on a LAN), HTTP basic authentication (a password hash created by `caddy
hash-password`), the CSP of §6 as a header, `X-Content-Type-Options: nosniff`, `Referrer-Policy:
no-referrer`, `frame-ancestors 'none'`, no directory listings, and no other routes. The viewer's port
should not be one the listener records, and `driveby config check` warns if it is. Running Caddy
under its own user with read-only access to `reports/` is described in spec 16 §2.

**As built (R-017, D-075).** The default port is **9443**, because the default listener records
8443; `[reports] viewer_port` names it for `config check`. The Caddyfile takes the password hash,
user, site name, and port from Caddy's environment (`DRIVEBY_VIEWER_*`); without the hash Caddy
refuses to start. It uses `tls internal` until given a public name, allows only GET and HEAD,
hides dotfiles, and turns off Caddy's admin API. A test checks that its CSP header is the
reports' policy plus `frame-ancestors 'none'`.
