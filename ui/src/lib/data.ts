// The data every report page embeds (spec 12 §6, D-021, D-073): JSON in
// <script type="application/json" id="driveby-data">, which never executes. The reporter escapes
// <, >, &, U+2028, and U+2029 inside it, so no content can close the element; this module only
// reads it back with JSON.parse and checks its shape, dropping what doesn't fit. Every string in
// it may be hostile and is only ever shown as text. The reporter's side is
// crates/driveby/src/report/data.rs.

export const DATA_ELEMENT_ID = 'driveby-data';

/** The report data format's version, checked before anything is shown. */
export const DATA_SCHEMA = 1;

/** A table row: key, events, payload bytes, distinct sources (estimated), first and last (ms). */
export interface Row {
  key: string;
  count: number;
  bytes: number;
  sources: number;
  first: number;
  last: number;
}

export interface Table {
  rows: Row[];
  /** The keys left out, summed. */
  other: Row | null;
  /** Keys before the reporter cut the table. */
  keys: number;
}

export interface Series {
  start: number;
  step: number;
  len: number;
  keys: Record<string, number[]>;
}

export interface Totals {
  connections: number;
  datagrams: number;
  packets: number;
  bytes: number;
  sources: number;
  scans: number | null;
  countries: number;
  networks: number;
}

export interface Previous {
  start: number;
  end: number;
  totals: Totals;
  categories: Record<string, number>;
  countries: string[];
}

/** A cube cell: category, country, network, port, protocol, source type; events, bytes. */
export interface Cell {
  category: string;
  country: string;
  asn: string;
  port: string;
  protocol: string;
  source_type: string;
  count: number;
  bytes: number;
}

export interface Source {
  address: string;
  count: number;
  bytes: number;
  first: number;
  last: number;
  ports: [string, number][];
  other_ports: number;
  categories: Record<string, number>;
  country: string | null;
  place: string | null;
  coordinates: [number, number] | null;
  network: string | null;
  registered: string | null;
  types: string[];
  cloud_region: string | null;
  lists: string[];
}

/** A host inside the LAN (LAN context, R-019). */
export interface LanHost {
  address: string;
  name: string | null;
  macs: string[];
  vendor: string | null;
  /** Arrivals at the sensor. */
  count: number;
  /** Broadcast and multicast frames. */
  chatter: number;
  ports: number;
  /** What it did that suggests lateral movement. */
  flags: string[];
}

/** One host's discovery traffic of one kind. */
export interface Chatter {
  address: string;
  name: string | null;
  service: string;
  count: number;
  first: number;
  last: number;
}

/** Where the sensor sits, and what that makes of the sources (spec 07 §5, R-019). */
export interface Network {
  context: 'internet' | 'forwarded' | 'lan';
  /** Arrivals from addresses that can't be a real source on the internet, by class. */
  classes: [string, number][];
  /** Behind a router: nearly all arrivals from one private address. */
  snat: { address: string; share: number; count: number } | null;
  lan: {
    internal: number;
    external: number;
    outside: Source[];
    hosts: LanHost[];
    chatter: Chatter[];
    vendors: boolean;
    left_out: boolean;
  } | null;
  /** The router's port forwards and what came through each (D-078). */
  forwards: { rows: Forward[]; left_out: boolean } | null;
}

/** A port forward on the router in front of the sensor (D-078). */
export interface Forward {
  /** `tcp`, `udp`, or `tcp+udp`. */
  protocol: string;
  /** A port or a range. */
  public: string;
  local: string;
  count: number;
}

export interface Sample {
  keys: string[];
  time: number;
  transport: string;
  source: string;
  sport: number;
  destination: string;
  port: number;
  redirected_from: number | null;
  preset: string | null;
  close: string | null;
  length: number;
  /** The payload as kept, base64. */
  payload: string;
  cut: boolean;
  payload_key: string | null;
  /** What the parsers found: shown field by field, as text. */
  decoded: Record<string, unknown>;
  /** What a published copy changed: `sensor`, `credentials`, `links`, `payload` (D-075). */
  edited: string[];
}

export interface Rule {
  title: string;
  category: string;
  severity: string;
  cve: string[];
  attack: string[];
  tags: string[];
  references: string[];
  origin: string;
}

export interface Burst {
  dimension: string;
  key: string;
  hour: number;
  count: number;
  median: number;
}

export interface Feed {
  name: string;
  title: string;
  version: string;
  license: string;
  attribution: string | null;
}

/** Links to other reports (R-016, D-074): relative paths DriveBy wrote, checked by {@link safeLink}. */
export interface Links {
  index: string | null;
  previous: string | null;
  next: string | null;
}

/** The kinds of report (spec 12 §2). */
export const KINDS = ['run', 'calendar', 'rolling', 'custom'] as const;
export type Kind = (typeof KINDS)[number];

export interface ReportData {
  schema: typeof DATA_SCHEMA;
  kind: Kind;
  links: Links;
  /** How many sensors' data the report holds. */
  sensors: number;
  title: string;
  sensor: string;
  version: string;
  generated: number;
  time_zone: string;
  period: { start: number; end: number; label: string };
  totals: Totals;
  previous: Previous | null;
  series: Record<string, Series>;
  tables: Record<string, Table>;
  cube: Cell[];
  cube_other: number;
  sources: Source[];
  samples: Sample[];
  rules: Record<string, Rule>;
  novelty: Record<string, string[]>;
  bursts: Burst[];
  /** The sensors' health counters, shown by name. */
  health: Record<string, unknown>;
  feeds: Feed[];
  rules_version: string | null;
  notes: string[];
  network: Network;
}

export type DataResult = { ok: true; data: ReportData } | { ok: false; error: string };

/** A report's numbers, as the index lists them. */
export interface Headline {
  connections: number;
  datagrams: number;
  packets: number;
  sources: number;
  countries: number;
  networks: number;
  categories: Record<string, number>;
  /** Arrivals over the period in a few steps, for a trend line. */
  spark: number[];
}

export interface IndexEntry {
  kind: Kind;
  /** The calendar unit (`day`) or rolling window (`24h`); empty for the others. */
  unit: string;
  path: string;
  start: number;
  end: number;
  label: string;
  cut: boolean;
  headline: Headline;
}

/** The index page's data (`reports/index.html`). */
export interface IndexData {
  title: string;
  sensor: string;
  version: string;
  generated: number;
  time_zone: string;
  sensors: number;
  reports: IndexEntry[];
}

export type PageResult =
  | { ok: true; page: 'report'; data: ReportData }
  | { ok: true; page: 'index'; data: IndexData }
  | { ok: false; error: string };

/**
 * A link DriveBy could have written: a relative path of plain names (letters, digits, `-`, `_`,
 * `.`, none starting with a dot) ending in `.html`, after any number of `../`. No scheme, no
 * query, no fragment, no absolute path: a link can only go to another report.
 */
export function safeLink(value: unknown): string | null {
  if (typeof value !== 'string' || value.length > 300) return null;
  return /^(?:\.\.\/)*(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*\/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*\.html$/.test(
    value,
  )
    ? value
    : null;
}

function link(value: unknown): string {
  const ok = safeLink(value);
  if (ok === null) throw new Shape();
  return ok;
}

function kind(value: unknown): Kind {
  const k = str(value);
  if (!(KINDS as readonly string[]).includes(k)) throw new Shape();
  return k as Kind;
}

function links(value: unknown): Links {
  const l = isRecord(value) ? value : {};
  return { index: safeLink(l.index), previous: safeLink(l.previous), next: safeLink(l.next) };
}

function headline(value: unknown): Headline {
  const h = rec(value);
  return {
    connections: num(h.connections),
    datagrams: num(h.datagrams),
    packets: num(h.packets),
    sources: num(h.sources),
    countries: num(h.countries),
    networks: num(h.networks),
    categories: dict(h.categories, num),
    spark: arr(h.spark).map(num),
  };
}

function indexEntry(value: unknown): IndexEntry {
  const e = rec(value);
  return {
    kind: kind(e.kind),
    unit: optStr(e.unit) ?? '',
    path: link(e.path),
    start: num(e.start),
    end: num(e.end),
    label: str(e.label),
    cut: e.cut === true,
    headline: headline(e.headline),
  };
}

/** Check that a parsed value has the shape of {@link IndexData}. */
export function parseIndexData(value: unknown): PageResult {
  if (!isRecord(value) || value.schema !== DATA_SCHEMA) {
    return { ok: false, error: 'This index was made by a different version of DriveBy.' };
  }
  try {
    return {
      ok: true,
      page: 'index',
      data: {
        title: str(value.title),
        sensor: str(value.sensor),
        version: str(value.version),
        generated: num(value.generated),
        time_zone: str(value.time_zone),
        sensors: num(value.sensors ?? 1),
        reports: each(value.reports, indexEntry),
      },
    };
  } catch (e) {
    if (e instanceof Shape) return { ok: false, error: 'The index data is incomplete.' };
    throw e;
  }
}

/** Read the page's embedded data: a report's, or the index's. */
export function readPage(doc: Pick<Document, 'getElementById'>): PageResult {
  const element = doc.getElementById(DATA_ELEMENT_ID);
  if (!element) {
    return { ok: false, error: 'This page has no report data.' };
  }
  let value: unknown;
  try {
    value = JSON.parse(element.textContent ?? '');
  } catch {
    return { ok: false, error: "This page's report data is not valid JSON." };
  }
  if (isRecord(value) && value.page === 'index') return parseIndexData(value);
  const report = parseReportData(value);
  return report.ok ? { ok: true, page: 'report', data: report.data } : report;
}

/** Read and check the page's embedded report data. */
export function readReportData(doc: Pick<Document, 'getElementById'>): DataResult {
  const element = doc.getElementById(DATA_ELEMENT_ID);
  if (!element) {
    return { ok: false, error: 'This page has no report data.' };
  }
  let value: unknown;
  try {
    value = JSON.parse(element.textContent ?? '');
  } catch {
    return { ok: false, error: "This page's report data is not valid JSON." };
  }
  return parseReportData(value);
}

class Shape extends Error {}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function rec(value: unknown): Record<string, unknown> {
  if (!isRecord(value)) throw new Shape();
  return value;
}
function str(value: unknown): string {
  if (typeof value !== 'string') throw new Shape();
  return value;
}
function num(value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) throw new Shape();
  return value;
}
function bool(value: unknown): boolean {
  if (typeof value !== 'boolean') throw new Shape();
  return value;
}
function optStr(value: unknown): string | null {
  return value === undefined || value === null ? null : str(value);
}
function optNum(value: unknown): number | null {
  return value === undefined || value === null ? null : num(value);
}
function arr(value: unknown): unknown[] {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) throw new Shape();
  return value;
}
function strs(value: unknown): string[] {
  return arr(value).map(str);
}
/** Items that fit; the rest are dropped (one bad row shouldn't hide a report). */
function each<T>(value: unknown, read: (item: unknown) => T): T[] {
  const out: T[] = [];
  for (const item of arr(value)) {
    try {
      out.push(read(item));
    } catch (e) {
      if (!(e instanceof Shape)) throw e;
    }
  }
  return out;
}
/** A map with string keys, read into a Map-like plain object with no prototype. */
function dict<T>(value: unknown, read: (item: unknown) => T): Record<string, T> {
  const out = Object.create(null) as Record<string, T>;
  if (value === undefined || value === null) return out;
  for (const [k, v] of Object.entries(rec(value))) {
    try {
      out[k] = read(v);
    } catch (e) {
      if (!(e instanceof Shape)) throw e;
    }
  }
  return out;
}

function row(value: unknown): Row {
  const a = arr(value);
  return {
    key: str(a[0]),
    count: num(a[1]),
    bytes: num(a[2]),
    sources: num(a[3]),
    first: num(a[4]),
    last: num(a[5]),
  };
}

function table(value: unknown): Table {
  const t = rec(value);
  return {
    rows: each(t.rows, row),
    other: t.other === undefined || t.other === null ? null : row(t.other),
    keys: num(t.keys),
  };
}

function series(value: unknown): Series {
  const s = rec(value);
  const len = num(s.len);
  return {
    start: num(s.start),
    step: num(s.step),
    len,
    keys: dict(s.keys, (v) => arr(v).map(num)),
  };
}

function totals(value: unknown): Totals {
  const t = rec(value);
  return {
    connections: num(t.connections),
    datagrams: num(t.datagrams),
    packets: num(t.packets),
    bytes: num(t.bytes),
    sources: num(t.sources),
    scans: optNum(t.scans),
    countries: num(t.countries),
    networks: num(t.networks),
  };
}

function cell(value: unknown): Cell {
  const a = arr(value);
  return {
    category: str(a[0]),
    country: str(a[1]),
    asn: str(a[2]),
    port: str(a[3]),
    protocol: str(a[4]),
    source_type: str(a[5]),
    count: num(a[6]),
    bytes: num(a[7]),
  };
}

function source(value: unknown): Source {
  const s = rec(value);
  const c = s.coordinates === undefined || s.coordinates === null ? null : arr(s.coordinates);
  return {
    address: str(s.address),
    count: num(s.count),
    bytes: num(s.bytes),
    first: num(s.first),
    last: num(s.last),
    ports: each(s.ports, (p) => {
      const a = arr(p);
      return [str(a[0]), num(a[1])] as [string, number];
    }),
    other_ports: num(s.other_ports),
    categories: dict(s.categories, num),
    country: optStr(s.country),
    place: optStr(s.place),
    coordinates: c ? [num(c[0]), num(c[1])] : null,
    network: optStr(s.network),
    registered: optStr(s.registered),
    types: strs(s.types),
    cloud_region: optStr(s.cloud_region),
    lists: strs(s.lists),
  };
}

function sample(value: unknown): Sample {
  const s = rec(value);
  return {
    keys: strs(s.keys),
    time: num(s.time),
    transport: str(s.transport),
    source: str(s.source),
    sport: num(s.sport),
    destination: str(s.destination),
    port: num(s.port),
    redirected_from: optNum(s.redirected_from),
    preset: optStr(s.preset),
    close: optStr(s.close),
    length: num(s.length),
    payload: str(s.payload),
    cut: bool(s.cut),
    payload_key: optStr(s.payload_key),
    decoded: isRecord(s.decoded) ? s.decoded : {},
    edited: strs(s.edited),
  };
}

function rule(value: unknown): Rule {
  const r = rec(value);
  return {
    title: str(r.title),
    category: str(r.category),
    severity: str(r.severity),
    cve: strs(r.cve),
    attack: strs(r.attack),
    tags: strs(r.tags),
    references: strs(r.references),
    origin: str(r.origin),
  };
}

function burst(value: unknown): Burst {
  const b = rec(value);
  return {
    dimension: str(b.dimension),
    key: str(b.key),
    hour: num(b.hour),
    count: num(b.count),
    median: num(b.median),
  };
}

function feed(value: unknown): Feed {
  const f = rec(value);
  return {
    name: str(f.name),
    title: str(f.title),
    version: str(f.version),
    license: str(f.license),
    attribution: optStr(f.attribution),
  };
}

function previous(value: unknown): Previous | null {
  if (value === undefined || value === null) return null;
  const p = rec(value);
  const period = rec(p.period);
  return {
    start: num(period.start),
    end: num(period.end),
    totals: totals(p.totals),
    categories: dict(p.categories, num),
    countries: strs(p.countries),
  };
}

function network(value: unknown): Network {
  if (value === undefined || value === null) {
    return { context: 'internet', classes: [], snat: null, lan: null, forwards: null };
  }
  const n = rec(value);
  const context = n.context === 'forwarded' || n.context === 'lan' ? n.context : 'internet';
  const snat = n.snat === undefined || n.snat === null ? null : rec(n.snat);
  const lan = n.lan === undefined || n.lan === null ? null : rec(n.lan);
  const forwards = n.forwards === undefined || n.forwards === null ? null : rec(n.forwards);
  return {
    context,
    classes: each(n.classes, (c) => {
      if (!Array.isArray(c)) throw new Shape();
      return [str(c[0]), num(c[1])] as [string, number];
    }),
    snat: snat && { address: str(snat.address), share: num(snat.share), count: num(snat.count) },
    lan: lan && {
      internal: num(lan.internal),
      external: num(lan.external),
      outside: each(lan.outside, source),
      hosts: each(lan.hosts, (value) => {
        const h = rec(value);
        return {
          address: str(h.address),
          name: optStr(h.name),
          macs: strs(h.macs),
          vendor: optStr(h.vendor),
          count: num(h.count),
          chatter: num(h.chatter),
          ports: num(h.ports),
          flags: strs(h.flags),
        };
      }),
      chatter: each(lan.chatter, (value) => {
        const c = rec(value);
        return {
          address: str(c.address),
          name: optStr(c.name),
          service: str(c.service),
          count: num(c.count),
          first: num(c.first),
          last: num(c.last),
        };
      }),
      vendors: lan.vendors === true,
      left_out: lan.left_out === true,
    },
    forwards: forwards && {
      rows: each(forwards.rows, (value) => {
        const f = rec(value);
        return {
          protocol: str(f.protocol),
          public: str(f.public),
          local: str(f.local),
          count: num(f.count),
        };
      }),
      left_out: forwards.left_out === true,
    },
  };
}

/** Check that a parsed value has the shape of {@link ReportData}. */
export function parseReportData(value: unknown): DataResult {
  if (!isRecord(value)) {
    return { ok: false, error: 'The report data is not an object.' };
  }
  if (value.schema !== DATA_SCHEMA) {
    return { ok: false, error: 'This report was made by a different version of DriveBy.' };
  }
  try {
    const period = rec(value.period);
    const data: ReportData = {
      schema: DATA_SCHEMA,
      kind: value.kind === undefined ? 'custom' : kind(value.kind),
      links: links(value.links),
      sensors: num(value.sensors ?? 1),
      title: str(value.title),
      sensor: str(value.sensor),
      version: str(value.version),
      generated: num(value.generated),
      time_zone: str(value.time_zone),
      period: { start: num(period.start), end: num(period.end), label: str(period.label) },
      totals: totals(value.totals),
      previous: previous(value.previous),
      series: dict(value.series, series),
      tables: dict(value.tables, table),
      cube: each(value.cube, cell),
      cube_other: num(value.cube_other ?? 0),
      sources: each(value.sources, source),
      samples: each(value.samples, sample),
      rules: dict(value.rules, rule),
      novelty: dict(value.novelty, strs),
      bursts: each(value.bursts, burst),
      health: isRecord(value.health) ? value.health : {},
      feeds: each(value.feeds, feed),
      rules_version: optStr(value.rules_version),
      notes: strs(value.notes),
      network: network(value.network),
    };
    return { ok: true, data };
  } catch (e) {
    if (e instanceof Shape) {
      return { ok: false, error: 'The report data is incomplete.' };
    }
    throw e;
  }
}
