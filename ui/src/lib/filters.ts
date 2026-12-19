// The report's filters (spec 12 §5, D-073). A report holds counts, not records, so each filter
// applies where the data can answer it exactly:
// - category, country, network, port, protocol, and source type recompute the cube's tables and
//   the headline numbers, and narrow the sources and samples;
// - rule narrows the samples and the rule table;
// - text search narrows every table's rows, the sources, and the samples;
// - the time selection narrows the timeline, samples, sources, and table rows seen in it.
// Tables the cube doesn't hold (paths, user agents, fingerprints, …) always count the whole
// period, and say so while a filter is on. Filters live in the URL fragment, so a view can be
// bookmarked; a fragment is someone else's text and is only ever read as filter values.

import type { Cell, ReportData, Row, Sample, Source } from './data';

export const CUBE_FIELDS = [
  'category',
  'country',
  'asn',
  'port',
  'protocol',
  'source_type',
] as const;
export type CubeField = (typeof CUBE_FIELDS)[number];

export interface Filters {
  category: string[];
  country: string[];
  asn: string[];
  port: string[];
  protocol: string[];
  source_type: string[];
  rule: string[];
  q: string;
  from: number | null;
  to: number | null;
}

export type ListField = CubeField | 'rule';
export const LIST_FIELDS: ListField[] = [...CUBE_FIELDS, 'rule'];

export const FIELD_LABELS: Record<ListField, string> = {
  category: 'Category',
  country: 'Country',
  asn: 'Network',
  port: 'Port',
  protocol: 'Protocol',
  source_type: 'Source type',
  rule: 'Rule',
};

export function noFilters(): Filters {
  return {
    category: [],
    country: [],
    asn: [],
    port: [],
    protocol: [],
    source_type: [],
    rule: [],
    q: '',
    from: null,
    to: null,
  };
}

export function active(f: Filters): boolean {
  return LIST_FIELDS.some((k) => f[k].length > 0) || f.q !== '' || f.from !== null;
}

export function cubeActive(f: Filters): boolean {
  return CUBE_FIELDS.some((k) => f[k].length > 0);
}

const MAX_VALUES = 20;
const MAX_TEXT = 200;

/** Filters from a URL fragment (`#category=exploit,malware&q=wp-login`). */
export function fromFragment(fragment: string): Filters {
  const f = noFilters();
  const params = new URLSearchParams(fragment.replace(/^#/, ''));
  for (const field of LIST_FIELDS) {
    const value = params.get(field);
    if (value) {
      f[field] = value
        .split(',')
        .map((v) => v.slice(0, MAX_TEXT))
        .filter((v) => v !== '')
        .slice(0, MAX_VALUES);
    }
  }
  f.q = (params.get('q') ?? '').slice(0, MAX_TEXT);
  const from = Number(params.get('from'));
  const to = Number(params.get('to'));
  if (
    params.has('from') &&
    params.has('to') &&
    Number.isFinite(from) &&
    Number.isFinite(to) &&
    from < to
  ) {
    f.from = from;
    f.to = to;
  }
  return f;
}

/** The fragment for `f` (empty when nothing is filtered). Commas in values are dropped. */
export function toFragment(f: Filters): string {
  const params = new URLSearchParams();
  for (const field of LIST_FIELDS) {
    if (f[field].length > 0) {
      params.set(field, f[field].map((v) => v.replace(/,/g, '')).join(','));
    }
  }
  if (f.q) params.set('q', f.q);
  if (f.from !== null && f.to !== null) {
    params.set('from', String(Math.round(f.from)));
    params.set('to', String(Math.round(f.to)));
  }
  const text = params.toString();
  return text ? `#${text}` : '';
}

function allows(list: string[], value: string): boolean {
  return list.length === 0 || list.includes(value);
}

/** Whether a cube cell passes every cube filter except `except`'s. */
export function cellMatches(cell: Cell, f: Filters, except?: CubeField): boolean {
  return CUBE_FIELDS.every((k) => k === except || allows(f[k], cell[k]));
}

/** A cube field's table under the filters (its own filter left out, so its other keys stay). */
export function cubeRows(cube: Cell[], f: Filters, field: CubeField): Row[] {
  const sums = new Map<string, Row>();
  for (const cell of cube) {
    if (!cellMatches(cell, f, field)) continue;
    const key = cell[field];
    const r = sums.get(key) ?? { key, count: 0, bytes: 0, sources: 0, first: 0, last: 0 };
    r.count += cell.count;
    r.bytes += cell.bytes;
    sums.set(key, r);
  }
  return [...sums.values()].sort((a, b) => b.count - a.count || a.key.localeCompare(b.key));
}

/** Events and bytes that pass every cube filter. */
export function cubeTotal(cube: Cell[], f: Filters): { count: number; bytes: number } {
  let count = 0;
  let bytes = 0;
  for (const cell of cube) {
    if (cellMatches(cell, f)) {
      count += cell.count;
      bytes += cell.bytes;
    }
  }
  return { count, bytes };
}

function overlaps(first: number, last: number, f: Filters): boolean {
  return f.from === null || f.to === null || (last >= f.from && first < f.to);
}

function searched(f: Filters, ...texts: (string | null | undefined)[]): boolean {
  if (!f.q) return true;
  const q = f.q.toLowerCase();
  return texts.some((t) => t?.toLowerCase().includes(q));
}

/** A row of a table, by the text search and the time selection. */
export function rowMatches(row: Row, f: Filters): boolean {
  return searched(f, row.key) && overlaps(row.first, row.last, f);
}

/** The one type a source is grouped under (as the reporter's `primary_type`). */
export function primaryType(types: string[]): string {
  for (const prefix of ['tor', 'crawler:', 'scanner:', 'cloud:']) {
    const t = types.find((t) => t.startsWith(prefix));
    if (t) return t;
  }
  return 'other';
}

export function sourceMatches(s: Source, f: Filters): boolean {
  return (
    (f.category.length === 0 || f.category.some((c) => (s.categories[c] ?? 0) > 0)) &&
    allows(f.country, s.country ?? '') &&
    allows(f.asn, s.network ?? '') &&
    allows(f.source_type, primaryType(s.types)) &&
    (f.port.length === 0 || s.ports.some(([p]) => f.port.includes(p))) &&
    overlaps(s.first, s.last, f) &&
    searched(f, s.address, s.network, s.place, s.country, ...s.types)
  );
}

/** A sample's category: the first of its lists that isn't a rule's. */
export function sampleCategory(s: Sample): string {
  return s.keys.find((k) => !k.startsWith('rule:')) ?? 'unknown';
}

export function sampleRules(s: Sample): string[] {
  return s.keys.filter((k) => k.startsWith('rule:')).map((k) => k.slice(5));
}

export function sampleProtocol(s: Sample): string {
  const p = s.decoded.protocol;
  return typeof p === 'string' ? p : 'unknown';
}

export function sampleMatches(s: Sample, f: Filters, sources: Map<string, Source>): boolean {
  const src = sources.get(s.source);
  return (
    allows(f.category, sampleCategory(s)) &&
    allows(f.port, `${s.transport}/${s.port}`) &&
    allows(f.protocol, sampleProtocol(s)) &&
    allows(f.country, src?.country ?? '') &&
    allows(f.asn, src?.network ?? '') &&
    allows(f.source_type, primaryType(src?.types ?? [])) &&
    (f.rule.length === 0 || sampleRules(s).some((r) => f.rule.includes(r))) &&
    overlaps(s.time, s.time, f) &&
    searched(f, s.source, JSON.stringify(s.decoded))
  );
}

/** Event counts per series key within the time selection (or the whole period). */
export function seriesTotals(data: ReportData, name: string, f: Filters): Map<string, number> {
  const out = new Map<string, number>();
  const s = data.series[name];
  if (!s) return out;
  for (const [key, counts] of Object.entries(s.keys)) {
    let sum = 0;
    counts.forEach((n, i) => {
      const t = s.start + i * s.step;
      if (f.from === null || f.to === null || (t + s.step > f.from && t < f.to)) sum += n;
    });
    out.set(key, sum);
  }
  return out;
}
