// The index page's model (R-016, D-074): the manifest's reports grouped for the landing page.

import type { Headline, IndexEntry } from './data';

/** What arrived: connections and datagrams. */
export function arrivals(h: Headline): number {
  return h.connections + h.datagrams;
}

/** The calendar units after days, in order, with their headings. */
export const UNITS: [string, string][] = [
  ['year', 'Years'],
  ['quarter', 'Quarters'],
  ['month', 'Months'],
  ['week', 'Weeks'],
  ['12h', '12-hour periods'],
  ['6h', '6-hour periods'],
  ['4h', '4-hour periods'],
  ['3h', '3-hour periods'],
  ['2h', '2-hour periods'],
  ['1h', 'Hours'],
  ['30m', 'Half hours'],
  ['15m', 'Quarter hours'],
];

/** Reports of `kind` (and `unit`), newest first. */
export function newestFirst(reports: IndexEntry[], kind: string, unit?: string): IndexEntry[] {
  return reports
    .filter((r) => r.kind === kind && (unit === undefined || r.unit === unit))
    .sort((a, b) => b.start - a.start);
}

/** The rolling reports, shortest window first. */
export function rolling(reports: IndexEntry[]): IndexEntry[] {
  return reports
    .filter((r) => r.kind === 'rolling')
    .sort((a, b) => (a.unit === 'all' ? 1 : 0) - (b.unit === 'all' ? 1 : 0) || b.start - a.start);
}

export interface Month {
  /** `2026-12`. */
  key: string;
  year: number;
  month: number;
  /** Blank cells before the 1st (0 when it is a Monday). */
  lead: number;
  length: number;
  /** Day reports by day of the month. */
  days: Map<number, IndexEntry>;
}

function daysIn(year: number, month: number): number {
  return new Date(Date.UTC(year, month, 0)).getUTCDate();
}

/** Day reports by month, newest month first; `date` gives a time's local `YYYY-MM-DD`. */
export function months(reports: IndexEntry[], date: (ms: number) => string): Month[] {
  const out = new Map<string, Month>();
  for (const r of reports) {
    if (r.kind !== 'calendar' || r.unit !== 'day') continue;
    const [y, m, d] = date(r.start).split('-').map(Number);
    if (!y || !m || !d) continue;
    const key = `${y}-${String(m).padStart(2, '0')}`;
    let month = out.get(key);
    if (!month) {
      // Monday is 0, as the report's weekday counts.
      const first = (new Date(Date.UTC(y, m - 1, 1)).getUTCDay() + 6) % 7;
      month = { key, year: y, month: m, lead: first, length: daysIn(y, m), days: new Map() };
      out.set(key, month);
    }
    month.days.set(d, r);
  }
  return [...out.values()].sort((a, b) => (a.key < b.key ? 1 : -1));
}

/** The largest number of arrivals among `reports`, at least 1. */
export function busiest(reports: Iterable<IndexEntry>): number {
  let max = 1;
  for (const r of reports) max = Math.max(max, arrivals(r.headline));
  return max;
}

/** A report's most common categories, largest first. */
export function topCategories(h: Headline, n: number): [string, number][] {
  return Object.entries(h.categories)
    .filter(([, c]) => c > 0)
    .sort((a, b) => b[1] - a[1])
    .slice(0, n);
}
