// The tale (spec 12 §3, D-041): a plain-language summary of the period, from fixed templates and
// the report's numbers. No model and no network: the same data always tells the same tale, and
// nothing in the traffic can steer it. Names from traffic and feeds go in clipped and escaped.

import { uptime, worthSaying } from './uptime';
import { CATEGORIES, SEVERITIES, category } from './categories';
import type { ReportData, Row } from './data';
import { change, count, duration, percent } from './format';
import { clip } from './text';

export interface Tale {
  /** One sentence for the top of the page. */
  headline: string;
  /** The rest, a paragraph each. */
  paragraphs: string[];
}

/** `a`, `a and b`, `a, b, and c`. */
export function list(items: string[]): string {
  if (items.length <= 1) return items[0] ?? '';
  if (items.length === 2) return `${items[0]} and ${items[1]}`;
  return `${items.slice(0, -1).join(', ')}, and ${items[items.length - 1]}`;
}

function plural(n: number, one: string, many = `${one}s`): string {
  return `${count(n)} ${n === 1 ? one : many}`;
}

function rows(data: ReportData, name: string): Row[] {
  return data.tables[name]?.rows ?? [];
}

const NOVELTY_NAMES: Record<string, [string, string]> = {
  source: ['source address', 'source addresses'],
  asn: ['network', 'networks'],
  country: ['country', 'countries'],
  http_path: ['path', 'paths'],
  user_agent: ['user agent', 'user agents'],
  payload: ['payload', 'payloads'],
  rule: ['rule match', 'rule matches'],
  cve: ['CVE', 'CVEs'],
  ja4: ['TLS fingerprint', 'TLS fingerprints'],
  hassh: ['SSH fingerprint', 'SSH fingerprints'],
  ssh_client: ['SSH client', 'SSH clients'],
  port: ['port', 'ports'],
};

function arrivalsFrom(events: number, countries: number, sources: number): string {
  const from =
    countries > 0
      ? plural(countries, 'country', 'countries')
      : plural(sources, 'address', 'addresses');
  return `${plural(events, 'arrival')} from ${from}`;
}

function noveltyRank(dimension: string): number {
  const i = Object.keys(NOVELTY_NAMES).indexOf(dimension);
  return i < 0 ? 99 : i;
}

export function tale(data: ReportData, countryName: (code: string) => string): Tale {
  const t = data.totals;
  const events = t.connections + t.datagrams;
  const length = data.period.end - data.period.start;
  if (events === 0) {
    const up = uptime(data);
    return worthSaying(up)
      ? {
          headline: `Nothing arrived in ${duration(length)}, but the sensor was not recording for ${duration(up.down * 60_000)} of it.`,
          paragraphs: [],
        }
      : { headline: `A silent period: nothing arrived in ${duration(length)}.`, paragraphs: [] };
  }
  const paragraphs: string[] = [];

  // Volume, and how it compares.
  const arrivals = [plural(t.connections, 'connection')];
  if (t.datagrams > 0) arrivals.push(plural(t.datagrams, 'UDP datagram'));
  let volume = `In ${duration(length)}, ${list(arrivals)} arrived from ${plural(t.sources, 'address', 'addresses')}`;
  volume += t.countries > 0 ? ` in ${plural(t.countries, 'country', 'countries')}.` : '.';
  const prev = data.previous;
  if (prev) {
    const before = prev.totals.connections + prev.totals.datagrams;
    const c = change(events, before);
    if (c && c !== 'new') {
      volume += ` That is ${c === 'no change' ? 'the same as' : `${c} on`} the ${duration(prev.end - prev.start)} before`;
      const seen = new Set(prev.countries);
      const fresh = rows(data, 'country').filter((r) => !seen.has(r.key)).length;
      volume += fresh > 0 ? `, with ${plural(fresh, 'country', 'countries')} not seen then.` : '.';
    }
  }
  paragraphs.push(volume);

  // What it was.
  const categories = rows(data, 'category')
    .filter((r) => r.count > 0)
    .sort((a, b) => b.count - a.count);
  const top = categories[0];
  let headline: string;
  if (top) {
    const parts = categories
      .slice(0, 3)
      .map((r) => `${category(r.key).label.toLowerCase()} (${percent(r.count, events)})`);
    const lead = top.count * 2 > events ? 'Most of it was' : 'The largest shares were';
    paragraphs.push(`${lead} ${list(parts)}.`);
    const label = category(top.key).label.toLowerCase();
    const pct = percent(top.count, events);
    const share =
      top.count * 2 > events ? `mostly ${label} (${pct})` : `${label} the largest share (${pct})`;
    headline = `${arrivalsFrom(events, t.countries, t.sources)}; ${share}`;
  } else {
    headline = arrivalsFrom(events, t.countries, t.sources);
  }

  // Where from.
  const countries = rows(data, 'country').slice(0, 3);
  if (countries.length > 0) {
    let where = `The most came from ${list(countries.map((r) => `${countryName(r.key)} (${percent(r.count, events)})`))}`;
    const network = rows(data, 'asn')[0];
    where += network
      ? `; the busiest network was ${clip(network.key, 60).replace(/\.$/, '')}.`
      : '.';
    paragraphs.push(where);
  }

  // The most serious thing.
  const matched = rows(data, 'rule')
    .map((r) => ({ row: r, rule: data.rules[r.key] }))
    .filter((m) => m.rule !== undefined);
  const attacks = matched.filter(
    (m) => m.rule && ['malware', 'exploit', 'credential'].includes(m.rule.category),
  );
  attacks.sort(
    (a, b) =>
      SEVERITIES.indexOf(a.rule?.severity ?? 'info') -
        SEVERITIES.indexOf(b.rule?.severity ?? 'info') || b.row.count - a.row.count,
  );
  const worst = attacks[0];
  if (worst?.rule) {
    const kev = new Set(rows(data, 'kev').map((r) => r.key));
    const cves = worst.rule.cve.slice(0, 3);
    let serious = `The most serious: ${clip(worst.rule.title, 100)} (${worst.rule.severity}`;
    if (cves.length > 0) serious += `, ${list(cves.map((c) => clip(c, 20)))}`;
    if (cves.some((c) => kev.has(c))) serious += ", in CISA's catalog of exploited vulnerabilities";
    serious += `), ${plural(worst.row.count, 'time')} from ${plural(worst.row.sources, 'address', 'addresses')}.`;
    const others = attacks.length - 1;
    if (others > 0) serious += ` ${plural(others, 'other attack rule')} matched too.`;
    paragraphs.push(serious);
  } else {
    paragraphs.push('No exploit, malware, or login attempt was recognized.');
  }
  const exploits = categories
    .filter((r) => r.key === 'exploit' || r.key === 'malware')
    .reduce((n, r) => n + r.count, 0);
  if (exploits > 0) {
    headline += `; ${plural(exploits, 'exploit attempt')}`;
  }

  // What was new.
  const fresh = Object.entries(data.novelty)
    .filter(([, keys]) => keys.length > 0)
    .sort((a, b) => noveltyRank(a[0]) - noveltyRank(b[0]))
    .slice(0, 4)
    .map(([dim, keys]) => {
      const [one, many] = NOVELTY_NAMES[dim] ?? [dim, dim];
      return plural(keys.length, one, many);
    });
  if (fresh.length > 0) {
    paragraphs.push(`New on this sensor: ${list(fresh)}.`);
  }
  const up = uptime(data);
  if (worthSaying(up)) {
    const who =
      data.sensors > 1
        ? 'The sensors were not recording for a combined'
        : 'The sensor was not recording for';
    paragraphs.push(
      `${who} ${duration(up.down * 60_000)} (${percent(up.down, up.expected)} of the period); nothing that arrived then was seen.`,
    );
  }
  const burst = [...data.bursts].sort(
    (a, b) => b.count / Math.max(1, b.median) - a.count / Math.max(1, a.median),
  )[0];
  if (burst) {
    paragraphs.push(
      `A burst: ${clip(burst.key, 60)} (${clip(burst.dimension, 20)}) reached ${plural(burst.count, 'event')} in an hour, against a usual ${count(burst.median)}.`,
    );
  }
  return { headline: `${headline}.`, paragraphs };
}

/** Categories in their order, for legends. */
export const CATEGORY_ORDER = CATEGORIES.map((c) => c.key);
