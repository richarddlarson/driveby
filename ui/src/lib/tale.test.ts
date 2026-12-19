import { describe, expect, it } from 'vitest';
import { parseReportData, type ReportData } from './data';
import { list, tale } from './tale';
import { RAW } from './testdata';

function data(raw: unknown = RAW): ReportData {
  const r = parseReportData(raw);
  if (!r.ok) throw new Error(r.error);
  return r.data;
}
const names = (code: string) => ({ US: 'United States', DE: 'Germany' })[code] ?? code;

describe('tale', () => {
  it('tells the period from its numbers', () => {
    const t = tale(data(), names);
    expect(t.headline).toBe(
      '100 arrivals from 2 countries; mostly recon (60%); 30 exploit attempts.',
    );
    expect(t.paragraphs).toEqual([
      'In 24 hours, 90 connections and 10 UDP datagrams arrived from 12 addresses in 2 countries. That is +100% on the 24 hours before, with 1 country not seen then.',
      'Most of it was recon (60%), exploit (30%), and amplification probe (10%).',
      'The most came from United States (70%) and Germany (30%); the busiest network was AS64500 Example Hosting Inc.',
      "The most serious: Log4Shell JNDI lookup (critical, CVE-2021-44228, in CISA's catalog of exploited vulnerabilities), 30 times from 3 addresses.",
      'New on this sensor: 1 source address and 2 paths.',
    ]);
  });

  it('says when nothing happened', () => {
    const quiet = { ...RAW, totals: { ...RAW.totals, connections: 0, datagrams: 0 } };
    expect(tale(data(quiet), names)).toEqual({
      headline: 'A silent period: nothing arrived in 24 hours.',
      paragraphs: [],
    });
  });

  it('escapes names from feeds and traffic', () => {
    const raw = structuredClone(RAW) as typeof RAW;
    raw.tables.asn.rows = [['AS1 \u202eevil\u001b[2J', 1, 0, 1, 0, 0]];
    const t = tale(data(raw), names);
    expect(t.paragraphs.join(' ')).toContain('AS1 ⟨U+202E⟩evil\\x1b[2J');
  });
});

describe('list', () => {
  it('joins in English', () => {
    expect(list(['a'])).toBe('a');
    expect(list(['a', 'b'])).toBe('a and b');
    expect(list(['a', 'b', 'c'])).toBe('a, b, and c');
  });
});
