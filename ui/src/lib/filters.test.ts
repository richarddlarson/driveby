import { describe, expect, it } from 'vitest';
import { parseReportData, type ReportData } from './data';
import {
  cubeRows,
  cubeTotal,
  fromFragment,
  noFilters,
  primaryType,
  sampleMatches,
  seriesTotals,
  sourceMatches,
  toFragment,
} from './filters';
import { RAW } from './testdata';

function data(): ReportData {
  const r = parseReportData(RAW);
  if (!r.ok) throw new Error(r.error);
  return r.data;
}

describe('fragments', () => {
  it('round-trip', () => {
    const f = {
      ...noFilters(),
      category: ['exploit', 'recon'],
      country: ['US'],
      q: 'wp login',
      from: 1,
      to: 2,
    };
    expect(fromFragment(toFragment(f))).toEqual(f);
    expect(toFragment(noFilters())).toBe('');
  });

  it('read hostile fragments as plain values, bounded', () => {
    const f = fromFragment(
      `#q=${encodeURIComponent('<img onerror=x>')}&category=${'a,'.repeat(100)}&from=9&to=1`,
    );
    expect(f.q).toBe('<img onerror=x>');
    expect(f.category).toHaveLength(20);
    expect(f.from).toBeNull();
  });
});

describe('the cube', () => {
  it('recomputes a table under the other filters', () => {
    const d = data();
    const f = { ...noFilters(), category: ['exploit'] };
    expect(cubeRows(d.cube, f, 'country').map((r) => [r.key, r.count])).toEqual([
      ['US', 20],
      ['DE', 10],
    ]);
    // A field's own filter leaves its other keys in view.
    expect(cubeRows(d.cube, f, 'category').map((r) => r.key)).toContain('recon');
    expect(cubeTotal(d.cube, { ...f, country: ['DE'] })).toEqual({ count: 10, bytes: 500 });
  });
});

describe('sources and samples', () => {
  it('match the filters they can answer', () => {
    const d = data();
    const s = d.sources[0];
    if (!s) throw new Error('no source');
    expect(primaryType(['cloud:aws', 'tor'])).toBe('tor');
    expect(sourceMatches(s, { ...noFilters(), category: ['recon'] })).toBe(true);
    expect(sourceMatches(s, { ...noFilters(), category: ['malware'] })).toBe(false);
    expect(sourceMatches(s, { ...noFilters(), q: 'hosting' })).toBe(true);
    expect(sourceMatches(s, { ...noFilters(), from: 0, to: 1 })).toBe(false);
    const sample = d.samples[0];
    if (!sample) throw new Error('no sample');
    const by = new Map(d.sources.map((x) => [x.address, x]));
    expect(sampleMatches(sample, { ...noFilters(), rule: ['exploit.log4shell'] }, by)).toBe(true);
    expect(sampleMatches(sample, { ...noFilters(), protocol: ['ssh'] }, by)).toBe(false);
    expect(sampleMatches(sample, { ...noFilters(), source_type: ['scanner:x'] }, by)).toBe(true);
    expect(sampleMatches(sample, { ...noFilters(), q: 'jndi' }, by)).toBe(true);
  });

  it('sums series within the time selection', () => {
    const d = data();
    const start = d.series.category?.start ?? 0;
    expect(seriesTotals(d, 'category', noFilters()).get('exploit')).toBe(6);
    const f = { ...noFilters(), from: start + 3_600_000, to: start + 7_200_000 };
    expect(seriesTotals(d, 'category', f).get('exploit')).toBe(2);
  });
});
