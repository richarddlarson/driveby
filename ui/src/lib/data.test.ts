import { describe, expect, it } from 'vitest';
import { DATA_ELEMENT_ID, parseReportData, readReportData } from './data';
import { RAW } from './testdata';

function page(text: string | null) {
  return {
    getElementById: (id: string) =>
      id === DATA_ELEMENT_ID && text !== null ? ({ textContent: text } as HTMLElement) : null,
  };
}

describe('readReportData', () => {
  it('reads the embedded JSON', () => {
    const result = readReportData(page(JSON.stringify(RAW)));
    if (!result.ok) throw new Error(result.error);
    expect(result.data.sensor).toBe('vps1');
    expect(result.data.tables.category?.rows[0]).toEqual({
      key: 'recon',
      count: 60,
      bytes: 3000,
      sources: 8,
      first: 1_797_510_000_000,
      last: 1_797_590_000_000,
    });
    expect(result.data.cube[2]?.source_type).toBe('scanner:x');
    expect(result.data.previous?.totals.connections).toBe(40);
    expect(result.data.sources[0]?.place).toBeNull();
  });

  it('reports a page without data, or with broken data', () => {
    expect(readReportData(page(null)).ok).toBe(false);
    expect(readReportData(page('{not json')).ok).toBe(false);
  });

  it('keeps hostile strings exactly as they are (they are shown as text)', () => {
    const hostile = { ...RAW, title: '<script>alert(1)</script>\u001b[31m\u202e' };
    const result = readReportData(page(JSON.stringify(hostile)));
    expect(result.ok && result.data.title).toBe(hostile.title);
  });
});

describe('parseReportData', () => {
  it('rejects other schema versions and missing fields', () => {
    expect(parseReportData({ ...RAW, schema: 2 }).ok).toBe(false);
    expect(parseReportData({ ...RAW, title: 7 }).ok).toBe(false);
    expect(parseReportData({ ...RAW, period: { start: 'x' } }).ok).toBe(false);
    expect(parseReportData([]).ok).toBe(false);
    expect(parseReportData(null).ok).toBe(false);
  });

  it('drops rows that do not fit, and keeps the rest', () => {
    const odd = {
      ...RAW,
      cube: [...RAW.cube, ['x', 1], 'nonsense'],
      sources: [...RAW.sources, { address: 7 }],
    };
    const result = parseReportData(odd);
    if (!result.ok) throw new Error(result.error);
    expect(result.data.cube).toHaveLength(RAW.cube.length);
    expect(result.data.sources).toHaveLength(1);
  });

  it('keeps keys like __proto__ as plain keys', () => {
    const tricky = JSON.parse(
      JSON.stringify(RAW).replace(
        '"novelty":{',
        '"novelty":{"__proto__":["x"],"constructor":["y"],',
      ),
    ) as unknown;
    const result = parseReportData(tricky);
    if (!result.ok) throw new Error(result.error);
    expect(Object.getPrototypeOf(result.data.novelty)).toBeNull();
    expect(Object.keys(result.data.novelty)).toContain('__proto__');
  });
});
