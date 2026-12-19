import { describe, expect, it } from 'vitest';
import { DATA_ELEMENT_ID, parseReportData, readReportData } from './data';

const sample = {
  schema: 1,
  title: 'Last 24 hours',
  sensor: 'vps1',
  period: { from: '2026-12-17T14:00Z', to: '2026-12-18T14:00Z' },
};

function page(text: string | null) {
  return {
    getElementById: (id: string) =>
      id === DATA_ELEMENT_ID && text !== null ? ({ textContent: text } as HTMLElement) : null,
  };
}

describe('readReportData', () => {
  it('reads the embedded JSON', () => {
    expect(readReportData(page(JSON.stringify(sample)))).toEqual({ ok: true, data: sample });
  });

  it('reports a page without data, or with broken data', () => {
    expect(readReportData(page(null)).ok).toBe(false);
    expect(readReportData(page('{not json')).ok).toBe(false);
  });

  it('keeps hostile strings exactly as they are (they are shown as text)', () => {
    const hostile = { ...sample, title: '<script>alert(1)</script>\u001b[31m\u202e' };
    const result = readReportData(page(JSON.stringify(hostile)));
    expect(result).toEqual({ ok: true, data: hostile });
  });
});

describe('parseReportData', () => {
  it('rejects other schema versions and missing fields', () => {
    expect(parseReportData({ ...sample, schema: 2 }).ok).toBe(false);
    expect(parseReportData({ ...sample, title: 7 }).ok).toBe(false);
    expect(parseReportData({ ...sample, period: { from: 'x' } }).ok).toBe(false);
    expect(parseReportData([]).ok).toBe(false);
    expect(parseReportData(null).ok).toBe(false);
  });

  it('drops fields it does not know', () => {
    const result = parseReportData({ ...sample, extra: '<b>x</b>' });
    expect(result).toEqual({ ok: true, data: sample });
  });
});
