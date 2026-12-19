import { describe, expect, it } from 'vitest';
import { parseReportData } from './data';
import { RAW } from './testdata';
import { uptime, worthSaying } from './uptime';

const HOUR = 3_600_000;

function withMinutes(listen: number[], sensors = 1) {
  const start = RAW.period.start;
  const raw = {
    ...RAW,
    sensors,
    period: { start, end: start + listen.length * HOUR, label: '' },
    series: { ...RAW.series, sensor: { start, step: HOUR, len: listen.length, keys: { listen } } },
  };
  const r = parseReportData(raw);
  if (!r.ok) throw new Error(r.error);
  return uptime(r.data);
}

describe('uptime', () => {
  it('is unknown without the sensor series', () => {
    const r = parseReportData(RAW);
    if (!r.ok) throw new Error(r.error);
    expect(uptime(r.data).known).toBe(false);
  });

  it('finds gaps and counts the minutes down', () => {
    const u = withMinutes([60, 0, 0, 59, 10]);
    expect(u.down).toBe(60 + 60 + 1 + 50);
    expect(u.expected).toBe(300);
    const start = RAW.period.start;
    expect(u.gaps).toEqual([
      { start: start + HOUR, end: start + 3 * HOUR },
      { start: start + 4 * HOUR, end: start + 5 * HOUR },
    ]);
    expect(worthSaying(u)).toBe(true);
  });

  it('expects minutes from every sensor', () => {
    const u = withMinutes([120, 60], 2);
    expect(u.down).toBe(60);
    expect(u.gaps).toEqual([]);
  });

  it('ignores a missing minute or two', () => {
    const u = withMinutes([59, 60, 58]);
    expect(u.down).toBe(3);
    expect(worthSaying(u)).toBe(false);
  });
});
