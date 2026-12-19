import { describe, expect, it } from 'vitest';
import type { IndexEntry } from './data';
import { busiest, months, newestFirst, rolling, topCategories } from './index';

function entry(kind: IndexEntry['kind'], unit: string, start: number, n = 1): IndexEntry {
  return {
    kind,
    unit,
    path: 'x.html',
    start,
    end: start + 1,
    label: '',
    cut: false,
    headline: {
      connections: n,
      datagrams: 0,
      packets: 0,
      sources: 1,
      countries: 1,
      networks: 1,
      categories: { recon: n, exploit: 1 },
      spark: [],
    },
  };
}

const day = (iso: string) => Date.parse(`${iso}T00:00:00Z`);
const utcDate = (ms: number) => new Date(ms).toISOString().slice(0, 10);

describe('the index', () => {
  it('lays out months of day reports', () => {
    const ms = months(
      [
        entry('calendar', 'day', day('2026-12-18'), 5),
        entry('calendar', 'day', day('2026-11-30'), 9),
        entry('calendar', 'week', day('2026-12-14')),
      ],
      utcDate,
    );
    expect(ms.map((m) => m.key)).toEqual(['2026-12', '2026-11']);
    // 1 December 2026 is a Tuesday; November has 30 days.
    expect(ms[0]?.lead).toBe(1);
    expect(ms[1]?.length).toBe(30);
    expect(ms[0]?.days.get(18)?.headline.connections).toBe(5);
    expect(busiest(ms.flatMap((m) => [...m.days.values()]))).toBe(9);
  });

  it('orders reports', () => {
    const r = [entry('rolling', 'all', 0), entry('rolling', '24h', 50), entry('rolling', '7d', 10)];
    expect(rolling(r).map((e) => e.unit)).toEqual(['24h', '7d', 'all']);
    const runs = [entry('run', '', 1), entry('run', '', 3), entry('custom', '', 9)];
    expect(newestFirst(runs, 'run').map((e) => e.start)).toEqual([3, 1]);
    expect(topCategories(entry('run', '', 0, 4).headline, 1)).toEqual([['recon', 4]]);
  });
});
