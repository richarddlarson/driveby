// When the sensors were recording (R-016, D-074). Each sensor writes a `stats` event every minute
// it runs, and summaries count them by step in the `sensor` series (`listen`, `capture`). A step
// with fewer than half its expected minutes is a gap; gaps shorter than five minutes are left out,
// since a minute's event can land either side of a boundary.

import type { ReportData } from './data';

const MINUTE = 60_000;
/** The shortest gap shown. */
const SHORTEST = 5 * MINUTE;

export interface Gap {
  start: number;
  end: number;
}

export interface Uptime {
  /** Whether the report holds the minutes at all (older summaries don't). */
  known: boolean;
  /** Sensor-minutes without a sensor recording. */
  down: number;
  /** The period's minutes, times the sensors. */
  expected: number;
  /** When nothing was recording, merged and in order. */
  gaps: Gap[];
}

export function uptime(data: ReportData): Uptime {
  const series = data.series.sensor;
  const listen = series?.keys.listen;
  const none: Uptime = { known: false, down: 0, expected: 0, gaps: [] };
  if (!series || !listen || !listen.some((n) => n > 0)) return none;
  const sensors = Math.max(1, data.sensors);
  const { start, end } = data.period;
  let down = 0;
  let expected = 0;
  const gaps: Gap[] = [];
  for (let i = 0; i < series.len; i++) {
    const from = Math.max(series.start + i * series.step, start);
    const to = Math.min(series.start + (i + 1) * series.step, end);
    if (to <= from) continue;
    const want = ((to - from) / MINUTE) * sensors;
    const got = listen[i] ?? 0;
    expected += want;
    down += Math.max(0, want - got);
    if (got * 2 < want) {
      const last = gaps[gaps.length - 1];
      if (last && last.end === from) last.end = to;
      else gaps.push({ start: from, end: to });
    }
  }
  return {
    known: true,
    down: Math.round(down),
    expected: Math.round(expected),
    gaps: gaps.filter((g) => g.end - g.start >= SHORTEST),
  };
}

/** Whether the downtime is worth saying: at least five minutes, and 1% of the period. */
export function worthSaying(u: Uptime): boolean {
  return u.known && u.down >= 5 && u.down * 100 >= u.expected;
}
