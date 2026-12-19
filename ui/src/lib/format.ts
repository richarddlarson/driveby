// Numbers, sizes, and times for people.

const whole = new Intl.NumberFormat('en-US');
const compact = new Intl.NumberFormat('en-US', { notation: 'compact', maximumFractionDigits: 1 });

/** `4,213`. */
export function count(n: number): string {
  return whole.format(Math.round(n));
}

/** `4.2K`, for chart axes and tight spaces. */
export function short(n: number): string {
  return compact.format(n);
}

/** `12.3 KB`. */
export function bytes(n: number): string {
  if (n < 1000) return `${count(n)} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = n;
  let unit = 'B';
  for (const u of units) {
    if (value < 1000) break;
    value /= 1000;
    unit = u;
  }
  return `${value.toFixed(value < 10 ? 1 : 0)} ${unit}`;
}

/** `38%` of a whole. */
export function percent(part: number, total: number): string {
  if (total <= 0) return '0%';
  const p = (part / total) * 100;
  return `${p < 1 && p > 0 ? '<1' : Math.round(p)}%`;
}

/** The change from `before` to `now`: `+38%`, `−12%`, `new`, or null when there's nothing to say. */
export function change(now: number, before: number): string | null {
  if (before <= 0) return now > 0 ? 'new' : null;
  const p = Math.round(((now - before) / before) * 100);
  if (p === 0) return 'no change';
  return p > 0 ? `+${p}%` : `−${-p}%`;
}

/** A formatter of times in the report's time zone (UTC if the browser doesn't know the name). */
export function timeFormatter(timeZone: string): {
  time: (ms: number) => string;
  date: (ms: number) => string;
  hour: (ms: number) => number;
  weekday: (ms: number) => number;
} {
  let zone = 'UTC';
  try {
    new Intl.DateTimeFormat('en-US', { timeZone });
    zone = timeZone;
  } catch {
    // Not a zone this browser knows: UTC.
  }
  const full = new Intl.DateTimeFormat('en-CA', {
    timeZone: zone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  });
  const day = new Intl.DateTimeFormat('en-CA', {
    timeZone: zone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  });
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone: zone,
    hour: 'numeric',
    hourCycle: 'h23',
    weekday: 'short',
  });
  const days = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  const part = (ms: number, type: string) =>
    parts.formatToParts(new Date(ms)).find((p) => p.type === type)?.value ?? '';
  return {
    time: (ms) => full.format(new Date(ms)).replace(',', ''),
    date: (ms) => day.format(new Date(ms)),
    hour: (ms) => Number(part(ms, 'hour')) % 24,
    weekday: (ms) => Math.max(0, days.indexOf(part(ms, 'weekday'))),
  };
}

/** `3 h 20 min`, `2 days`. */
export function duration(ms: number): string {
  const minutes = Math.round(ms / 60_000);
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  if (hours >= 6 && hours < 48) return `${Math.round(minutes / 60)} hours`;
  if (hours < 48) {
    const m = minutes % 60;
    return m ? `${hours} h ${m} min` : `${hours} h`;
  }
  return `${Math.round(hours / 24)} days`;
}
