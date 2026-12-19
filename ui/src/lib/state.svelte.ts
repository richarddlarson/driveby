// What the reader has chosen: style, mode, filters, and the open panel. The style and mode are
// remembered by the browser (local storage, per report folder or file); the filters live in the
// URL fragment.

import type { Sample, Source } from './data';
import { noFilters, type Filters } from './filters';

export const STYLES = [
  { key: 'dashboard', label: 'Dashboard' },
  { key: 'console', label: 'Console' },
  { key: 'editorial', label: 'Editorial' },
] as const;
export type Style = (typeof STYLES)[number]['key'];
export type Mode = 'dark' | 'light';

const STORE = 'driveby-report-look';

export const ui = $state({
  style: 'dashboard' as Style,
  mode: 'dark' as Mode,
  filters: noFilters() as Filters,
  sample: null as Sample | null,
  source: null as Source | null,
  /** Bumped when the look changes, so charts redraw with the new colors. */
  look: 0,
});

/** Reads the remembered look (dark and Dashboard by default). */
export function loadLook(): void {
  try {
    const saved = JSON.parse(localStorage.getItem(STORE) ?? '{}') as Record<string, unknown>;
    if (STYLES.some((s) => s.key === saved.style)) ui.style = saved.style as Style;
    if (saved.mode === 'light' || saved.mode === 'dark') ui.mode = saved.mode;
  } catch {
    // Storage may be off (some browsers, from file://): the defaults stand.
  }
  applyLook();
}

export function applyLook(): void {
  document.documentElement.dataset.style = ui.style;
  document.documentElement.dataset.mode = ui.mode;
  ui.look += 1;
  try {
    localStorage.setItem(STORE, JSON.stringify({ style: ui.style, mode: ui.mode }));
  } catch {
    // Not remembered; nothing else to do.
  }
}

/** Adds `value` to a filter (or takes it away if it is there). */
export function toggleFilter(field: import('./filters').ListField, value: string): void {
  const list = ui.filters[field];
  ui.filters[field] = list.includes(value) ? list.filter((v) => v !== value) : [...list, value];
}
