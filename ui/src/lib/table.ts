// Table columns and CSV export.

import { csvField, visible } from './text';

/** How a cell is shown. */
export type Kind =
  | 'text'
  | 'code'
  | 'url'
  | 'num'
  | 'bytes'
  | 'time'
  | 'share'
  | 'category'
  | 'severity'
  | 'country'
  | 'list';

export interface Column<T> {
  label: string;
  /** The cell's value: what it sorts by and what CSV holds. */
  value: (row: T) => string | number | string[];
  kind?: Kind;
  /** For `share`: the whole the value is a part of. */
  total?: number;
  /** A short description, read by screen readers. */
  about?: string;
}

export function isNumeric(kind: Kind | undefined): boolean {
  return kind === 'num' || kind === 'bytes' || kind === 'time' || kind === 'share';
}

/** The table as CSV, every text escaped as it is shown and defused for spreadsheets. */
export function toCsv<T>(columns: Column<T>[], rows: T[]): string {
  const line = (cells: (string | number)[]) => cells.map(csvField).join(',');
  const out = [line(columns.map((c) => c.label))];
  for (const row of rows) {
    out.push(
      line(
        columns.map((c) => {
          const v = c.value(row);
          if (Array.isArray(v)) return visible(v.join(' '));
          return typeof v === 'number' ? v : visible(v);
        }),
      ),
    );
  }
  return `${out.join('\r\n')}\r\n`;
}

/** Saves `text` as a file through a temporary blob URL (no network, no navigation). */
export function download(name: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/csv;charset=utf-8' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name.replace(/[^\w.-]+/g, '-');
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
