// Tables as a section shows them under the filters (see filters.ts for what applies where).

import type { ReportData, Row } from './data';
import type { Kind } from './table';
import {
  CUBE_FIELDS,
  cubeActive,
  cubeRows,
  rowMatches,
  type CubeField,
  type Filters,
} from './filters';

export function isCubeField(name: string): name is CubeField {
  return (CUBE_FIELDS as readonly string[]).includes(name);
}

/** Whether a table has anything to show (sections without data are left out). */
export function has(data: ReportData, ...names: string[]): boolean {
  return names.some((n) => (data.tables[n]?.rows.length ?? 0) > 0);
}

/**
 * A table's rows under the filters: a cube field's from the cube while a cube filter is on
 * (counts only), otherwise the reporter's rows narrowed by search and time.
 */
export function rowsOf(data: ReportData, name: string, f: Filters): Row[] {
  if (isCubeField(name) && cubeActive(f) && data.cube.length > 0) {
    return cubeRows(data.cube, f, name).filter((r) =>
      rowMatches(r, { ...f, from: null, to: null }),
    );
  }
  return (data.tables[name]?.rows ?? []).filter((r) => rowMatches(r, f));
}

/** The note a table carries while filters are on that it can't apply. */
export function unfilteredNote(name: string, f: Filters): string {
  if (!cubeActive(f) && f.rule.length === 0) return '';
  if (isCubeField(name) && f.rule.length === 0) return '';
  return 'Counts for the whole period: the category, place, port, and rule filters don\u2019t apply to this table.';
}

/** A table in a section of tables. */
export interface Item {
  name: string;
  title: string;
  keyLabel: string;
  kind?: Kind;
  onpick?: (row: Row) => void;
  pickLabel?: string;
}
