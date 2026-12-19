// The data every report page embeds (spec 12 §6, D-021): JSON in
// <script type="application/json" id="driveby-data">, which never executes. The reporter escapes
// <, >, &, U+2028, and U+2029 inside it, so no content can close the element; this module only
// reads it back with JSON.parse and checks its shape. Every string in it may be hostile and is
// only ever shown as text.

export const DATA_ELEMENT_ID = 'driveby-data';

/** The report data format's version, checked before anything is shown. */
export const DATA_SCHEMA = 1;

export interface ReportData {
  schema: typeof DATA_SCHEMA;
  title: string;
  sensor: string;
  period: { from: string; to: string };
}

export type DataResult = { ok: true; data: ReportData } | { ok: false; error: string };

/** Read and check the page's embedded report data. */
export function readReportData(doc: Pick<Document, 'getElementById'>): DataResult {
  const element = doc.getElementById(DATA_ELEMENT_ID);
  if (!element) {
    return { ok: false, error: 'This page has no report data.' };
  }
  let value: unknown;
  try {
    value = JSON.parse(element.textContent ?? '');
  } catch {
    return { ok: false, error: "This page's report data is not valid JSON." };
  }
  return parseReportData(value);
}

/** Check that a parsed value has the shape of {@link ReportData}. */
export function parseReportData(value: unknown): DataResult {
  if (!isRecord(value)) {
    return { ok: false, error: 'The report data is not an object.' };
  }
  if (value.schema !== DATA_SCHEMA) {
    return { ok: false, error: 'This report was made by a different version of DriveBy.' };
  }
  const { title, sensor, period } = value;
  if (typeof title !== 'string' || typeof sensor !== 'string' || !isRecord(period)) {
    return { ok: false, error: 'The report data is incomplete.' };
  }
  const { from, to } = period;
  if (typeof from !== 'string' || typeof to !== 'string') {
    return { ok: false, error: 'The report data is incomplete.' };
  }
  return { ok: true, data: { schema: DATA_SCHEMA, title, sensor, period: { from, to } } };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
