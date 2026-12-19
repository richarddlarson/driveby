// Text from traffic, made safe to look at (spec 12 §6, D-039). Svelte puts it in text nodes, so it
// can't become markup; these helpers make what it *says* honest: control characters,
// bidirectional overrides, and invisible characters appear as visible escapes, so a string can't
// hide itself, reorder what's around it, or pose as something else.

/** Ranges of characters shown as `⟨U+XXXX⟩`: bidirectional controls, invisible and line separators. */
const HIDDEN: [number, number][] = [
  [0x00ad, 0x00ad],
  [0x061c, 0x061c],
  [0x115f, 0x1160],
  [0x17b4, 0x17b5],
  [0x180e, 0x180e],
  [0x200b, 0x200f],
  [0x2028, 0x202e],
  [0x2060, 0x206f],
  [0x3164, 0x3164],
  [0xfe00, 0xfe0f],
  [0xfeff, 0xfeff],
  [0xffa0, 0xffa0],
  [0xfff9, 0xfffb],
  [0xe0000, 0xe007f],
];

function hidden(code: number): boolean {
  return HIDDEN.some(([a, b]) => code >= a && code <= b);
}

function hex(n: number, width: number): string {
  return n.toString(16).toUpperCase().padStart(width, '0');
}

/** One character as it is shown. */
function show(char: string): string {
  const code = char.codePointAt(0) ?? 0;
  if (code === 0x0a) return '\\n';
  if (code === 0x0d) return '\\r';
  if (code === 0x09) return '\\t';
  if (code < 0x20 || code === 0x7f) return `\\x${hex(code, 2).toLowerCase()}`;
  if (code >= 0x80 && code < 0xa0) return `\\u{${hex(code, 2).toLowerCase()}}`;
  if (hidden(code)) return `⟨U+${hex(code, 4)}⟩`;
  return char;
}

/** Text with every control, bidirectional, and invisible character written as a visible escape. */
export function visible(text: string): string {
  let out = '';
  for (const char of text) {
    out += show(char);
  }
  return out;
}

/** {@link visible}, cut to `max` characters with an ellipsis. */
export function clip(text: string, max = 120): string {
  const shown = visible(text);
  const chars = Array.from(shown);
  return chars.length > max ? `${chars.slice(0, max - 1).join('')}…` : shown;
}

/**
 * Chart labels: {@link clip}, and ECharts' rich-text markup (`{name|text}`) broken with a zero-width
 * space, so a label can't restyle itself. Every string an ECharts option holds passes through here.
 */
export function chartText(text: string, max = 48): string {
  return clip(text, max).replace(/\{(?=[\w-]*\|)/g, '{\u200b');
}

/**
 * A URL or host made safe to show and impossible to follow: `hxxp://`, `hxxps://`, `fxp://`, and
 * dots written `[.]` (the reporter does the same; this is idempotent).
 */
export function defang(url: string): string {
  const fixed = url
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/^ftp:\/\//i, 'fxp://');
  return fixed.replace(/(?<!\[)\.(?!\])/g, '[.]');
}

/** Bytes from base64 (the reporter's payloads). */
export function fromBase64(text: string): Uint8Array {
  let binary: string;
  try {
    binary = atob(text);
  } catch {
    return new Uint8Array();
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/** The length of a valid UTF-8 sequence at `i`, or 0. */
function utf8At(bytes: Uint8Array, i: number): number {
  const b = bytes[i] ?? 0;
  const need = b >= 0xf0 && b <= 0xf4 ? 4 : b >= 0xe0 ? 3 : b >= 0xc2 && b <= 0xdf ? 2 : 0;
  if (need === 0 || i + need > bytes.length) return 0;
  for (let k = 1; k < need; k++) {
    if (((bytes[i + k] ?? 0) & 0xc0) !== 0x80) return 0;
  }
  // Overlong and surrogate forms.
  const b1 = bytes[i + 1] ?? 0;
  if (need === 3 && ((b === 0xe0 && b1 < 0xa0) || (b === 0xed && b1 >= 0xa0))) return 0;
  if (need === 4 && ((b === 0xf0 && b1 < 0x90) || (b === 0xf4 && b1 >= 0x90))) return 0;
  return need;
}

/**
 * Bytes as escaped text: printable ASCII and valid UTF-8 as themselves, everything else as an
 * escape (`\x1b`, `\r`, `⟨U+202E⟩`); a line break after each `\n`, so requests read as they were
 * sent.
 */
export function bytesAsText(bytes: Uint8Array): string {
  const decoder = new TextDecoder('utf-8');
  let out = '';
  let i = 0;
  while (i < bytes.length) {
    const b = bytes[i] ?? 0;
    if (b < 0x80) {
      out += show(String.fromCharCode(b));
      if (b === 0x0a) out += '\n';
      i += 1;
      continue;
    }
    const n = utf8At(bytes, i);
    if (n > 0) {
      out += visible(decoder.decode(bytes.subarray(i, i + n)));
      i += n;
    } else {
      out += `\\x${hex(b, 2).toLowerCase()}`;
      i += 1;
    }
  }
  return out;
}

/** Bytes as hex dump lines: offset, sixteen bytes in hex, and their printable ASCII. */
export function hexLines(bytes: Uint8Array): string[] {
  const lines: string[] = [];
  for (let at = 0; at < bytes.length; at += 16) {
    const chunk = bytes.subarray(at, at + 16);
    const hexes = Array.from(chunk, (b) => hex(b, 2).toLowerCase());
    const left = hexes.slice(0, 8).join(' ');
    const right = hexes.slice(8).join(' ');
    const ascii = Array.from(chunk, (b) =>
      b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.',
    ).join('');
    lines.push(`${hex(at, 8).toLowerCase()}  ${left.padEnd(23)}  ${right.padEnd(23)}  ${ascii}`);
  }
  return lines;
}

/** A CSV field, quoted, with formula-starting text defused for spreadsheets. */
export function csvField(value: string | number): string {
  let text = typeof value === 'number' ? String(value) : value;
  if (typeof value === 'string' && /^[=+\-@\t\r]/.test(text)) {
    text = `'${text}`;
  }
  return `"${text.replace(/"/g, '""')}"`;
}
