import { describe, expect, it } from 'vitest';
import {
  bytesAsText,
  chartText,
  clip,
  csvField,
  defang,
  fromBase64,
  hexLines,
  visible,
} from './text';

describe('visible', () => {
  it('writes control, bidirectional, and invisible characters as escapes', () => {
    expect(visible('a\u001b[31mb\u0007')).toBe('a\\x1b[31mb\\x07');
    expect(visible('x\u202egnp.exe')).toBe('x⟨U+202E⟩gnp.exe');
    expect(visible('a\u200bb\u2028c\ufeff')).toBe('a⟨U+200B⟩b⟨U+2028⟩c⟨U+FEFF⟩');
    expect(visible('line\r\n')).toBe('line\\r\\n');
    expect(visible('\u0085')).toBe('\\u{85}');
  });

  it('leaves ordinary text alone', () => {
    expect(visible('São Paulo, 東京 <b>')).toBe('São Paulo, 東京 <b>');
  });
});

describe('clip and chartText', () => {
  it('cuts long text', () => {
    expect(clip('abcdef', 4)).toBe('abc…');
    expect(clip('abc', 4)).toBe('abc');
  });

  it("breaks ECharts' rich-text markup", () => {
    expect(chartText('{a|red}{b|x}')).toBe('{\u200ba|red}{\u200bb|x}');
    expect(chartText('{plain}')).toBe('{plain}');
  });
});

describe('defang', () => {
  it('makes URLs impossible to follow, once', () => {
    expect(defang('http://evil.example/x.sh')).toBe('hxxp://evil[.]example/x[.]sh');
    expect(defang('HTTPS://a.b')).toBe('hxxps://a[.]b');
    expect(defang(defang('http://a.b'))).toBe('hxxp://a[.]b');
  });
});

describe('bytes', () => {
  it('decodes base64, and nothing from bad base64', () => {
    expect(Array.from(fromBase64('AAH/'))).toEqual([0, 1, 255]);
    expect(fromBase64('!!!')).toHaveLength(0);
  });

  it('shows bytes as escaped text, keeping valid UTF-8', () => {
    const bytes = new Uint8Array([
      0x47, 0x0d, 0x0a, 0xff, 0xc3, 0xa9, 0xe2, 0x80, 0xae, 0xc0, 0xaf,
    ]);
    expect(bytesAsText(bytes)).toBe('G\\r\\n\n\\xffé⟨U+202E⟩\\xc0\\xaf');
  });

  it('dumps hex', () => {
    const lines = hexLines(new TextEncoder().encode('GET / HTTP/1.1\r\nHost'));
    expect(lines[0]).toBe(
      '00000000  47 45 54 20 2f 20 48 54  54 50 2f 31 2e 31 0d 0a  GET / HTTP/1.1..',
    );
    expect(lines[1]?.startsWith('00000010  48 6f 73 74')).toBe(true);
  });
});

describe('csvField', () => {
  it('quotes, and defuses formulas', () => {
    expect(csvField('a"b')).toBe('"a""b"');
    expect(csvField('=HYPERLINK("x")')).toBe('"\'=HYPERLINK(""x"")"');
    expect(csvField(-5)).toBe('"-5"');
  });
});
