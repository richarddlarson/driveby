import { describe, expect, it } from 'vitest';
import { DATA_ELEMENT_ID, parseIndexData, parseReportData, readReportData, safeLink } from './data';
import { RAW } from './testdata';

function page(text: string | null) {
  return {
    getElementById: (id: string) =>
      id === DATA_ELEMENT_ID && text !== null ? ({ textContent: text } as HTMLElement) : null,
  };
}

describe('readReportData', () => {
  it('reads the embedded JSON', () => {
    const result = readReportData(page(JSON.stringify(RAW)));
    if (!result.ok) throw new Error(result.error);
    expect(result.data.sensor).toBe('vps1');
    expect(result.data.tables.category?.rows[0]).toEqual({
      key: 'recon',
      count: 60,
      bytes: 3000,
      sources: 8,
      first: 1_797_510_000_000,
      last: 1_797_590_000_000,
    });
    expect(result.data.cube[2]?.source_type).toBe('scanner:x');
    expect(result.data.previous?.totals.connections).toBe(40);
    expect(result.data.sources[0]?.place).toBeNull();
  });

  it('reads the network section, and defaults it for older reports', () => {
    const old = readReportData(page(JSON.stringify(RAW)));
    if (!old.ok) throw new Error(old.error);
    expect(old.data.network).toEqual({
      context: 'internet',
      classes: [],
      snat: null,
      lan: null,
      forwards: null,
    });
    const lan = {
      ...RAW,
      network: {
        context: 'lan',
        classes: [['private', 3]],
        lan: {
          internal: 3,
          external: 1,
          outside: [],
          hosts: [
            {
              address: '192.168.1.20',
              name: 'printer',
              macs: ['b8:27:eb:01:02:03'],
              count: 3,
              chatter: 9,
              ports: 12,
              flags: ['scanned 12 ports'],
            },
          ],
          chatter: [{ address: '192.168.1.20', service: 'mDNS', count: 9, first: 1, last: 2 }],
          vendors: false,
          left_out: false,
        },
        forwards: {
          rows: [
            { protocol: 'tcp', public: '22', local: '922', count: 4 },
            { protocol: 'tcp', public: 22, local: '922', count: 1 },
          ],
          left_out: false,
        },
      },
    };
    const result = readReportData(page(JSON.stringify(lan)));
    if (!result.ok) throw new Error(result.error);
    expect(result.data.network.lan?.hosts[0]?.name).toBe('printer');
    expect(result.data.network.lan?.hosts[0]?.vendor).toBeNull();
    expect(result.data.network.lan?.chatter[0]?.name).toBeNull();
    expect(result.data.network.classes).toEqual([['private', 3]]);
    // Ports are text (a range is "10000-10100"): the row with a number is dropped.
    expect(result.data.network.forwards).toEqual({
      rows: [{ protocol: 'tcp', public: '22', local: '922', count: 4 }],
      left_out: false,
    });
    // A bad row is dropped, as everywhere: one bad row shouldn't hide a report.
    const broken = { ...RAW, network: { context: 'lan', classes: ['private', ['loopback', 2]] } };
    const read = readReportData(page(JSON.stringify(broken)));
    expect(read.ok && read.data.network.classes).toEqual([['loopback', 2]]);
  });

  it('reports a page without data, or with broken data', () => {
    expect(readReportData(page(null)).ok).toBe(false);
    expect(readReportData(page('{not json')).ok).toBe(false);
  });

  it('keeps hostile strings exactly as they are (they are shown as text)', () => {
    const hostile = { ...RAW, title: '<script>alert(1)</script>\u001b[31m\u202e' };
    const result = readReportData(page(JSON.stringify(hostile)));
    expect(result.ok && result.data.title).toBe(hostile.title);
  });
});

describe('parseReportData', () => {
  it('rejects other schema versions and missing fields', () => {
    expect(parseReportData({ ...RAW, schema: 2 }).ok).toBe(false);
    expect(parseReportData({ ...RAW, title: 7 }).ok).toBe(false);
    expect(parseReportData({ ...RAW, period: { start: 'x' } }).ok).toBe(false);
    expect(parseReportData([]).ok).toBe(false);
    expect(parseReportData(null).ok).toBe(false);
  });

  it('drops rows that do not fit, and keeps the rest', () => {
    const odd = {
      ...RAW,
      cube: [...RAW.cube, ['x', 1], 'nonsense'],
      sources: [...RAW.sources, { address: 7 }],
    };
    const result = parseReportData(odd);
    if (!result.ok) throw new Error(result.error);
    expect(result.data.cube).toHaveLength(RAW.cube.length);
    expect(result.data.sources).toHaveLength(1);
  });

  it('keeps keys like __proto__ as plain keys', () => {
    const tricky = JSON.parse(
      JSON.stringify(RAW).replace(
        '"novelty":{',
        '"novelty":{"__proto__":["x"],"constructor":["y"],',
      ),
    ) as unknown;
    const result = parseReportData(tricky);
    if (!result.ok) throw new Error(result.error);
    expect(Object.getPrototypeOf(result.data.novelty)).toBeNull();
    expect(Object.keys(result.data.novelty)).toContain('__proto__');
  });
});

describe('links to other reports', () => {
  it('accept only relative paths to report pages', () => {
    for (const good of [
      'index.html',
      '../../../../index.html',
      'periods/day/2026/12/18.html',
      'periods/1h/2026/11/01/0100-0500.html',
      '../latest/24h.html',
    ]) {
      expect(safeLink(good)).toBe(good);
    }
    for (const bad of [
      ['java', 'script:alert(1)//.html'].join(''),
      'https://192.0.2.1/x.html',
      '//192.0.2.1/x.html',
      '/etc/x.html',
      'a/../../x.html',
      'a/.hidden.html',
      'x.html?q=1',
      'x.html#top',
      'x.htm',
      'a b.html',
      'data:text/html,x.html',
      '',
      42,
    ]) {
      expect(safeLink(bad)).toBeNull();
    }
  });

  it('are dropped from a report when they are not safe', () => {
    const r = parseReportData({
      ...RAW,
      kind: 'calendar',
      links: { index: '../index.html', previous: ['java', 'script:x.html'].join(''), next: 7 },
    });
    if (!r.ok) throw new Error(r.error);
    expect(r.data.links).toEqual({ index: '../index.html', previous: null, next: null });
    expect(r.data.kind).toBe('calendar');
  });

  it('drop an index entry whose path is not safe', () => {
    const headline = {
      connections: 1,
      datagrams: 0,
      packets: 0,
      sources: 1,
      countries: 1,
      networks: 1,
      categories: {},
    };
    const r = parseIndexData({
      schema: 1,
      page: 'index',
      title: 't',
      sensor: 's',
      version: 'v',
      generated: 0,
      time_zone: 'UTC',
      reports: [
        {
          kind: 'rolling',
          unit: '24h',
          path: 'latest/24h.html',
          start: 0,
          end: 1,
          label: 'x',
          headline,
        },
        {
          kind: 'rolling',
          unit: '7d',
          path: 'https://192.0.2.1/x.html',
          start: 0,
          end: 1,
          label: 'x',
          headline,
        },
        { kind: 'weird', path: 'latest/1h.html', start: 0, end: 1, label: 'x', headline },
      ],
    });
    if (!r.ok || r.page !== 'index') throw new Error('not an index');
    expect(r.data.reports.map((e) => e.path)).toEqual(['latest/24h.html']);
  });
});
