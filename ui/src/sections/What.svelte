<script lang="ts">
  import Chart from '../components/Chart.svelte';
  import CategoryChip from '../components/CategoryChip.svelte';
  import DataTable from '../components/DataTable.svelte';
  import DimTable from '../components/DimTable.svelte';
  import Section from '../components/Section.svelte';
  import { SEVERITIES, category, categoryRank } from '../lib/categories';
  import { base, type ChartTheme, type Option } from '../lib/charts';
  import type { ReportData, Row, Sample, Source } from '../lib/data';
  import {
    cellMatches,
    rowMatches,
    sampleCategory,
    sampleMatches,
    sampleProtocol,
  } from '../lib/filters';
  import { count } from '../lib/format';
  import { toggleFilter, ui } from '../lib/state.svelte';
  import type { Column } from '../lib/table';
  import { chartText, clip } from '../lib/text';
  import { has, rowsOf } from '../lib/view';

  let { data }: { data: ReportData } = $props();
  const categories = $derived(
    rowsOf(data, 'category', ui.filters).sort((a, b) => categoryRank(a.key) - categoryRank(b.key)),
  );
  const total = $derived(categories.reduce((n, r) => n + r.count, 0));

  const kev = $derived(new Set((data.tables.kev?.rows ?? []).map((r) => r.key)));

  interface RuleRow {
    id: string;
    title: string;
    category: string;
    severity: string;
    cve: string[];
    kev: boolean;
    attack: string[];
    count: number;
    sources: number;
    last: number;
  }
  const rules = $derived(
    (data.tables.rule?.rows ?? [])
      .filter((r) => rowMatches(r, { ...ui.filters, q: '' }))
      .map((r: Row): RuleRow => {
        const rule = Object.hasOwn(data.rules, r.key) ? data.rules[r.key] : undefined;
        return {
          id: r.key,
          title: rule?.title ?? '',
          category: rule?.category ?? '',
          severity: rule?.severity ?? '',
          cve: rule?.cve ?? [],
          kev: (rule?.cve ?? []).some((c) => kev.has(c)),
          attack: rule?.attack ?? [],
          count: r.count,
          sources: r.sources,
          last: r.last,
        };
      })
      .filter(
        (r) =>
          (ui.filters.category.length === 0 || ui.filters.category.includes(r.category)) &&
          (!ui.filters.q ||
            `${r.id} ${r.title} ${r.cve.join(' ')}`
              .toLowerCase()
              .includes(ui.filters.q.toLowerCase())),
      )
      .sort(
        (a, b) =>
          SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || b.count - a.count,
      ),
  );
  const ruleColumns: Column<RuleRow>[] = [
    { label: 'Severity', value: (r) => r.severity, kind: 'severity' },
    { label: 'Rule', value: (r) => r.title || r.id },
    { label: 'Category', value: (r) => r.category, kind: 'category' },
    { label: 'CVE', value: (r) => r.cve, kind: 'list' },
    {
      label: 'KEV',
      value: (r) => (r.kev ? 'KEV' : ''),
      about: "In CISA's Known Exploited Vulnerabilities catalog",
    },
    { label: 'ATT&CK', value: (r) => r.attack, kind: 'list' },
    { label: 'Records', value: (r) => r.count, kind: 'num' },
    { label: 'Sources', value: (r) => r.sources, kind: 'num' },
    { label: 'Last', value: (r) => r.last, kind: 'time' },
  ];

  // Source type → category → port, from the cube.
  function sankey(theme: ChartTheme): Option {
    // eslint-disable-next-line svelte/prefer-svelte-reactivity -- a temporary, not state
    const links = new Map<string, number>();
    const add = (a: string, b: string, n: number) => {
      const key = JSON.stringify([a, b]);
      links.set(key, (links.get(key) ?? 0) + n);
    };
    // eslint-disable-next-line svelte/prefer-svelte-reactivity -- a temporary, not state
    const ports = new Map<string, number>();
    for (const c of data.cube)
      if (cellMatches(c, ui.filters)) ports.set(c.port, (ports.get(c.port) ?? 0) + c.count);

    const topPorts = new Set(
      [...ports.entries()]
        .sort((a, b) => b[1] - a[1])
        .slice(0, 10)
        .map(([p]) => p),
    );
    for (const c of data.cube) {
      if (!cellMatches(c, ui.filters)) continue;
      const type = `type: ${c.source_type}`;
      const cat = `${category(c.category).label}`;
      const port = topPorts.has(c.port) ? `port ${c.port}` : 'port: other';
      add(type, cat, c.count);
      add(cat, port, c.count);
    }
    // eslint-disable-next-line svelte/prefer-svelte-reactivity -- a temporary, not state
    const names = new Set<string>();
    const out = [...links.entries()].map(([k, value]) => {
      const [source = '', target = ''] = JSON.parse(k) as [string, string];
      names.add(source);
      names.add(target);
      return { source: chartText(source, 40), target: chartText(target, 40), value };
    });
    const colorOf = (n: string) => {
      const c = data.cube.find((x) => category(x.category).label === n);
      return c ? (theme.dark ? category(c.category).dark : category(c.category).light) : theme.axis;
    };
    return {
      ...base(theme, 'Flow from source type to category to port'),
      tooltip: {
        ...(base(theme, '').tooltip as object),
        formatter: (p: { name: string; value: number }) => `${p.name}: ${count(p.value)}`,
      },
      series: [
        {
          type: 'sankey',
          left: 8,
          right: 120,
          top: 8,
          bottom: 8,
          nodeGap: 10,
          emphasis: { focus: 'adjacency' },
          label: { color: theme.ink, fontFamily: theme.font },
          lineStyle: { color: 'gradient', opacity: 0.35 },
          data: [...names].map((n) => ({
            name: chartText(n, 40),
            itemStyle: { color: colorOf(n), borderColor: theme.surface },
          })),
          links: out,
        },
      ],
    };
  }

  const sources = $derived(new Map<string, Source>(data.sources.map((s) => [s.address, s])));
  const samples = $derived(data.samples.filter((s) => sampleMatches(s, ui.filters, sources)));
  const sampleColumns: Column<Sample>[] = [
    { label: 'Time', value: (s) => s.time, kind: 'time' },
    { label: 'Category', value: (s) => sampleCategory(s), kind: 'category' },
    { label: 'Source', value: (s) => s.source, kind: 'code' },
    { label: 'Port', value: (s) => `${s.transport}/${s.port}` },
    { label: 'Protocol', value: (s) => sampleProtocol(s) },
    { label: 'Summary', value: (s) => summary(s), kind: 'code' },
  ];
  function summary(s: Sample): string {
    const http = s.decoded.http as { method?: unknown; target?: unknown } | undefined;
    if (http && typeof http.method === 'string' && typeof http.target === 'string')
      return `${http.method} ${http.target}`;
    const ssh = s.decoded.ssh as { identification?: unknown } | undefined;
    if (ssh && typeof ssh.identification === 'string') return ssh.identification;
    const tls = s.decoded.tls as { sni?: unknown; ja4?: unknown } | undefined;
    if (tls && typeof tls.ja4 === 'string')
      return `TLS ${typeof tls.sni === 'string' ? tls.sni : ''} ${tls.ja4}`;
    return s.length === 0 ? '(nothing sent)' : `${count(s.length)} bytes`;
  }
</script>

{#if has(data, 'category')}
  <Section
    id="what"
    title="What"
    lead="What the traffic was: categories, the rules it matched, and examples."
  >
    <div class="card">
      <h3>Categories</h3>
      <ul class="bars" aria-label="Records by category">
        {#each categories as r (r.key)}
          <li>
            <button
              type="button"
              class="bar-row"
              aria-pressed={ui.filters.category.includes(r.key)}
              onclick={() => toggleFilter('category', r.key)}
            >
              <CategoryChip name={r.key} />
              <span class="bar-track" aria-hidden="true">
                <span
                  class="bar-fill"
                  style:width="{total > 0 ? Math.max(1, (r.count / total) * 100) : 0}%"
                  style:background-color={ui.mode === 'dark'
                    ? category(r.key).dark
                    : category(r.key).light}
                ></span>
              </span>
              <span class="num">{count(r.count)}</span>
            </button>
            <span class="muted small">{category(r.key).about}</span>
          </li>
        {/each}
      </ul>
    </div>
    {#if rules.length > 0}
      <div class="card">
        <h3>Rules matched</h3>
        <DataTable
          rows={rules}
          columns={ruleColumns}
          caption="Rules matched"
          name="rules"
          timeZone={data.time_zone}
          onpick={(r) => toggleFilter('rule', r.id)}
          pickLabel="Examples"
        />
      </div>
    {/if}
    {#if data.cube.length > 0}
      <Chart label="Flow from source type to category to port" build={sankey} height={380} />
    {/if}
    <div class="grid two">
      {#if has(data, 'tag')}<DimTable {data} name="tag" title="Tags" keyLabel="Tag" />{/if}
      {#if has(data, 'cve')}<DimTable
          {data}
          name="cve"
          title="CVEs"
          keyLabel="CVE"
          kind="code"
        />{/if}
      {#if has(data, 'nuclei')}<DimTable
          {data}
          name="nuclei"
          title="Nuclei templates"
          keyLabel="Template"
          kind="code"
        />{/if}
    </div>
    {#if data.samples.length > 0}
      <div class="card" id="samples">
        <h3>Examples</h3>
        <p class="muted small">
          Records kept as examples of each category and rule. {#if ui.filters.rule.length > 0}Showing
            examples of {ui.filters.rule.map((r) => clip(r, 60)).join(', ')}.{/if}
        </p>
        <DataTable
          rows={samples}
          columns={sampleColumns}
          caption="Example records"
          name="examples"
          timeZone={data.time_zone}
          onpick={(s) => (ui.sample = s)}
          pickLabel="View"
          empty="No example matches the filters."
        />
      </div>
    {/if}
  </Section>
{/if}
