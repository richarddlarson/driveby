<script lang="ts">
  import Chart from '../components/Chart.svelte';
  import DataTable from '../components/DataTable.svelte';
  import Section from '../components/Section.svelte';
  import { category, categoryRank } from '../lib/categories';
  import { axisStyle, base, echarts, type ChartTheme, type Option } from '../lib/charts';
  import { chartText } from '../lib/text';
  import type { ReportData } from '../lib/data';
  import { count, timeFormatter } from '../lib/format';
  import { ui } from '../lib/state.svelte';
  import type { Column } from '../lib/table';
  import { uptime } from '../lib/uptime';
  import { duration } from '../lib/format';

  let { data }: { data: ReportData } = $props();
  const fmt = $derived(timeFormatter(data.time_zone));
  const series = $derived(data.series.category);
  const DAY = 86_400_000;
  const HOUR = 3_600_000;
  const length = $derived(data.period.end - data.period.start);
  const gaps = $derived(uptime(data).gaps);
  const gapNote = $derived(
    gaps.length === 0
      ? ''
      : `Shaded: no sensor recording (${gaps
          .slice(0, 5)
          .map((g) => `${fmt.time(g.start)}, ${duration(g.end - g.start)}`)
          .join('; ')}${gaps.length > 5 ? `; and ${gaps.length - 5} more` : ''}).`,
  );

  const keys = $derived(
    Object.keys(series?.keys ?? {})
      .filter((k) => ui.filters.category.length === 0 || ui.filters.category.includes(k))
      .sort((a, b) => categoryRank(a) - categoryRank(b)),
  );
  const times = $derived(
    series ? Array.from({ length: series.len }, (_, i) => series.start + i * series.step) : [],
  );
  const totals = $derived(
    times.map((_, i) => keys.reduce((n, k) => n + (series?.keys[k]?.[i] ?? 0), 0)),
  );
  const note = $derived(
    ['country', 'asn', 'port', 'protocol', 'source_type', 'rule'].some(
      (k) => ui.filters[k as 'country'].length > 0,
    ) || ui.filters.q
      ? 'The timeline counts by category only: the other filters don\u2019t apply to it.'
      : '',
  );

  function timeline(theme: ChartTheme): Option {
    const f = ui.filters;
    return {
      ...base(theme, 'Records over time, stacked by category'),
      grid: { left: 48, right: 16, top: 40, bottom: 64 },
      legend: {
        type: 'scroll',
        top: 0,
        textStyle: { color: theme.ink2 },
        data: keys.map((k) => chartText(category(k).label)),
      },
      tooltip: {
        ...(base(theme, '').tooltip as object),
        trigger: 'axis',
        formatter: (
          items: { axisValue: number; seriesName: string; value: [number, number] }[],
        ) => {
          const first = items[0];
          if (!first) return '';
          const lines = items
            .filter((i) => i.value[1] > 0)
            .map((i) => `${i.seriesName}: ${count(i.value[1])}`);
          return [fmt.time(Number(first.value[0])), ...lines].join('\n');
        },
      },
      xAxis: {
        type: 'time',
        ...axisStyle(theme),
        splitLine: { show: false },
        axisLabel: {
          color: theme.ink2,
          formatter: (v: number) => (length > 2 * DAY ? fmt.date(v) : fmt.time(v).slice(11)),
        },
      },
      yAxis: { type: 'value', ...axisStyle(theme), minInterval: 1 },
      dataZoom: [
        {
          type: 'slider',
          bottom: 8,
          height: 24,
          borderColor: theme.axis,
          textStyle: { color: theme.ink2 },
          labelFormatter: (v: number) => fmt.time(v),
          ...(f.from !== null && f.to !== null ? { startValue: f.from, endValue: f.to } : {}),
        },
        {
          type: 'inside',
          ...(f.from !== null && f.to !== null ? { startValue: f.from, endValue: f.to } : {}),
        },
      ],
      series: keys.map((k, n) => ({
        name: chartText(category(k).label),
        type: 'bar',
        stack: 'all',
        barCategoryGap: '10%',
        large: true,
        itemStyle: { color: theme.dark ? category(k).dark : category(k).light },
        emphasis: { focus: 'series' },
        data: times.map((t, i) => [t, series?.keys[k]?.[i] ?? 0]),
        // The outages, shaded once, behind the bars.
        ...(n === 0 && gaps.length > 0
          ? {
              markArea: {
                silent: true,
                itemStyle: { color: theme.dark ? 'rgba(255,255,255,0.07)' : 'rgba(0,0,0,0.06)' },
                label: { show: true, position: 'insideTop', color: theme.ink2, fontSize: 11 },
                data: gaps.map((g) => [
                  { name: 'Not recording', xAxis: g.start },
                  { xAxis: g.end },
                ]),
              },
            }
          : {}),
      })),
    };
  }

  let pending: ReturnType<typeof setTimeout> | undefined;
  function zoomed(chart: echarts.ECharts) {
    clearTimeout(pending);
    pending = setTimeout(() => {
      const option = chart.getOption() as {
        dataZoom?: { startValue?: number; endValue?: number; start?: number; end?: number }[];
      };
      const z = option.dataZoom?.[0];
      if (!z) return;
      const whole = (z.start ?? 0) <= 0 && (z.end ?? 100) >= 100;
      ui.filters.from = whole ? null : (z.startValue ?? null);
      ui.filters.to = whole ? null : (z.endValue ?? null);
    }, 250);
  }

  // Hour of day × weekday, for a week or more of hourly (or finer) steps.
  const weekly = $derived(series !== undefined && length >= 7 * DAY && series.step <= HOUR);
  const grid = $derived.by(() => {
    // eslint-disable-next-line svelte/prefer-svelte-reactivity -- a temporary, not state
    const cells = new Map<string, number>();
    times.forEach((t, i) => {
      const key = `${fmt.weekday(t)},${fmt.hour(t)}`;
      cells.set(key, (cells.get(key) ?? 0) + (totals[i] ?? 0));
    });
    return cells;
  });
  const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  function heat(theme: ChartTheme): Option {
    const values = [...grid.entries()].map(([k, v]) => {
      const [d, h] = k.split(',').map(Number);
      return [h, d, v];
    });
    const max = Math.max(1, ...values.map((v) => v[2] ?? 0));
    return {
      ...base(theme, 'Records by hour of day and weekday'),
      grid: { left: 48, right: 16, top: 8, bottom: 56 },
      tooltip: {
        ...(base(theme, '').tooltip as object),
        formatter: (p: { value: number[] }) =>
          `${DAYS[p.value[1] ?? 0]} ${p.value[0]}:00 — ${count(p.value[2] ?? 0)}`,
      },
      xAxis: {
        type: 'category',
        data: Array.from({ length: 24 }, (_, h) => String(h)),
        ...axisStyle(theme),
        splitLine: { show: false },
      },
      yAxis: {
        type: 'category',
        data: DAYS,
        ...axisStyle(theme),
        splitLine: { show: false },
        inverse: true,
      },
      visualMap: {
        min: 0,
        max,
        orient: 'horizontal',
        left: 'center',
        bottom: 0,
        itemHeight: 120,
        text: ['More', 'Fewer'],
        textStyle: { color: theme.ink2 },
        inRange: { color: theme.ramp },
      },
      series: [
        {
          type: 'heatmap',
          data: values,
          itemStyle: { borderColor: theme.surface, borderWidth: 2 },
        },
      ],
    };
  }

  // Days, for a month or more.
  const daily = $derived(length >= 28 * DAY);
  const days = $derived.by(() => {
    // eslint-disable-next-line svelte/prefer-svelte-reactivity -- a temporary, not state
    const out = new Map<string, number>();
    times.forEach((t, i) => out.set(fmt.date(t), (out.get(fmt.date(t)) ?? 0) + (totals[i] ?? 0)));
    return out;
  });
  function calendar(theme: ChartTheme): Option {
    const entries = [...days.entries()];
    const max = Math.max(1, ...entries.map((e) => e[1]));
    return {
      ...base(theme, 'Records per day'),
      tooltip: {
        ...(base(theme, '').tooltip as object),
        formatter: (p: { value: [string, number] }) => `${p.value[0]}: ${count(p.value[1])}`,
      },
      visualMap: {
        min: 0,
        max,
        orient: 'horizontal',
        left: 'center',
        bottom: 0,
        itemHeight: 120,
        text: ['More', 'Fewer'],
        textStyle: { color: theme.ink2 },
        inRange: { color: theme.ramp },
      },
      calendar: {
        range: [entries[0]?.[0] ?? '', entries[entries.length - 1]?.[0] ?? ''],
        top: 24,
        left: 40,
        right: 16,
        cellSize: ['auto', 14],
        itemStyle: { color: theme.surface, borderColor: theme.grid },
        splitLine: { lineStyle: { color: theme.axis } },
        dayLabel: { color: theme.ink2 },
        monthLabel: { color: theme.ink2 },
        yearLabel: { show: false },
      },
      series: [{ type: 'heatmap', coordinateSystem: 'calendar', data: entries }],
    };
  }

  type Step = { t: number; total: number };
  const steps = $derived(
    times.map((t, i) => ({ t, total: totals[i] ?? 0 })).filter((s) => s.total > 0),
  );
  const stepColumns: Column<Step>[] = [
    { label: 'Time', value: (s) => s.t, kind: 'time' },
    { label: 'Records', value: (s) => s.total, kind: 'num' },
  ];
</script>

{#if series && series.len > 0}
  <Section
    id="timeline"
    title="Timeline"
    lead="Drag the handles below the chart to select a time; the selection narrows the other sections."
    {note}
  >
    <Chart
      label="Records over time, stacked by category"
      build={timeline}
      height={320}
      onzoom={zoomed}
    >
      {#snippet table()}
        <DataTable
          rows={steps}
          columns={stepColumns}
          caption="Records per time step"
          name="timeline"
          timeZone={data.time_zone}
        />
      {/snippet}
    </Chart>
    {#if gapNote}<p class="muted small">{gapNote}</p>{/if}
    {#if weekly}
      <Chart label="Records by hour of day and weekday" build={heat} height={260} />
    {/if}
    {#if daily}
      <Chart label="Records per day" build={calendar} height={200} />
    {/if}
  </Section>
{/if}
