<script lang="ts">
  import Chart from '../components/Chart.svelte';
  import DimTable from '../components/DimTable.svelte';
  import Section from '../components/Section.svelte';
  import { category } from '../lib/categories';
  import { base, countryName, type ChartTheme, type Option } from '../lib/charts';
  import type { ReportData } from '../lib/data';
  import { sourceMatches } from '../lib/filters';
  import { count } from '../lib/format';
  import { toggleFilter, ui } from '../lib/state.svelte';
  import { chartText } from '../lib/text';
  import { rowsOf } from '../lib/view';

  let { data }: { data: ReportData } = $props();
  const countries = $derived(rowsOf(data, 'country', ui.filters).filter((r) => r.key !== ''));
  const places = $derived.by(() => {
    // eslint-disable-next-line svelte/prefer-svelte-reactivity -- a temporary, not state
    const by = new Map<string, { name: string; lat: number; lon: number; n: number }>();
    for (const s of data.sources) {
      if (!s.coordinates || !sourceMatches(s, ui.filters)) continue;
      const [lat, lon] = s.coordinates;
      const key = `${lat},${lon}`;
      const p = by.get(key) ?? { name: s.place ?? countryName(s.country ?? ''), lat, lon, n: 0 };
      p.n += s.count;
      by.set(key, p);
    }
    return [...by.values()];
  });
  const quick = ['malware', 'exploit', 'credential', 'recon', 'research-scan', 'crawler'];
  const present = $derived(
    quick.filter((k) => (data.tables.category?.rows ?? []).some((r) => r.key === k)),
  );

  function map(theme: ChartTheme): Option {
    const max = Math.max(1, ...countries.map((r) => r.count));
    const biggest = Math.max(1, ...places.map((p) => p.n));
    return {
      ...base(theme, 'Sources by country and by city'),
      tooltip: {
        ...(base(theme, '').tooltip as object),
        formatter: (p: {
          seriesType: string;
          name: string;
          value: number | number[];
          data?: { label?: string };
        }) =>
          p.seriesType === 'scatter'
            ? `${chartText(p.data?.label ?? '')}: ${count(Array.isArray(p.value) ? (p.value[2] ?? 0) : 0)}`
            : `${chartText(countryName(p.name))}: ${count(typeof p.value === 'number' && Number.isFinite(p.value) ? p.value : 0)}`,
      },
      visualMap: {
        min: 0,
        max,
        seriesIndex: 0,
        left: 8,
        bottom: 8,
        itemHeight: 100,
        calculable: false,
        text: ['More', 'Fewer'],
        textStyle: { color: theme.ink2 },
        inRange: { color: theme.ramp },
      },
      geo: {
        map: 'world',
        roam: true,
        top: 8,
        bottom: 8,
        itemStyle: { areaColor: theme.grid, borderColor: theme.surface, borderWidth: 0.5 },
        emphasis: { label: { show: false }, itemStyle: { areaColor: theme.axis } },
        label: { show: false },
      },
      series: [
        {
          type: 'map',
          geoIndex: 0,
          data: countries.map((r) => ({ name: r.key, value: r.count })),
        },
        {
          type: 'scatter',
          coordinateSystem: 'geo',
          symbolSize: (v: number[]) => 6 + 18 * Math.sqrt((v[2] ?? 0) / biggest),
          itemStyle: {
            color: theme.accent,
            borderColor: theme.surface,
            borderWidth: 1.5,
            opacity: 0.9,
          },
          data: places.map((p) => ({ value: [p.lon, p.lat, p.n], label: p.name })),
        },
      ],
    };
  }
</script>

{#if (data.tables.country?.rows.length ?? 0) > 0}
  <Section
    id="map"
    title="World map"
    lead="Shaded by records per country; dots are cities of the busiest sources. Select a country to filter."
  >
    <div class="segmented" role="group" aria-label="Show on the map">
      <button
        type="button"
        aria-pressed={ui.filters.category.length === 0}
        onclick={() => (ui.filters.category = [])}
      >
        All
      </button>
      {#each present as k (k)}
        <button
          type="button"
          aria-pressed={ui.filters.category.includes(k)}
          onclick={() => toggleFilter('category', k)}
        >
          {category(k).label}
        </button>
      {/each}
    </div>
    <Chart
      label="Sources by country and by city"
      build={map}
      height={420}
      onpick={(p) => {
        if (p.name && /^[A-Z]{2,3}$/.test(p.name)) toggleFilter('country', p.name);
      }}
    >
      {#snippet table()}
        <DimTable {data} name="country" title="Countries" keyLabel="Country" kind="country" />
      {/snippet}
    </Chart>
  </Section>
{/if}
