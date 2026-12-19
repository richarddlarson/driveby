<script lang="ts">
  import type { Snippet } from 'svelte';
  import { echarts, readTheme, type ChartTheme, type Option } from '../lib/charts';
  import { ui } from '../lib/state.svelte';

  let {
    label,
    build,
    height = 280,
    onpick,
    onzoom,
    table,
  }: {
    /** What the chart shows, for screen readers and as its caption. */
    label: string;
    build: (theme: ChartTheme) => Option;
    height?: number;
    onpick?: (params: { name?: string; seriesName?: string; data?: unknown }) => void;
    onzoom?: (chart: echarts.ECharts) => void;
    /** The same data as a table. */
    table?: Snippet;
  } = $props();

  let element: HTMLDivElement;
  let chart: echarts.ECharts | undefined;
  let tableView = $state(false);

  $effect(() => {
    const c = echarts.init(element, null, { renderer: 'canvas' });
    chart = c;
    c.on('click', (p) => onpick?.(p as { name?: string; seriesName?: string; data?: unknown }));
    c.on('datazoom', () => onzoom?.(c));
    const observer = new ResizeObserver(() => c.resize());
    observer.observe(element);
    return () => {
      observer.disconnect();
      c.dispose();
      chart = undefined;
    };
  });

  $effect(() => {
    void ui.look;
    const option = build(readTheme());
    chart?.setOption(option, { notMerge: true, lazyUpdate: true });
  });
</script>

<figure class="chart">
  <div
    class="chart-canvas"
    bind:this={element}
    role="img"
    aria-label={label}
    style:height="{height}px"
    hidden={tableView}
  ></div>
  {#if table && tableView}
    {@render table()}
  {/if}
  <figcaption class="chart-caption">
    <span class="muted">{label}</span>
    {#if table}
      <button
        type="button"
        class="link"
        aria-pressed={tableView}
        onclick={() => (tableView = !tableView)}
      >
        {tableView ? 'Show chart' : 'Show as table'}
      </button>
    {/if}
  </figcaption>
</figure>
