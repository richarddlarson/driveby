<script lang="ts">
  // A small trend line for an index card. Decorative: the card states the numbers, so the line
  // is described in one sentence for screen readers.
  import { echarts, readTheme } from '../lib/charts';
  import { count } from '../lib/format';
  import { ui } from '../lib/state.svelte';

  let { values }: { values: number[] } = $props();
  let element: HTMLDivElement;
  const label = $derived(
    values.length < 2
      ? 'No trend'
      : `Trend over the period: from ${count(values[0] ?? 0)} to ${count(values[values.length - 1] ?? 0)} per step, at most ${count(Math.max(...values))}`,
  );

  $effect(() => {
    const c = echarts.init(element, null, { renderer: 'canvas' });
    const observer = new ResizeObserver(() => c.resize());
    observer.observe(element);
    $effect(() => {
      void ui.look;
      const theme = readTheme();
      c.setOption(
        {
          animation: false,
          grid: { left: 2, right: 2, top: 4, bottom: 2 },
          xAxis: { type: 'category', show: false, data: values.map((_, i) => i) },
          yAxis: { type: 'value', show: false, min: 0 },
          series: [
            {
              type: 'line',
              data: values,
              symbol: 'none',
              lineStyle: { width: 2, color: theme.accent },
              areaStyle: { color: theme.accent, opacity: 0.12 },
            },
          ],
        },
        { notMerge: true },
      );
    });
    return () => {
      observer.disconnect();
      c.dispose();
    };
  });
</script>

<div class="spark" bind:this={element} role="img" aria-label={label}></div>
