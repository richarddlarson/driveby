<script lang="ts">
  import Fields from '../components/Fields.svelte';
  import Section from '../components/Section.svelte';
  import type { ReportData } from '../lib/data';
  import { percent } from '../lib/format';

  let { data }: { data: ReportData } = $props();
  const minutes = $derived(
    Object.entries((data.health.minutes ?? {}) as Record<string, unknown>).filter(
      (e): e is [string, number] => typeof e[1] === 'number',
    ),
  );
  const periodMinutes = $derived(
    Math.max(1, Math.round((data.period.end - data.period.start) / 60_000)),
  );
  const rest = $derived.by(() => {
    const h = { ...data.health };
    delete h.minutes;
    return h;
  });
</script>

<Section
  id="health"
  title="Health"
  lead="Whether the sensors were up, what their limits turned away, and what couldn't be read."
>
  {#if minutes.length > 0}
    <ul class="stats">
      {#each minutes as [source, n] (source)}
        <li class="stat">
          <span class="stat-value">{percent(Math.min(n, periodMinutes), periodMinutes)}</span>
          <span class="stat-label">{source} uptime</span>
        </li>
      {/each}
    </ul>
  {:else}
    <p class="muted">No sensor reported its counters in this period.</p>
  {/if}
  <details class="card">
    <summary>Every counter</summary>
    <Fields value={rest} />
  </details>
  <p class="muted small">
    Rules: {data.rules_version ?? 'none'} · Built by {data.version} · Times in {data.time_zone}
  </p>
</Section>
