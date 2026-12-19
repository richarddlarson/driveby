<script lang="ts">
  import { countryName } from '../lib/charts';
  import type { Sample, Source } from '../lib/data';
  import { sampleCategory } from '../lib/filters';
  import { bytes, count, timeFormatter } from '../lib/format';
  import { clip } from '../lib/text';
  import CategoryChip from './CategoryChip.svelte';

  // A source's profile: what it did in the period, and what the feeds say about it.
  let {
    source,
    samples,
    timeZone,
    onsample,
  }: {
    source: Source;
    samples: Sample[];
    timeZone: string;
    onsample: (s: Sample) => void;
  } = $props();
  const fmt = $derived(timeFormatter(timeZone));
  const mine = $derived(samples.filter((s) => s.source === source.address));
  const categories = $derived(Object.entries(source.categories).sort((a, b) => b[1] - a[1]));
</script>

<dl class="facts">
  <dt>Records</dt>
  <dd>{count(source.count)} ({bytes(source.bytes)})</dd>
  <dt>Seen</dt>
  <dd>{fmt.time(source.first)} to {fmt.time(source.last)}</dd>
  {#if source.place || source.country}
    <dt>Place</dt>
    <dd>{clip(source.place ?? countryName(source.country ?? ''), 100)}</dd>
  {/if}
  {#if source.network}
    <dt>Network</dt>
    <dd>{clip(source.network, 100)}</dd>
  {/if}
  {#if source.registered}
    <dt>Registered in</dt>
    <dd>{countryName(source.registered)}</dd>
  {/if}
  {#if source.types.length > 0}
    <dt>Known as</dt>
    <dd>
      {source.types.map((t) => clip(t, 40)).join(', ')}{#if source.cloud_region}
        ({clip(source.cloud_region, 40)}){/if}
    </dd>
  {/if}
  {#if source.lists.length > 0}
    <dt>Blocklists</dt>
    <dd>{source.lists.map((t) => clip(t, 40)).join(', ')}</dd>
  {/if}
</dl>

<h3>What it was</h3>
<ul class="values">
  {#each categories as [name, n] (name)}
    <li><CategoryChip {name} /> {count(n)}</li>
  {/each}
</ul>

<h3>Ports</h3>
<ul class="values columns">
  {#each source.ports as [port, n] (port)}
    <li><span class="code">{clip(port, 20)}</span> {count(n)}</li>
  {/each}
  {#if source.other_ports > 0}<li class="muted">other ports: {count(source.other_ports)}</li>{/if}
</ul>

{#if mine.length > 0}
  <h3>Records kept from it</h3>
  <ul class="values">
    {#each mine as s, i (i)}
      <li>
        <button type="button" class="link" onclick={() => onsample(s)}>
          {fmt.time(s.time)} · {s.transport}/{s.port}
        </button>
        <CategoryChip name={sampleCategory(s)} />
      </li>
    {/each}
  </ul>
{/if}
