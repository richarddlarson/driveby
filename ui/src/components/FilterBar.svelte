<script lang="ts">
  import { category } from '../lib/categories';
  import { countryName } from '../lib/charts';
  import { FIELD_LABELS, LIST_FIELDS, active, noFilters, type ListField } from '../lib/filters';
  import { timeFormatter } from '../lib/format';
  import { toggleFilter, ui } from '../lib/state.svelte';
  import { clip } from '../lib/text';

  let { timeZone }: { timeZone: string } = $props();
  const fmt = $derived(timeFormatter(timeZone));
  let search = $state(ui.filters.q);
  let pending: ReturnType<typeof setTimeout> | undefined;
  $effect(() => {
    const q = search;
    clearTimeout(pending);
    pending = setTimeout(() => (ui.filters.q = q.slice(0, 200)), 200);
  });
  $effect(() => {
    // A cleared filter clears the box.
    if (ui.filters.q === '' && search !== '') search = '';
  });

  function shown(field: ListField, value: string): string {
    if (field === 'category') return category(value).label;
    if (field === 'country') return value === '' ? 'Unknown' : countryName(value);
    return clip(value === '' ? '(none)' : value, 50);
  }
  const chips = $derived(LIST_FIELDS.flatMap((f) => ui.filters[f].map((v) => ({ f, v }))));
</script>

<div class="filters" role="search" aria-label="Filters">
  <label class="search">
    <span class="visually-hidden">Search addresses, paths, user agents, and other fields</span>
    <input
      type="search"
      placeholder="Search paths, agents, addresses…"
      bind:value={search}
      maxlength="200"
    />
  </label>
  {#each chips as { f, v } (`${f}:${v}`)}
    <button type="button" class="filter-chip" onclick={() => toggleFilter(f, v)}>
      <span class="muted">{FIELD_LABELS[f]}:</span>
      {shown(f, v)}
      <span aria-hidden="true">×</span><span class="visually-hidden">(remove)</span>
    </button>
  {/each}
  {#if ui.filters.from !== null && ui.filters.to !== null}
    <button
      type="button"
      class="filter-chip"
      onclick={() => {
        ui.filters.from = null;
        ui.filters.to = null;
      }}
    >
      <span class="muted">Time:</span>
      {fmt.time(ui.filters.from)} – {fmt.time(ui.filters.to)}
      <span aria-hidden="true">×</span><span class="visually-hidden">(remove)</span>
    </button>
  {/if}
  {#if active(ui.filters)}
    <button
      type="button"
      class="link"
      onclick={() => {
        ui.filters = noFilters();
        search = '';
      }}
    >
      Clear all
    </button>
  {/if}
</div>
