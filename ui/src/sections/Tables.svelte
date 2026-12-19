<script lang="ts">
  import DimTable from '../components/DimTable.svelte';
  import Section from '../components/Section.svelte';
  import type { ReportData } from '../lib/data';
  import { has, type Item } from '../lib/view';

  // A section of tables, left out when none has data.
  let {
    data,
    id,
    title,
    lead = '',
    items,
  }: { data: ReportData; id: string; title: string; lead?: string; items: Item[] } = $props();
  const shown = $derived(items.filter((i) => has(data, i.name)));
</script>

{#if shown.length > 0}
  <Section {id} {title} {lead}>
    <div class="grid two">
      {#each shown as item (item.name)}
        <DimTable
          {data}
          name={item.name}
          title={item.title}
          keyLabel={item.keyLabel}
          kind={item.kind ?? 'text'}
          onpick={item.onpick}
          pickLabel={item.pickLabel}
        />
      {/each}
    </div>
  </Section>
{/if}
