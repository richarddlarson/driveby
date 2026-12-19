<script lang="ts">
  import DataTable from '../components/DataTable.svelte';
  import DimTable from '../components/DimTable.svelte';
  import Section from '../components/Section.svelte';
  import { category, categoryRank } from '../lib/categories';
  import { countryName } from '../lib/charts';
  import type { ReportData, Source } from '../lib/data';
  import { primaryType, sourceMatches } from '../lib/filters';
  import { ui } from '../lib/state.svelte';
  import type { Column } from '../lib/table';
  import { has } from '../lib/view';

  let { data }: { data: ReportData } = $props();
  const sources = $derived(data.sources.filter((s) => sourceMatches(s, ui.filters)));
  const mostly = (s: Source) =>
    Object.entries(s.categories)
      .sort((a, b) => b[1] - a[1] || categoryRank(a[0]) - categoryRank(b[0]))
      .slice(0, 2)
      .map(([k]) => category(k).label);
  const columns: Column<Source>[] = [
    { label: 'Address', value: (s) => s.address, kind: 'code' },
    { label: 'Place', value: (s) => s.place ?? (s.country ? countryName(s.country) : '') },
    { label: 'Network', value: (s) => s.network ?? '' },
    { label: 'Type', value: (s) => primaryType(s.types) },
    { label: 'Mostly', value: (s) => mostly(s), kind: 'list' },
    { label: 'Records', value: (s) => s.count, kind: 'num' },
    {
      label: 'Ports',
      value: (s) => s.ports.length + (s.other_ports > 0 ? 1 : 0),
      kind: 'num',
      about: 'Ports it touched',
    },
    { label: 'First', value: (s) => s.first, kind: 'time' },
    { label: 'Last', value: (s) => s.last, kind: 'time' },
  ];
</script>

{#if data.sources.length > 0}
  <Section
    id="who"
    title="Who"
    lead="The busiest sources, and the networks, countries, and kinds of source they came from."
  >
    <div class="card">
      <h3>Sources</h3>
      <DataTable
        rows={sources}
        {columns}
        caption="Sources"
        name="sources"
        timeZone={data.time_zone}
        onpick={(s) => (ui.source = s)}
        pickLabel="Profile"
        empty="No source matches the filters."
      />
      {#if data.totals.sources > data.sources.length}
        <p class="muted small">
          The {data.sources.length} busiest of about {data.totals.sources} sources.
        </p>
      {/if}
    </div>
    <div class="grid two">
      {#if has(data, 'asn')}<DimTable {data} name="asn" title="Networks" keyLabel="Network" />{/if}
      {#if has(data, 'country')}<DimTable
          {data}
          name="country"
          title="Countries"
          keyLabel="Country"
          kind="country"
        />{/if}
      {#if has(data, 'source_type')}<DimTable
          {data}
          name="source_type"
          title="Source types"
          keyLabel="Type"
        />{/if}
      {#if has(data, 'list')}<DimTable
          {data}
          name="list"
          title="On blocklists"
          keyLabel="List"
        />{/if}
      {#if has(data, 'city')}<DimTable {data} name="city" title="Cities" keyLabel="City" />{/if}
    </div>
  </Section>
{/if}
