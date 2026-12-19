<script lang="ts">
  import type { ReportData, Row } from '../lib/data';
  import { LIST_FIELDS, cubeActive, type ListField } from '../lib/filters';
  import { toggleFilter, ui } from '../lib/state.svelte';
  import type { Column, Kind } from '../lib/table';
  import { isCubeField, rowsOf, unfilteredNote } from '../lib/view';
  import DataTable from './DataTable.svelte';

  // One of the report's tables, by dimension name.
  let {
    data,
    name,
    title,
    keyLabel,
    kind = 'text',
    pageSize = 10,
    onpick,
    pickLabel,
  }: {
    data: ReportData;
    name: string;
    title: string;
    keyLabel: string;
    kind?: Kind;
    pageSize?: number;
    onpick?: ((row: Row) => void) | undefined;
    pickLabel?: string | undefined;
  } = $props();

  const rows = $derived(rowsOf(data, name, ui.filters));
  const fromCube = $derived(isCubeField(name) && cubeActive(ui.filters));
  const total = $derived(rows.reduce((n, r) => n + r.count, 0));
  const note = $derived(unfilteredNote(name, ui.filters));
  const table = $derived(data.tables[name]);
  const columns = $derived.by((): Column<Row>[] => {
    const c: Column<Row>[] = [
      { label: keyLabel, value: (r) => r.key, kind },
      { label: 'Records', value: (r) => r.count, kind: 'num' },
      { label: 'Share', value: (r) => r.count, kind: 'share', total },
    ];
    if (!fromCube) {
      c.push(
        {
          label: 'Sources',
          value: (r) => r.sources,
          kind: 'num',
          about: 'Distinct source addresses (estimated)',
        },
        { label: 'First', value: (r) => r.first, kind: 'time' },
        { label: 'Last', value: (r) => r.last, kind: 'time' },
      );
    }
    return c;
  });
  const field = $derived((LIST_FIELDS as string[]).includes(name) ? (name as ListField) : null);
  const pick = $derived(onpick ?? (field ? (r: Row) => toggleFilter(field, r.key) : undefined));
</script>

<div class="card">
  <h3>{title}</h3>
  {#if note}<p class="note">{note}</p>{/if}
  <DataTable
    {rows}
    {columns}
    caption={title}
    {name}
    {pageSize}
    timeZone={data.time_zone}
    onpick={pick}
    pickLabel={pickLabel ?? (field ? 'Filter' : 'Open')}
  />
  {#if table && table.keys > table.rows.length}
    <p class="muted small">
      The report keeps the top {table.rows.length} of {table.keys} keys{#if table.other}; the rest
        are counted together{/if}.
    </p>
  {/if}
</div>
