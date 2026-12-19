<script lang="ts" generics="T">
  import { countryName } from '../lib/charts';
  import { bytes, count, percent, timeFormatter } from '../lib/format';
  import { download, isNumeric, toCsv, type Column } from '../lib/table';
  import { clip, defang } from '../lib/text';
  import CategoryChip from './CategoryChip.svelte';

  let {
    rows,
    columns,
    caption,
    name = 'table',
    timeZone = 'UTC',
    pageSize = 15,
    onpick,
    pickLabel = 'Open',
    empty = 'Nothing to show.',
  }: {
    rows: T[];
    columns: Column<T>[];
    caption: string;
    name?: string;
    timeZone?: string;
    pageSize?: number;
    onpick?: ((row: T) => void) | undefined;
    pickLabel?: string | undefined;
    empty?: string;
  } = $props();

  let sortBy = $state(-1);
  let descending = $state(true);
  let page = $state(0);
  const fmt = $derived(timeFormatter(timeZone));

  const sorted = $derived.by(() => {
    const column = columns[sortBy];
    if (!column) return rows;
    const dir = descending ? -1 : 1;
    return [...rows].sort((a, b) => {
      const x = column.value(a);
      const y = column.value(b);
      if (typeof x === 'number' && typeof y === 'number') return (x - y) * dir;
      return String(x).localeCompare(String(y)) * dir;
    });
  });
  const pages = $derived(Math.max(1, Math.ceil(sorted.length / pageSize)));
  const shown = $derived(sorted.slice(page * pageSize, (page + 1) * pageSize));
  $effect(() => {
    if (page >= pages) page = pages - 1;
  });

  function sort(i: number) {
    if (sortBy === i) {
      descending = !descending;
    } else {
      sortBy = i;
      descending = isNumeric(columns[i]?.kind);
    }
    page = 0;
  }

  function text(column: Column<T>, row: T): string {
    const v = column.value(row);
    switch (column.kind) {
      case 'num':
        return count(Number(v));
      case 'bytes':
        return bytes(Number(v));
      case 'time':
        return Number(v) > 0 ? fmt.time(Number(v)) : '';
      case 'share':
        return percent(Number(v), column.total ?? 0);
      case 'country':
        return v === '' ? 'Unknown' : `${countryName(String(v))} (${clip(String(v), 8)})`;
      case 'url':
        return clip(defang(String(v)), 160);
      case 'list':
        return Array.isArray(v) ? v.map((x) => clip(x, 40)).join(', ') : clip(String(v));
      default:
        return clip(Array.isArray(v) ? v.join(', ') : String(v), 160);
    }
  }
</script>

<div class="table-wrap">
  <table>
    <caption class="visually-hidden">{caption}</caption>
    <thead>
      <tr>
        {#each columns as column, i (column.label)}
          <th
            scope="col"
            class:num={isNumeric(column.kind)}
            aria-sort={sortBy === i ? (descending ? 'descending' : 'ascending') : 'none'}
          >
            <button type="button" class="sort" onclick={() => sort(i)} title={column.about ?? ''}>
              {column.label}<span aria-hidden="true">
                {sortBy === i ? (descending ? ' ↓' : ' ↑') : ''}
              </span>
            </button>
          </th>
        {/each}
        {#if onpick}<th scope="col"><span class="visually-hidden">Actions</span></th>{/if}
      </tr>
    </thead>
    <tbody>
      {#each shown as row, r (r)}
        <tr>
          {#each columns as column (column.label)}
            <td
              class:num={isNumeric(column.kind)}
              class:code={column.kind === 'code' || column.kind === 'url'}
            >
              {#if column.kind === 'category'}
                <CategoryChip name={String(column.value(row))} />
              {:else if column.kind === 'severity'}
                <span class="severity severity-{String(column.value(row)).replace(/[^a-z]/g, '')}">
                  {clip(String(column.value(row)), 12)}
                </span>
              {:else}
                {text(column, row)}
              {/if}
            </td>
          {/each}
          {#if onpick}
            <td class="pick">
              <button type="button" class="link" onclick={() => onpick(row)}>{pickLabel}</button>
            </td>
          {/if}
        </tr>
      {:else}
        <tr><td colspan={columns.length + (onpick ? 1 : 0)} class="empty">{empty}</td></tr>
      {/each}
    </tbody>
  </table>
</div>
<div class="table-foot">
  <span class="muted">
    {#if sorted.length > 0}
      {count(page * pageSize + 1)}–{count(Math.min(sorted.length, (page + 1) * pageSize))} of {count(
        sorted.length,
      )}
    {/if}
  </span>
  <span class="pager">
    <button type="button" disabled={page === 0} onclick={() => (page -= 1)}>Previous</button>
    <button type="button" disabled={page >= pages - 1} onclick={() => (page += 1)}>Next</button>
    <button type="button" onclick={() => download(`${name}.csv`, toCsv(columns, sorted))}>
      CSV
    </button>
  </span>
</div>
