<script lang="ts">
  // A list of reports on the index: each period links to its report.
  import CategoryChip from './CategoryChip.svelte';
  import type { IndexEntry } from '../lib/data';
  import { count } from '../lib/format';
  import { arrivals, topCategories } from '../lib/index';
  import { clip } from '../lib/text';

  let {
    reports,
    caption,
    page = 25,
  }: { reports: IndexEntry[]; caption: string; page?: number } = $props();
  let shown = $state(0);
  const limit = $derived(Math.max(page, shown));
</script>

<div class="table-wrap">
  <table>
    <caption class="visually-hidden">{caption}</caption>
    <thead>
      <tr>
        <th scope="col">Period</th>
        <th scope="col" class="num">Arrivals</th>
        <th scope="col" class="num">Sources</th>
        <th scope="col" class="num">Countries</th>
        <th scope="col">Mostly</th>
      </tr>
    </thead>
    <tbody>
      {#each reports.slice(0, limit) as r (r.path)}
        {@const top = topCategories(r.headline, 1)[0]}
        <tr>
          <th scope="row">
            <a href={r.path}>{clip(r.label, 80)}</a>{#if r.cut}<span class="muted small">
                (cut)
              </span>{/if}
          </th>
          <td class="num">{count(arrivals(r.headline))}</td>
          <td class="num">{count(r.headline.sources)}</td>
          <td class="num">{count(r.headline.countries)}</td>
          <td>
            {#if top}<CategoryChip name={top[0]} />{/if}
          </td>
        </tr>
      {/each}
    </tbody>
  </table>
</div>
{#if reports.length > limit}
  <p>
    <button type="button" class="link" onclick={() => (shown = limit + page)}>
      Show {Math.min(page, reports.length - limit)} more of {count(reports.length - limit)}
    </button>
  </p>
{/if}
