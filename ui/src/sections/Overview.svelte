<script lang="ts">
  import { ATTACKS } from '../lib/categories';
  import { countryName } from '../lib/charts';
  import type { ReportData } from '../lib/data';
  import { cubeActive, cubeRows, cubeTotal, seriesTotals } from '../lib/filters';
  import { bytes, change, count } from '../lib/format';
  import { ui } from '../lib/state.svelte';
  import { tale } from '../lib/tale';

  let { data }: { data: ReportData } = $props();
  const story = $derived(tale(data, countryName));
  const filtered = $derived(cubeActive(ui.filters) || ui.filters.from !== null);

  const stats = $derived.by(() => {
    const t = data.totals;
    const f = ui.filters;
    const prev = data.previous?.totals;
    const categoryCount = (keys: string[]) => {
      if (cubeActive(f)) {
        return cubeRows(data.cube, f, 'category')
          .filter(
            (r) => keys.includes(r.key) && (f.category.length === 0 || f.category.includes(r.key)),
          )
          .reduce((n, r) => n + r.count, 0);
      }
      const totals = seriesTotals(data, 'category', f);
      return keys.reduce((n, k) => n + (totals.get(k) ?? 0), 0);
    };
    const novelty = Object.values(data.novelty).reduce((n, keys) => n + keys.length, 0);
    const out: { label: string; value: string; delta?: string | null }[] = [];
    if (filtered) {
      const events = cubeActive(f)
        ? cubeTotal(data.cube, f)
        : {
            count: [...seriesTotals(data, 'category', f).values()].reduce((a, b) => a + b, 0),
            bytes: NaN,
          };
      out.push({ label: 'Records matching', value: count(events.count) });
      if (Number.isFinite(events.bytes)) out.push({ label: 'Bytes', value: bytes(events.bytes) });
    } else {
      out.push({
        label: 'Connections',
        value: count(t.connections),
        delta: prev ? change(t.connections, prev.connections) : null,
      });
      if (t.datagrams > 0)
        out.push({
          label: 'UDP datagrams',
          value: count(t.datagrams),
          delta: prev ? change(t.datagrams, prev.datagrams) : null,
        });
      if (t.scans !== null) out.push({ label: 'SYN scans', value: count(t.scans) });
      out.push({
        label: 'Sources',
        value: count(t.sources),
        delta: prev ? change(t.sources, prev.sources) : null,
      });
      if (t.countries > 0) out.push({ label: 'Countries', value: count(t.countries) });
      if (t.networks > 0) out.push({ label: 'Networks', value: count(t.networks) });
    }
    out.push({ label: 'Exploit attempts', value: count(categoryCount(ATTACKS)) });
    out.push({ label: 'Logins tried', value: count(categoryCount(['credential'])) });
    if (!filtered) out.push({ label: 'New things', value: count(novelty) });
    return out;
  });
</script>

<section class="overview" aria-labelledby="tale-title">
  <h2 id="tale-title" class="tale-headline">{story.headline}</h2>
  <div class="tale">
    {#each story.paragraphs as p, i (i)}<p>{p}</p>{/each}
  </div>
  <ul class="stats" aria-label="Headline numbers{filtered ? ' (filtered)' : ''}">
    {#each stats as s (s.label)}
      <li class="stat">
        <span class="stat-value">{s.value}</span>
        <span class="stat-label">{s.label}</span>
        {#if s.delta}<span class="stat-delta" title="Against the period before">
            {s.delta}
          </span>{/if}
      </li>
    {/each}
  </ul>
  {#each data.notes as note, i (i)}<p class="note" role="note">{note}</p>{/each}
</section>
