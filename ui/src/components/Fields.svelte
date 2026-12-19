<script lang="ts">
  import Fields from './Fields.svelte';
  import { clip } from '../lib/text';

  // Decoded fields, shown as a definition list; every value is text.
  let { value, depth = 0 }: { value: unknown; depth?: number } = $props();

  function isPair(v: unknown): v is [unknown, unknown] {
    return Array.isArray(v) && v.length === 2 && typeof v[0] === 'string';
  }
  function label(key: string): string {
    return key.replace(/_/g, ' ');
  }
  function scalar(v: unknown): string {
    if (v === null || v === undefined) return '—';
    if (typeof v === 'string') return clip(v, 2000);
    if (typeof v === 'number' || typeof v === 'boolean') return String(v);
    return '';
  }
  function empty(v: unknown): boolean {
    if (v === null || v === undefined || v === '') return true;
    if (Array.isArray(v)) return v.length === 0;
    if (typeof v === 'object') return Object.values(v as Record<string, unknown>).every(empty);
    return false;
  }
  const entries = $derived(
    typeof value === 'object' && value !== null && !Array.isArray(value)
      ? Object.entries(value as Record<string, unknown>).filter(([, v]) => !empty(v))
      : [],
  );
</script>

{#if depth > 6}
  <span class="muted">…</span>
{:else if Array.isArray(value)}
  {#if value.every((v) => isPair(v))}
    <dl class="fields pairs">
      {#each value as pair, i (i)}
        {#if isPair(pair)}
          <dt class="code">{clip(String(pair[0]), 200)}</dt>
          <dd class="code">{scalar(pair[1])}</dd>
        {/if}
      {/each}
    </dl>
  {:else if value.every((v) => typeof v !== 'object' || v === null)}
    <ul class="values">
      {#each value as item, i (i)}<li class="code">{scalar(item)}</li>{/each}
    </ul>
  {:else}
    {#each value as item, i (i)}<Fields value={item} depth={depth + 1} />{/each}
  {/if}
{:else if typeof value === 'object' && value !== null}
  <dl class="fields">
    {#each entries as [key, v] (key)}
      <dt>{label(clip(key, 60))}</dt>
      <dd>
        {#if typeof v === 'object' && v !== null}
          <Fields value={v} depth={depth + 1} />
        {:else}
          <span class="code">{scalar(v)}</span>
        {/if}
      </dd>
    {/each}
  </dl>
{:else}
  <span class="code">{scalar(value)}</span>
{/if}
