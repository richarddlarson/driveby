<script lang="ts">
  import type { Snippet } from 'svelte';

  let {
    id,
    title,
    lead = '',
    note = '',
    children,
  }: { id: string; title: string; lead?: string; note?: string; children: Snippet } = $props();
  let open = $state(true);
</script>

<section class="section" {id} aria-labelledby="{id}-title">
  <h2 class="section-title" id="{id}-title">
    <button
      type="button"
      class="toggle"
      aria-expanded={open}
      aria-controls="{id}-body"
      onclick={() => (open = !open)}
    >
      <span class="chevron" aria-hidden="true">{open ? '▾' : '▸'}</span>
      {title}
    </button>
  </h2>
  {#if lead}<p class="lead">{lead}</p>{/if}
  <div id="{id}-body" class="section-body" hidden={!open}>
    {#if note}<p class="note" role="note">{note}</p>{/if}
    {@render children()}
  </div>
</section>
