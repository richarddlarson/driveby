<script lang="ts">
  import { category } from '../lib/categories';
  import { ui } from '../lib/state.svelte';
  import { clip } from '../lib/text';

  let { name }: { name: string } = $props();
  const c = $derived(category(name));
</script>

<span class="chip" title={c.about}>
  <span class="swatch" style:background-color={ui.mode === 'dark' ? c.dark : c.light}></span>{clip(
    c.label,
    40,
  )}
</span>
