<script lang="ts">
  import type { Snippet } from 'svelte';

  let { title, onclose, children }: { title: string; onclose: () => void; children: Snippet } =
    $props();
  let panel: HTMLElement;
  let returnTo: Element | null = null;

  $effect(() => {
    returnTo = document.activeElement;
    panel.focus();
    return () => {
      if (returnTo instanceof HTMLElement) returnTo.focus();
    };
  });

  function key(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.stopPropagation();
      onclose();
    }
  }
</script>

<!-- A side panel beside the report, not a modal: the report stays usable. -->
<div
  class="panel"
  role="dialog"
  aria-modal="false"
  aria-labelledby="panel-title"
  tabindex="-1"
  bind:this={panel}
  onkeydown={key}
>
  <header class="panel-head">
    <h2 id="panel-title">{title}</h2>
    <button type="button" class="close" onclick={onclose} aria-label="Close">×</button>
  </header>
  <div class="panel-body">
    {@render children()}
  </div>
</div>
