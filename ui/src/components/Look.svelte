<script lang="ts">
  // The style and dark/light selectors, shared by reports and the index (D-073); the choice is
  // remembered in the browser.
  import { STYLES, applyLook, ui } from '../lib/state.svelte';
</script>

<div class="look" role="group" aria-label="Look">
  <label>
    <span class="visually-hidden">Style</span>
    <select bind:value={ui.style} onchange={applyLook}>
      {#each STYLES as s (s.key)}<option value={s.key}>{s.label}</option>{/each}
    </select>
  </label>
  <div class="segmented" role="group" aria-label="Mode">
    <button
      type="button"
      aria-pressed={ui.mode === 'dark'}
      onclick={() => {
        ui.mode = 'dark';
        applyLook();
      }}
    >
      Dark
    </button>
    <button
      type="button"
      aria-pressed={ui.mode === 'light'}
      onclick={() => {
        ui.mode = 'light';
        applyLook();
      }}
    >
      Light
    </button>
  </div>
</div>
