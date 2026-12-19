<script lang="ts">
  import type { DataResult } from './lib/data';

  let { result }: { result: DataResult } = $props();
</script>

<main>
  {#if result.ok}
    <header>
      <h1>{result.data.title}</h1>
      <p class="period">
        {result.data.sensor} · {result.data.period.from} to {result.data.period.to}
      </p>
    </header>
    <p class="note">The report's sections arrive with roadmap item R-015.</p>
  {:else}
    <p class="error" role="alert">{result.error}</p>
  {/if}
</main>
