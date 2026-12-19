<script lang="ts">
  import Section from '../components/Section.svelte';
  import type { ReportData } from '../lib/data';
  import { clip } from '../lib/text';

  let { data }: { data: ReportData } = $props();
</script>

<Section id="credits" title="Sources and credits">
  {#if data.feeds.length > 0}
    <h3>Data</h3>
    <ul class="values">
      {#each data.feeds as f (f.name)}
        <li>
          <strong>{clip(f.title || f.name, 80)}</strong>
          <span class="muted">
            ({clip(f.name, 40)}, version {clip(f.version, 40)}, {clip(f.license, 60)})
          </span>{#if f.attribution}
            — {clip(f.attribution, 200)}{/if}
        </li>
      {/each}
    </ul>
  {/if}
  <h3>This report</h3>
  <ul class="values">
    <li>Country shapes: Natural Earth (public domain).</li>
    <li>
      Charts: Apache ECharts and ZRender (Apache License 2.0; BSD 3-Clause). Apache ECharts,
      Copyright 2017-2026 The Apache Software Foundation. This product includes software developed
      at The Apache Software Foundation (https://www.apache.org/).
    </li>
    <li>Interface: Svelte (MIT); tslib (0BSD).</li>
    <li>Made by DriveBy (MIT). <span class="code">driveby --credits</span> lists every license.</li>
  </ul>
</Section>
