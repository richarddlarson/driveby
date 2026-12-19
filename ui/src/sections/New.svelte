<script lang="ts">
  import DataTable from '../components/DataTable.svelte';
  import Section from '../components/Section.svelte';
  import type { Burst, ReportData } from '../lib/data';
  import { count } from '../lib/format';
  import type { Column } from '../lib/table';
  import { clip, defang } from '../lib/text';

  let { data }: { data: ReportData } = $props();
  const NAMES: Record<string, string> = {
    source: 'Source addresses',
    asn: 'Networks',
    country: 'Countries',
    http_path: 'Paths',
    user_agent: 'User agents',
    payload: 'Payloads',
    rule: 'Rules',
    cve: 'CVEs',
    ja4: 'TLS fingerprints',
    hassh: 'SSH fingerprints',
    ssh_client: 'SSH clients',
    port: 'Ports',
    url: 'URLs',
    lan_host: 'Hosts on the LAN',
    lan_chatter: 'Discovery on the LAN',
  };
  const lists = $derived(
    Object.entries(data.novelty)
      .filter(([, keys]) => keys.length > 0)
      .sort((a, b) => b[1].length - a[1].length),
  );
  const burstColumns: Column<Burst>[] = [
    { label: 'Hour', value: (b) => b.hour, kind: 'time' },
    { label: 'What', value: (b) => b.dimension },
    { label: 'Key', value: (b) => b.key, kind: 'code' },
    { label: 'Records', value: (b) => b.count, kind: 'num' },
    {
      label: 'Usual',
      value: (b) => b.median,
      kind: 'num',
      about: 'The median of the same hour over the four weeks before',
    },
  ];
  function shown(dimension: string, key: string): string {
    return dimension === 'url' || dimension === 'http_host'
      ? clip(defang(key), 160)
      : clip(key, 160);
  }
</script>

{#if lists.length > 0 || data.bursts.length > 0}
  <Section
    id="new"
    title="What's new"
    lead="Seen for the first time on this sensor in this period, and sudden bursts."
  >
    <div class="grid two">
      {#each lists as [dimension, keys] (dimension)}
        <div class="card">
          <h3>
            {NAMES[dimension] ?? clip(dimension, 40)}
            <span class="muted">({count(keys.length)})</span>
          </h3>
          <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
          <ul
            class="values scroll"
            tabindex="0"
            aria-label={NAMES[dimension] ?? clip(dimension, 40)}
          >
            {#each keys as key, i (i)}<li class="code">{shown(dimension, key)}</li>{/each}
          </ul>
        </div>
      {/each}
    </div>
    {#if data.bursts.length > 0}
      <div class="card">
        <h3>Bursts</h3>
        <DataTable
          rows={data.bursts}
          columns={burstColumns}
          caption="Bursts"
          name="bursts"
          timeZone={data.time_zone}
        />
      </div>
    {/if}
  </Section>
{/if}
