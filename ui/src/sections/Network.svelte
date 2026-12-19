<script lang="ts">
  // Where the sensor sits, and what that makes of its sources (spec 07 §5, spec 11 §8, R-019);
  // the router's port forwards (D-078).
  import DataTable from '../components/DataTable.svelte';
  import Section from '../components/Section.svelte';
  import { countryName } from '../lib/charts';
  import type { Chatter, Forward, LanHost, ReportData, Source } from '../lib/data';
  import { count } from '../lib/format';
  import { ui } from '../lib/state.svelte';
  import type { Column } from '../lib/table';

  let { data }: { data: ReportData } = $props();
  const net = $derived(data.network);
  const lan = $derived(net.lan);
  const classTotal = $derived(net.classes.reduce((sum, [, n]) => sum + n, 0));

  const classColumns: Column<[string, number]>[] = [
    { label: 'Kind of address', value: (c) => c[0] },
    { label: 'Records', value: (c) => c[1], kind: 'num' },
  ];
  const outsideColumns: Column<Source>[] = [
    { label: 'Address', value: (s) => s.address, kind: 'code' },
    { label: 'Place', value: (s) => s.place ?? (s.country ? countryName(s.country) : '') },
    { label: 'Network', value: (s) => s.network ?? '' },
    { label: 'Records', value: (s) => s.count, kind: 'num' },
    { label: 'First', value: (s) => s.first, kind: 'time' },
    { label: 'Last', value: (s) => s.last, kind: 'time' },
  ];
  const hostColumns: Column<LanHost>[] = [
    { label: 'Address', value: (h) => h.address, kind: 'code' },
    { label: 'Name', value: (h) => h.name ?? '' },
    { label: 'MAC', value: (h) => h.macs, kind: 'list' },
    { label: 'Maker', value: (h) => h.vendor ?? '' },
    { label: 'Records', value: (h) => h.count, kind: 'num', about: 'Arrivals at the sensor' },
    {
      label: 'Chatter',
      value: (h) => h.chatter,
      kind: 'num',
      about: 'Broadcast and multicast frames',
    },
    { label: 'Ports', value: (h) => h.ports, kind: 'num', about: 'Ports it touched' },
    { label: 'Raised', value: (h) => h.flags, kind: 'list', about: 'Signs of lateral movement' },
  ];
  const chatterColumns: Column<Chatter>[] = [
    { label: 'Address', value: (c) => c.address, kind: 'code' },
    { label: 'Name', value: (c) => c.name ?? '' },
    { label: 'Protocol', value: (c) => c.service },
    { label: 'Frames', value: (c) => c.count, kind: 'num' },
    { label: 'First', value: (c) => c.first, kind: 'time' },
    { label: 'Last', value: (c) => c.last, kind: 'time' },
  ];
  const forwardColumns: Column<Forward>[] = [
    { label: 'Public port', value: (f) => f.public, kind: 'code', about: 'On the router' },
    { label: 'Local port', value: (f) => f.local, kind: 'code', about: 'On the sensor' },
    { label: 'Protocol', value: (f) => f.protocol.toUpperCase().replace('+', ' and ') },
    { label: 'Records', value: (f) => f.count, kind: 'num' },
  ];
  const forwards = $derived(net.forwards);
  const raised = $derived(lan ? lan.hosts.filter((h) => h.flags.length > 0).length : 0);
</script>

{#snippet forwardCard()}
  {#if forwards}
    <div class="card">
      <h3>Port forwards</h3>
      {#if forwards.left_out}
        <p class="muted small">
          The router forwards ports to the sensor. Ports in this report are the public ones; which
          local port each arrives at is left out of published copies.
        </p>
      {:else}
        <p class="muted small">
          The router forwards these ports to the sensor. Traffic that came through a forward is
          reported at its public port.
        </p>
        <DataTable
          rows={forwards.rows}
          columns={forwardColumns}
          caption="Port forwards"
          name="forwards"
          timeZone={data.time_zone}
        />
      {/if}
    </div>
  {/if}
{/snippet}

{#if lan || net.snat || net.classes.length > 0 || forwards}
  <Section
    id="network"
    title={lan ? 'The LAN' : 'Network'}
    lead={lan
      ? 'The sensor sits inside a LAN: traffic from outside first, then the hosts inside and what they said.'
      : 'Sources that say something about where the sensor sits.'}
  >
    {#if lan}
      <div class="grid two">
        <div class="card">
          <h3>Inside and outside</h3>
          <p>
            {count(lan.internal)} records came from inside the LAN and {count(lan.external)} from outside
            it.
          </p>
          {#if lan.external > 0}
            <p class="note" role="note">
              Inside a LAN, traffic from outside means a port forward or a hole in the perimeter.
            </p>
          {/if}
        </div>
        {#if raised > 0}
          <div class="card">
            <h3>Raised</h3>
            <p>
              {count(raised)}
              {raised === 1 ? 'host' : 'hosts'} on the LAN did what a workstation shouldn't: scanning,
              logins, SMB or RDP, or exploits. A compromised machine moving sideways looks like this.
            </p>
          </div>
        {/if}
      </div>
      {#if lan.outside.length > 0}
        <div class="card">
          <h3>From outside</h3>
          <DataTable
            rows={lan.outside}
            columns={outsideColumns}
            caption="Sources outside the LAN"
            name="outside"
            timeZone={data.time_zone}
            onpick={(s) => (ui.source = data.sources.find((x) => x.address === s.address) ?? s)}
            pickLabel="Profile"
          />
        </div>
      {/if}
      {@render forwardCard()}
      {#if lan.left_out}
        <p class="muted">The LAN's hosts and their chatter are left out of published copies.</p>
      {:else}
        {#if lan.hosts.length > 0}
          <div class="card">
            <h3>Hosts on the LAN</h3>
            <DataTable
              rows={lan.hosts}
              columns={hostColumns}
              caption="Hosts on the LAN"
              name="lan-hosts"
              timeZone={data.time_zone}
            />
            {#if !lan.vendors}
              <p class="muted small">
                Turn on the <code>oui</code> feed to see who made each network card.
              </p>
            {/if}
          </div>
        {/if}
        {#if lan.chatter.length > 0}
          <div class="card">
            <h3>Chatter</h3>
            <p class="muted small">
              Discovery traffic every LAN carries: normal noise, shown so it reads as normal.
            </p>
            <DataTable
              rows={lan.chatter}
              columns={chatterColumns}
              caption="Broadcast and multicast discovery traffic"
              name="chatter"
              timeZone={data.time_zone}
            />
          </div>
        {/if}
      {/if}
    {:else}
      {@render forwardCard()}
    {/if}
    {#if net.snat}
      <div class="card">
        <h3>Source addresses rewritten</h3>
        <p class="note" role="note">
          {net.snat.share}% of the records came from one private address,
          <code>{net.snat.address}</code>. The router in front of the sensor is rewriting source
          addresses, so who sent them can't be known.
        </p>
      </div>
    {/if}
    {#if net.classes.length > 0 && !lan}
      <div class="card">
        <h3>Sources that can't be real on the internet</h3>
        <p class="muted small">
          {count(classTotal)} records came from private, loopback, or reserved addresses: spoofed, or
          a network in front of the sensor that isn't the internet.
        </p>
        <DataTable
          rows={net.classes}
          columns={classColumns}
          caption="Sources that can't be real on the internet"
          name="address-classes"
          timeZone={data.time_zone}
        />
      </div>
    {/if}
  </Section>
{/if}
