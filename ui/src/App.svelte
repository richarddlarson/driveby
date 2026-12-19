<script lang="ts">
  import FilterBar from './components/FilterBar.svelte';
  import Panel from './components/Panel.svelte';
  import Profile from './components/Profile.svelte';
  import Viewer from './components/Viewer.svelte';
  import type { DataResult, ReportData, Row } from './lib/data';
  import { fromFragment, toFragment } from './lib/filters';
  import { timeFormatter } from './lib/format';
  import { STYLES, applyLook, loadLook, toggleFilter, ui } from './lib/state.svelte';
  import { clip } from './lib/text';
  import type { Item } from './lib/view';
  import Credits from './sections/Credits.svelte';
  import Health from './sections/Health.svelte';
  import New from './sections/New.svelte';
  import Overview from './sections/Overview.svelte';
  import Tables from './sections/Tables.svelte';
  import Timeline from './sections/Timeline.svelte';
  import What from './sections/What.svelte';
  import Who from './sections/Who.svelte';
  import WorldMap from './sections/WorldMap.svelte';

  let { result }: { result: DataResult } = $props();

  loadLook();
  ui.filters = fromFragment(location.hash);
  $effect(() => {
    const fragment = toFragment(ui.filters);
    if (fragment !== location.hash && !(fragment === '' && location.hash === '')) {
      history.replaceState(null, '', fragment || `${location.pathname}${location.search}`);
    }
  });
  function hashChanged() {
    ui.filters = fromFragment(location.hash);
  }

  function openPayload(data: ReportData, row: Row) {
    const s = data.samples.find((x) => x.payload_key === row.key);
    if (s) ui.sample = s;
  }

  const SECTIONS = [
    ['timeline', 'Timeline'],
    ['map', 'Map'],
    ['who', 'Who'],
    ['what', 'What'],
    ['ports', 'Ports'],
    ['web', 'Web'],
    ['fingerprints', 'Fingerprints'],
    ['credentials', 'Credentials'],
    ['payloads', 'Payloads'],
    ['new', 'New'],
    ['health', 'Health'],
    ['credits', 'Credits'],
  ];
  let present = $state<string[]>([]);
  $effect(() => {
    void result;
    present = SECTIONS.map(([id]) => id ?? '').filter((id) => document.getElementById(id));
  });
  function go(id: string) {
    const heading = document.getElementById(`${id}-title`)?.querySelector('button');
    document.getElementById(id)?.scrollIntoView({ block: 'start' });
    heading?.focus({ preventScroll: true });
  }

  const ports: Item[] = [
    { name: 'port', title: 'Ports', keyLabel: 'Port', kind: 'code' },
    { name: 'protocol', title: 'Protocols spoken', keyLabel: 'Protocol' },
    {
      name: 'unexpected',
      title: 'Unexpected protocol on a port',
      keyLabel: 'Port and protocol',
      kind: 'code',
    },
    {
      name: 'unknown_port',
      title: 'Ports where nothing was recognized',
      keyLabel: 'Port',
      kind: 'code',
    },
  ];
  const web: Item[] = [
    { name: 'http_path', title: 'Paths', keyLabel: 'Path', kind: 'code' },
    { name: 'http_method', title: 'Methods', keyLabel: 'Method', kind: 'code' },
    { name: 'http_host', title: 'Hosts asked for', keyLabel: 'Host', kind: 'url' },
    { name: 'user_agent', title: 'User agents', keyLabel: 'User agent', kind: 'code' },
    { name: 'ua_family', title: 'User-agent families', keyLabel: 'Family' },
    { name: 'crawler_verified', title: 'Crawlers, verified', keyLabel: 'Crawler' },
    {
      name: 'crawler_unverified',
      title: 'Crawlers claimed from outside their ranges',
      keyLabel: 'Claimed crawler',
    },
    { name: 'http_headers', title: 'Header orders', keyLabel: 'Fingerprint', kind: 'code' },
  ];
  const fingerprints: Item[] = [
    { name: 'ja4', title: 'TLS clients (JA4)', keyLabel: 'JA4', kind: 'code' },
    { name: 'sni', title: 'Server names asked for (SNI)', keyLabel: 'Name', kind: 'url' },
    { name: 'ssh_client', title: 'SSH clients', keyLabel: 'Identification', kind: 'code' },
    { name: 'hassh', title: 'SSH key exchange (HASSH)', keyLabel: 'HASSH', kind: 'code' },
    { name: 'os_guess', title: 'Operating systems (TCP/IP)', keyLabel: 'Guess' },
    { name: 'syn_fingerprint', title: 'SYN fingerprints', keyLabel: 'Signature', kind: 'code' },
    { name: 'scanner_tell', title: 'Scanner tells', keyLabel: 'Tell' },
  ];
  const credentials: Item[] = [
    { name: 'username', title: 'Usernames', keyLabel: 'Username', kind: 'code' },
    { name: 'password', title: 'Passwords', keyLabel: 'Password', kind: 'code' },
    { name: 'credential', title: 'Pairs', keyLabel: 'Username and password', kind: 'code' },
  ];
</script>

<svelte:window onhashchange={hashChanged} />

{#if result.ok}
  {@const data = result.data}
  {@const fmt = timeFormatter(data.time_zone)}
  <button type="button" class="skip" onclick={() => document.getElementById('main')?.focus()}>
    Skip to the report
  </button>
  <header class="top">
    <div class="top-row">
      <div class="title">
        <p class="brand">DriveBy</p>
        <h1>{clip(data.sensor, 80)} <span class="muted">· {clip(data.period.label, 120)}</span></h1>
      </div>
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
    </div>
    <nav aria-label="Sections">
      <ul>
        {#each SECTIONS.filter(([id]) => present.includes(id ?? '')) as [id, label] (id)}
          <li>
            <button type="button" class="nav-link" onclick={() => go(id ?? '')}>{label}</button>
          </li>
        {/each}
      </ul>
    </nav>
    <FilterBar timeZone={data.time_zone} />
  </header>

  <div class="layout" class:with-panel={ui.sample !== null || ui.source !== null}>
    <main id="main" tabindex="-1">
      <Overview {data} />
      <Timeline {data} />
      <WorldMap {data} />
      <Who {data} />
      <What {data} />
      <Tables
        {data}
        id="ports"
        title="Where they knocked"
        lead="Ports, and the protocols actually spoken on them."
        items={ports}
      />
      <Tables
        {data}
        id="web"
        title="Web"
        lead="HTTP requests: what was asked for, and by what."
        items={web}
      />
      <Tables
        {data}
        id="fingerprints"
        title="Fingerprints"
        lead="How clients identified themselves, whether they meant to or not."
        items={fingerprints}
      />
      <Tables
        {data}
        id="credentials"
        title="Credentials"
        lead="Logins tried. They are attackers' guesses, but may include real leaked passwords."
        items={credentials}
      />
      <Tables
        {data}
        id="payloads"
        title="Payloads"
        lead="Payloads by hash, and URLs found in them (defanged: they can't be followed)."
        items={[
          {
            name: 'payload',
            title: 'Payloads',
            keyLabel: 'SHA-256 (first half)',
            kind: 'code',
            onpick: (r) => openPayload(data, r),
            pickLabel: 'View',
          },
          { name: 'url', title: 'URLs in payloads', keyLabel: 'URL', kind: 'url' },
          {
            name: 'unknown_payload',
            title: 'Payloads nothing recognized',
            keyLabel: 'SHA-256 (first half)',
            kind: 'code',
            onpick: (r) => openPayload(data, r),
            pickLabel: 'View',
          },
        ]}
      />
      <New {data} />
      <Health {data} />
      <Credits {data} />
      <footer class="muted small">
        Built {fmt.time(data.generated)} ({clip(data.time_zone, 40)}) by {clip(data.version, 60)}.
      </footer>
    </main>

    {#if ui.sample}
      <Panel title="Record" onclose={() => (ui.sample = null)}>
        <Viewer sample={ui.sample} rules={data.rules} timeZone={data.time_zone} />
        <p>
          <button
            type="button"
            class="link"
            onclick={() => {
              const s = data.sources.find((x) => x.address === ui.sample?.source);
              if (s) ui.source = s;
              ui.sample = null;
            }}
          >
            The source's profile
          </button>
        </p>
      </Panel>
    {:else if ui.source}
      <Panel title={`Source ${clip(ui.source.address, 60)}`} onclose={() => (ui.source = null)}>
        <Profile
          source={ui.source}
          samples={data.samples}
          timeZone={data.time_zone}
          onsample={(s) => (ui.sample = s)}
        />
        <p>
          <button
            type="button"
            class="link"
            onclick={() => ui.source && toggleFilter('country', ui.source.country ?? '')}
          >
            Filter by its country
          </button>
        </p>
      </Panel>
    {/if}
  </div>
{:else}
  <main><p class="error" role="alert">{result.error}</p></main>
{/if}
