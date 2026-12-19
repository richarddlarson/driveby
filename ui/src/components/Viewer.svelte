<script lang="ts">
  import type { Rule, Sample } from '../lib/data';
  import { sampleCategory, sampleRules } from '../lib/filters';
  import { bytes, count, timeFormatter } from '../lib/format';
  import { bytesAsText, clip, fromBase64, hexLines } from '../lib/text';
  import CategoryChip from './CategoryChip.svelte';
  import Fields from './Fields.svelte';

  // The request viewer (spec 12 §3.13): decoded fields and the raw bytes as escaped text and as
  // hex. Nothing in a record is ever rendered as markup or followed as a link.
  let {
    sample,
    rules,
    timeZone,
  }: { sample: Sample; rules: Record<string, Rule>; timeZone: string } = $props();

  let view = $state<'text' | 'hex'>('text');
  const payload = $derived(fromBase64(sample.payload));
  const fmt = $derived(timeFormatter(timeZone));
  const matched = $derived(sampleRules(sample));
  const EDITS: Record<string, string> = {
    sensor: "the sensor's address replaced",
    credentials: 'credentials hidden',
    links: 'links defanged',
  };
  const edits = $derived(
    sample.edited.filter((e) => Object.hasOwn(EDITS, e)).map((e) => EDITS[e] ?? ''),
  );
  const hidden = $derived(sample.edited.includes('payload'));
  const decoded = $derived.by(() => {
    const d = { ...sample.decoded };
    delete d.protocol;
    return d;
  });
</script>

<dl class="facts">
  <dt>Time</dt>
  <dd>{fmt.time(sample.time)}</dd>
  <dt>From</dt>
  <dd class="code">{clip(sample.source, 60)} port {sample.sport}</dd>
  <dt>To</dt>
  <dd class="code">
    {clip(sample.destination, 60)}
    {sample.transport.toUpperCase()}
    {sample.port}{#if sample.redirected_from !== null}
      (redirected from {sample.redirected_from}){/if}
  </dd>
  <dt>Protocol</dt>
  <dd>{clip(String(sample.decoded.protocol ?? 'unknown'), 40)}</dd>
  <dt>Category</dt>
  <dd><CategoryChip name={sampleCategory(sample)} /></dd>
  {#if matched.length > 0}
    <dt>Rules</dt>
    <dd>
      <ul class="values">
        {#each matched as id (id)}
          <li>
            <span class="code">{clip(id, 80)}</span>
            {#if Object.hasOwn(rules, id)}— {clip(rules[id]?.title ?? '', 120)}{/if}
          </li>
        {/each}
      </ul>
    </dd>
  {/if}
  <dt>Received</dt>
  <dd>
    {bytes(sample.length)}{#if sample.cut}, of which the first {count(payload.length)} bytes are kept
      here{/if}{#if sample.close}, closed: {clip(sample.close.replace(/_/g, ' '), 30)}{/if}
  </dd>
</dl>

{#if Object.keys(decoded).length > 0}
  <h3>Decoded</h3>
  <Fields value={decoded} />
{/if}

<h3>Bytes</h3>
{#if edits.length > 0}
  <p class="note" role="note">Edited for publishing: {edits.join(', ')}.</p>
{/if}
{#if hidden}
  <p class="muted">The bytes are left out of published reports.</p>
{:else if payload.length === 0}
  <p class="muted">Nothing was sent.</p>
{:else}
  <div class="segmented" role="group" aria-label="Show the bytes as">
    <button type="button" aria-pressed={view === 'text'} onclick={() => (view = 'text')}>
      Text
    </button>
    <button type="button" aria-pressed={view === 'hex'} onclick={() => (view = 'hex')}>Hex</button>
  </div>
  <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
  <pre class="raw" tabindex="0" aria-label="The bytes received">{view === 'text'
      ? bytesAsText(payload)
      : hexLines(payload).join('\n')}</pre>
{/if}
