<script lang="ts">
  // The landing page (spec 12 §4, R-016, D-074): the rolling reports, a calendar of days, the
  // other calendar periods, recent runs, and reports made on request. Every link is a path
  // DriveBy wrote, checked again by the data reader (safeLink).
  import CategoryChip from './components/CategoryChip.svelte';
  import Look from './components/Look.svelte';
  import PeriodTable from './components/PeriodTable.svelte';
  import Spark from './components/Spark.svelte';
  import type { IndexData } from './lib/data';
  import { count, timeFormatter } from './lib/format';
  import {
    UNITS,
    arrivals,
    busiest,
    months,
    newestFirst,
    rolling,
    topCategories,
  } from './lib/index';
  import { loadLook } from './lib/state.svelte';
  import { clip } from './lib/text';

  let { data }: { data: IndexData } = $props();
  loadLook();
  const fmt = $derived(timeFormatter(data.time_zone));
  const latest = $derived(rolling(data.reports));
  const calendar = $derived(months(data.reports, fmt.date));
  const most = $derived(busiest(calendar.flatMap((m) => [...m.days.values()])));
  const units = $derived(
    UNITS.map(([unit, title]) => ({
      unit,
      title,
      reports: newestFirst(data.reports, 'calendar', unit),
    })).filter((u) => u.reports.length > 0),
  );
  const runs = $derived(newestFirst(data.reports, 'run'));
  const custom = $derived(newestFirst(data.reports, 'custom'));
  const MONTHS = [
    'January',
    'February',
    'March',
    'April',
    'May',
    'June',
    'July',
    'August',
    'September',
    'October',
    'November',
    'December',
  ];
  const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
</script>

<button type="button" class="skip" onclick={() => document.getElementById('main')?.focus()}>
  Skip to the reports
</button>
<header class="top">
  <div class="top-row">
    <div class="title">
      <p class="brand">DriveBy</p>
      <h1>{clip(data.sensor, 80)} <span class="muted">· Reports</span></h1>
    </div>
    <Look />
  </div>
</header>

<div class="layout">
  <main id="main" tabindex="-1" class="index">
    {#if data.reports.length === 0}
      <p class="note">No reports yet: `driveby run` writes them as the data comes in.</p>
    {/if}

    {#if latest.length > 0}
      <section class="section" aria-labelledby="latest-title">
        <h2 class="section-title" id="latest-title">Latest</h2>
        <ul class="cards">
          {#each latest as r (r.path)}
            <li class="card-link">
              <a href={r.path}>
                <span class="card-title">{clip(r.label, 40)}</span>
                <span class="stat-value">{count(arrivals(r.headline))}</span>
                <span class="stat-label">
                  arrivals from {count(r.headline.sources)} sources in {count(r.headline.countries)} countries
                </span>
              </a>
              <div class="card-chips">
                {#each topCategories(r.headline, 3) as [name] (name)}<CategoryChip {name} />{/each}
              </div>
              {#if r.headline.spark.length > 1}<Spark values={r.headline.spark} />{/if}
            </li>
          {/each}
        </ul>
      </section>
    {/if}

    {#if calendar.length > 0}
      <section class="section" aria-labelledby="days-title">
        <h2 class="section-title" id="days-title">Days</h2>
        <p class="muted small">Each day's bar is its arrivals against the busiest day shown.</p>
        <div class="months">
          {#each calendar as m (m.key)}
            <div class="month">
              <h3>{MONTHS[m.month - 1]} {m.year}</h3>
              <div class="month-grid">
                {#each DAYS as d (d)}<span class="weekday" aria-hidden="true">{d}</span>{/each}
                {#each { length: m.lead }, i (i)}<span class="blank" aria-hidden="true"
                  ></span>{/each}
                {#each { length: m.length }, i (i)}
                  {@const r = m.days.get(i + 1)}
                  {#if r}
                    <a
                      class="day"
                      href={r.path}
                      aria-label="{clip(r.label, 60)}: {count(arrivals(r.headline))} arrivals"
                      style:--level={arrivals(r.headline) / most}
                    >
                      <span>{i + 1}</span><span class="day-bar" aria-hidden="true"></span>
                    </a>
                  {:else}
                    <span class="day empty" aria-hidden="true">{i + 1}</span>
                  {/if}
                {/each}
              </div>
            </div>
          {/each}
        </div>
      </section>
    {/if}

    {#each units as u (u.unit)}
      <section class="section" aria-labelledby="unit-{u.unit}-title">
        <h2 class="section-title" id="unit-{u.unit}-title">{u.title}</h2>
        <PeriodTable reports={u.reports} caption={u.title} />
      </section>
    {/each}

    {#if runs.length > 0}
      <section class="section" aria-labelledby="runs-title">
        <h2 class="section-title" id="runs-title">Recent runs</h2>
        <p class="muted small">
          One report for each run that saw something new; kept for a while, then deleted.
        </p>
        <PeriodTable reports={runs} caption="Recent runs" page={10} />
      </section>
    {/if}

    {#if custom.length > 0}
      <section class="section" aria-labelledby="custom-title">
        <h2 class="section-title" id="custom-title">Made on request</h2>
        <PeriodTable reports={custom} caption="Reports made on request" />
      </section>
    {/if}

    <footer class="muted small">
      Updated {fmt.time(data.generated)} ({clip(data.time_zone, 40)}) by {clip(data.version, 60)}.
    </footer>
  </main>
</div>
