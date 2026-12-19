// The report in real browsers (spec 18 §6): every page from the corpus renders, the traffic in it
// stays text, and nothing runs, loads, navigates, or breaks the Content Security Policy. The index
// and the links between reports (R-016) go only to other report pages.
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';

const FIXTURES = process.env.DRIVEBY_REPORT_FIXTURES;
if (!FIXTURES) throw new Error('DRIVEBY_REPORT_FIXTURES is not set (cargo xtask ui sets it)');
const REPORTS = resolve(FIXTURES, 'reports');
const PUBLISHED = resolve(FIXTURES, 'data', 'published');
const PORT = Number(process.env.DRIVEBY_TEST_PORT ?? 8743);
const custom = readdirSync(join(REPORTS, 'custom')).find((n) => n.endsWith('.html'));
if (!custom) throw new Error('the corpus has no custom report');

const PAGES = {
  'linked, file://': `file://${join(REPORTS, 'custom', custom)}`,
  'standalone, file://': `file://${join(REPORTS, 'standalone.html')}`,
  'cut to budget, file://': `file://${join(REPORTS, 'cut.html')}`,
  'linked, https://': `https://127.0.0.1:${PORT}/custom/${custom}`,
  'rolling, file://': `file://${join(REPORTS, 'latest', '24h.html')}`,
  'published, file://': `file://${join(PUBLISHED, 'latest', '24h.html')}`,
};
const INDEX = {
  'index, file://': `file://${join(REPORTS, 'index.html')}`,
  'index, https://': `https://127.0.0.1:${PORT}/index.html`,
};

/** A link DriveBy writes (ui/src/lib/data.ts safeLink). */
const SAFE_LINK =
  /^(?:\.\.\/)*(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*\/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*\.html$/;

interface Watch {
  problems: string[];
}

/**
 * Opens a report, recording everything the safety test forbids. With `follow`, the test may go to
 * other report pages of the same origin by their links; anywhere else is still a problem.
 */
async function open(
  page: Page,
  url: string,
  { ready = '.tale-headline', follow = false }: { ready?: string; follow?: boolean } = {},
): Promise<Watch> {
  const watch: Watch = { problems: [] };
  const origin = new URL(url);
  await page.addInitScript(() => {
    const w = window as unknown as {
      __drivebyCanary: () => void;
      __canaryCalls: number;
      __csp: string[];
    };
    w.__canaryCalls = 0;
    w.__csp = [];
    w.__drivebyCanary = () => {
      w.__canaryCalls += 1;
    };
    document.addEventListener('securitypolicyviolation', (e) => {
      w.__csp.push(`${e.violatedDirective} ${e.blockedURI}`);
    });
  });
  page.on('dialog', (d) => {
    watch.problems.push(`dialog: ${d.message()}`);
    void d.dismiss();
  });
  page.on('pageerror', (e) => watch.problems.push(`error: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error') watch.problems.push(`console: ${m.text()}`);
  });
  page.on('request', (r) => {
    const u = new URL(r.url());
    const same =
      (u.protocol === 'file:' && origin.protocol === 'file:') ||
      u.protocol === 'blob:' ||
      u.protocol === 'data:' ||
      u.origin === origin.origin;
    if (!same) watch.problems.push(`request: ${r.url()}`);
  });
  page.on('framenavigated', (f) => {
    if (f !== page.mainFrame()) {
      watch.problems.push(`frame: ${f.url()}`);
      return;
    }
    const u = new URL(f.url());
    u.hash = '';
    const o = new URL(url);
    o.hash = '';
    if (u.href === o.href) return;
    const reportPage =
      u.protocol === o.protocol && u.origin === o.origin && u.pathname.endsWith('.html');
    if (!follow || !reportPage) watch.problems.push(`navigation: ${f.url()}`);
  });
  await page.goto(url);
  await expect(page.locator(ready).first()).toBeVisible();
  return watch;
}

async function verdict(page: Page, watch: Watch): Promise<void> {
  const state = await page.evaluate(() => {
    const w = window as unknown as { __canaryCalls: number; __csp: string[] };
    return { canary: w.__canaryCalls, csp: w.__csp, title: document.title };
  });
  expect(state.canary, 'the corpus ran code').toBe(0);
  expect(state.csp, 'CSP violations').toEqual([]);
  expect(watch.problems).toEqual([]);
}

for (const [name, url] of Object.entries(PAGES)) {
  test.describe(name, () => {
    test('renders every section, and the traffic stays text', async ({ page }) => {
      const watch = await open(page, url);
      for (const id of [
        'timeline',
        'map',
        'who',
        'what',
        'ports',
        'web',
        'new',
        'health',
        'credits',
      ]) {
        await expect(page.locator(`#${id}`)).toBeVisible();
      }
      await expect(page.locator('#timeline canvas').first()).toBeVisible();
      await expect(page.locator('#map canvas').first()).toBeVisible();
      // The hostile strings are on the page as text…
      await page.locator('#web').scrollIntoViewIfNeeded();
      await expect(
        page.locator('#web').getByText('<svg/onload=__drivebyCanary()>').first(),
      ).toBeVisible();
      await expect(page.getByText(/\\x1b\[2J\\x1b\[31mred/).first()).toBeVisible();
      // …and nothing they hold became an element. The only links are DriveBy's own, to other
      // reports, in the header.
      const injected = await page.evaluate(
        (pattern) =>
          document.querySelectorAll(
            'img, iframe, svg, object, embed, meta[http-equiv="refresh"], body style, body link',
          ).length +
          [...document.querySelectorAll('a[href]')].filter(
            (a) =>
              !a.closest('.reports-nav') || !new RegExp(pattern).test(a.getAttribute('href') ?? ''),
          ).length,
        SAFE_LINK.source,
      );
      expect(injected).toBe(0);
      await verdict(page, watch);
    });

    test('filters, the viewer, and the profile work', async ({ page }) => {
      const watch = await open(page, url);
      const what = page.locator('#what');
      await what
        .getByRole('button', { name: /Exploit/ })
        .first()
        .click();
      await expect(page.locator('.filter-chip').first()).toContainText('Exploit');
      expect(new URL(page.url()).hash).toContain('category=exploit');
      // Every example left is an exploit.
      const examples = page.locator('#samples tbody tr');
      await expect(examples.first()).toContainText('Exploit');
      await page.locator('#samples').getByRole('button', { name: 'View' }).first().click();
      const panel = page.getByRole('dialog');
      await expect(panel).toBeVisible();
      await panel.getByRole('button', { name: 'Hex' }).click();
      await expect(panel.locator('pre.raw')).toContainText('00000000  ');
      await page.keyboard.press('Escape');
      await expect(panel).toBeHidden();
      await page.getByRole('button', { name: 'Clear all' }).click();
      expect(new URL(page.url()).hash).toBe('');
      await page.locator('#who').getByRole('button', { name: 'Profile' }).first().click();
      await expect(page.getByRole('dialog')).toContainText('What it was');
      await verdict(page, watch);
    });

    test('remembers the look, dark by default', async ({ page }) => {
      const watch = await open(page, url);
      const html = page.locator('html');
      await expect(html).toHaveAttribute('data-mode', 'dark');
      await expect(html).toHaveAttribute('data-style', 'dashboard');
      await page.getByRole('button', { name: 'Light' }).click();
      await page.getByRole('combobox').selectOption('console');
      await expect(html).toHaveAttribute('data-mode', 'light');
      await page.reload();
      await expect(page.locator('html')).toHaveAttribute('data-style', 'console');
      await verdict(page, watch);
    });
  });
}

for (const [name, url] of Object.entries(INDEX)) {
  test(`${name}: lists the reports and links them`, async ({ page }) => {
    const watch = await open(page, url, { ready: 'main.index', follow: true });
    for (const heading of ['Latest', 'Days', 'Hours', 'Made on request']) {
      await expect(page.getByRole('heading', { name: heading, exact: true })).toBeVisible();
    }
    // Every link goes to a report page DriveBy wrote.
    const hrefs = await page
      .locator('a[href]')
      .evaluateAll((as) => as.map((a) => a.getAttribute('href') ?? ''));
    expect(hrefs.length).toBeGreaterThan(10);
    for (const href of hrefs) expect(href).toMatch(SAFE_LINK);
    // The rolling report, and back.
    await page.getByRole('link', { name: /Last 24 hours/ }).click();
    await expect(page).toHaveURL(/latest\/24h\.html$/);
    await expect(page.locator('.tale-headline')).toBeVisible();
    await page.getByRole('link', { name: 'All reports' }).click();
    await expect(page).toHaveURL(/index\.html$/);
    // The newest hour, and the one before it.
    await page.locator('section[aria-labelledby="unit-1h-title"] tbody a').first().click();
    await expect(page).toHaveURL(/periods\/1h\//);
    const first = page.url();
    await page.getByRole('link', { name: 'Previous' }).click();
    await expect(page).not.toHaveURL(first);
    await expect(page.locator('.tale-headline')).toBeVisible();
    // A day, from the calendar.
    await page.getByRole('link', { name: 'All reports' }).click();
    await page.locator('a.day').first().click();
    await expect(page).toHaveURL(/periods\/day\//);
    await expect(page.locator('.tale-headline')).toBeVisible();
    await verdict(page, watch);
  });
}

test('an outage is shaded and told', async ({ page }) => {
  const watch = await open(page, PAGES['rolling, file://']);
  await expect(page.locator('.tale')).toContainText('was not recording for');
  await expect(page.locator('#timeline')).toContainText('Shaded: no sensor recording');
  await verdict(page, watch);
});

test('a filter in the link opens filtered', async ({ page }) => {
  const watch = await open(page, `${PAGES['linked, file://']}#category=recon&q=env`);
  await expect(page.locator('.filter-chip')).toHaveCount(1);
  await expect(page.locator('input[type=search]')).toHaveValue('env');
  await verdict(page, watch);
});

test('the published copy says what it leaves out', async ({ page }) => {
  const watch = await open(page, PAGES['published, file://']);
  await expect(page.locator('.overview .note').first()).toContainText('This is the published copy');
  await expect(page.locator('#who')).toContainText('.0/24');
  expect(await page.locator('meta[name="robots"]').getAttribute('content')).toBe(
    'noindex, nofollow',
  );
  await verdict(page, watch);
});

test('inside a LAN, traffic from outside comes first and lateral movement is raised', async ({
  page,
}) => {
  const watch = await open(page, `file://${join(REPORTS, 'lan.html')}`);
  await expect(page.locator('.overview .note').first()).toContainText('outside the LAN');
  const lan = page.locator('#network');
  await expect(lan.locator('h2')).toContainText('The LAN');
  await expect(lan).toContainText('203.0.113.80');
  await expect(lan).toContainText('scanned 24 ports');
  await expect(lan).toContainText('reached for SMB or RDP');
  await expect(lan).toContainText('printer');
  await expect(lan).toContainText('Raspberry Pi Foundation');
  await expect(lan).toContainText('mDNS');
  // The router's forward of 22 to 922 (D-078), with the one arrival through it.
  const forwards = lan.getByRole('table', { name: 'Port forwards' });
  await expect(forwards.getByRole('row').nth(1)).toContainText(/22\s*922\s*TCP\s*1/);
  // A host's name is the owner's, but it is shown as text like everything else.
  await expect(lan).toContainText('<img src=x onerror=__drivebyCanary()>');
  // The section comes before the timeline.
  const order = await page.evaluate(() =>
    [...document.querySelectorAll('main > section')].map((e) => e.id),
  );
  expect(order.indexOf('network')).toBeLessThan(order.indexOf('timeline'));
  await verdict(page, watch);
});

test('the cut report says it was cut', async ({ page }) => {
  const watch = await open(page, PAGES['cut to budget, file://']);
  await expect(page.locator('.overview .note')).toContainText('cut to fit');
  await verdict(page, watch);
});

test('keyboard users reach the sections', async ({ page }) => {
  const watch = await open(page, PAGES['linked, file://']);
  await page.keyboard.press('Tab');
  await expect(page.getByRole('button', { name: 'Skip to the report' })).toBeFocused();
  await page.getByRole('navigation').getByRole('button', { name: 'Web' }).focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('#web-title button')).toBeFocused();
  await verdict(page, watch);
});

for (const [what, url, ready] of [
  ['report', PAGES['linked, https://'], '.tale-headline'],
  ['index', INDEX['index, https://'], 'main.index'],
  ['LAN report', `https://127.0.0.1:${PORT}/lan.html`, '.tale-headline'],
] as const) {
  for (const [mode, style] of [
    ['dark', 'dashboard'],
    ['light', 'dashboard'],
    ['dark', 'console'],
    ['light', 'console'],
    ['dark', 'editorial'],
    ['light', 'editorial'],
  ]) {
    test(`accessibility: ${what}, ${style}, ${mode}`, async ({ page, browserName }) => {
      test.skip(browserName !== 'chromium', 'axe runs once, in Chromium');
      await page.addInitScript(
        ([m, s]) =>
          localStorage.setItem('driveby-report-look', JSON.stringify({ mode: m, style: s })),
        [mode, style],
      );
      await open(page, url, { ready });
      const results = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21aa'])
        .analyze();
      const found = results.violations.map(
        (v) => `${v.id}: ${v.nodes.length} (${v.nodes[0]?.target.join(' ')})`,
      );
      expect(found).toEqual([]);
    });
  }
}
