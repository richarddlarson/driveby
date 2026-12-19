// The report in real browsers (spec 18 §6): every page from the corpus renders, the traffic in it
// stays text, and nothing runs, loads, navigates, or breaks the Content Security Policy.
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';

const FIXTURES = process.env.DRIVEBY_REPORT_FIXTURES;
if (!FIXTURES) throw new Error('DRIVEBY_REPORT_FIXTURES is not set (cargo xtask ui sets it)');
const REPORTS = resolve(FIXTURES, 'reports');
const PORT = Number(process.env.DRIVEBY_TEST_PORT ?? 8743);
const custom = readdirSync(join(REPORTS, 'custom')).find((n) => n.endsWith('.html'));
if (!custom) throw new Error('the corpus has no custom report');

const PAGES = {
  'linked, file://': `file://${join(REPORTS, 'custom', custom)}`,
  'standalone, file://': `file://${join(REPORTS, 'standalone.html')}`,
  'cut to budget, file://': `file://${join(REPORTS, 'cut.html')}`,
  'linked, https://': `https://127.0.0.1:${PORT}/custom/${custom}`,
};

interface Watch {
  problems: string[];
}

/** Opens a report, recording everything the safety test forbids. */
async function open(page: Page, url: string): Promise<Watch> {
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
    if (u.href !== o.href) watch.problems.push(`navigation: ${f.url()}`);
  });
  await page.goto(url);
  await expect(page.locator('.tale-headline')).toBeVisible();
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
      // …and nothing they hold became an element.
      const injected = await page.evaluate(
        () =>
          document.querySelectorAll(
            'img, iframe, svg, object, embed, meta[http-equiv="refresh"], body style, body link, a[href]',
          ).length,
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

test('a filter in the link opens filtered', async ({ page }) => {
  const watch = await open(page, `${PAGES['linked, file://']}#category=recon&q=env`);
  await expect(page.locator('.filter-chip')).toHaveCount(1);
  await expect(page.locator('input[type=search]')).toHaveValue('env');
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

for (const [mode, style] of [
  ['dark', 'dashboard'],
  ['light', 'dashboard'],
  ['dark', 'console'],
  ['light', 'console'],
  ['dark', 'editorial'],
  ['light', 'editorial'],
]) {
  test(`accessibility: ${style}, ${mode}`, async ({ page, browserName }) => {
    test.skip(browserName !== 'chromium', 'axe runs once, in Chromium');
    await page.addInitScript(
      ([m, s]) =>
        localStorage.setItem('driveby-report-look', JSON.stringify({ mode: m, style: s })),
      [mode, style],
    );
    await open(page, PAGES['linked, https://']);
    const results = await new AxeBuilder({ page })
      .withTags(['wcag2a', 'wcag2aa', 'wcag21aa'])
      .analyze();
    const found = results.violations.map(
      (v) => `${v.id}: ${v.nodes.length} (${v.nodes[0]?.target.join(' ')})`,
    );
    expect(found).toEqual([]);
  });
}
