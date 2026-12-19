// Browser tests (spec 18 §6): the corpus's reports, built by `cargo xtask ui` into
// $DRIVEBY_REPORT_FIXTURES, opened from file:// and over HTTPS in Chromium, Firefox, and WebKit.
import { defineConfig, devices } from '@playwright/test';

const port = Number(process.env.DRIVEBY_TEST_PORT ?? 8743);

export default defineConfig({
  testDir: 'e2e',
  fullyParallel: true,
  forbidOnly: true,
  retries: 0,
  reporter: [['list']],
  use: { ignoreHTTPSErrors: true, viewport: { width: 1400, height: 1000 } },
  projects: [
    { name: 'chromium', use: { ...devices['Desktop Chrome'] } },
    { name: 'firefox', use: { ...devices['Desktop Firefox'] } },
    { name: 'webkit', use: { ...devices['Desktop Safari'] } },
  ],
  webServer: {
    command: 'node e2e/server.mjs',
    url: `https://127.0.0.1:${port}/cut.html`,
    ignoreHTTPSErrors: true,
    reuseExistingServer: false,
    timeout: 30_000,
  },
});
