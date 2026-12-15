import { defineConfig, devices } from '@playwright/test';

/**
 * Browser tests for the new UI (/app) against a real platform API.
 * Local:  docker compose up -d && npm run e2e   (E2E_BASE_URL defaults to http://localhost:4200)
 * CI:     see .github/workflows/ci.yml (API with Celery eager mode + `ng serve`).
 */
export default defineConfig({
  testDir: './e2e',
  timeout: 60_000,
  expect: { timeout: 15_000 },
  fullyParallel: false,
  workers: 1,
  retries: process.env['CI'] ? 1 : 0,
  reporter: process.env['CI'] ? [['github'], ['html', { open: 'never' }]] : 'list',
  use: {
    baseURL: process.env['E2E_BASE_URL'] || 'http://localhost:4200',
    trace: 'on-first-retry',
    screenshot: 'only-on-failure',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
});
