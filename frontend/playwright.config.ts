import process from 'node:process';
import { defineConfig, devices } from '@playwright/test';

/**
 * End-to-end tests run against a deployed PhishLab stack (for example the
 * Docker Compose frontend at http://localhost:8080). They are intentionally
 * separate from the Vitest unit suite because they require a live backend,
 * PostgreSQL, Redis and an administrative account.
 *
 * Usage:
 *   docker compose up -d --build
 *   cd frontend
 *   npx playwright install chromium
 *   E2E_BASE_URL=http://localhost:8080 \
 *   E2E_ADMIN_USERNAME=admin E2E_ADMIN_PASSWORD='<bootstrap password>' \
 *   npm run e2e
 */
const baseURL = process.env.E2E_BASE_URL ?? 'http://localhost:8080';
const isCI = Boolean(process.env.CI);

export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  forbidOnly: isCI,
  retries: isCI ? 1 : 0,
  workers: 1,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: [['list']],
  use: {
    baseURL,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    video: 'off',
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
    },
  ],
});
