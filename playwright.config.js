import { defineConfig } from '@playwright/test';
export default defineConfig({
  testDir: 'e2e', timeout: 60_000, workers: 1,
  use: { baseURL: 'http://localhost:4000' },
  webServer: { command: 'node server.js', url: 'http://localhost:4000/healthz', reuseExistingServer: false,
    env: { PORT: '4000', BASE_URL: 'http://localhost:4000', DATA_DIR: './.e2e-data', TURNSTILE_SECRET: '' } },
});
