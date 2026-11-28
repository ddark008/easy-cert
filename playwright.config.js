import { defineConfig } from '@playwright/test';

const origin = 'http://127.0.0.1:4173';
const baseURL = origin + '/easy-cert/';

export default defineConfig({
  testDir: './tests',
  testMatch: '**/*.spec.js',
  use: { baseURL },
  webServer: {
    command: 'npm run preview -- --host 127.0.0.1 --port 4173 --strictPort --base /easy-cert/',
    url: baseURL,
  },
});
