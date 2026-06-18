import { defineConfig, devices } from "@playwright/test";

// Automated accessibility (axe-core) suite. The webServer builds the STATIC artifact
// (`nuxt generate` -> .output/public) and serves it with `wrangler pages dev`, so the
// audited site is exactly the artifact deployed to Cloudflare Pages (not the dev server).
const PORT = 8788; // wrangler pages dev default

export default defineConfig({
  testDir: "./tests/a11y",
  timeout: 60_000,
  expect: { timeout: 10_000 },
  fullyParallel: false,
  reporter: process.env.CI ? "github" : "list",
  use: {
    baseURL: `http://localhost:${PORT}`,
    headless: true,
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: {
    // Build the static output, then serve it via wrangler (already a devDependency).
    command: `npm run generate && npx wrangler pages dev .output/public --port ${PORT} --ip 127.0.0.1`,
    url: `http://localhost:${PORT}`,
    reuseExistingServer: !process.env.CI,
    timeout: 180_000,
  },
});
