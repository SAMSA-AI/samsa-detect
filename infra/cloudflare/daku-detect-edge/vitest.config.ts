import { defineWorkersConfig } from "@cloudflare/vitest-pool-workers/config";

// Runs the Worker tests inside workerd via @cloudflare/vitest-pool-workers, using the
// committed wrangler.jsonc so the Durable Object binding + migration match production.
export default defineWorkersConfig({
  test: {
    poolOptions: {
      workers: {
        wrangler: { configPath: "./wrangler.jsonc" },
        miniflare: {
          // Bindings injected only for tests. Production sets these via `wrangler secret put`.
          bindings: {
            ORIGIN_URL: "https://origin.test",
            TURNSTILE_SITEKEY: "0xTEST_SITEKEY",
            TURNSTILE_SECRET: "0xTEST_SECRET",
            RATE_LIMIT_HMAC_KEY: "test-hmac-key-do-not-use-in-prod",
            BOT_SCORE_SUSPICION_THRESHOLD: "30",
            SUSPICION_REQUIRE_TURNSTILE: "true",
            ENVIRONMENT: "test",
          },
        },
      },
    },
  },
});
