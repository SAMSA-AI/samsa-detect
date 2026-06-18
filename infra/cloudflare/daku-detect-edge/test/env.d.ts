// Types for the `cloudflare:test` module provided by @cloudflare/vitest-pool-workers, and
// the test env shape (the Worker's Env, populated by the miniflare bindings in
// vitest.config.ts).
/// <reference types="@cloudflare/vitest-pool-workers" />

import type { Env } from "../src/types";

declare module "cloudflare:test" {
  interface ProvidedEnv extends Env {}
}
