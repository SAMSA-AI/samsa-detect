// AC #4 (config level): the committed wrangler.jsonc disables Cloudflare invocation logging
// and configures no Logpush, so request bodies are never captured by the platform.
//
// The workers runtime has no fs, so the JSONC text is imported at build time via Vite's
// `?raw` loader (resolved in vitest.config.ts) rather than read with fs at runtime.
import { describe, expect, it } from "vitest";
// @ts-expect-error - `?raw` import returns the file contents as a string (Vite loader).
import wranglerJsonc from "../wrangler.jsonc?raw";

/** Strip // line comments and block comments so JSONC parses as JSON. */
function parseJsonc(text: string): Record<string, unknown> {
  const noBlock = text.replace(/\/\*[\s\S]*?\*\//g, "");
  const noLine = noBlock.replace(/(^|[^:])\/\/.*$/gm, "$1");
  return JSON.parse(noLine) as Record<string, unknown>;
}

describe("wrangler.jsonc no-logging config", () => {
  const config = parseJsonc(wranglerJsonc as string);

  it("sets observability.enabled to false", () => {
    const observability = config.observability as { enabled?: boolean } | undefined;
    expect(observability).toBeDefined();
    expect(observability!.enabled).toBe(false);
  });

  it("configures no Logpush", () => {
    expect("logpush" in config).toBe(false);
  });

  it("does not commit an account_id (operator supplies it at deploy)", () => {
    expect("account_id" in config).toBe(false);
  });

  it("ships a valid empty routes array (no production hostname claimed by default)", () => {
    // routes is present and empty so the committed config parses as valid JSON(C) and the
    // documented deploy step (operator fills in the real patterns) does not require also
    // fixing a missing comma elsewhere.
    expect(Array.isArray(config.routes)).toBe(true);
    expect((config.routes as unknown[]).length).toBe(0);
  });
});
