// Fail-closed when the rate-limit HMAC salt is missing/blank: an empty salt would make the
// per-IP pseudonym brute-forceable, breaking the no-PII contract. The Worker returns 503 and
// never forwards to the origin.
//
// Unit style: we invoke the handler with an env that drops RATE_LIMIT_HMAC_KEY, so net
// connect is left disabled and any origin call would fail the assertion below.
import { env as testEnv, fetchMock } from "cloudflare:test";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import worker from "../src/index";
import type { Env } from "../src/types";

const ORIGIN = "https://origin.test";

beforeAll(() => {
  fetchMock.activate();
  fetchMock.disableNetConnect();
});

beforeEach(() => {
  (testEnv as { __TEST_LOG_SINK?: unknown[] }).__TEST_LOG_SINK = [];
});

afterEach(() => {
  fetchMock.assertNoPendingInterceptors();
});

function envWithout(key: keyof Env, value: string | undefined): Env {
  const e = { ...(testEnv as unknown as Env) };
  if (value === undefined) delete e[key];
  else (e as Record<string, unknown>)[key] = value;
  return e;
}

function req(headers?: Record<string, string>): Request {
  return new Request(`${ORIGIN}/v1/public/detect`, {
    method: "POST",
    headers: headers ?? {
      "CF-Connecting-IP": "203.0.113.5",
      "User-Agent": "vitest/1.0",
      "Content-Type": "text/plain",
    },
    body: "x",
    cf: { country: "DE" },
  });
}

describe("fail-closed on missing rate-limit HMAC secret", () => {
  it("returns 503 when RATE_LIMIT_HMAC_KEY is unset (no origin call)", async () => {
    const resp = await worker.fetch(req(), envWithout("RATE_LIMIT_HMAC_KEY", undefined));
    expect(resp.status).toBe(503);
    expect(((await resp.json()) as { error: string }).error).toBe("service_unavailable");
    // No fetchMock interceptor was registered, so reaching the origin would have thrown.
  });

  it("returns 503 when RATE_LIMIT_HMAC_KEY is blank", async () => {
    const resp = await worker.fetch(req(), envWithout("RATE_LIMIT_HMAC_KEY", "   "));
    expect(resp.status).toBe(503);
  });
});

describe("fail-closed on missing client IP", () => {
  // If CF-Connecting-IP is absent (e.g. a mis-scoped inbound IP-strip Transform Rule), the
  // Worker must refuse rather than bucket every client under a shared "unknown" pseudonym,
  // which would collapse all traffic into one per-IP window and 429 the whole public API.
  it("returns 503 when CF-Connecting-IP is missing (no origin call)", async () => {
    const resp = await worker.fetch(
      req({ "User-Agent": "vitest/1.0", "Content-Type": "text/plain" }),
      testEnv as unknown as Env,
    );
    expect(resp.status).toBe(503);
    expect(((await resp.json()) as { error: string }).error).toBe("service_unavailable");
    // No fetchMock interceptor was registered, so reaching the origin would have thrown.
  });

  it("returns 503 when CF-Connecting-IP is blank", async () => {
    const resp = await worker.fetch(
      req({ "CF-Connecting-IP": "  ", "User-Agent": "vitest/1.0", "Content-Type": "text/plain" }),
      testEnv as unknown as Env,
    );
    expect(resp.status).toBe(503);
  });
});
