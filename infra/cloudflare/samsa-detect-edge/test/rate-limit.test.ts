// Rate-limit threshold tests (ARCH 4.5). Drives the Worker via SELF.fetch with injected
// `cf` + per-request IPs, and asserts 429 + Retry-After at each window boundary.
import { env, SELF, fetchMock } from "cloudflare:test";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";

const ORIGIN = "https://origin.test";

beforeAll(() => {
  fetchMock.activate();
  fetchMock.disableNetConnect();
});

beforeEach(() => {
  (env as { __TEST_LOG_SINK?: unknown[] }).__TEST_LOG_SINK = [];
});

afterEach(() => {
  fetchMock.assertNoPendingInterceptors();
});

/** Mock the origin to always 200 so allowed requests resolve. `times` sets how many. */
function mockOrigin(times: number): void {
  for (let i = 0; i < times; i++) {
    fetchMock
      .get(ORIGIN)
      .intercept({ path: "/", method: "POST" })
      .reply(200, "ok");
  }
}

/** A POST from a given client IP with a present UA (so it is not flagged suspicious). */
function req(ip: string): Request {
  return new Request(`${ORIGIN}/`, {
    method: "POST",
    headers: { "CF-Connecting-IP": ip, "User-Agent": "vitest/1.0", "Content-Type": "text/plain" },
    body: "x",
    cf: { country: "DE" },
  });
}

describe("per-IP minute limit (30/min)", () => {
  it("allows 30 then 429s the 31st with Retry-After: 60", async () => {
    const ip = "203.0.113.10";
    mockOrigin(30);
    for (let i = 0; i < 30; i++) {
      const r = await SELF.fetch(req(ip));
      expect(r.status).toBe(200);
    }
    const blocked = await SELF.fetch(req(ip));
    expect(blocked.status).toBe(429);
    expect(blocked.headers.get("Retry-After")).toBe("60");
    const body = (await blocked.json()) as { error: string; retryAfter: number };
    expect(body.error).toBe("rate_limited");
    expect(body.retryAfter).toBe(60);
  });
});

describe("distinct IPs are independent", () => {
  it("a second IP is not affected by the first IP's minute limit", async () => {
    const ipA = "203.0.113.20";
    const ipB = "203.0.113.21";
    mockOrigin(31); // 30 for A + 1 for B
    for (let i = 0; i < 30; i++) await SELF.fetch(req(ipA));
    expect((await SELF.fetch(req(ipA))).status).toBe(429); // A blocked
    expect((await SELF.fetch(req(ipB))).status).toBe(200); // B fresh
  });
});

describe("per-IP day limit (1000/day)", () => {
  it("allows 1000 day-window hits then 429s the 1001st with Retry-After: 86400", async () => {
    // Driven at the Durable Object level: the day window does not roll within a test run, so
    // hitting only the "day" window 1001 times deterministically reaches the daily boundary
    // without needing to advance time across 1000 separate minute windows.
    const id = env.RATE_LIMITER.idFromName("day-window-test-ip");
    const stub = env.RATE_LIMITER.get(id);
    for (let i = 0; i < 1000; i++) {
      const r = await stub.fetch("https://rl.internal/check", {
        method: "POST",
        body: JSON.stringify({ kinds: ["day"] }),
      });
      const j = (await r.json()) as { allowed: boolean };
      expect(j.allowed).toBe(true);
    }
    const last = await stub.fetch("https://rl.internal/check", {
      method: "POST",
      body: JSON.stringify({ kinds: ["day"] }),
    });
    const blocked = (await last.json()) as { allowed: boolean; retryAfter: number; kind: string };
    expect(blocked.allowed).toBe(false);
    expect(blocked.kind).toBe("day");
    expect(blocked.retryAfter).toBe(86400);
  });
});

describe("all requested windows increment (no early-out skips the day counter)", () => {
  it("counts an over-minute request against the day window too", async () => {
    // Drive the per-IP DO with ["minute","day"] 31 times. The 31st is over the 30/min limit,
    // but the day counter must still reach 31 (so the day limit is enforced over attempts,
    // not just over allowed requests).
    const id = env.RATE_LIMITER.idFromName("window-increment-test");
    const stub = env.RATE_LIMITER.get(id);
    let lastJson: { allowed: boolean; kind: string } | undefined;
    for (let i = 0; i < 31; i++) {
      const r = await stub.fetch("https://rl.internal/check", {
        method: "POST",
        body: JSON.stringify({ kinds: ["minute", "day"] }),
      });
      lastJson = (await r.json()) as { allowed: boolean; kind: string };
    }
    // 31st request: minute breached (first in order), so the reported breach is "minute".
    expect(lastJson!.allowed).toBe(false);
    expect(lastJson!.kind).toBe("minute");

    // Now check only the day window: it should already be at 31 (the prior 31 requests all
    // incremented it). One more (32) is still under 1000, so it stays allowed but with
    // remaining reflecting 32 used.
    const dayCheck = await stub.fetch("https://rl.internal/check", {
      method: "POST",
      body: JSON.stringify({ kinds: ["day"] }),
    });
    const dayJson = (await dayCheck.json()) as { allowed: boolean; remaining: number; limit: number };
    expect(dayJson.allowed).toBe(true);
    expect(dayJson.remaining).toBe(dayJson.limit - 32); // 31 prior + this one
  });
});

describe("system limit (100/sec)", () => {
  it("allows 100 second-window hits then 429s the 101st with Retry-After: 1", async () => {
    // Driven at the Durable Object level for determinism: 100 full Worker round-trips can
    // straddle a wall-clock second boundary and reset the fixed 1s window mid-test. Hitting
    // only the "second" window 101 times in-process reaches the boundary deterministically.
    // (index.ts checks per-IP first then this system window via the "__system__" DO.)
    const id = env.RATE_LIMITER.idFromName("system-window-test");
    const stub = env.RATE_LIMITER.get(id);
    for (let i = 0; i < 100; i++) {
      const r = await stub.fetch("https://rl.internal/check", {
        method: "POST",
        body: JSON.stringify({ kinds: ["second"] }),
      });
      expect(((await r.json()) as { allowed: boolean }).allowed).toBe(true);
    }
    const last = await stub.fetch("https://rl.internal/check", {
      method: "POST",
      body: JSON.stringify({ kinds: ["second"] }),
    });
    const blocked = (await last.json()) as { allowed: boolean; retryAfter: number; kind: string };
    expect(blocked.allowed).toBe(false);
    expect(blocked.kind).toBe("second");
    expect(blocked.retryAfter).toBe(1);
  });
});
