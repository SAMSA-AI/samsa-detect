// Suspicious-traffic Turnstile challenge + verification. siteverify and the origin are
// mocked; no live Cloudflare calls.
import { env, SELF, fetchMock } from "cloudflare:test";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { TURNSTILE_SITEVERIFY_URL } from "../src/config";

const ORIGIN = "https://origin.test";
const SITEVERIFY = new URL(TURNSTILE_SITEVERIFY_URL);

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

function mockOriginOnce(): void {
  fetchMock.get(ORIGIN).intercept({ path: "/", method: "POST" }).reply(200, "ok");
}

function mockSiteverify(success: boolean): void {
  fetchMock
    .get(SITEVERIFY.origin)
    .intercept({ path: SITEVERIFY.pathname, method: "POST" })
    .reply(200, { success });
}

/** Suspicious-by-empty-UA request (no botManagement needed). */
function suspiciousReq(token?: string): Request {
  const headers: Record<string, string> = {
    "CF-Connecting-IP": "203.0.113.30",
    "Content-Type": "text/plain",
    // No User-Agent -> suspicious heuristic fires.
  };
  if (token) headers["cf-turnstile-response"] = token;
  return new Request(`${ORIGIN}/`, {
    method: "POST",
    headers,
    body: "x",
    cf: { country: "DE" },
  });
}

describe("Turnstile suspicious-traffic challenge", () => {
  it("suspicious (empty UA) with no token -> 403 challenge_required with sitekey", async () => {
    const resp = await SELF.fetch(suspiciousReq());
    expect(resp.status).toBe(403);
    const body = (await resp.json()) as { error: string; sitekey: string };
    expect(body.error).toBe("challenge_required");
    expect(body.sitekey).toBe(env.TURNSTILE_SITEKEY);
  });

  it("suspicious via low bot score with no token -> 403 challenge_required", async () => {
    const resp = await SELF.fetch(
      new Request(`${ORIGIN}/`, {
        method: "POST",
        headers: { "CF-Connecting-IP": "203.0.113.31", "User-Agent": "ua/1.0", "Content-Type": "text/plain" },
        body: "x",
        cf: { country: "DE", botManagement: { score: 5 } },
      }),
    );
    expect(resp.status).toBe(403);
    expect(((await resp.json()) as { error: string }).error).toBe("challenge_required");
  });

  it("suspicious with a valid token -> forwarded to origin (200)", async () => {
    mockSiteverify(true);
    mockOriginOnce();
    const resp = await SELF.fetch(suspiciousReq("good-token"));
    expect(resp.status).toBe(200);
  });

  it("suspicious with an invalid token -> 403 turnstile_failed", async () => {
    mockSiteverify(false);
    const resp = await SELF.fetch(suspiciousReq("bad-token"));
    expect(resp.status).toBe(403);
    expect(((await resp.json()) as { error: string }).error).toBe("turnstile_failed");
  });

  it("fails closed (403, not 500) when siteverify errors / returns non-JSON", async () => {
    // siteverify returns a 500 with a non-JSON body: verifyTurnstileToken must swallow it and
    // return false so the Worker fails closed with 403 rather than throwing a 500.
    fetchMock
      .get(SITEVERIFY.origin)
      .intercept({ path: SITEVERIFY.pathname, method: "POST" })
      .reply(500, "upstream boom");
    const resp = await SELF.fetch(suspiciousReq("token-during-outage"));
    expect(resp.status).toBe(403);
    expect(((await resp.json()) as { error: string }).error).toBe("turnstile_failed");
  });

  it("non-suspicious (present UA, high score) -> forwarded without a challenge", async () => {
    mockOriginOnce();
    const resp = await SELF.fetch(
      new Request(`${ORIGIN}/`, {
        method: "POST",
        headers: { "CF-Connecting-IP": "203.0.113.32", "User-Agent": "good-ua/1.0", "Content-Type": "text/plain" },
        body: "x",
        cf: { country: "DE", botManagement: { score: 95 } },
      }),
    );
    expect(resp.status).toBe(200);
  });
});
