// ARCH 13.2: the Worker passes the origin response through verbatim (no header stripping,
// no body rewriting, including Content-Disposition).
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

describe("verbatim origin pass-through (ARCH 13.2)", () => {
  it("preserves origin status, body, and headers including Content-Disposition", async () => {
    const originBody = '{"detected":"samsa","request_id":"abc"}';
    fetchMock
      .get(ORIGIN)
      .intercept({ path: "/", method: "POST" })
      .reply(200, originBody, {
        headers: {
          "Content-Type": "application/json",
          "Content-Disposition": 'attachment; filename="result.json"',
          "X-Detect-Custom": "keep-me",
        },
      });

    const resp = await SELF.fetch(
      new Request(`${ORIGIN}/`, {
        method: "POST",
        headers: { "CF-Connecting-IP": "203.0.113.99", "User-Agent": "vitest/1.0", "Content-Type": "text/plain" },
        body: "x",
        cf: { country: "DE" },
      }),
    );

    expect(resp.status).toBe(200);
    expect(await resp.text()).toBe(originBody);
    expect(resp.headers.get("Content-Type")).toBe("application/json");
    expect(resp.headers.get("Content-Disposition")).toBe('attachment; filename="result.json"');
    expect(resp.headers.get("X-Detect-Custom")).toBe("keep-me");
    // CORS is ADDED to the forwarded success response (the Worker strips the browser Origin
    // header, so the origin's own CORS middleware cannot echo it).
    expect(resp.headers.get("Access-Control-Allow-Origin")).toBe("*");
  });
});
