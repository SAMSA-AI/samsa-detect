// AC #4: the Worker never reads or logs the request body (nor the IP / User-Agent).
//
// Unit style: we invoke the Worker handler directly with an env we construct, so the
// __TEST_LOG_SINK array is the exact object the handler writes to (with SELF.fetch the
// Worker runs in a separate isolate and the array would not be shared). The real DO binding
// is borrowed from the test env.
import { env as testEnv, fetchMock } from "cloudflare:test";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import worker from "../src/index";
import type { DecisionLog, Env } from "../src/types";

const ORIGIN = "https://origin.test";
const SECRET_BODY = "TOP-SECRET-UPLOAD-BYTES-1234567890";
const CLIENT_IP = "203.0.113.55";
const CLIENT_UA = "secret-user-agent/9.9";

let sink: DecisionLog[];

function workerEnv(): Env {
  // Spread the real bindings (DO namespace + vars/secrets) and attach our inspection sink.
  return { ...(testEnv as unknown as Env), __TEST_LOG_SINK: sink };
}

beforeAll(() => {
  fetchMock.activate();
  fetchMock.disableNetConnect();
});

beforeEach(() => {
  sink = [];
});

afterEach(() => {
  fetchMock.assertNoPendingInterceptors();
});

describe("no-body-logging (Code Measure 2.1)", () => {
  it("forwards the body intact and logs no body/IP/UA", async () => {
    let originSawBody = "";
    fetchMock
      .get(ORIGIN)
      .intercept({ path: "/", method: "POST" })
      .reply(200, (opts: { body?: unknown }) => {
        originSawBody = String(opts.body ?? "");
        return "ok";
      });

    const request = new Request(`${ORIGIN}/`, {
      method: "POST",
      headers: {
        "CF-Connecting-IP": CLIENT_IP,
        "User-Agent": CLIENT_UA,
        "Content-Type": "text/plain",
      },
      body: SECRET_BODY,
      cf: { country: "DE" },
    });
    const resp = await worker.fetch(request, workerEnv());
    expect(resp.status).toBe(200);

    // (a) The Worker forwarded the body verbatim (it did not consume it for logging).
    expect(originSawBody).toBe(SECRET_BODY);

    // (b) Nothing logged contains the body, the client IP, or the User-Agent.
    expect(sink.length).toBeGreaterThan(0);
    const serialized = JSON.stringify(sink);
    expect(serialized).not.toContain(SECRET_BODY);
    expect(serialized).not.toContain(CLIENT_IP);
    expect(serialized).not.toContain(CLIENT_UA);

    // The forwarded log entry carries only the closed shape (event/region/decision/status).
    const forwarded = sink.find((e) => e.decision === "forwarded");
    expect(forwarded).toBeDefined();
    expect(Object.keys(forwarded!).sort()).toEqual(
      ["decision", "event", "region", "status"].sort(),
    );
    expect(forwarded!.region).toBe("eu");
  });
});
