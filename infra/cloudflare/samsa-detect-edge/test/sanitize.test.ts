// No-PII forwarding: the origin request carries no PII headers, only the computed coarse
// region bucket (from the trusted request.cf.country, NOT the spoofable inbound header).
import { env, SELF, fetchMock } from "cloudflare:test";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { EDGE_MARKER_HEADER, EDGE_MARKER_VALUE, REGION_BUCKET_HEADER } from "../src/config";
import { buildOriginRequest, originResolveHost, resolveForwardUrl } from "../src/sanitize";

const ORIGIN = "https://origin.test";

const FORBIDDEN_HEADERS = [
  "user-agent",
  "cookie",
  "authorization",
  "cf-connecting-ip",
  "x-forwarded-for",
  "forwarded",
  "x-real-ip",
  "true-client-ip",
  "referer",
  "cf-ipcountry",
];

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

function captureOriginHeaders(): { get: () => Record<string, string> } {
  let captured: Record<string, string> = {};
  fetchMock
    .get(ORIGIN)
    .intercept({ path: "/", method: "POST" })
    .reply(200, (opts: { headers?: Record<string, string> | Headers }) => {
      captured = {};
      const h = opts.headers;
      if (h instanceof Headers) {
        h.forEach((v, k) => (captured[k.toLowerCase()] = v));
      } else if (h) {
        for (const [k, v] of Object.entries(h)) captured[k.toLowerCase()] = String(v);
      }
      return "ok";
    });
  return { get: () => captured };
}

describe("origin request sanitization (Code Measure 2.1)", () => {
  it("strips all PII headers, sets X-Samsa-Region-Bucket from cf.country, keeps the body", async () => {
    const cap = captureOriginHeaders();

    const resp = await SELF.fetch(
      new Request(`${ORIGIN}/`, {
        method: "POST",
        headers: {
          "User-Agent": "vitest/1.0",
          Cookie: "session=abc",
          Authorization: "Bearer secret",
          "CF-Connecting-IP": "203.0.113.7",
          "X-Forwarded-For": "203.0.113.7",
          Forwarded: "for=203.0.113.7",
          "X-Real-IP": "203.0.113.7",
          "True-Client-IP": "203.0.113.7",
          Referer: "https://evil.example",
          // A spoofed inbound bucket/country must be ignored in favour of cf.country.
          "X-Samsa-Region-Bucket": "us",
          "CF-IPCountry": "US",
          "Content-Type": "text/plain",
        },
        body: "payload-bytes",
        cf: { country: "DE" },
      }),
    );
    expect(resp.status).toBe(200);

    const headers = cap.get();
    for (const forbidden of FORBIDDEN_HEADERS) {
      expect(headers[forbidden], `origin must not receive ${forbidden}`).toBeUndefined();
    }
    // Region bucket is computed from cf.country=DE -> "eu", NOT the spoofed inbound "us".
    expect(headers[REGION_BUCKET_HEADER.toLowerCase()]).toBe("eu");
    // The safe Content-Type is preserved.
    expect(headers["content-type"]).toBe("text/plain");
    // The origin subrequest carries the edge marker so the IP-strip Transform Rule can match
    // the origin hop only (README OPS-TODO #6), never the inbound browser request.
    expect(headers[EDGE_MARKER_HEADER.toLowerCase()]).toBe(EDGE_MARKER_VALUE);
  });

  it("forwards no region bucket when cf.country is absent", async () => {
    const cap = captureOriginHeaders();
    const resp = await SELF.fetch(
      new Request(`${ORIGIN}/`, {
        method: "POST",
        headers: { "CF-Connecting-IP": "203.0.113.7", "User-Agent": "vitest/1.0", "Content-Type": "text/plain" },
        body: "x",
        cf: {},
      }),
    );
    expect(resp.status).toBe(200);
    expect(cap.get()[REGION_BUCKET_HEADER.toLowerCase()]).toBeUndefined();
  });

  it("preserves the inbound path and query when forwarding to the origin", async () => {
    // The detect endpoint is POST /v1/public/detect, not the origin root. Intercept the
    // specific path+query and assert the origin received it (a root intercept would 404).
    let originSawPath = "";
    fetchMock
      .get(ORIGIN)
      .intercept({ path: "/v1/public/detect?foo=bar", method: "POST" })
      .reply(200, (opts: { path?: string }) => {
        originSawPath = String(opts.path ?? "");
        return "ok";
      });
    const resp = await SELF.fetch(
      new Request(`${ORIGIN}/v1/public/detect?foo=bar`, {
        method: "POST",
        headers: { "CF-Connecting-IP": "203.0.113.7", "User-Agent": "vitest/1.0", "Content-Type": "text/plain" },
        body: "x",
        cf: { country: "DE" },
      }),
    );
    expect(resp.status).toBe(200);
    expect(originSawPath).toBe("/v1/public/detect?foo=bar");
  });

  it("cannot escape the configured origin via a protocol-relative (//) inbound path", async () => {
    // A `//evil.example/...` inbound path must NOT be treated as protocol-relative and
    // forwarded to evil.example. With net-connect disabled, an escape would throw on the
    // unmocked host; instead the request must stay on the configured origin (origin.test)
    // with the leading slashes collapsed to a single one.
    let originSawPath = "";
    fetchMock
      .get(ORIGIN)
      .intercept({ path: "/evil.example/v1", method: "POST" })
      .reply(200, (opts: { path?: string }) => {
        originSawPath = String(opts.path ?? "");
        return "ok";
      });
    const resp = await SELF.fetch(
      new Request(`${ORIGIN}//evil.example/v1`, {
        method: "POST",
        headers: { "CF-Connecting-IP": "203.0.113.7", "User-Agent": "vitest/1.0", "Content-Type": "text/plain" },
        body: "x",
        cf: { country: "DE" },
      }),
    );
    expect(resp.status).toBe(200);
    expect(originSawPath).toBe("/evil.example/v1");
  });
});

describe("resolveForwardUrl keeps the public host (Host-routed ingress) and is escape-safe (unit)", () => {
  it("keeps the inbound public host + path so the ingress Host matches", () => {
    // The forward URL carries the PUBLIC host (Cloudflare sets the subrequest Host from the
    // URL and ignores a manual Host header); resolveOverride directs the actual connection.
    const url = resolveForwardUrl(new Request("https://detect.samsa.ai/v1/public/detect?x=1"));
    expect(url).toBe("https://detect.samsa.ai/v1/public/detect?x=1");
    expect(new URL(url).host).toBe("detect.samsa.ai");
  });

  it("never coerces to another host via a protocol-relative (//) path", () => {
    const url = resolveForwardUrl(new Request("https://detect.samsa.ai//evil.example/v1"));
    // Host MUST remain the inbound public host, never evil.example.
    expect(new URL(url).host).toBe("detect.samsa.ai");
    expect(new URL(url).pathname).toBe("/evil.example/v1");
  });

  it("originResolveHost extracts the connection target host from ORIGIN_URL", () => {
    expect(originResolveHost("https://origin-detect.samsa.ai")).toBe("origin-detect.samsa.ai");
    expect(originResolveHost("https://lb.internal:8443/base")).toBe("lb.internal");
  });

  it("buildOriginRequest fetches the public host and sets cf.resolveOverride to the origin", () => {
    const req = buildOriginRequest(
      new Request("https://detect.samsa.ai/v1/public/detect", { method: "POST", body: "x" }),
      "https://origin-detect.samsa.ai",
      "eu",
    );
    // Fetched URL host = public host so the ingress Host matches.
    expect(new URL(req.url).host).toBe("detect.samsa.ai");
    // Connection is redirected to the configured origin via resolveOverride.
    expect((req.cf as { resolveOverride?: string }).resolveOverride).toBe("origin-detect.samsa.ai");
    expect(req.headers.get(REGION_BUCKET_HEADER)).toBe("eu");
    // The edge marker is set so the IP-strip Transform Rule matches the origin hop only.
    expect(req.headers.get(EDGE_MARKER_HEADER)).toBe(EDGE_MARKER_VALUE);
  });
});
