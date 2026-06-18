import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useDetection } from "~/composables/useDetection";

// `useRuntimeConfig` is auto-imported from tests/nuxt-shims (detectApiBase: "" =>
// same-origin relative `/v1/public/detect`).

function jsonResponse(status: number, body: unknown, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

function file(name = "img.png", type = "image/png") {
  return new File([new Uint8Array([1, 2, 3])], name, { type });
}

const fetchMock = vi.fn();

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("useDetection HTTP mapping", () => {
  it("200 -> success with the parsed ARCH 8.3 response", async () => {
    const payload = {
      request_id: "abc",
      detected: "samsa",
      techniques: [{ type: "metadata", result: "samsa", confidence: "high" }],
      external_verification: { c2pa: "https://verify.contentauthenticity.org" },
      result_pdf_url: null,
      responded_at: "2026-08-15T12:35:01Z",
    };
    fetchMock.mockResolvedValue(jsonResponse(200, payload));
    const d = useDetection();
    await d.detect(file());
    expect(d.status.value).toBe("success");
    expect(d.result.value?.detected).toBe("samsa");
    expect(fetchMock).toHaveBeenCalledWith("/v1/public/detect", expect.objectContaining({ method: "POST" }));
  });

  it("400 -> error_malformed", async () => {
    fetchMock.mockResolvedValue(jsonResponse(400, { detail: "x" }));
    const d = useDetection();
    await d.detect(file());
    expect(d.status.value).toBe("error");
    expect(d.errorKey.value).toBe("error_malformed");
  });

  it("413 -> error_too_large", async () => {
    fetchMock.mockResolvedValue(jsonResponse(413, { detail: "x" }));
    const d = useDetection();
    await d.detect(file());
    expect(d.errorKey.value).toBe("error_too_large");
  });

  it("415 -> error_unsupported", async () => {
    fetchMock.mockResolvedValue(jsonResponse(415, { detail: "x" }));
    const d = useDetection();
    await d.detect(file());
    expect(d.errorKey.value).toBe("error_unsupported");
  });

  it("429 -> error_rate_limited and captures Retry-After", async () => {
    fetchMock.mockResolvedValue(jsonResponse(429, { error: "rate_limited" }, { "Retry-After": "42" }));
    const d = useDetection();
    await d.detect(file());
    expect(d.errorKey.value).toBe("error_rate_limited");
    expect(d.retryAfter.value).toBe(42);
  });

  it("503 -> error_unavailable and captures Retry-After", async () => {
    fetchMock.mockResolvedValue(jsonResponse(503, { detail: "x" }, { "Retry-After": "7" }));
    const d = useDetection();
    await d.detect(file());
    expect(d.errorKey.value).toBe("error_unavailable");
    expect(d.retryAfter.value).toBe(7);
  });

  it("network throw -> error_network", async () => {
    fetchMock.mockRejectedValue(new TypeError("Failed to fetch"));
    const d = useDetection();
    await d.detect(file());
    expect(d.status.value).toBe("error");
    expect(d.errorKey.value).toBe("error_network");
  });

  it("unexpected status -> error_generic", async () => {
    fetchMock.mockResolvedValue(jsonResponse(418, {}));
    const d = useDetection();
    await d.detect(file());
    expect(d.errorKey.value).toBe("error_generic");
  });
});

describe("useDetection Turnstile challenge flow", () => {
  it("403 challenge_required -> status challenge + sitekey captured (retains the file)", async () => {
    fetchMock.mockResolvedValue(jsonResponse(403, { error: "challenge_required", sitekey: "0xKEY" }));
    const d = useDetection();
    await d.detect(file());
    expect(d.status.value).toBe("challenge");
    expect(d.challengeSitekey.value).toBe("0xKEY");
    expect(d.inChallenge.value).toBe(true);
  });

  it("403 turnstile_failed -> status challenge_failed", async () => {
    fetchMock.mockResolvedValue(jsonResponse(403, { error: "turnstile_failed" }));
    const d = useDetection();
    await d.detect(file());
    expect(d.status.value).toBe("challenge_failed");
    expect(d.errorKey.value).toBe("challenge_failed");
    expect(d.inChallenge.value).toBe(true);
  });

  it("resubmission after challenge sends cf-turnstile-response and reuses the retained file", async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(403, { error: "challenge_required", sitekey: "0xKEY" }));
    const d = useDetection();
    const original = file("retained.png");
    await d.detect(original);
    expect(d.status.value).toBe("challenge");

    const payload = {
      request_id: "abc",
      detected: "unknown",
      techniques: [],
      external_verification: {},
      result_pdf_url: null,
      responded_at: "2026-08-15T12:35:01Z",
    };
    fetchMock.mockResolvedValueOnce(jsonResponse(200, payload));
    // Resubmit with ONLY the token (no file arg) — proves the original File was retained
    // across the challenge and reused without re-selection.
    await d.detect(undefined, "tok-123");

    expect(d.status.value).toBe("success");
    const secondCall = fetchMock.mock.calls[1];
    expect(secondCall[1].headers["cf-turnstile-response"]).toBe("tok-123");
    const sentBody = secondCall[1].body as FormData;
    const sent = sentBody.get("file") as File;
    // The original File's bytes are reused, but its real name is NOT forwarded (no-PII):
    // a constant filename is always sent regardless of the user's local filename.
    expect(sent.name).toBe("upload");
  });

  it("sends a constant filename, never the user's real filename (no-PII)", async () => {
    fetchMock.mockResolvedValue(
      jsonResponse(200, {
        request_id: "abc",
        detected: "unknown",
        techniques: [],
        external_verification: {},
        result_pdf_url: null,
        responded_at: "2026-08-15T12:35:01Z",
      }),
    );
    const d = useDetection();
    await d.detect(file("Jane Doe — case 12345.png"));
    const sentBody = fetchMock.mock.calls[0][1].body as FormData;
    const sent = sentBody.get("file") as File;
    expect(sent.name).toBe("upload");
    expect(sent.name).not.toContain("Jane Doe");
  });

  it("clears the retained file on a terminal (non-challenge) error (no-retention)", async () => {
    // 503 is terminal with a retry-after, but there is no in-app resubmit that needs the
    // File, so it must not linger in memory. A subsequent file-less detect() must error
    // (no retained file) rather than silently re-uploading the previous file.
    fetchMock.mockResolvedValueOnce(jsonResponse(503, { detail: "x" }, { "Retry-After": "7" }));
    const d = useDetection();
    await d.detect(file());
    expect(d.errorKey.value).toBe("error_unavailable");

    fetchMock.mockClear();
    await d.detect(); // no file, no token
    expect(d.status.value).toBe("error");
    expect(d.errorKey.value).toBe("error_generic");
    expect(fetchMock).not.toHaveBeenCalled(); // nothing re-sent: the file was dropped
  });

  it("reset() clears all state including the retained file", async () => {
    fetchMock.mockResolvedValue(jsonResponse(403, { error: "challenge_required", sitekey: "0xKEY" }));
    const d = useDetection();
    await d.detect(file());
    d.reset();
    expect(d.status.value).toBe("idle");
    expect(d.challengeSitekey.value).toBeNull();
    expect(d.result.value).toBeNull();
  });
});
