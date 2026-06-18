import { describe, expect, it } from "vitest";
import type { DetectResponse } from "~/types/detection";
import { resolveVerdict, resolveVerdictKey } from "~/utils/verdict";

// Builds a minimal ARCH 8.3 response with the given metadata/watermark results.
function makeResponse(opts: {
  detected: DetectResponse["detected"];
  metadataResult?: "samsa" | "non_samsa" | "absent" | "tampered";
  watermarkResult?: "samsa" | "absent" | "low_confidence";
}): DetectResponse {
  const techniques: DetectResponse["techniques"] = [];
  if (opts.metadataResult) {
    techniques.push({ type: "metadata", result: opts.metadataResult, confidence: "high" });
  }
  if (opts.watermarkResult) {
    techniques.push({ type: "watermark", result: opts.watermarkResult, confidence: "high" });
  }
  return {
    request_id: "test-id",
    detected: opts.detected,
    techniques,
    external_verification: { c2pa: "https://verify.contentauthenticity.org" },
    result_pdf_url: null,
    responded_at: "2026-08-15T12:35:01Z",
  };
}

describe("resolveVerdict (technique-aware presentation)", () => {
  it("detected=samsa with a verified C2PA Samsa manifest => samsa_signed (authoritative)", () => {
    const r = makeResponse({ detected: "samsa", metadataResult: "samsa", watermarkResult: "absent" });
    expect(resolveVerdict(r)).toEqual({ key: "samsa_signed", tone: "ok" });
  });

  it("detected=samsa via watermark only (no manifest) => samsa_watermark, NOT samsa_signed", () => {
    const r = makeResponse({ detected: "samsa", metadataResult: "absent", watermarkResult: "samsa" });
    const resolved = resolveVerdict(r);
    expect(resolved.key).toBe("samsa_watermark");
    expect(resolved.key).not.toBe("samsa_signed");
    expect(resolved.tone).toBe("ok");
  });

  it("the two samsa paths produce DISTINCT presentation keys", () => {
    const signed = resolveVerdictKey(
      makeResponse({ detected: "samsa", metadataResult: "samsa", watermarkResult: "absent" }),
    );
    const watermark = resolveVerdictKey(
      makeResponse({ detected: "samsa", metadataResult: "absent", watermarkResult: "samsa" }),
    );
    expect(signed).not.toBe(watermark);
  });

  it("detected=non_samsa with a tampered manifest => non_samsa_tampered (warn)", () => {
    const r = makeResponse({ detected: "non_samsa", metadataResult: "tampered" });
    expect(resolveVerdict(r)).toEqual({ key: "non_samsa_tampered", tone: "warn" });
  });

  it("detected=non_samsa with another signer => non_samsa_other (neutral)", () => {
    const r = makeResponse({ detected: "non_samsa", metadataResult: "non_samsa" });
    expect(resolveVerdict(r)).toEqual({ key: "non_samsa_other", tone: "neutral" });
  });

  it("detected=unknown => unknown (neutral)", () => {
    const r = makeResponse({ detected: "unknown", metadataResult: "absent", watermarkResult: "absent" });
    expect(resolveVerdict(r)).toEqual({ key: "unknown", tone: "neutral" });
  });

  it("degrades safely when detected=samsa but no positive signal is present", () => {
    const r = makeResponse({ detected: "samsa", metadataResult: "absent" });
    // Defensive fallback: still a positive (watermark) presentation, no throw.
    expect(resolveVerdict(r).tone).toBe("ok");
  });
});
