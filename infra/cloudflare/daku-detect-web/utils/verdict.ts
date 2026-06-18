// Technique-aware verdict presentation.
//
// The top-level `detected` value alone is NOT enough to choose the result copy: per the
// orchestrator (daku/daku-detect/app/detection/orchestrator.py:_derive_verdict),
// `detected="samsa"` arises from EITHER a Trusted, allowlisted C2PA Samsa manifest OR
// (when no manifest is present) a watermark-only hit. The lean-on-C2PA posture means
// these must read differently: a verified Content Credential is authoritative, whereas a
// watermark-only signal is corroboration where the metadata may have been stripped.
//
// resolveVerdictKey collapses (detected, metadata.result, any-watermark-samsa) into a
// single presentation key used for the heading, explanation, and status icon. Pure +
// unit-tested for every case (tests/unit/verdict.test.ts).

import type { DetectResponse, Technique } from "~/types/detection";
import { isMetadataTechnique, isWatermarkTechnique } from "~/types/detection";

/** The distinct result presentations the UI renders. */
export type VerdictKey =
  | "samsa_signed" // detected=samsa via verified C2PA Samsa manifest (authoritative)
  | "samsa_watermark" // detected=samsa via watermark only (no Content Credential found)
  | "non_samsa_tampered" // a Content Credential is present but tampered/invalid
  | "non_samsa_other" // validly signed, but not by Samsa
  | "unknown"; // no Samsa provenance detected (NOT a claim the content is non-AI)

/** "ok" pairs with a positive (samsa) icon, "warn" / "neutral" with non-positive icons. */
export type VerdictTone = "ok" | "warn" | "neutral";

export interface ResolvedVerdict {
  key: VerdictKey;
  tone: VerdictTone;
}

function metadataResult(techniques: Technique[]): string | null {
  const meta = techniques.find(isMetadataTechnique);
  return meta ? meta.result : null;
}

function anyWatermarkSamsa(techniques: Technique[]): boolean {
  return techniques.some((t) => isWatermarkTechnique(t) && t.result === "samsa");
}

/**
 * Derive the presentation key + tone from the full response. Deliberately does not throw
 * on unexpected enum combinations — it falls back to the safest neutral copy so a future
 * backend enum addition degrades gracefully rather than crashing the UI.
 */
export function resolveVerdict(response: DetectResponse): ResolvedVerdict {
  const meta = metadataResult(response.techniques);

  if (response.detected === "samsa") {
    // Authoritative path: a verified Samsa Content Credential.
    if (meta === "samsa") return { key: "samsa_signed", tone: "ok" };
    // Otherwise the verdict came from a watermark hit with no (or non-Samsa) manifest.
    if (anyWatermarkSamsa(response.techniques)) {
      return { key: "samsa_watermark", tone: "ok" };
    }
    // Defensive: detected=samsa with neither a Samsa manifest nor a watermark hit
    // should not happen, but present it as the (still-positive) watermark copy.
    return { key: "samsa_watermark", tone: "ok" };
  }

  if (response.detected === "non_samsa") {
    if (meta === "tampered") return { key: "non_samsa_tampered", tone: "warn" };
    return { key: "non_samsa_other", tone: "neutral" };
  }

  // detected === "unknown"
  return { key: "unknown", tone: "neutral" };
}

/** Convenience: just the key (used widely in templates/tests). */
export function resolveVerdictKey(response: DetectResponse): VerdictKey {
  return resolveVerdict(response).key;
}
