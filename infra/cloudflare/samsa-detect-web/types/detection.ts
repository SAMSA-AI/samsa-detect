// Types for the detection API response and the edge Worker challenge bodies.
//
// The DetectResponse shape mirrors the backend pydantic contract EXACTLY
// (the origin app's app/api/detect/schemas.py, following ARCHITECTURE.md section 8.3).
// The enums below are kept verbatim so the UI renders "literally per ARCHITECTURE 8.3".

/** Top-level verdict. C2PA-authoritative (orchestrator._derive_verdict). */
export type DetectedVerdict = "samsa" | "unknown" | "non_samsa";

/** Categorical confidence for every technique. */
export type Confidence = "high" | "medium" | "low";

/** Result of the authoritative C2PA-metadata technique. */
export type MetadataResult = "samsa" | "non_samsa" | "absent" | "tampered";

/** Result of a best-effort watermark technique (corroboration only). */
export type WatermarkResult = "samsa" | "absent" | "low_confidence";

/** Layperson-readable summary of a verified C2PA manifest (ARCH 8.3). */
export interface ManifestSummary {
  claim_generator?: string | null;
  digital_source_type?: string | null;
  upstream_provider?: string | null;
  upstream_model?: string | null;
  timestamp?: string | null;
  assertions: string[];
}

/** The authoritative C2PA-metadata detection technique. */
export interface MetadataTechnique {
  type: "metadata";
  result: MetadataResult;
  confidence: Confidence;
  manifest?: ManifestSummary | null;
}

/** A watermark detection technique (best-effort corroboration only). */
export interface WatermarkTechnique {
  type: "watermark";
  result: WatermarkResult;
  confidence: Confidence;
  vendor_id?: string | null;
}

/** Discriminated union of the techniques the backend returns. */
export type Technique = MetadataTechnique | WatermarkTechnique;

/** Response envelope for POST /v1/public/detect (ARCHITECTURE.md section 8.3). */
export interface DetectResponse {
  request_id: string;
  detected: DetectedVerdict;
  techniques: Technique[];
  external_verification: Record<string, string>;
  result_pdf_url?: string | null;
  responded_at: string;
}

/**
 * The edge Worker (samsa-detect-edge/src/responses.ts) returns these JSON bodies with a
 * 403 status for suspicious traffic. They are NOT part of the ARCH 8.3 schema; the UI
 * uses `error` to switch into the Turnstile challenge flow.
 */
export interface EdgeChallengeBody {
  error: "challenge_required" | "turnstile_failed" | string;
  /** Present on `challenge_required`: the Turnstile widget sitekey to render. */
  sitekey?: string;
}

/** Type guard for the metadata technique. */
export function isMetadataTechnique(t: Technique): t is MetadataTechnique {
  return t.type === "metadata";
}

/** Type guard for a watermark technique. */
export function isWatermarkTechnique(t: Technique): t is WatermarkTechnique {
  return t.type === "watermark";
}
