// Rate-limit thresholds and request caps (single source of truth).
// Values come from ARCHITECTURE.md section 4.5.
import type { RateLimitKind } from "./types";

export const LIMITS = {
  /** 30 requests per IP per minute (ARCH 4.5). */
  PER_IP_PER_MINUTE: 30,
  /** 1000 requests per IP per day (ARCH 4.5). */
  PER_IP_PER_DAY: 1000,
  /** 100 requests per second across the whole system (ARCH 4.5). */
  SYSTEM_PER_SECOND: 100,
  /** 50 MiB body cap (ARCH 4.5). Best-effort Content-Length reject at the edge; the
   *  samsa-detect origin enforces the authoritative streaming cap. */
  MAX_BODY_BYTES: 50 * 1024 * 1024,
} as const;

/** Retry-After seconds returned for a breach of each window. */
export const RETRY_AFTER_SECONDS: Record<RateLimitKind, number> = {
  minute: 60,
  day: 86400,
  second: 1,
};

/** Custom header carrying the coarse region bucket to the origin. Not a CF-* header, so
 *  Cloudflare does not strip it on the origin hop (unlike CF-IPCountry to non-proxied
 *  origins). The origin reads it (with a CF-IPCountry fallback) in app/api/detect/views.py. */
export const REGION_BUCKET_HEADER = "X-Samsa-Region-Bucket";

/** Marker set ONLY on the Worker->origin subrequest. The required visitor-IP strip Transform
 *  Rule (README OPS-TODO #6) matches on this header (and removes it) so it fires only on the
 *  origin hop, never on the inbound browser->Worker request -- otherwise it would strip
 *  CF-Connecting-IP before the Worker reads it and the Worker would fail closed (503). */
export const EDGE_MARKER_HEADER = "X-Samsa-Edge";
export const EDGE_MARKER_VALUE = "1";

/** Turnstile token header. Read from the request header (never the body) to preserve the
 *  no-body-read guarantee. */
export const TURNSTILE_TOKEN_HEADER = "cf-turnstile-response";

/** Cloudflare Turnstile server-side verification endpoint. */
export const TURNSTILE_SITEVERIFY_URL =
  "https://challenges.cloudflare.com/turnstile/v0/siteverify";
