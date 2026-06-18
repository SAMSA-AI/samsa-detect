// Shared types for the samsa-detect edge Worker (SAM-161 / E5.3).

/** Worker environment bindings. Mirrors wrangler.jsonc vars + secrets + the DO binding. */
export interface Env {
  /** Durable Object namespace holding the rate-limit counters. */
  RATE_LIMITER: DurableObjectNamespace;

  // Vars (see wrangler.jsonc).
  /** Origin the Worker forwards sanitized requests to. */
  ORIGIN_URL: string;
  /** Public Turnstile sitekey returned to clients that must solve a challenge. */
  TURNSTILE_SITEKEY: string;
  /** Bot score (1-99) at or below which traffic is treated as suspicious. */
  BOT_SCORE_SUSPICION_THRESHOLD: string;
  /** "true" to challenge suspicious traffic without a valid Turnstile token. */
  SUSPICION_REQUIRE_TURNSTILE: string;
  /** Deployment environment label (preview / production / test). */
  ENVIRONMENT: string;

  // Secrets (set via `wrangler secret put`; absent in some local runs).
  /** Turnstile siteverify secret. */
  TURNSTILE_SECRET?: string;
  /** High-entropy salt for the per-IP Durable Object pseudonym. */
  RATE_LIMIT_HMAC_KEY?: string;

  /**
   * Test-only log sink. Production never sets this; the no-PII logger writes here when
   * present so tests can assert the logged fields never contain PII. NOT a PII channel:
   * the logger only ever passes the closed DecisionLog shape.
   */
  __TEST_LOG_SINK?: DecisionLog[];
}

/** Coarse region bucket forwarded to the origin. Never a raw country code or IP. */
export type RegionBucket = "eu" | "us" | "other";

/** Which rate-limit window a check concerns. */
export type RateLimitKind = "minute" | "day" | "second";

/** Result of a rate-limit check against the Durable Object. */
export interface RateLimitResult {
  allowed: boolean;
  /** Seconds the client should wait before retrying (the breached window's period). */
  retryAfter: number;
  /** The limit for the breached/checked window. */
  limit: number;
  /** Requests remaining in the current window (>= 0). */
  remaining: number;
  /** The window that decided the result. */
  kind: RateLimitKind;
}

/**
 * The ONLY shape the logger accepts. By construction it cannot carry a request body,
 * client IP, User-Agent, URL, headers, or any other PII field (the no-PII contract,
 * Code of Practice Measure 2.1).
 */
export interface DecisionLog {
  event: string;
  /** Coarse region bucket only (never a country code or IP). */
  region: RegionBucket | null;
  decision: "allow" | "rate_limited" | "challenge" | "blocked" | "forwarded" | "too_large";
  /** Present only for rate_limited decisions. */
  limitKind?: RateLimitKind;
  /** HTTP status the Worker returned (or the forwarded origin status). */
  status: number;
}
