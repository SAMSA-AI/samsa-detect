// Cloudflare Worker fronting detect.samsa.ai (SAM-161 / E5.3).
//
// Orchestrates: CORS preflight -> best-effort body-size reject -> per-IP rate limit ->
// system rate limit -> suspicious-traffic Turnstile challenge -> sanitized verbatim forward.
//
// NO-PII (Code Measure 2.1): the request body is never read for logging; only a coarse
// region bucket is forwarded; IP/User-Agent are never logged or persisted. The per-IP rate
// limiter keys on an HMAC pseudonym of the IP (secret-salted, day-rotated), not the raw IP.
import { LIMITS, REGION_BUCKET_HEADER } from "./config";
import { logDecision } from "./logging";
import { RateLimiterDO } from "./rate-limit";
import { resolveRegionBucket } from "./region";
import {
  challengeRequired,
  corsPreflight,
  forbidden,
  misconfigured,
  payloadTooLarge,
  rateLimited,
  withCors,
} from "./responses";
import { buildOriginRequest } from "./sanitize";
import {
  challengeEnabled,
  getTurnstileToken,
  isSuspicious,
  verifyTurnstileToken,
} from "./turnstile";
import type { Env, RateLimitKind, RateLimitResult, RegionBucket } from "./types";

export { RateLimiterDO };

/** Hex-encode an ArrayBuffer. */
function toHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Compute the per-IP Durable Object name: HMAC-SHA256(secret, ip + ":" + dayKey).
 * Secret-salted (not brute-forceable without RATE_LIMIT_HMAC_KEY) and day-rotated
 * (unlinkable across days). The raw IP is never used as a DO name or logged.
 *
 * The caller MUST verify the secret is present before calling this (see fetch); an empty
 * salt would defeat the no-PII pseudonym contract, so we fail closed rather than degrade.
 */
async function perIpDoName(ip: string, secret: string): Promise<string> {
  const dayKey = new Date().toISOString().slice(0, 10); // UTC YYYY-MM-DD
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(`${ip}:${dayKey}`));
  return toHex(sig);
}

/** Ask a rate-limiter DO to increment + check the given windows (in order). */
async function checkLimiter(
  env: Env,
  doName: string,
  kinds: RateLimitKind[],
): Promise<RateLimitResult> {
  const id = env.RATE_LIMITER.idFromName(doName);
  const stub = env.RATE_LIMITER.get(id);
  const resp = await stub.fetch("https://rate-limiter.internal/check", {
    method: "POST",
    body: JSON.stringify({ kinds }),
  });
  return (await resp.json()) as RateLimitResult;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const region: RegionBucket | null = resolveRegionBucket(request);

    // 1. CORS preflight.
    if (request.method === "OPTIONS") return corsPreflight();

    // 2. Best-effort body-size reject (front-line). The origin's streaming middleware is
    //    authoritative for chunked / missing Content-Length bodies. Never reads the body.
    const contentLength = request.headers.get("Content-Length");
    if (contentLength !== null && Number(contentLength) > LIMITS.MAX_BODY_BYTES) {
      logDecision(env, { event: "body_too_large", region, decision: "too_large", status: 413 });
      return payloadTooLarge(LIMITS.MAX_BODY_BYTES);
    }

    // Fail closed if the rate-limit HMAC salt is missing/blank: an empty salt would make the
    // per-IP pseudonym brute-forceable, breaking the no-PII contract. Refuse rather than
    // degrade. (Operator sets RATE_LIMIT_HMAC_KEY via `wrangler secret put`; see OPS-TODO.)
    const hmacKey = env.RATE_LIMIT_HMAC_KEY;
    if (!hmacKey || hmacKey.trim() === "") {
      logDecision(env, { event: "misconfigured_no_hmac_key", region, decision: "blocked", status: 503 });
      return misconfigured();
    }

    // 3. Per-IP rate limit FIRST (minute then day). On breach, return WITHOUT touching the
    //    global counter so an abusive IP cannot exhaust the system budget for others.
    //
    //    Fail closed if CF-Connecting-IP is absent rather than bucketing every client under a
    //    shared "unknown" pseudonym: a single shared DO would collapse all traffic into one
    //    30/min + 1000/day window and 429 the whole public API. Cloudflare always populates
    //    this header on the inbound request to the Worker; its absence means a misconfigured
    //    deployment (e.g. an inbound-scoped IP-strip Transform Rule that should instead be
    //    scoped to the Worker->origin subrequest, see README OPS-TODO #6), so we refuse loudly.
    const ip = request.headers.get("CF-Connecting-IP");
    if (!ip || ip.trim() === "") {
      logDecision(env, { event: "misconfigured_no_client_ip", region, decision: "blocked", status: 503 });
      return misconfigured();
    }
    const ipDoName = await perIpDoName(ip, hmacKey);
    const ipResult = await checkLimiter(env, ipDoName, ["minute", "day"]);
    if (!ipResult.allowed) {
      logDecision(env, {
        event: "rate_limited_ip",
        region,
        decision: "rate_limited",
        limitKind: ipResult.kind,
        status: 429,
      });
      return rateLimited(ipResult.retryAfter);
    }

    // 4. Suspicious-traffic Turnstile challenge BEFORE the global limiter. A challenged or
    //    failed-token request never reaches the origin, so it must not spend the shared
    //    __system__ budget: otherwise a burst of distinct empty-UA / low-score requests
    //    (each passing the per-IP check) could exhaust the 100 rps system window and 429
    //    legitimate clients without a single forward. Only requests that clear this gate
    //    advance the global counter (step 5).
    if (challengeEnabled(env) && isSuspicious(request, env)) {
      const token = getTurnstileToken(request);
      if (!token) {
        logDecision(env, { event: "challenge_required", region, decision: "challenge", status: 403 });
        return challengeRequired(env.TURNSTILE_SITEKEY);
      }
      const ok = await verifyTurnstileToken(token, env);
      if (!ok) {
        logDecision(env, { event: "turnstile_failed", region, decision: "blocked", status: 403 });
        return forbidden("turnstile_failed");
      }
    }

    // 5. System rate limit (global per-second), reached only by forward-eligible requests
    //    (passed the per-IP check and any required challenge).
    const sysResult = await checkLimiter(env, "__system__", ["second"]);
    if (!sysResult.allowed) {
      logDecision(env, {
        event: "rate_limited_system",
        region,
        decision: "rate_limited",
        limitKind: sysResult.kind,
        status: 429,
      });
      return rateLimited(sysResult.retryAfter);
    }

    // 6. Sanitize + forward. The origin response body + headers are preserved verbatim
    //    (ARCH 13.2); we only ADD permissive CORS, because the Worker strips the browser
    //    Origin header (no-PII) so the origin's own CORS middleware cannot echo it.
    const originRequest = buildOriginRequest(request, env.ORIGIN_URL, region);
    const originResponse = await fetch(originRequest);
    logDecision(env, {
      event: "forwarded",
      region,
      decision: "forwarded",
      status: originResponse.status,
    });
    return withCors(originResponse);
  },
};

// Re-exported so the no-body-logging test can assert the forwarded header constant.
export { REGION_BUCKET_HEADER };
