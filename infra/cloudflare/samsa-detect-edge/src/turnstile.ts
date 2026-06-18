// Suspicious-traffic detection + Cloudflare Turnstile verification (SAM-161 / E5.3).
//
// Bot Fight Mode itself is a zone-level dashboard toggle that challenges known bot patterns
// at the edge; it does NOT feed request.cf.botManagement.score to the Worker. So:
//   - The score path is consulted ONLY when request.cf.botManagement.score is present, which
//     requires Bot Management / Super Bot Fight on the zone (see README OPS-TODO). We make no
//     claim that Bot Fight Mode alone provides the score.
//   - A heuristic fallback (missing/empty User-Agent) is always available.
//
// When suspicious and no valid Turnstile token is present, the caller returns a 403 challenge.
// The token is read from the request HEADER (never the body) to preserve the no-body-read
// guarantee, and verified server-side against TURNSTILE_SECRET.
import { TURNSTILE_SITEVERIFY_URL, TURNSTILE_TOKEN_HEADER } from "./config";
import type { Env } from "./types";

/**
 * Decide whether a request looks suspicious.
 *
 * Trusted score signal first (only when Cloudflare populated it), then the empty-UA
 * heuristic. Neither the score nor the User-Agent is logged.
 */
export function isSuspicious(request: Request, env: Env): boolean {
  const cf = (request as { cf?: IncomingRequestCfProperties }).cf;
  const score = cf?.botManagement?.score;
  if (typeof score === "number") {
    const threshold = Number(env.BOT_SCORE_SUSPICION_THRESHOLD);
    if (Number.isFinite(threshold) && score <= threshold) return true;
  }
  // Heuristic fallback: a missing or empty User-Agent is a conservative bot signal.
  const ua = request.headers.get("User-Agent");
  return !ua || ua.trim() === "";
}

/** Whether the challenge path is enabled (operator may disable via the var). */
export function challengeEnabled(env: Env): boolean {
  return env.SUSPICION_REQUIRE_TURNSTILE !== "false";
}

/** Read the Turnstile token from the request header (never the body). */
export function getTurnstileToken(request: Request): string | null {
  return request.headers.get(TURNSTILE_TOKEN_HEADER);
}

interface SiteverifyResponse {
  success: boolean;
}

/**
 * Verify a Turnstile token against Cloudflare's siteverify endpoint. Returns false when the
 * secret is unset (fail-closed) or the token does not validate. The connecting IP is
 * intentionally NOT sent to siteverify (no-PII); Cloudflare validates the token alone.
 */
export async function verifyTurnstileToken(token: string, env: Env): Promise<boolean> {
  if (!env.TURNSTILE_SECRET) return false;
  const body = new FormData();
  body.append("secret", env.TURNSTILE_SECRET);
  body.append("response", token);
  // Fail closed on any transient error (timeout, non-2xx, non-JSON body) so a flaky
  // siteverify cannot turn a challenged request into a 500; the caller returns 403.
  try {
    const resp = await fetch(TURNSTILE_SITEVERIFY_URL, { method: "POST", body });
    if (!resp.ok) return false;
    const data = (await resp.json()) as SiteverifyResponse;
    return data.success === true;
  } catch {
    return false;
  }
}
