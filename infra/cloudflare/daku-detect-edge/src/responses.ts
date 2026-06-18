// Response builders for the edge Worker (SAM-161 / E5.3).
//
// The detection API is public and unauthenticated (ARCH 13.2), so responses carry permissive
// CORS matching the existing detect/download Workers. No response ever echoes PII.

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, cf-turnstile-response",
};

function json(
  body: unknown,
  status: number,
  extraHeaders: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...CORS_HEADERS, "Content-Type": "application/json", ...extraHeaders },
  });
}

/** CORS preflight. */
export function corsPreflight(): Response {
  return new Response(null, {
    status: 204,
    headers: { ...CORS_HEADERS, "Access-Control-Max-Age": "86400" },
  });
}

/**
 * Return a copy of an origin response with permissive CORS headers added, preserving the
 * origin's status, body, and all of its headers verbatim (ARCH 13.2). Needed because the
 * Worker strips the browser `Origin` header from the sanitized origin request (no-PII), so
 * the origin's own CORS middleware cannot echo it; without this, successful detection
 * responses would lack CORS even though the Worker's 4xx/429 responses include it.
 */
export function withCors(response: Response): Response {
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(CORS_HEADERS)) headers.set(k, v);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

/** 429 with the mandatory Retry-After header (ARCH 4.5 / failure-mode row). */
export function rateLimited(retryAfter: number): Response {
  return json(
    { error: "rate_limited", retryAfter },
    429,
    { "Retry-After": String(retryAfter) },
  );
}

/** 403 instructing the client to solve a Turnstile challenge and resubmit with a token. */
export function challengeRequired(sitekey: string): Response {
  return json({ error: "challenge_required", sitekey }, 403);
}

/** 403 for a failed Turnstile verification. */
export function forbidden(reason: string): Response {
  return json({ error: reason }, 403);
}

/** 413 best-effort body-too-large reject (the origin enforces the authoritative cap). */
export function payloadTooLarge(maxBytes: number): Response {
  return json({ error: "payload_too_large", maxBytes }, 413);
}

/** 503 when the Worker is misconfigured (e.g. the rate-limit HMAC secret is unset). The
 *  response body deliberately does not disclose which binding is missing. */
export function misconfigured(): Response {
  return json({ error: "service_unavailable" }, 503);
}
