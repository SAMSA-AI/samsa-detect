// Build the sanitized origin request (SAM-161 / E5.3).
//
// NO-PII forwarding (Code Measure 2.1): rather than passing the inbound request through, we
// construct a fresh Request from a minimal SAFE-HEADER ALLOWLIST and forward only the body
// stream (verbatim, unread) plus the Worker-computed coarse region bucket.
//
// IMPORTANT: this allowlist is defense-in-depth. Cloudflare re-adds CF-Connecting-IP (and may
// add X-Forwarded-For / True-Client-IP) on the edge->origin hop AFTER the Worker runs; that is
// stripped by a request-header Transform Rule that matches the X-Samsa-Edge marker this Worker
// sets on the origin subrequest (README OPS-TODO #6), which Worker code cannot do. Matching the
// marker (not http.host) ensures the rule fires ONLY on the origin hop, so the inbound
// browser request keeps CF-Connecting-IP for the Worker to read.
import { EDGE_MARKER_HEADER, EDGE_MARKER_VALUE, REGION_BUCKET_HEADER } from "./config";
import type { RegionBucket } from "./types";

// Only these inbound headers are copied to the origin. The detect endpoint is a multipart
// upload, so Content-Type (with its boundary) is required. Content-Length is intentionally
// NOT copied: the runtime derives correct framing from the forwarded body stream.
const SAFE_REQUEST_HEADERS = ["content-type", "accept"];

/**
 * Resolve the URL the Worker fetches for forwarding. The URL keeps the inbound request's
 * scheme + PUBLIC HOST (e.g. https://detect.samsa.ai) and pathname + query; the actual origin
 * to connect to is supplied separately via `cf.resolveOverride` (see buildOriginRequest).
 *
 * Why the public host (not ORIGIN_URL's host) in the URL: Cloudflare sets the subrequest
 * `Host` to match the fetch URL and ignores a manually-set `Host` header (verified, CF docs),
 * and the nginx ingress routes by `Host` (overlays under k8s/samsa-detect match
 * detect.samsa.ai / preview-detect.samsa.ai). Keeping the public host in the URL makes the
 * ingress match; `resolveOverride` redirects the connection to the origin without changing
 * the Host or looping back through the Worker route.
 *
 * SECURITY: built by MUTATING a URL initialized from the inbound request (assigning
 * `.pathname` / `.search`), never by string concatenation into the URL constructor, and the
 * host is always the inbound public host, so it can never be coerced to another origin.
 */
export function resolveForwardUrl(request: Request): string {
  const incoming = new URL(request.url);
  const target = new URL(incoming.origin); // scheme + public host only
  target.pathname = incoming.pathname.replace(/^\/+/, "/"); // collapse leading slashes
  target.search = incoming.search;
  return target.toString();
}

/** The connection target host (where the subrequest actually goes) from the configured base. */
export function originResolveHost(originBase: string): string {
  return new URL(originBase).hostname;
}

/**
 * Construct the sanitized origin request.
 *
 * - Fetches the inbound public-host URL with the path/query preserved, and routes the
 *   connection to ORIGIN_URL's host via `cf.resolveOverride` so the origin sees the public
 *   Host (ingress matches) while the bytes go to the configured origin. The override host
 *   must be a proxied record in the same Cloudflare zone (see README OPS-TODO #5).
 * - Forwards the body stream verbatim (never read by the Worker).
 * - Copies only allowlisted headers.
 * - Sets X-Samsa-Region-Bucket to the coarse bucket (only when non-null). This custom header
 *   is not a CF-* header, so Cloudflare does not strip it on the origin hop.
 * - Sets the X-Samsa-Edge marker so the required visitor-IP strip Transform Rule (README
 *   OPS-TODO #6) can match the origin subrequest ONLY, never the inbound browser request
 *   (which would otherwise lose CF-Connecting-IP before the Worker reads it).
 * - Drops everything else, including User-Agent, Cookie, Authorization, and all
 *   IP/forwarding headers, plus any spoofed inbound region/country header.
 */
export function buildOriginRequest(
  request: Request,
  originBase: string,
  regionBucket: RegionBucket | null,
): Request {
  const headers = new Headers();
  for (const name of SAFE_REQUEST_HEADERS) {
    const value = request.headers.get(name);
    if (value !== null) headers.set(name, value);
  }
  if (regionBucket !== null) headers.set(REGION_BUCKET_HEADER, regionBucket);
  headers.set(EDGE_MARKER_HEADER, EDGE_MARKER_VALUE);

  return new Request(resolveForwardUrl(request), {
    method: request.method,
    headers,
    body: request.body,
    redirect: "manual",
    // Connect to the configured origin host while keeping the public Host from the URL.
    cf: { resolveOverride: originResolveHost(originBase) },
  });
}
