// Region bucketing at the edge (SAM-161 / E5.3).
//
// The Worker computes the coarse `eu | us | other` bucket from the TRUSTED Cloudflare
// signal `request.cf.country` ONLY -- never the inbound CF-IPCountry header, which a client
// can spoof. Only the coarse bucket is forwarded to the origin (via X-Samsa-Region-Bucket);
// the raw country code and the client IP are never forwarded or logged (Code Measure 2.1).
//
// The EU/EEA + US sets are kept in sync with the origin's authoritative mapping at
// samsa-detect/app/detection/region.py (region_bucket_from_country). If one changes, change
// both.
import type { RegionBucket } from "./types";

// EU-27 + EEA (Iceland, Liechtenstein, Norway). ISO-3166-1 alpha-2, uppercase.
const EU_EEA = new Set<string>([
  // EU-27
  "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR",
  "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL",
  "PL", "PT", "RO", "SK", "SI", "ES", "SE",
  // EEA (non-EU)
  "IS", "LI", "NO",
]);

const US = new Set<string>(["US"]);

/**
 * Map a trusted Cloudflare country code to the coarse bucket.
 *
 * Returns null when the country is absent/unknown so no bucket is forwarded (the origin
 * then records a NULL region_bucket rather than guessing). Cloudflare emits "XX" / "T1"
 * for unresolved or Tor traffic; those map to null as well. Mirrors the origin contract.
 */
export function regionBucketFromCountry(
  country: string | null | undefined,
): RegionBucket | null {
  if (!country) return null;
  const code = country.trim().toUpperCase();
  if (!code || code === "XX" || code === "T1") return null;
  if (EU_EEA.has(code)) return "eu";
  if (US.has(code)) return "us";
  return "other";
}

/**
 * Resolve the coarse region bucket for a request using ONLY the trusted
 * `request.cf.country` signal. Never reads the inbound CF-IPCountry header.
 */
export function resolveRegionBucket(request: Request): RegionBucket | null {
  // `cf` is populated by Cloudflare in production and injected by the test harness.
  const cf = (request as { cf?: IncomingRequestCfProperties }).cf;
  return regionBucketFromCountry(cf?.country);
}
