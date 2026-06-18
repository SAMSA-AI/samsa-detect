"""Region bucketing for the no-PII detection-request audit row.

ARCHITECTURE.md (sections 3.1.7, 5.2.1) records the coarse ``region_bucket`` ("eu" /
"us" / "other") derived at the Cloudflare edge. The edge Worker (SAM-161 / E5.3)
computes the bucket from the trusted ``request.cf.country`` and forwards only that
bucket in the custom ``X-Samsa-Region-Bucket`` header (preferred, and
deployment-independent because Cloudflare does not strip custom headers on the
Worker->origin hop, unlike ``CF-IPCountry`` to non-proxied origins). The endpoint
prefers that header (validated by ``region_bucket_from_header``) and falls back to the
legacy ``CF-IPCountry`` header (``region_bucket_from_country``) for backward
compatibility. Only the coarse bucket is ever persisted -- never the raw country code,
never the client IP, never the User-Agent (the hard no-PII rule, Code Measure 2.1).

The EU/EEA membership set is defined here (and mirrored at the edge in
``infra/cloudflare/samsa-detect-edge/src/region.ts``; keep the two in sync).
"""

from __future__ import annotations

# EU member states + EEA (Iceland, Liechtenstein, Norway). ISO-3166-1 alpha-2.
# The detection obligation is an EU-jurisdiction concern; EEA is bucketed with the
# EU because the same transparency expectations travel with the single market.
_EU_EEA_COUNTRIES = frozenset(
    {
        # EU-27
        "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR",
        "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL",
        "PL", "PT", "RO", "SK", "SI", "ES", "SE",
        # EEA (non-EU)
        "IS", "LI", "NO",
    }
)

_US_COUNTRIES = frozenset({"US"})


def region_bucket_from_country(country: str | None) -> str | None:
    """Map a CF-IPCountry 2-letter code to "eu" / "us" / "other".

    Returns ``None`` when the country is unknown/absent so the audit row records a
    NULL ``region_bucket`` rather than guessing. Cloudflare emits ``XX`` / ``T1`` for
    unresolved or Tor traffic; those map to ``None`` as well.
    """
    if not country:
        return None
    code = country.strip().upper()
    if not code or code in {"XX", "T1"}:
        return None
    if code in _EU_EEA_COUNTRIES:
        return "eu"
    if code in _US_COUNTRIES:
        return "us"
    return "other"


# The coarse buckets the edge Worker is permitted to forward. Any other value is rejected
# (returns None) so a client cannot inject an arbitrary region string.
_REGION_BUCKETS = frozenset({"eu", "us", "other"})


def region_bucket_from_header(value: str | None) -> str | None:
    """Validate the pre-coarsened bucket forwarded by the Cloudflare Worker.

    The edge Worker computes the coarse ``eu`` / ``us`` / ``other`` bucket from the trusted
    ``request.cf.country`` and forwards only that bucket in the ``X-Samsa-Region-Bucket``
    header (a custom header is not stripped on the Worker->origin hop, unlike ``CF-IPCountry``
    to non-proxied origins). This validates that value against the closed bucket set and
    returns ``None`` for anything absent or unrecognised, so a spoofed header cannot inject an
    arbitrary region. Only the coarse bucket is ever persisted (the raw country and client IP
    are never received here).
    """
    if not value:
        return None
    bucket = value.strip().lower()
    return bucket if bucket in _REGION_BUCKETS else None


__all__ = ["region_bucket_from_country", "region_bucket_from_header"]
