"""Minimal sync Supabase client for the no-PII detection-request audit insert.

Mirrors daku-main's app/services/supabase.get_supabase_client() shape (a cached
``create_client(URL, SERVICE_ROLE_KEY)``) without importing daku-main (the samsa-detect
isolation rule). The service-role key is required because the
``compliance_detection_requests`` table has RLS with a "service role bypass" policy
(migration 20260509000001_compliance_phase1.sql); an anon/authenticated client would be
denied.

When ``SUPABASE_URL`` or ``SUPABASE_SERVICE_ROLE_KEY`` is unset (e.g. local dev without
DB config), :func:`get_supabase_client` returns ``None`` and the caller treats the audit
write as a logged no-op -- the detection RESULT is always still returned.
"""

from __future__ import annotations

from functools import lru_cache
from typing import TYPE_CHECKING

import structlog

from app.settings import get_settings

if TYPE_CHECKING:
    from supabase import Client

logger = structlog.stdlib.get_logger(__name__)


@lru_cache(maxsize=1)
def get_supabase_client() -> "Client | None":
    """Return a cached service-role Supabase client, or None when unconfigured."""
    settings = get_settings()
    url = settings.SUPABASE_URL
    key = settings.SUPABASE_SERVICE_ROLE_KEY
    if not url or not key:
        logger.info("supabase.disabled", reason="SUPABASE_URL/SERVICE_ROLE_KEY not set")
        return None

    try:
        from supabase import ClientOptions, create_client

        # Bound the PostgREST HTTP call so a hung/slow DB makes the blocking insert RETURN
        # (raising a timeout) rather than running forever in a worker thread. This is what
        # makes the audit write's worker thread reclaimable under a DB incident.
        options = ClientOptions(postgrest_client_timeout=settings.SUPABASE_REQUEST_TIMEOUT_SECONDS)
        return create_client(url, key, options=options)
    except Exception as exc:  # noqa: BLE001 - never let client init break the request
        logger.error("supabase.init_failed", error_type=type(exc).__name__)
        return None


__all__ = ["get_supabase_client"]
