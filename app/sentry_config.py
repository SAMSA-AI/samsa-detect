"""Sentry initialisation for samsa-detect.

This is deliberately SEPARATE from daku-main's app/core/sentry.py. daku-main runs
with send_default_pii=True; the public detection service must NOT capture PII
(Code Measure 2.1, ARCHITECTURE.md section 8.1 / 8.5), so this init enforces a
hard no-PII posture:

  * send_default_pii=False (hard-clamped: never read from config, always False),
  * request bodies never captured (max_request_body_size="never"),
  * local variables excluded from stack traces (include_local_variables=False),
  * before_send / before_send_transaction scrubbers that strip request headers
    (User-Agent, X-Forwarded-For, ...), query strings, cookies, env, user, and
    PII-bearing span attributes (client.address, http.query, url.full, and any
    http.request.header.* / http.response.header.*).

Every event and transaction is tagged with service.name=samsa-detect (SAM-163 / E5.5)
so Grafana/Tempo/Sentry can isolate detection traffic; the tag is injected in the
before_send hooks (so it survives across scopes) and also set on the default scope
after init. The DSN is read from the service-specific SAMSA_DETECT_SENTRY_DSN env var
(falling back to the legacy SENTRY_DSN alias); traces_sample_rate is read from
settings (default 0.1). When no DSN is set (the default in the scaffold), init_sentry
is a no-op.
"""

from typing import Any

import structlog

from app.settings import get_settings

logger = structlog.stdlib.get_logger(__name__)

# Keys carrying request-level PII that must never leave the process.
_PII_EVENT_REQUEST_KEYS = (
    "headers",
    "data",
    "query_string",
    "cookies",
    "env",
)

# Span data attributes that can carry client IP / URL / query PII.
_PII_SPAN_DATA_KEYS = (
    "client.address",
    "http.query",
    "url.full",
    "url.query",
    "http.fragment",
    "server.address",
)

_PII_SPAN_PREFIXES = (
    "http.request.header.",
    "http.response.header.",
)


def _scrub_request(event: dict[str, Any]) -> None:
    """Remove PII-bearing fields from an event's request context, in place."""
    request = event.get("request")
    if isinstance(request, dict):
        for key in _PII_EVENT_REQUEST_KEYS:
            request.pop(key, None)
    # Never attach user identity (IP, id, email).
    event.pop("user", None)


def _scrub_spans(event: dict[str, Any]) -> None:
    """Remove PII-bearing span data attributes from a transaction event."""
    for span in event.get("spans", []) or []:
        data = span.get("data")
        if isinstance(data, dict):
            for key in list(data.keys()):
                if key in _PII_SPAN_DATA_KEYS or key.startswith(_PII_SPAN_PREFIXES):
                    data.pop(key, None)
    contexts = event.get("contexts")
    if isinstance(contexts, dict):
        trace = contexts.get("trace")
        if isinstance(trace, dict):
            data = trace.get("data")
            if isinstance(data, dict):
                for key in list(data.keys()):
                    if key in _PII_SPAN_DATA_KEYS or key.startswith(_PII_SPAN_PREFIXES):
                        data.pop(key, None)


# Sentry tag carried by every event/transaction so observability backends can
# isolate detection traffic (SAM-163 / E5.5). Mirrors the OTel service.name resource
# attribute set in app/otel.py.
_SERVICE_NAME_TAG = "service.name"


def _tag_service(event: dict[str, Any]) -> None:
    """Stamp the service.name tag on an event, in place.

    Injected from the before_send hooks so the tag is present regardless of which
    scope captured the event (the after-init set_tag only covers the default scope).
    """
    tags = event.setdefault("tags", {})
    if isinstance(tags, dict):
        tags[_SERVICE_NAME_TAG] = get_settings().SERVICE_NAME


def _before_send(event: dict[str, Any], hint: dict[str, Any]) -> dict[str, Any]:
    """Scrub PII from error/message events and tag service.name before sending."""
    _scrub_request(event)
    _tag_service(event)
    return event


def _before_send_transaction(event: dict[str, Any], hint: dict[str, Any]) -> dict[str, Any]:
    """Scrub PII from transaction events and tag service.name before sending."""
    _scrub_request(event)
    _scrub_spans(event)
    _tag_service(event)
    return event


def init_sentry() -> bool:
    """Initialise Sentry with a hard no-PII posture. No-op when no DSN is set.

    Returns:
        True if Sentry was initialised, False otherwise.
    """
    settings = get_settings()
    dsn = settings.sentry_dsn
    if not dsn:
        return False

    try:
        import sentry_sdk
        from sentry_sdk.integrations.fastapi import FastApiIntegration
        from sentry_sdk.integrations.starlette import StarletteIntegration

        if sentry_sdk.is_initialized():
            return False

        sentry_sdk.init(
            dsn=dsn,
            environment=settings.ENVIRONMENT,
            release=settings.VERSION,
            server_name=settings.SERVICE_NAME,
            # Hard no-PII requirement for the public detection service. Passed as a
            # LITERAL False, never read from config: the SENTRY_SEND_DEFAULT_PII
            # ConfigMap key documents/pins the posture but can never flip PII on.
            send_default_pii=False,
            # Never capture request bodies (defends against future upload endpoints).
            max_request_body_size="never",
            # Keep stack-trace local variables out of events (may hold request data).
            include_local_variables=False,
            # Read from deploy-time config (k8s ConfigMap) so the rate is config-as-code.
            traces_sample_rate=settings.SENTRY_TRACES_SAMPLE_RATE,
            integrations=[
                StarletteIntegration(transaction_style="endpoint"),
                FastApiIntegration(transaction_style="endpoint"),
            ],
            # Belt-and-braces scrubbers for headers (UA, XFF), query, cookies, env,
            # user, and PII-bearing span attributes; also stamps the service.name tag.
            before_send=_before_send,
            before_send_transaction=_before_send_transaction,
        )
        # Tag the default scope so synchronously-captured events carry service.name
        # even before a before_send hook runs (the hooks cover all other scopes).
        sentry_sdk.set_tag(_SERVICE_NAME_TAG, settings.SERVICE_NAME)
        logger.info("sentry.configured", service=settings.SERVICE_NAME)
        return True
    except ImportError as exc:
        logger.warning("sentry.unavailable", error=str(exc))
        return False
    except Exception as exc:  # noqa: BLE001 - never let Sentry break startup
        logger.error("sentry.failed", error=str(exc))
        return False
