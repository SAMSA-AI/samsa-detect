"""OpenTelemetry instrumentation for samsa-detect.

Mirrors daku-main's setup_app_instrumentation (app/api/application.py) but tags
spans with service.name=samsa-detect so Grafana/Tempo can isolate detection
traffic (ARCHITECTURE.md section 8.1).

Instrumentation is enabled ONLY when an OTLP endpoint is configured AND the
environment is not "local". The k8s overlays intentionally ship the endpoint
unset until ops wires a reachable collector (see the overlays' configmap comments),
so in the default scaffold deployment this is a clean no-op.

No-PII guarantee (Code Measure 2.1, ARCHITECTURE.md section 8.1 / 8.5)
---------------------------------------------------------------------
The FastAPI/ASGI auto-instrumentation records HTTP request attributes on the
server span. By default those include the client IP (``net.peer.ip`` /
``client.address``), the User-Agent (``http.user_agent`` /
``user_agent.original``), and the full request URL *including the query string*
(``http.url`` / ``url.full`` / ``url.query`` / ``http.target``). The public
detection service must never export that PII, even once ops follows the
README/configmap steps to enable tracing. We therefore wrap the OTLP exporter
in a redacting exporter that drops those attribute keys and strips the query
string from URL attributes before any span leaves the process. Tracing still
works fully; only the PII-bearing attributes are removed. This mirrors the
no-PII scrubbing the Sentry init applies (app/sentry_config.py).
"""

from collections.abc import Mapping, Sequence
from urllib.parse import urlsplit, urlunsplit

import structlog
from fastapi import FastAPI

from app.settings import get_settings

logger = structlog.stdlib.get_logger(__name__)

# Span attribute keys that carry client PII (IP, User-Agent) and must never be
# exported. Covers both the old (``http.*`` / ``net.*``) and new (stable/
# incubating ``client.*`` / ``user_agent.*`` / ``network.*``) OpenTelemetry HTTP
# semantic conventions, since the instrumentation may emit either set depending
# on the OTEL_SEMCONV_STABILITY_OPT_IN mode.
_PII_DROP_KEYS = frozenset(
    {
        # User-Agent
        "http.user_agent",
        "user_agent.original",
        # Client / peer IP
        "net.peer.ip",
        "net.sock.peer.addr",
        "client.address",
        "network.peer.address",
        "http.client_ip",
        # Server/host can echo a Host header; not needed for a single service.
        "http.host",
        "server.address",
        "http.server_name",
        # Raw target/query carry the query string verbatim.
        "http.target",
        "url.query",
    }
)

# URL-bearing attributes whose value must be kept (the path is useful for
# tracing) but stripped of any query string / fragment that can hold PII.
_URL_REDACT_KEYS = frozenset({"http.url", "url.full"})

_Scalar = str | bool | int | float
AttrValue = _Scalar | Sequence[str] | Sequence[bool] | Sequence[int] | Sequence[float]


def _strip_query(url: str) -> str:
    """Return ``url`` with its query string and fragment removed."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def redact_pii_attributes(attributes: Mapping[str, AttrValue] | None) -> dict[str, AttrValue]:
    """Return a copy of ``attributes`` with PII removed.

    Drops client IP / User-Agent / raw-target keys entirely and strips the query
    string (and fragment) from URL-bearing keys. Non-PII attributes (method,
    status code, route, ...) are preserved unchanged.
    """
    redacted: dict[str, AttrValue] = {}
    for key, value in (attributes or {}).items():
        if key in _PII_DROP_KEYS:
            continue
        if key in _URL_REDACT_KEYS and isinstance(value, str):
            redacted[key] = _strip_query(value)
        else:
            redacted[key] = value
    return redacted


def setup_instrumentation(app: FastAPI) -> None:
    """Configure OpenTelemetry tracing for the FastAPI app, if enabled."""
    settings = get_settings()

    if settings.ENVIRONMENT == "local" or not settings.OPENTELEMETRY_ENDPOINT:
        logger.info(
            "otel.skipped",
            reason="local environment or no OPENTELEMETRY_ENDPOINT configured",
        )
        return

    try:
        from opentelemetry import trace
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import (
            OTLPSpanExporter,
        )
        from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor

        resource = Resource.create(
            {
                "service.name": settings.SERVICE_NAME,
                "service.version": settings.VERSION,
                "deployment.environment": settings.ENVIRONMENT,
            },
        )

        endpoint = str(settings.OPENTELEMETRY_ENDPOINT)
        if not endpoint.startswith(("http://", "https://")):
            endpoint = f"http://{endpoint}"
        if not endpoint.rstrip("/").endswith("/v1/traces"):
            endpoint = f"{endpoint.rstrip('/')}/v1/traces"

        provider = TracerProvider(resource=resource)
        # Wrap the OTLP exporter so PII (client IP, User-Agent, URL query string)
        # is stripped from every span before it leaves the process.
        exporter = _RedactingSpanExporter(OTLPSpanExporter(endpoint=endpoint))
        provider.add_span_processor(BatchSpanProcessor(exporter))
        trace.set_tracer_provider(provider)

        FastAPIInstrumentor.instrument_app(app)
        logger.info("otel.configured", endpoint=endpoint, service=settings.SERVICE_NAME)
    except ImportError as exc:
        logger.warning("otel.unavailable", error=str(exc))
    except Exception as exc:  # noqa: BLE001 - never let observability break startup
        logger.error("otel.failed", error=str(exc))


try:  # The SDK is a hard dependency, but guard the import for the no-op path.
    from opentelemetry.attributes import BoundedAttributes
    from opentelemetry.sdk.trace import ReadableSpan
    from opentelemetry.sdk.trace.export import SpanExporter, SpanExportResult

    class _RedactingSpanExporter(SpanExporter):
        """SpanExporter decorator that strips PII attributes before delegating.

        Each span's attribute mapping is replaced with a redacted copy (PII keys
        dropped, URL query strings removed) prior to handing the batch to the
        wrapped exporter. Replacing the whole mapping avoids ``BoundedAttributes``'
        immutable ``__delitem__`` (deletion raises ``TypeError``).
        """

        def __init__(self, inner: SpanExporter) -> None:
            self._inner = inner

        def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
            for span in spans:
                span._attributes = BoundedAttributes(  # noqa: SLF001 - intentional redaction
                    attributes=redact_pii_attributes(span._attributes),  # noqa: SLF001
                )
            return self._inner.export(spans)

        def shutdown(self) -> None:
            self._inner.shutdown()

        def force_flush(self, timeout_millis: int = 30000) -> bool:
            force_flush = getattr(self._inner, "force_flush", None)
            if force_flush is None:
                return True
            return force_flush(timeout_millis)

except ImportError:  # pragma: no cover - SDK always present in deployments
    _RedactingSpanExporter = None  # type: ignore[assignment,misc]
