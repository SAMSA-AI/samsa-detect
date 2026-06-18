"""Tests proving the OpenTelemetry exporter strips request PII from spans.

The FastAPI/ASGI auto-instrumentation records HTTP request attributes on the
server span: the client IP, the User-Agent, and the full request URL including
the query string. The public detection service must never export that PII (Code
Measure 2.1, ARCHITECTURE.md section 8.1 / 8.5), even once ops follows the
README/configmap steps to enable tracing.

These tests exercise the redaction at three levels, none of which need a network
or a real collector:

  1. ``redact_pii_attributes`` directly, over a synthetic attribute set covering
     both the old (``http.*`` / ``net.*``) and new (``client.*`` / ``url.*`` /
     ``user_agent.*``) OpenTelemetry HTTP semantic conventions;
  2. the ``_RedactingSpanExporter`` wrapper in a real SDK pipeline, asserting the
     in-memory exporter (the stand-in for the OTLP collector) never receives PII;
  3. the full instrumented FastAPI path: a TestClient request with a User-Agent
     header and a query string, asserting the exported server span is PII-free.
"""

from opentelemetry import trace
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from app.otel import _RedactingSpanExporter, redact_pii_attributes

SENTINEL_UA = "pii-probe-user-agent/9.9"
SENTINEL_IP = "203.0.113.7"
SENTINEL_QUERY = "secret=topsecret"
SENTINEL_PATH = "/v1/public/detect/health"

# Keys the ASGI/FastAPI instrumentation emits that carry client PII. Spread
# across both semconv generations so the guard does not silently regress if the
# stability opt-in mode changes.
_PII_KEYS = (
    "http.user_agent",
    "user_agent.original",
    "net.peer.ip",
    "net.sock.peer.addr",
    "client.address",
    "network.peer.address",
    "http.client_ip",
    "http.target",
    "url.query",
)


def _pii_attribute_set() -> dict[str, object]:
    return {
        "http.user_agent": SENTINEL_UA,
        "user_agent.original": SENTINEL_UA,
        "net.peer.ip": SENTINEL_IP,
        "net.sock.peer.addr": SENTINEL_IP,
        "client.address": SENTINEL_IP,
        "network.peer.address": SENTINEL_IP,
        "http.client_ip": SENTINEL_IP,
        "http.target": f"{SENTINEL_PATH}?{SENTINEL_QUERY}",
        "url.query": SENTINEL_QUERY,
        "http.url": f"https://detect.samsa.ai{SENTINEL_PATH}?{SENTINEL_QUERY}",
        "url.full": f"https://detect.samsa.ai{SENTINEL_PATH}?{SENTINEL_QUERY}",
        # Non-PII attributes that MUST survive redaction.
        "http.method": "POST",
        "http.status_code": 200,
        "http.route": SENTINEL_PATH,
    }


def _assert_no_pii(attributes: dict) -> None:
    for key in _PII_KEYS:
        assert key not in attributes, f"PII attribute {key!r} survived redaction"
    blob = repr(attributes)
    for sentinel in (SENTINEL_UA, SENTINEL_IP, SENTINEL_QUERY):
        assert sentinel not in blob, f"PII value {sentinel!r} leaked: {blob}"


def test_redact_pii_attributes_strips_ip_user_agent_and_query() -> None:
    redacted = redact_pii_attributes(_pii_attribute_set())

    _assert_no_pii(redacted)

    # URL-bearing attributes are kept but stripped of the query string.
    assert redacted["http.url"] == f"https://detect.samsa.ai{SENTINEL_PATH}"
    assert redacted["url.full"] == f"https://detect.samsa.ai{SENTINEL_PATH}"

    # Non-PII attributes are preserved unchanged.
    assert redacted["http.method"] == "POST"
    assert redacted["http.status_code"] == 200
    assert redacted["http.route"] == SENTINEL_PATH


def test_redact_pii_attributes_handles_none() -> None:
    assert redact_pii_attributes(None) == {}


def test_redacting_exporter_strips_pii_before_export() -> None:
    """A span carrying PII attributes reaches the collector fully redacted."""
    in_memory = InMemorySpanExporter()
    provider = TracerProvider(resource=Resource.create({"service.name": "samsa-detect"}))
    provider.add_span_processor(SimpleSpanProcessor(_RedactingSpanExporter(in_memory)))
    tracer = provider.get_tracer("test")

    with tracer.start_as_current_span("GET /health") as span:
        for key, value in _pii_attribute_set().items():
            span.set_attribute(key, value)

    provider.force_flush()

    exported = in_memory.get_finished_spans()
    assert len(exported) == 1
    attributes = dict(exported[0].attributes or {})

    _assert_no_pii(attributes)
    assert attributes["http.url"] == f"https://detect.samsa.ai{SENTINEL_PATH}"
    assert attributes["http.method"] == "POST"


def test_instrumented_request_exports_no_pii() -> None:
    """End-to-end: an instrumented request's server span carries no client PII."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    in_memory = InMemorySpanExporter()
    provider = TracerProvider(resource=Resource.create({"service.name": "samsa-detect"}))
    provider.add_span_processor(SimpleSpanProcessor(_RedactingSpanExporter(in_memory)))

    app = FastAPI()

    @app.get("/v1/public/detect/health")
    def _health() -> dict[str, str]:
        return {"status": "healthy"}

    FastAPIInstrumentor.instrument_app(app, tracer_provider=provider)
    try:
        client = TestClient(app)
        response = client.get(
            f"{SENTINEL_PATH}?{SENTINEL_QUERY}",
            headers={"User-Agent": SENTINEL_UA},
        )
        assert response.status_code == 200
        provider.force_flush()

        exported = in_memory.get_finished_spans()
        assert exported, "expected at least one exported span"

        for span in exported:
            _assert_no_pii(dict(span.attributes or {}))
    finally:
        FastAPIInstrumentor.uninstrument_app(app)
        # Reset the global tracer provider proxy so other tests are unaffected.
        trace._TRACER_PROVIDER = None  # noqa: SLF001
