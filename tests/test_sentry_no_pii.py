"""Tests proving the Sentry no-PII scrubbers strip request/transaction PII.

These exercise the before_send / before_send_transaction hooks directly with
synthetic Sentry events, so no real DSN or network is needed. They guard the hard
no-PII / no-retention requirement (Code Measure 2.1) for the path where ops enables
a SENTRY_DSN: even with send_default_pii=False, the Sentry ASGI integration would
otherwise attach request headers (User-Agent, X-Forwarded-For), query strings,
cookies, and body data.
"""

from sentry_sdk.integrations.fastapi import FastApiIntegration
from sentry_sdk.integrations.starlette import StarletteIntegration
from sentry_sdk.transport import Transport

from app.sentry_config import (
    _before_send,
    _before_send_transaction,
    init_sentry,
)

SENTINEL_UA = "pii-probe-user-agent/9.9"
SENTINEL_IP = "203.0.113.7"
SENTINEL_QUERY = "secret=topsecret"
SENTINEL_BODY = "uploaded-bytes-should-never-leave"
SENTINEL_COOKIE = "session=do-not-export"


def _event_with_pii() -> dict:
    return {
        "request": {
            "url": "https://detect.samsa.ai/v1/public/detect",
            "method": "POST",
            "headers": {"User-Agent": SENTINEL_UA, "X-Forwarded-For": SENTINEL_IP},
            "query_string": SENTINEL_QUERY,
            "data": SENTINEL_BODY,
            "cookies": SENTINEL_COOKIE,
            "env": {"REMOTE_ADDR": SENTINEL_IP},
        },
        "user": {"ip_address": SENTINEL_IP, "id": "user-123"},
    }


def _flatten(value: object) -> str:
    return repr(value)


def test_before_send_strips_request_pii() -> None:
    scrubbed = _before_send(_event_with_pii(), {})

    request = scrubbed.get("request", {})
    for key in ("headers", "query_string", "data", "cookies", "env"):
        assert key not in request
    assert "user" not in scrubbed

    blob = _flatten(scrubbed)
    for sentinel in (SENTINEL_UA, SENTINEL_IP, SENTINEL_QUERY, SENTINEL_BODY, SENTINEL_COOKIE):
        assert sentinel not in blob


def test_before_send_transaction_strips_request_and_span_pii() -> None:
    event = _event_with_pii()
    event["spans"] = [
        {
            "op": "http.server",
            "data": {
                "client.address": SENTINEL_IP,
                "http.query": SENTINEL_QUERY,
                "url.full": f"https://detect.samsa.ai/v1/public/detect?{SENTINEL_QUERY}",
                "http.request.header.user-agent": SENTINEL_UA,
                "http.request.header.x-forwarded-for": SENTINEL_IP,
                "http.method": "POST",  # non-PII, should remain
            },
        },
    ]
    event["contexts"] = {
        "trace": {
            "data": {
                "client.address": SENTINEL_IP,
                "http.request.header.user-agent": SENTINEL_UA,
                "http.method": "POST",
            },
        },
    }

    scrubbed = _before_send_transaction(event, {})

    span_data = scrubbed["spans"][0]["data"]
    assert "client.address" not in span_data
    assert "http.query" not in span_data
    assert "url.full" not in span_data
    assert "http.request.header.user-agent" not in span_data
    assert "http.request.header.x-forwarded-for" not in span_data
    # Non-PII attributes are preserved.
    assert span_data["http.method"] == "POST"

    trace_data = scrubbed["contexts"]["trace"]["data"]
    assert "client.address" not in trace_data
    assert "http.request.header.user-agent" not in trace_data
    assert trace_data["http.method"] == "POST"

    blob = _flatten(scrubbed)
    for sentinel in (SENTINEL_UA, SENTINEL_IP, SENTINEL_QUERY):
        assert sentinel not in blob


def test_init_sets_no_pii_options(monkeypatch) -> None:
    """init_sentry passes the hard no-PII options to sentry_sdk.init."""
    captured: dict = {}

    import sentry_sdk

    def fake_init(**kwargs):
        captured.update(kwargs)

    monkeypatch.setattr(sentry_sdk, "is_initialized", lambda: False)
    monkeypatch.setattr(sentry_sdk, "init", fake_init)
    monkeypatch.setattr(sentry_sdk, "set_tag", lambda *a, **k: None)

    from app import settings as settings_module

    monkeypatch.setattr(settings_module, "_settings", None)
    monkeypatch.delenv("SENTRY_DSN", raising=False)
    monkeypatch.setenv("SAMSA_DETECT_SENTRY_DSN", "https://examplePublicKey@o0.ingest.sentry.io/0")

    assert init_sentry() is True
    assert captured["send_default_pii"] is False
    assert captured["max_request_body_size"] == "never"
    assert captured["include_local_variables"] is False
    assert captured["traces_sample_rate"] == 0.1
    assert callable(captured["before_send"])
    assert callable(captured["before_send_transaction"])


def test_init_reads_traces_sample_rate_from_config(monkeypatch) -> None:
    """traces_sample_rate is read from deploy-time config (k8s ConfigMap)."""
    captured: dict = {}

    import sentry_sdk

    monkeypatch.setattr(sentry_sdk, "is_initialized", lambda: False)
    monkeypatch.setattr(sentry_sdk, "init", lambda **kwargs: captured.update(kwargs))
    monkeypatch.setattr(sentry_sdk, "set_tag", lambda *a, **k: None)

    from app import settings as settings_module

    monkeypatch.setattr(settings_module, "_settings", None)
    monkeypatch.delenv("SENTRY_DSN", raising=False)
    monkeypatch.setenv("SAMSA_DETECT_SENTRY_DSN", "https://examplePublicKey@o0.ingest.sentry.io/0")
    monkeypatch.setenv("SENTRY_TRACES_SAMPLE_RATE", "0.25")

    assert init_sentry() is True
    assert captured["traces_sample_rate"] == 0.25


def test_before_send_tags_service_name() -> None:
    """Every error/message event is tagged service.name=samsa-detect."""
    tagged = _before_send(_event_with_pii(), {})
    assert tagged["tags"]["service.name"] == "samsa-detect"


def test_before_send_transaction_tags_service_name() -> None:
    """Every transaction event is tagged service.name=samsa-detect."""
    tagged = _before_send_transaction({"type": "transaction"}, {})
    assert tagged["tags"]["service.name"] == "samsa-detect"


# --- DSN env-var resolution (AC1: own, service-specific Sentry DSN) ----------


def test_dsn_canonical_env_var(monkeypatch) -> None:
    """SAMSA_DETECT_SENTRY_DSN is the canonical Sentry DSN env var."""
    from app import settings as settings_module

    monkeypatch.setattr(settings_module, "_settings", None)
    monkeypatch.delenv("SENTRY_DSN", raising=False)
    monkeypatch.setenv("SAMSA_DETECT_SENTRY_DSN", "https://canonical@o0.ingest.sentry.io/1")

    assert settings_module.get_settings().sentry_dsn == "https://canonical@o0.ingest.sentry.io/1"


def test_dsn_legacy_alias_is_fallback(monkeypatch) -> None:
    """The legacy SENTRY_DSN key is accepted as a fallback when the canonical is unset."""
    from app import settings as settings_module

    monkeypatch.setattr(settings_module, "_settings", None)
    monkeypatch.delenv("SAMSA_DETECT_SENTRY_DSN", raising=False)
    monkeypatch.setenv("SENTRY_DSN", "https://legacy@o0.ingest.sentry.io/2")

    assert settings_module.get_settings().sentry_dsn == "https://legacy@o0.ingest.sentry.io/2"


def test_dsn_canonical_takes_precedence_over_alias(monkeypatch) -> None:
    """When both are set, the canonical SAMSA_DETECT_SENTRY_DSN wins."""
    from app import settings as settings_module

    monkeypatch.setattr(settings_module, "_settings", None)
    monkeypatch.setenv("SENTRY_DSN", "https://legacy@o0.ingest.sentry.io/2")
    monkeypatch.setenv("SAMSA_DETECT_SENTRY_DSN", "https://canonical@o0.ingest.sentry.io/1")

    assert settings_module.get_settings().sentry_dsn == "https://canonical@o0.ingest.sentry.io/1"


# --- Request-driven integration test (AC4: no IP/UA/body in real events) -----


# Module-level capture sink: the SDK instantiates the transport CLASS itself
# (make_transport calls transport_cls(options)), so the test cannot pass an instance
# it already holds a reference to. The subclass appends to this shared list instead.
_CAPTURED_EVENTS: list[dict] = []


class _CapturingTransport(Transport):
    """A Sentry 2.x Transport subclass that records events instead of sending them.

    Used in place of the real HTTP transport so a captured error event can be
    asserted PII-free without any network. make_transport only honours a transport
    that is a Transport instance/subclass (a plain duck-typed object is ignored and
    the HTTP transport is used), so this MUST subclass Transport. Reads events via the
    2.x envelope API (Item.get_event / Item.get_transaction_event), falling back to the
    raw JSON payload. Captured events land in the module-level _CAPTURED_EVENTS list.
    """

    def capture_envelope(self, envelope) -> None:
        # Only error/transaction items carry the event payload + tags. Other envelope
        # items (session aggregates, client reports) are ignored: get_event() /
        # get_transaction_event() return None for them, and a raw-payload fallback would
        # wrongly pick up the session aggregate (which has no tags).
        for item in envelope.items:
            event = item.get_event() or item.get_transaction_event()
            if isinstance(event, dict):
                _CAPTURED_EVENTS.append(event)


def test_captured_event_has_no_pii_and_service_tag(monkeypatch) -> None:
    """End-to-end: a request carrying UA/IP/query/body produces a PII-free, tagged event.

    Drives a real sentry_sdk.init through the production code path (the real
    before_send hooks + StarletteIntegration), routes a request that reads its body
    before raising, and asserts the captured error event contains no UA / client IP /
    query string / request body, carries the service.name tag, and was configured with
    send_default_pii=False.
    """
    import sentry_sdk
    from fastapi import FastAPI, Request
    from fastapi.testclient import TestClient

    _CAPTURED_EVENTS.clear()

    sentry_sdk.init(
        dsn="https://examplePublicKey@o0.ingest.sentry.io/0",
        send_default_pii=False,
        max_request_body_size="never",
        include_local_variables=False,
        traces_sample_rate=0.0,
        integrations=[
            StarletteIntegration(transaction_style="endpoint"),
            FastApiIntegration(transaction_style="endpoint"),
        ],
        before_send=_before_send,
        before_send_transaction=_before_send_transaction,
        # Pass the CLASS: make_transport instantiates it with the options dict. Captured
        # events land in the module-level _CAPTURED_EVENTS list.
        transport=_CapturingTransport,
    )
    sentry_sdk.set_tag("service.name", "samsa-detect")

    try:
        assert sentry_sdk.get_client().options["send_default_pii"] is False

        # The FastApiIntegration auto-wraps the app's ASGI stack, so a route exception
        # is captured without manually adding SentryAsgiMiddleware.
        app = FastAPI()

        @app.post("/boom")
        async def _boom(request: Request) -> dict:
            # Read the body BEFORE raising so the body-leak assertion is meaningful:
            # if the SDK were to capture request bodies, the sentinel would be present.
            _ = await request.body()
            raise RuntimeError("boom: synthetic error to capture a Sentry event")

        client = TestClient(app, raise_server_exceptions=False)
        response = client.post(
            f"/boom?{SENTINEL_QUERY}",
            content=SENTINEL_BODY.encode(),
            headers={
                "User-Agent": SENTINEL_UA,
                "X-Forwarded-For": SENTINEL_IP,
                "Content-Type": "text/plain",
            },
        )
        assert response.status_code == 500

        sentry_sdk.flush()

        assert _CAPTURED_EVENTS, "expected at least one captured Sentry event"
        for event in _CAPTURED_EVENTS:
            assert event.get("tags", {}).get("service.name") == "samsa-detect"
            blob = _flatten(event)
            for sentinel in (SENTINEL_UA, SENTINEL_IP, SENTINEL_QUERY, SENTINEL_BODY, SENTINEL_COOKIE):
                assert sentinel not in blob, f"PII {sentinel!r} leaked into event: {blob}"
    finally:
        # Reset global Sentry state so other tests are unaffected.
        client_ = sentry_sdk.get_client()
        if client_ is not None:
            client_.close()
        sentry_sdk.get_global_scope().set_client(None)
        sentry_sdk.get_isolation_scope().set_client(None)
        sentry_sdk.get_current_scope().set_client(None)
        _CAPTURED_EVENTS.clear()
