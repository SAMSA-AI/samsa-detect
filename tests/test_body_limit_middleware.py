"""Direct ASGI tests for BodySizeLimitMiddleware (cap + replay + disconnect)."""

from __future__ import annotations

import pytest

from app.api.body_limit import BodySizeLimitMiddleware, _single_body_receive

_DETECT_SCOPE = {
    "type": "http",
    "method": "POST",
    "path": "/v1/public/detect",
    "headers": [],
}


async def _collect(messages):
    """A receive() that yields each message in turn."""
    queue = list(messages)

    async def receive():
        return queue.pop(0)

    return receive


@pytest.mark.anyio
async def test_over_limit_emits_413_and_never_calls_downstream():
    downstream_called = {"v": False}

    async def downstream(scope, receive, send):
        downstream_called["v"] = True

    sent: list[dict] = []

    async def send(message):
        sent.append(message)

    receive = await _collect(
        [
            {"type": "http.request", "body": b"x" * 6, "more_body": True},
            {"type": "http.request", "body": b"x" * 6, "more_body": False},
        ]
    )
    mw = BodySizeLimitMiddleware(downstream, max_body_bytes=8)
    await mw(dict(_DETECT_SCOPE), receive, send)

    assert downstream_called["v"] is False
    assert sent[0]["type"] == "http.response.start"
    assert sent[0]["status"] == 413


@pytest.mark.anyio
async def test_within_limit_replays_body_faithfully():
    received_bodies: list[bytes] = []

    async def downstream(scope, receive, send):
        while True:
            msg = await receive()
            if msg["type"] == "http.request":
                received_bodies.append(msg.get("body", b""))
                if not msg.get("more_body", False):
                    break
            else:
                break

    async def send(message):
        pass

    receive = await _collect(
        [
            {"type": "http.request", "body": b"hello ", "more_body": True},
            {"type": "http.request", "body": b"world", "more_body": False},
        ]
    )
    mw = BodySizeLimitMiddleware(downstream, max_body_bytes=1024)
    await mw(dict(_DETECT_SCOPE), receive, send)

    assert b"".join(received_bodies) == b"hello world"


@pytest.mark.anyio
async def test_single_body_receive_releases_buffer_after_first_read():
    """The replay receive must drop its full-size buffer reference after delivering it.

    For an accepted near-cap upload, holding the buffer for the whole downstream request
    (while ``_parse_single_upload`` allocates a separate file bytearray) ~doubles peak
    memory. The replay must release its reference on the first read so the buffer is
    collectable before detection runs. Asserts the explicit-None release path AND that
    the body is still delivered faithfully on that first read (replay semantics intact).
    """
    payload = b"x" * 4096
    receive = _single_body_receive(payload)
    assert receive.body is payload  # shared, not re-copied

    first = await receive()
    assert first["type"] == "http.request"
    assert first["body"] == payload  # delivered faithfully on the first read
    assert first["more_body"] is False
    # Reference released immediately after delivery so the buffer can be GC'd.
    assert receive.body is None

    # Subsequent polls yield terminal empty http.request messages (no hang, no buffer).
    second = await receive()
    assert second == {"type": "http.request", "body": b"", "more_body": False}
    assert receive.body is None


@pytest.mark.anyio
async def test_within_limit_handoff_leaves_no_lingering_buffer_reference(monkeypatch):
    """Middleware-level: once the downstream pops the prebuffer and clears the replay
    receive, NO other holder pins the full-size upload (~1x peak memory, not ~2x).

    ``bytes`` objects cannot be weakref'd, so we assert via ``sys.getrefcount``: inside the
    downstream, after popping the scope-state entry and nulling the replay receive's
    reference, the local ``body`` must be the SOLE strong reference. ``getrefcount(body)``
    then equals 2 (the local + getrefcount's own transient arg). If the middleware kept a
    local across ``await self.app(...)`` or the replay closure still held it, the count
    would be higher and the assertion would fail.
    """
    import sys

    payload = bytearray(b"y" * 8192)
    seen: dict[str, int] = {}

    async def downstream(scope, receive, send):
        # Mirror the detect route: take the prebuffered body, release the replay receive's
        # reference (the route parses from state and never drains this stream).
        state = scope["state"]
        body = state.pop("detect_prebuffered_body", None)
        assert body is not None
        if hasattr(receive, "body"):
            receive.body = None
        # Now `body` should be the only strong ref left to the joined upload.
        seen["refcount"] = sys.getrefcount(body)
        del body

    async def send(message):
        pass

    received = await _collect(
        [
            {"type": "http.request", "body": bytes(payload[:4096]), "more_body": True},
            {"type": "http.request", "body": bytes(payload[4096:]), "more_body": False},
        ]
    )
    mw = BodySizeLimitMiddleware(downstream, max_body_bytes=1 << 20)
    await mw(dict(_DETECT_SCOPE), received, send)

    # 2 == the downstream's local `body` + getrefcount's own transient argument. Any
    # lingering middleware-local or replay-closure reference would push this higher.
    assert seen["refcount"] == 2


@pytest.mark.anyio
async def test_disconnect_is_forwarded_verbatim():
    seen_types: list[str] = []

    async def downstream(scope, receive, send):
        while True:
            msg = await receive()
            seen_types.append(msg["type"])
            if msg["type"] == "http.disconnect":
                break
            if not msg.get("more_body", False):
                break

    async def send(message):
        pass

    receive = await _collect(
        [
            {"type": "http.request", "body": b"partial", "more_body": True},
            {"type": "http.disconnect"},
        ]
    )
    mw = BodySizeLimitMiddleware(downstream, max_body_bytes=1024)
    await mw(dict(_DETECT_SCOPE), receive, send)

    assert "http.disconnect" in seen_types


@pytest.mark.anyio
async def test_non_guarded_path_passes_through_untouched():
    downstream_scope = {"v": None}

    async def downstream(scope, receive, send):
        downstream_scope["v"] = scope["path"]

    async def send(message):
        pass

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    mw = BodySizeLimitMiddleware(downstream, max_body_bytes=8)
    health_scope = {"type": "http", "method": "GET", "path": "/health", "headers": []}
    await mw(health_scope, receive, send)
    assert downstream_scope["v"] == "/health"


@pytest.fixture
def anyio_backend():
    return "asyncio"
