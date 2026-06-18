"""Pure-ASGI body-size-cap middleware for the detection upload endpoint.

The 50 MB cap and the no-disk guarantee (Code Measure 2.1: no verbatim retention of
upload bytes) MUST be enforced BEFORE Starlette's multipart parser runs, because that
parser spools file parts into a ``SpooledTemporaryFile(max_size=1MB)`` -- so a
route-level "read chunks up to MAX+1" check happens too late and may already have
written verbatim upload bytes to disk.

Buffer-and-replay design (no interleaved 413):
  * For an ``http`` request to the detect path, this middleware drains the incoming
    ``receive()`` stream into an in-memory buffer, counting bytes.
  * The moment the running total exceeds ``max_body_bytes`` it STOPS draining and emits
    its OWN complete 413 response, and does NOT call the downstream app at all (so the
    form parser never runs and never spools an over-limit body).
  * If the body stays within the cap, it replays the buffered body to the downstream app
    via a synthesized ``receive`` that yields the buffered chunks.

A ``Content-Length`` header already over the cap is a cheap fast-reject, but the
streaming accumulator is authoritative (Content-Length is not trusted as the sole gate).
No PII is read or logged (no client IP / User-Agent / body content).
"""

from __future__ import annotations

import structlog
import ujson
from starlette.types import ASGIApp, Message, Receive, Scope, Send

logger = structlog.stdlib.get_logger(__name__)

_DETECT_PATH = "/v1/public/detect"


class BodySizeLimitMiddleware:
    """ASGI middleware capping the request body for the detection upload endpoint."""

    def __init__(self, app: ASGIApp, *, max_body_bytes: int, guarded_path: str = _DETECT_PATH) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes
        self.guarded_path = guarded_path

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        # Only guard POSTs to the exact detection path; everything else passes through
        # untouched (health probes, GETs, OPTIONS).
        if scope["type"] != "http" or scope.get("path") != self.guarded_path:
            await self.app(scope, receive, send)
            return
        if scope.get("method", "").upper() != "POST":
            await self.app(scope, receive, send)
            return

        # Cheap fast-reject on a Content-Length that already exceeds the cap.
        if _content_length_over_cap(scope, self.max_body_bytes):
            await _send_413(send)
            return

        # Drain the body into ONE in-memory buffer, enforcing the cap before any
        # downstream parsing. We accumulate into a single bytearray (no per-chunk message
        # list) so only one full-size copy of the body exists in the middleware.
        body = bytearray()
        disconnected = False
        while True:
            message = await receive()
            mtype = message.get("type")
            if mtype == "http.disconnect":
                disconnected = True
                break
            if mtype != "http.request":
                # Unexpected message type: stop draining (treat as end of body).
                break
            chunk = message.get("body", b"") or b""
            if len(body) + len(chunk) > self.max_body_bytes:
                # Over the cap: emit our own 413 and never call downstream (no spool,
                # no partial body forwarded to the form parser).
                await _send_413(send)
                return
            body += chunk
            if not message.get("more_body", False):
                break

        if disconnected:
            # Client went away mid-upload: forward a single disconnect downstream.
            await self.app(scope, _disconnect_receive(), send)
            return

        # Hand the joined body to the route via scope state so it can parse WITHOUT
        # calling Request.body() (which would cache a second full-size copy on the
        # request). The detect route reads + clears it. Replay the SAME single buffer as
        # one http.request message so the body is still readable the normal way; the
        # bytes object is shared (not re-copied) between the prebuffer and the replay.
        #
        # Ownership of the full-size buffer is handed entirely to the replay receive: we
        # do NOT keep a middleware-local reference alive across ``await self.app(...)``
        # (that ``await`` spans the WHOLE downstream request, incl. C2PA detection). The
        # replay drops its captured reference after the body is delivered on the first
        # receive, so once the route pops ``detect_prebuffered_body`` the buffer is
        # unreferenced and can be GC'd BEFORE ``_parse_single_upload()`` allocates the
        # file part -- keeping peak memory at ~1x the upload size, not ~2x.
        receive_replay = _single_body_receive(bytes(body))
        del body
        state = scope.setdefault("state", {})
        if isinstance(state, dict):
            state["detect_prebuffered_body"] = receive_replay.body

        await self.app(scope, receive_replay, send)


def _content_length_over_cap(scope: Scope, max_body_bytes: int) -> bool:
    for name, value in scope.get("headers", []) or []:
        if name == b"content-length":
            try:
                return int(value.decode("latin-1")) > max_body_bytes
            except (ValueError, UnicodeDecodeError):
                return False
    return False


class _SingleBodyReceive:
    """An ASGI ``receive`` that yields the whole body once, then EOF, and then frees it.

    The body bytes are shared (not re-copied) with the scope-state prebuffer. After the
    single ``http.request`` message it RELEASES its reference to the buffer (sets ``body``
    to ``None``) so the full-size upload can be garbage-collected the moment the route has
    consumed it -- before ``_parse_single_upload()`` allocates the file part. Subsequent
    calls yield terminal empty ``http.request`` messages so a downstream that polls again
    does not hang. The route may also clear ``body`` to ``None`` directly once it has
    taken the prebuffered copy (it parses from scope state and never drains this stream).
    """

    __slots__ = ("body",)

    def __init__(self, body: bytes) -> None:
        self.body: bytes | None = body

    async def __call__(self) -> Message:
        if self.body is not None:
            message: Message = {"type": "http.request", "body": self.body, "more_body": False}
            # Drop our reference now that the buffer has been delivered: the only other
            # holders are the scope-state entry (popped by the route) and the message
            # dict above (consumed by the downstream app for this single read).
            self.body = None  # type: ignore[assignment]
            return message
        return {"type": "http.request", "body": b"", "more_body": False}


def _single_body_receive(body: bytes) -> _SingleBodyReceive:
    """Build a receive() that yields the whole body as one http.request, then EOF.

    Returns a :class:`_SingleBodyReceive` so callers can read ``.body`` (to share the
    buffer with the scope-state prebuffer) while the instance releases that reference
    after the body is delivered. See :class:`_SingleBodyReceive` for the lifetime
    contract.
    """
    return _SingleBodyReceive(body)


def _disconnect_receive() -> Receive:
    """Build a receive() that reports a client disconnect."""

    async def receive() -> Message:
        return {"type": "http.disconnect"}

    return receive


async def _send_413(send: Send) -> None:
    """Emit a clean JSON 413 without echoing any request detail."""
    body = ujson.dumps({"detail": "Upload exceeds 50 MB limit."}).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": 413,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("latin-1")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


__all__ = ["BodySizeLimitMiddleware"]
