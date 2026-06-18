"""Detection API views.

Endpoints:
  * GET  /v1/public/detect/health  -- scaffold health/version (SAM-159, E5.1)
  * POST /v1/public/detect         -- detection endpoint (SAM-160, E5.2)

The POST endpoint runs C2PA manifest verification as the AUTHORITATIVE provenance
signal (a Trusted, allowlisted Samsa manifest => detected="samsa") and watermark
decodes as best-effort corroboration that degrade gracefully when their backends are
absent. Response shape per ARCHITECTURE.md section 8.3. No verbatim retention of upload
bytes (processed in memory, never persisted); a no-PII audit row is recorded.

The single POST route is ``async def`` because Starlette raw-body access is async-only;
the body cap is enforced upstream by BodySizeLimitMiddleware (no disk spool) and the
sync CPU-bound detection work is offloaded via ``anyio.to_thread.run_sync`` (daku uses
AnyIO, not raw asyncio). The route deliberately avoids ``UploadFile`` (which always
spools to a temp file) and parses the already-capped multipart body in memory.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import UUID

import anyio
import structlog
from c2pa import Context
from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel
from python_multipart.multipart import MultipartParser, parse_options_header

from app.api.detect.schemas import DetectResponse
from app.detection.c2pa_verify import build_trust_context
from app.detection.orchestrator import (
    DetectionResult,
    UpstreamInferenceError,
    run_detection,
)
from app.detection.persistence import (
    DetectionRequestRow,
    DetectionResultRow,
    ResultLookupStatus,
    fetch_detection_request,
    submit_detection_request,
)
from app.detection.region import region_bucket_from_country, region_bucket_from_header
from app.result.pdf_render import ResultPdfFields, render_result_pdf
from app.result.pdf_signer import PdfSignerUnavailable, build_local_signer, sign_pdf
from app.settings import Settings, get_settings

logger = structlog.stdlib.get_logger(__name__)

router = APIRouter()

# Magic-byte signatures -> (modality, canonical MIME). Used to sniff the asset type and
# a canonical MIME INDEPENDENTLY of the (client-controlled, often wrong) part
# Content-Type, so e.g. a signed JPEG uploaded as application/octet-stream is still
# verified with the correct image/jpeg MIME.
_IMAGE_SIGNATURES: tuple[tuple[bytes, int, str], ...] = (
    (b"\xff\xd8\xff", 0, "image/jpeg"),
    (b"\x89PNG\r\n\x1a\n", 0, "image/png"),
    (b"RIFF", 0, "image/webp"),  # RIFF container; WEBP fourcc checked at offset 8
    (b"GIF87a", 0, "image/gif"),
    (b"GIF89a", 0, "image/gif"),
)

# Concrete MIME types we accept as a fallback when magic-byte sniffing is inconclusive
# but the client declared a supported concrete type.
_SUPPORTED_IMAGE_MIMES = frozenset({"image/jpeg", "image/png", "image/webp", "image/gif"})
_SUPPORTED_VIDEO_MIMES = frozenset({"video/mp4", "video/quicktime", "video/webm"})


class HealthResponse(BaseModel):
    """Minimal, PII-free health/version payload for the public detection API."""

    status: str
    service: str
    version: str
    timestamp: str


@router.get("/health", response_model=HealthResponse, name="detect_health")
def detect_health() -> HealthResponse:
    """Public health check for the detection service.

    Returns a minimal status/version payload. Carries no PII: no client IP,
    User-Agent, or request data is read or echoed.
    """
    settings = get_settings()
    return HealthResponse(
        status="healthy",
        service=settings.SERVICE_NAME,
        version=settings.VERSION,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


# Process-wide trust context, built once from settings (cheap to reuse across requests).
_TRUST_CONTEXT: Context | None = None


def _get_trust_context(settings: Settings) -> Context:
    global _TRUST_CONTEXT  # noqa: PLW0603 - module-level singleton, matches scaffold pattern
    if _TRUST_CONTEXT is None:
        _TRUST_CONTEXT = build_trust_context(settings.C2PA_TRUST_ANCHORS_PEM)
    return _TRUST_CONTEXT


def _sniff_modality_and_mime(
    data: bytes, declared_content_type: str | None
) -> tuple[str, str] | None:
    """Return (modality, canonical_mime) from magic bytes, or None if unknown.

    Magic-byte sniffing is authoritative for the MIME passed to C2PA so a wrong/stale
    client Content-Type (e.g. application/octet-stream) does not break verification.
    The declared type is only a fallback when it is a supported CONCRETE type.
    """
    for signature, offset, mime in _IMAGE_SIGNATURES:
        if data[offset : offset + len(signature)] == signature:
            # WEBP: the RIFF container must also carry the WEBP fourcc.
            if signature == b"RIFF" and data[8:12] != b"WEBP":
                continue
            return "image", mime
    # ISO-BMFF (MP4/MOV): a top-level 'ftyp' box at offset 4. MOV/QuickTime also uses
    # ftyp, so map the major brand to the correct concrete MIME (C2PA distinguishes
    # video/quicktime from video/mp4); a concrete video/quicktime declaration is honoured.
    if len(data) >= 12 and data[4:8] == b"ftyp":
        major_brand = data[8:12]
        declared = (declared_content_type or "").split(";")[0].strip().lower()
        if major_brand == b"qt  " or declared == "video/quicktime":
            return "video", "video/quicktime"
        return "video", "video/mp4"
    # Fallback: a supported concrete declared MIME (no wildcards / generic types).
    if declared_content_type:
        ct = declared_content_type.split(";")[0].strip().lower()
        if ct in _SUPPORTED_IMAGE_MIMES:
            return "image", ct
        if ct in _SUPPORTED_VIDEO_MIMES:
            return "video", ct
    return None


def _parse_single_upload(
    body: bytes | bytearray, content_type_header: str, max_bytes: int
) -> tuple[bytearray | bytes, str | None]:
    """Parse one multipart file part from ``body`` entirely in memory (no disk spool).

    Returns (file_bytes, part_content_type) where file_bytes is the accumulated
    bytearray (no extra full-size copy). Raises HTTPException(400) on a malformed body or
    missing/extra file part, HTTPException(413) if the part exceeds ``max_bytes``.
    """
    content_type_value, params = parse_options_header(content_type_header)
    if content_type_value.lower() != b"multipart/form-data":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Expected multipart/form-data.")
    boundary = params.get(b"boundary")
    if not boundary:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Missing multipart boundary.")

    parts: list[dict[str, object]] = []
    current: dict[str, object] = {}
    header_field = bytearray()
    header_value = bytearray()

    def on_part_begin() -> None:
        current.clear()
        current["data"] = bytearray()
        current["content_type"] = None
        current["is_file"] = False

    def on_header_field(data: bytes, start: int, end: int) -> None:
        header_field.extend(data[start:end])

    def on_header_value(data: bytes, start: int, end: int) -> None:
        header_value.extend(data[start:end])

    def on_header_end() -> None:
        name = bytes(header_field).lower()
        value = bytes(header_value)
        if name == b"content-type":
            current["content_type"] = value.decode("latin-1").strip()
        elif name == b"content-disposition":
            # A part is a FILE part iff its Content-Disposition carries a filename.
            # A plain form field (no filename) is NOT a file part, even if non-empty.
            _disp, disp_params = parse_options_header(value)
            current["is_file"] = b"filename" in disp_params or b"filename*" in disp_params
        header_field.clear()
        header_value.clear()

    def on_part_data(data: bytes, start: int, end: int) -> None:
        buf = current["data"]
        assert isinstance(buf, bytearray)
        buf.extend(data[start:end])

    def on_part_end() -> None:
        # Keep the part as the accumulated bytearray (no extra full-size bytes() copy);
        # the downstream C2PA/decoder paths accept any bytes-like via BytesIO.
        parts.append(
            {
                "data": current["data"],
                "content_type": current["content_type"],
                "is_file": current["is_file"],
            }
        )

    callbacks = {
        "on_part_begin": on_part_begin,
        "on_header_field": on_header_field,
        "on_header_value": on_header_value,
        "on_header_end": on_header_end,
        "on_part_data": on_part_data,
        "on_part_end": on_part_end,
    }
    # Construct + run the parser inside the same guard: python-multipart can raise
    # during MultipartParser(...) construction for a malformed/over-long boundary, which
    # must surface as a 400 (client-controlled Content-Type), not an unhandled 500.
    # max_size is a second in-memory cap (defence-in-depth with the body-limit
    # middleware); +1 so an exactly-at-limit body still parses.
    try:
        parser = MultipartParser(boundary, callbacks, max_size=max_bytes + 1)
        parser.write(body)
        parser.finalize()
    except Exception as exc:  # noqa: BLE001 - malformed multipart
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Malformed multipart body."
        ) from exc

    # Count only actual FILE parts (a Content-Disposition with a filename), so a regular
    # form field sent alongside the upload does not trip the "exactly one" check.
    file_parts = [p for p in parts if p["is_file"]]
    if len(file_parts) != 1:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Exactly one file part is required.",
        )
    file_bytes = file_parts[0]["data"]
    assert isinstance(file_bytes, (bytes, bytearray))
    if len(file_bytes) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Upload exceeds 50 MB limit.",
        )
    if not file_bytes:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Empty upload.")
    return file_bytes, file_parts[0]["content_type"]  # type: ignore[return-value]


@router.post(
    "",
    name="detect",
    include_in_schema=True,
    # Publish the ARCH 8.3 contract in /openapi.json. The handler returns a JSONResponse
    # directly (custom error statuses + headers), so response_model is used only to
    # document the 200 schema; the documented error responses are declared below.
    response_model=DetectResponse,
    responses={
        413: {"description": "Upload exceeds the 50 MB limit."},
        415: {"description": "Unsupported media type (expected an image or video)."},
        400: {"description": "Malformed multipart body or wrong file-part count."},
        503: {"description": "An available decoder or the C2PA verifier failed; retry."},
    },
)
async def detect(request: Request) -> JSONResponse:
    """Detect AI-content provenance for an uploaded image or video.

    Multipart upload (max 50 MB, enforced upstream). Runs the authoritative C2PA verify
    plus best-effort watermark decodes, returns the ARCH 8.3 response, and records a
    no-PII audit row. Returns 413 (too large), 415 (unsupported media), 400 (malformed),
    or 503 + Retry-After (an available decoder / the verifier failed at inference time).
    No upload bytes are persisted or logged.
    """
    settings = get_settings()
    content_type_header = request.headers.get("content-type", "")
    if not content_type_header.lower().startswith("multipart/form-data"):
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Content-Type must be multipart/form-data.",
        )

    # The body was already capped + joined by BodySizeLimitMiddleware, which hands it to
    # us via scope state. Read it from there rather than Request.body(), which would
    # cache a SECOND full-size copy on the request. Fall back to Request.body() only if
    # the prebuffer is absent (e.g. middleware bypassed in a test).
    body = _take_prebuffered_body(request)
    if body is None:
        body = await request.body()
    asset_bytes, part_content_type = _parse_single_upload(
        body, content_type_header, settings.MAX_UPLOAD_BYTES
    )
    # Release every full-size body copy now that the file part (a separate bytearray) is
    # extracted: the local ref, the scope-state prebuffer, and Starlette's cached _body.
    # This keeps peak memory to ~one full asset copy (the part) during detection.
    del body
    _release_request_body(request)

    sniffed = _sniff_modality_and_mime(asset_bytes, part_content_type)
    if sniffed is None:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Unsupported media type: expected an image or video.",
        )
    modality, mime_type = sniffed

    trust_context = _get_trust_context(settings)
    try:
        result: DetectionResult = await anyio.to_thread.run_sync(
            lambda: run_detection(
                asset_bytes,
                mime_type,
                modality,
                trust_context=trust_context,
                samsa_signer_allowlist=settings.samsa_signer_allowlist,
                c2pa_verify_url=settings.C2PA_VERIFY_URL,
            )
        )
    except UpstreamInferenceError:
        # An AVAILABLE decoder / the verifier failed at inference time (per AC).
        logger.warning("detect.upstream_inference_failed")
        return _retry_after_response(settings, "Detection temporarily unavailable; please retry.")

    # No-PII audit row (best-effort). region_bucket comes from the edge: the Cloudflare
    # Worker forwards the pre-coarsened bucket in X-Samsa-Region-Bucket (preferred, and
    # deployment-independent since custom headers survive the Worker->origin hop). Fall back
    # to the legacy CF-IPCountry header for backward compatibility. Only the coarse bucket is
    # ever persisted; the raw country code and client IP are never persisted or logged.
    region_bucket = region_bucket_from_header(
        request.headers.get("X-Samsa-Region-Bucket")
    ) or region_bucket_from_country(request.headers.get("CF-IPCountry"))
    row = DetectionRequestRow(
        request_id=result.response.request_id,
        region_bucket=region_bucket,
        detected=result.detected,
        metadata_result=result.metadata_result,
        detected_signed=result.detected_signed,
        watermark_detected=result.watermark_detected,
        watermark_vendor_id=result.watermark_vendor_id,
        confidence=result.confidence_numeric,
        responded_at=result.response.responded_at,
    )
    # Fire-and-forget the no-PII audit write: the response is NEVER awaited on it, so a
    # hung/slow DB (even below the client HTTP timeout, e.g. a stuck DNS/socket connect)
    # cannot stall public detection or consume the event-loop's thread limiter. The write
    # runs on a bounded executor, is bounded by the Supabase client timeout, gated by a
    # circuit breaker, and dropped if the backlog is full (see persistence.py).
    submit_detection_request(row)

    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content=_response_to_jsonable(result.response),
    )


def _build_result_pdf(row: DetectionResultRow, settings: Settings) -> bytes:
    """Render + PAdES-sign the no-PII result PDF for ``row`` (sync; offloaded from the route).

    Raises :class:`PdfSignerUnavailable` when signing material is unconfigured (-> 503).
    """
    signer = build_local_signer(
        cert_chain_pem=settings.RESULT_PDF_SIGNER_CERT_PEM,
        private_key_pem=settings.RESULT_PDF_SIGNER_KEY_PEM,
    )
    fields = ResultPdfFields(
        request_id=row.request_id,
        detected=row.detected,
        metadata_result=row.metadata_result,
        watermark_detected=row.watermark_detected,
        watermark_vendor_id=row.watermark_vendor_id,
        confidence=row.confidence,
        region_bucket=row.region_bucket,
        responded_at=row.responded_at,
        verify_url=settings.C2PA_VERIFY_URL,
    )
    pdf_bytes = render_result_pdf(fields)
    return sign_pdf(pdf_bytes, signer)


def _retry_after_response(settings: Settings, detail: str) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"detail": detail},
        headers={"Retry-After": str(settings.RETRY_AFTER_SECONDS)},
    )


async def _serve_result_pdf(request_id: str) -> Response:
    """Shared handler for the result-PDF GET (canonical route + the /pdf alias).

    Returns the signed PDF (200) for a persisted row within the 24h window; 404 for a non-UUID /
    unknown id, 410 past the window, 503 when the detection store or the signer is unavailable.
    Reads ONLY the request_id (a server-generated UUID) and the no-PII row -- never client IP/UA.
    """
    settings = get_settings()

    # 1. Reject non-UUID ids early -> 404 (junk path param; also no query surface).
    try:
        UUID(request_id)
    except (ValueError, AttributeError, TypeError):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found") from None

    # 2. Look up the persisted row (3-state: distinguishes 404 from a 503-worthy store outage).
    lookup = await anyio.to_thread.run_sync(fetch_detection_request, request_id)
    if lookup.status is ResultLookupStatus.STORE_UNAVAILABLE:
        logger.warning("detect_result.store_unavailable")
        return _retry_after_response(
            settings, "Detection store temporarily unavailable; please retry."
        )
    if lookup.status is ResultLookupStatus.NOT_FOUND or lookup.row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")
    row = lookup.row

    # 3. 24h availability window (AC#2). responded_at is aware-UTC (parsed in persistence).
    now = datetime.now(timezone.utc)
    ttl = timedelta(hours=settings.RESULT_PDF_TTL_HOURS)
    age = now - row.responded_at
    if age > ttl:
        # Past the convenience window. The row may persist for retention, but the PDF is 24h-only.
        return JSONResponse(
            status_code=status.HTTP_410_GONE,
            content={"detail": "Result expired; the signed PDF is available for 24 hours."},
        )

    # 4. Render + sign (CPU-bound; offloaded). Signer unconfigured -> 503 (never an unsigned PDF).
    try:
        signed_pdf = await anyio.to_thread.run_sync(_build_result_pdf, row, settings)
    except PdfSignerUnavailable:
        logger.warning("detect_result.signer_unavailable")
        return _retry_after_response(settings, "Result signing temporarily unavailable; retry.")

    # 5. Serve. Cache-Control max-age capped to the remaining TTL (never past expiry); the
    # filename uses the request_id (a server-generated UUID, NOT user data) -> no PII.
    remaining = max(0, int((ttl - age).total_seconds()))
    return Response(
        content=signed_pdf,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="samsa-detection-{request_id}.pdf"',
            "Cache-Control": f"private, max-age={remaining}",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get(
    "/result/{request_id}",
    name="detect_result",
    include_in_schema=True,
    responses={
        200: {
            "content": {"application/pdf": {}},
            "description": "Signed PDF of the detection result.",
        },
        404: {"description": "Unknown request_id (or malformed)."},
        410: {"description": "Result expired (older than the 24h availability window)."},
        503: {"description": "Detection store or result signing temporarily unavailable; retry."},
    },
)
async def detect_result(request_id: str) -> Response:
    """Return a digitally-signed PDF of a past detection result (Code Measure 2.3).

    Available for 24 hours after the original detection request. The PDF contains no PII. Signed
    with the same dev-CA C2PA signer cert (PAdES-style PKCS#7 signature), verifiable against the
    same cert chain.
    """
    return await _serve_result_pdf(request_id)


@router.get(
    "/result/{request_id}/pdf",
    name="detect_result_pdf_alias",
    # Alias matching the ARCHITECTURE.md 8.3 `result_pdf_url` shape
    # (`/result/{id}/pdf`). Serves the identical signed PDF as the canonical
    # `/result/{request_id}` route (the ticket AC names the latter); kept so the documented
    # response-field URL shape never 404s. Hidden from the OpenAPI schema to avoid advertising
    # two routes for one resource.
    include_in_schema=False,
)
async def detect_result_pdf_alias(request_id: str) -> Response:
    """Alias of :func:`detect_result` for the ARCH-8.3 ``/result/{id}/pdf`` URL shape."""
    return await _serve_result_pdf(request_id)


def _take_prebuffered_body(request: Request) -> bytes | None:
    """Pop the joined body the body-limit middleware stashed in scope state, if any.

    Popping it frees that copy as soon as the route holds its own reference. The same
    full-size buffer is ALSO referenced by the middleware's replay ``receive`` (so the
    body stays readable the normal way); since this route parses from the prebuffer and
    never drains that stream, we proactively release the replay's reference here too.
    After this returns, the route's local ``body`` is the only live full-size copy -- so
    ``del body`` after parsing keeps peak memory at ~1x the upload, not ~2x.
    """
    _release_replay_receive(request)
    state = request.scope.get("state")
    if isinstance(state, dict):
        return state.pop("detect_prebuffered_body", None)
    return None


def _release_replay_receive(request: Request) -> None:
    """Drop the body reference held by the middleware's single-shot replay ``receive``.

    The body-limit middleware installs a ``_SingleBodyReceive`` as the request's
    ``receive``; it pins the full-size upload until the body is delivered on the first
    read. This route parses from the scope-state prebuffer and never reads that stream, so
    clear the reference explicitly. Best-effort + duck-typed so a non-replay receive (e.g.
    middleware bypassed in a test) or a Starlette internals change cannot break the route.
    """
    try:
        receive = getattr(request, "_receive", None)  # noqa: SLF001 - intentional
        if receive is not None and hasattr(receive, "body"):
            receive.body = None
    except Exception:  # noqa: BLE001 - never let a memory-release hint break the request
        pass


def _release_request_body(request: Request) -> None:
    """Drop Starlette's cached request body so a max-size upload is not retained.

    Starlette caches the joined body on ``request._body`` once read; clear it (and the
    stream-consumed marker) so the only full-size buffer left is the parsed file part.
    Best-effort: guarded so a Starlette internals change cannot break the request.
    """
    try:
        if hasattr(request, "_body"):
            request._body = b""  # noqa: SLF001 - intentional early release of cached body
    except Exception:  # noqa: BLE001 - never let a memory-release hint break the request
        pass


def _response_to_jsonable(response: DetectResponse) -> dict[str, object]:
    """Serialise the response model to a JSON-safe dict (datetime -> ISO 8601)."""
    return response.model_dump(mode="json")
