"""No-PII persistence of the detection-request audit row.

Writes ONE row to ``compliance_detection_requests`` (ARCHITECTURE.md section 3.1.7) per
detection request. The table already exists (migration 20260509000001_compliance_phase1)
and is monthly-partitioned by ``responded_at`` with a service-role RLS bypass policy.

Hard no-PII rule (Code Measure 2.1): the row contains ONLY request_id, region bucket,
detection booleans, watermark vendor id, confidence, and responded_at. It NEVER contains
the client IP, User-Agent, filename, or any upload bytes. The write is best-effort: an
insert failure is logged (no PII) and swallowed, mirroring daku's precedent of never
blocking the response on an audit-log write.
"""

from __future__ import annotations

import atexit
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum

import structlog

from app.db.supabase_client import get_supabase_client

logger = structlog.stdlib.get_logger(__name__)

_TABLE = "compliance_detection_requests"

# Fire-and-forget executor for the best-effort audit write. The detection response is
# NEVER awaited on this work: writes are submitted here and the request returns
# immediately, so a hung/slow DB (even below the PostgREST timeout, e.g. a stuck DNS or
# socket connect) cannot stall public detection or consume the request event-loop's
# thread limiter. Bounded so threads cannot grow without limit; each task is itself
# bounded by the Supabase client's HTTP timeout and gated by the circuit breaker, and a
# bounded backlog is dropped (logged) rather than queued unboundedly.
_AUDIT_MAX_WORKERS = 4
_AUDIT_MAX_BACKLOG = 256
_audit_executor = ThreadPoolExecutor(max_workers=_AUDIT_MAX_WORKERS, thread_name_prefix="audit")
_audit_inflight = threading.Semaphore(_AUDIT_MAX_BACKLOG)

atexit.register(lambda: _audit_executor.shutdown(wait=False, cancel_futures=True))

# Lightweight circuit breaker: after this many consecutive insert failures, stop
# attempting the (already best-effort) audit write for a cooldown window, so a sustained
# DB/network incident does not keep spawning slow/failing writes (and their worker
# threads/sockets). The write resumes automatically after the cooldown.
_FAILURE_THRESHOLD = 5
_COOLDOWN_SECONDS = 30.0


class _CircuitBreaker:
    """Thread-safe consecutive-failure circuit breaker for the audit write."""

    def __init__(self, threshold: int, cooldown_seconds: float) -> None:
        self._threshold = threshold
        self._cooldown = cooldown_seconds
        self._lock = threading.Lock()
        self._consecutive_failures = 0
        self._open_until = 0.0

    def is_open(self) -> bool:
        with self._lock:
            return time.monotonic() < self._open_until

    def record_success(self) -> None:
        with self._lock:
            self._consecutive_failures = 0
            self._open_until = 0.0

    def record_failure(self) -> None:
        with self._lock:
            self._consecutive_failures += 1
            if self._consecutive_failures >= self._threshold:
                self._open_until = time.monotonic() + self._cooldown


_breaker = _CircuitBreaker(_FAILURE_THRESHOLD, _COOLDOWN_SECONDS)


@dataclass
class DetectionRequestRow:
    """The no-PII columns of one compliance_detection_requests row.

    ``detected`` (top-level verdict) and ``metadata_result`` (C2PA-metadata technique result) are
    the no-PII verdict enums added in SAM-165 (migration 20260618000001) so the signed-PDF result
    endpoint can render the true verdict. They are categorical labels only -- no PII.
    """

    request_id: str
    region_bucket: str | None
    detected: str
    metadata_result: str | None
    detected_signed: bool
    watermark_detected: bool
    watermark_vendor_id: str | None
    confidence: float | None
    responded_at: datetime

    def to_insert(self) -> dict[str, object]:
        """Serialise to the exact column dict for the Supabase insert (no PII)."""
        return {
            "request_id": self.request_id,
            "region_bucket": self.region_bucket,
            "detected": self.detected,
            "metadata_result": self.metadata_result,
            "detected_signed": self.detected_signed,
            "watermark_detected": self.watermark_detected,
            "watermark_vendor_id": self.watermark_vendor_id,
            "confidence": self.confidence,
            "responded_at": self.responded_at.isoformat(),
        }


def submit_detection_request(row: DetectionRequestRow) -> None:
    """Fire-and-forget the no-PII audit write onto the bounded executor.

    Returns immediately; the detection response never waits on the DB. When the bounded
    backlog is full (a sustained incident saturating the pool) the row is DROPPED and
    logged rather than queued unboundedly -- the audit is best-effort and the response is
    what matters. Never raises.
    """
    if not _audit_inflight.acquire(blocking=False):
        logger.warning("detection_request.persist_dropped_backlog_full", request_id=row.request_id)
        return

    def _task() -> None:
        try:
            record_detection_request(row)
        finally:
            _audit_inflight.release()

    try:
        _audit_executor.submit(_task)
    except RuntimeError:
        # Executor already shut down (process teardown): release and drop quietly.
        _audit_inflight.release()
        logger.info("detection_request.persist_skipped_shutdown", request_id=row.request_id)


def flush_audit_writes(timeout: float = 5.0) -> bool:
    """Block until all in-flight audit writes drain. For tests / graceful shutdown.

    Returns True if the backlog drained within ``timeout``. Acquires every backlog slot
    (so all submitted tasks have completed) then releases them again.
    """
    acquired = 0
    deadline = time.monotonic() + timeout
    try:
        while acquired < _AUDIT_MAX_BACKLOG:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not _audit_inflight.acquire(timeout=remaining):
                return False
            acquired += 1
        return True
    finally:
        for _ in range(acquired):
            _audit_inflight.release()


def record_detection_request(row: DetectionRequestRow) -> None:
    """Best-effort insert of the no-PII detection-request audit row.

    Never raises: a missing client (unconfigured DB), an open circuit breaker, or an
    insert error is logged and swallowed so the detection RESULT is always returned. The
    Supabase client carries a hard HTTP timeout so this call always returns promptly even
    when the DB is hung; the circuit breaker then suppresses further attempts during a
    sustained incident so worker threads/sockets are not churned.
    """
    client = get_supabase_client()
    if client is None:
        logger.info("detection_request.persist_skipped", request_id=row.request_id)
        return

    if _breaker.is_open():
        logger.warning("detection_request.persist_circuit_open", request_id=row.request_id)
        return

    try:
        client.table(_TABLE).insert(row.to_insert()).execute()
        _breaker.record_success()
        logger.info(
            "detection_request.persisted",
            request_id=row.request_id,
            region_bucket=row.region_bucket,
            detected_signed=row.detected_signed,
            watermark_detected=row.watermark_detected,
        )
    except Exception as exc:  # noqa: BLE001 - never block the response on the audit write
        _breaker.record_failure()
        logger.error(
            "detection_request.persist_failed",
            request_id=row.request_id,
            error_type=type(exc).__name__,
        )


# --- Read side: look up a persisted row for the signed-PDF result endpoint (SAM-165) ----------


@dataclass(frozen=True)
class DetectionResultRow:
    """The no-PII columns read back for rendering the signed-PDF detection result.

    ``detected`` / ``metadata_result`` are NULL for rows persisted before the SAM-165 migration;
    the renderer shows "verdict unavailable for this archived result" in that case. There is
    deliberately NO IP / User-Agent / filename / bytes column -- a structural no-PII guarantee.
    """

    request_id: str
    region_bucket: str | None
    detected: str | None
    metadata_result: str | None
    detected_signed: bool
    watermark_detected: bool
    watermark_vendor_id: str | None
    confidence: float | None
    responded_at: datetime


class ResultLookupStatus(Enum):
    """Outcome of :func:`fetch_detection_request` (distinguishes 404 from 503)."""

    FOUND = "found"
    NOT_FOUND = "not_found"
    STORE_UNAVAILABLE = "store_unavailable"


@dataclass(frozen=True)
class ResultLookup:
    """A 3-state lookup result. ``row`` is set iff ``status is FOUND``.

    The view maps ``NOT_FOUND`` -> 404 (valid id, no persisted row) and ``STORE_UNAVAILABLE`` ->
    503 (the detection store is unconfigured or erroring) -- it never collapses a down store into
    a 404, which would falsely tell the caller "no such result".
    """

    status: ResultLookupStatus
    row: DetectionResultRow | None = None


_RESULT_COLUMNS = (
    "request_id,region_bucket,detected,metadata_result,detected_signed,"
    "watermark_detected,watermark_vendor_id,confidence,responded_at"
)


def _parse_responded_at(value: object) -> datetime:
    """Parse PostgREST's ISO-8601 timestamptz string to an aware UTC datetime."""
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value)
        # PostgREST returns e.g. "2026-08-15T12:35:01.123456+00:00" (or trailing "Z").
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def fetch_detection_request(request_id: str) -> ResultLookup:
    """Look up one persisted detection-request row by ``request_id`` (sync, service-role).

    Returns a :class:`ResultLookup`:
      * ``STORE_UNAVAILABLE`` -- the Supabase client is unconfigured OR the query raised. The
        view maps this to 503 + Retry-After (the data source is down; do NOT lie with 404).
      * ``NOT_FOUND`` -- the query succeeded but matched no row (valid id, nothing persisted; also
        covers a row dropped by the best-effort POST audit write). The view maps this to 404.
      * ``FOUND`` -- the row is returned in ``row``.

    Never raises; errors are logged no-PII (only the request_id, which is a server-generated UUID).
    """
    client = get_supabase_client()
    if client is None:
        logger.info("detection_result.lookup_skipped_no_client", request_id=request_id)
        return ResultLookup(ResultLookupStatus.STORE_UNAVAILABLE)

    try:
        response = (
            client.table(_TABLE)
            .select(_RESULT_COLUMNS)
            .eq("request_id", request_id)
            .limit(1)
            .execute()
        )
    except Exception as exc:  # noqa: BLE001 - DB/PostgREST error -> 503, not a false 404
        logger.error(
            "detection_result.lookup_failed",
            request_id=request_id,
            error_type=type(exc).__name__,
        )
        return ResultLookup(ResultLookupStatus.STORE_UNAVAILABLE)

    data = getattr(response, "data", None) or []
    if not data:
        return ResultLookup(ResultLookupStatus.NOT_FOUND)

    record = data[0]
    confidence = record.get("confidence")
    row = DetectionResultRow(
        request_id=str(record["request_id"]),
        region_bucket=record.get("region_bucket"),
        detected=record.get("detected"),
        metadata_result=record.get("metadata_result"),
        detected_signed=bool(record.get("detected_signed")),
        watermark_detected=bool(record.get("watermark_detected")),
        watermark_vendor_id=record.get("watermark_vendor_id"),
        confidence=float(confidence) if confidence is not None else None,
        responded_at=_parse_responded_at(record["responded_at"]),
    )
    return ResultLookup(ResultLookupStatus.FOUND, row)


__all__ = [
    "DetectionRequestRow",
    "DetectionResultRow",
    "ResultLookup",
    "ResultLookupStatus",
    "fetch_detection_request",
    "flush_audit_writes",
    "record_detection_request",
    "submit_detection_request",
]
