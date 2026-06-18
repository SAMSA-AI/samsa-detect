"""Endpoint tests for POST /v1/public/detect (multipart, cap, schema, no-PII, 503)."""

from __future__ import annotations

import io

import pytest
from fastapi.testclient import TestClient

import app.detection.orchestrator as orchestrator_module
import app.detection.persistence as persistence_module
import app.detection.watermarks as watermarks_module
from app.application import get_app
from app.detection.watermarks import WatermarkOutcome

from .conftest import multipart_file
from ._c2pa_signing import jpeg_bytes, png_bytes


def _client() -> TestClient:
    return TestClient(get_app())


def test_unsigned_jpeg_returns_unknown_with_absent_techniques():
    """A plain unsigned JPEG: 200, detected=unknown, ARCH-8.3 techniques all absent."""
    resp = _client().post("/v1/public/detect", files=multipart_file(jpeg_bytes()))

    assert resp.status_code == 200
    body = resp.json()
    # ARCH 8.3 top-level shape.
    assert set(body) >= {
        "request_id",
        "detected",
        "techniques",
        "external_verification",
        "result_pdf_url",
        "responded_at",
    }
    assert body["detected"] == "unknown"
    assert body["external_verification"]["c2pa"] == "https://verify.contentauthenticity.org"
    assert body["result_pdf_url"] is None
    assert body["request_id"]
    assert body["responded_at"]

    techniques = body["techniques"]
    metadata = [t for t in techniques if t["type"] == "metadata"]
    watermarks = [t for t in techniques if t["type"] == "watermark"]
    assert len(metadata) == 1
    assert metadata[0]["result"] == "absent"  # no manifest present
    # Two watermark techniques for an image; all unavailable -> ARCH-8.3 "absent"/"low".
    assert len(watermarks) == 2
    for wm in watermarks:
        assert wm["result"] == "absent"
        assert wm["confidence"] == "low"
        # Public schema never exposes the internal "unavailable" value.
        assert wm["result"] != "unavailable"


def test_png_is_accepted_as_image():
    resp = _client().post(
        "/v1/public/detect",
        files=multipart_file(png_bytes(), filename="x.png", content_type="image/png"),
    )
    assert resp.status_code == 200
    assert resp.json()["detected"] == "unknown"


def test_corrupt_image_bytes_do_not_500_or_503():
    """Garbage bytes that sniff as an image must degrade to 200 'unknown', not 503/500.

    A malformed asset is a caller-input property (no parseable manifest = absent),
    not a verifier infrastructure failure.
    """
    # JPEG SOI marker followed by garbage -> sniffs as image, unreadable as C2PA.
    corrupt = b"\xff\xd8\xff" + b"\x00\x11\x22garbage-not-a-real-jpeg" * 4
    resp = _client().post(
        "/v1/public/detect", files=multipart_file(corrupt, content_type="image/jpeg")
    )
    assert resp.status_code == 200
    assert resp.json()["detected"] == "unknown"


def test_extra_form_field_alongside_file_is_accepted():
    """A regular form field sent with the upload must not trip the one-file check."""
    resp = _client().post(
        "/v1/public/detect",
        files=multipart_file(jpeg_bytes()),
        data={"note": "an unrelated text field"},
    )
    assert resp.status_code == 200
    assert resp.json()["detected"] == "unknown"


def test_multipart_with_only_form_field_no_file_returns_400():
    """A multipart/form-data body with only a non-file field (no filename) -> 400."""
    boundary = "testboundary123"
    body = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="note"\r\n\r\n'
        "no file here\r\n"
        f"--{boundary}--\r\n"
    ).encode("latin-1")
    resp = _client().post(
        "/v1/public/detect",
        content=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    assert resp.status_code == 400


def test_unsupported_media_type_returns_415():
    resp = _client().post(
        "/v1/public/detect",
        files=multipart_file(b"%PDF-1.7 not media", filename="x.pdf", content_type="application/pdf"),
    )
    assert resp.status_code == 415


def test_non_multipart_returns_415():
    resp = _client().post("/v1/public/detect", json={"not": "multipart"})
    assert resp.status_code == 415


def test_openapi_publishes_detect_response_schema():
    """The detect 200 response must be documented with the ARCH 8.3 DetectResponse."""
    spec = _client().get("/openapi.json").json()
    op = spec["paths"]["/v1/public/detect"]["post"]
    ref = op["responses"]["200"]["content"]["application/json"]["schema"]["$ref"]
    assert ref.endswith("/DetectResponse")
    props = spec["components"]["schemas"]["DetectResponse"]["properties"]
    assert {"request_id", "detected", "techniques", "external_verification", "responded_at"} <= set(props)
    # Documented error responses.
    assert {"413", "415", "400", "503"} <= set(op["responses"])


def test_uses_prebuffered_body_not_request_body(monkeypatch):
    """The route must read the middleware's prebuffered body, not Request.body().

    Reading via Request.body() would cache a second full-size copy on the request; the
    body-limit middleware hands the joined body via scope state to keep peak memory to
    one copy. Guards against that regressing.
    """
    import app.api.detect.views as views_module

    hits = {"prebuffer": 0}
    original = views_module._take_prebuffered_body

    def _tracked(request):
        result = original(request)
        if result is not None:
            hits["prebuffer"] += 1
        return result

    monkeypatch.setattr(views_module, "_take_prebuffered_body", _tracked)
    resp = _client().post("/v1/public/detect", files=multipart_file(jpeg_bytes()))
    assert resp.status_code == 200
    assert hits["prebuffer"] == 1


def test_prebuffer_handoff_releases_replay_receive_buffer(monkeypatch):
    """Taking the prebuffer must release the middleware replay receive's body reference.

    The body-limit middleware installs a single-shot replay ``receive`` that pins the
    full-size upload until read. The route parses from scope state and never drains that
    stream, so it must clear the replay's reference at handoff -- otherwise the buffer is
    retained for the whole request and C2PA detection runs at ~2x peak memory. We capture
    the request's ``receive`` at handoff and assert its ``body`` is None afterwards (the
    explicit release path is exercised end-to-end through the real route).
    """
    import app.api.detect.views as views_module

    captured: dict[str, object] = {}
    original = views_module._take_prebuffered_body

    def _capture(request):
        receive = getattr(request, "_receive", None)
        # The replay receive shares the buffer before handoff and is nulled after.
        captured["had_buffer_before"] = bool(getattr(receive, "body", None))
        result = original(request)
        captured["receive"] = receive
        captured["body_after"] = getattr(receive, "body", "missing")
        return result

    monkeypatch.setattr(views_module, "_take_prebuffered_body", _capture)
    resp = _client().post("/v1/public/detect", files=multipart_file(jpeg_bytes()))
    assert resp.status_code == 200
    # The replay receive carried the buffer before handoff and was released to None after.
    assert captured["had_buffer_before"] is True
    assert captured["body_after"] is None


def test_malformed_multipart_boundary_returns_400_not_500():
    """A malformed/over-long multipart boundary must surface as 400, not an unhandled 500."""
    # An over-long boundary makes python-multipart raise during parser construction.
    bad_boundary = "x" * 5000
    body = (
        f"--{bad_boundary}\r\n"
        'Content-Disposition: form-data; name="file"; filename="a.jpg"\r\n'
        "Content-Type: image/jpeg\r\n\r\n"
        "\xff\xd8\xff data\r\n"
        f"--{bad_boundary}--\r\n"
    ).encode("latin-1")
    resp = _client().post(
        "/v1/public/detect",
        content=body,
        headers={"Content-Type": f"multipart/form-data; boundary={bad_boundary}"},
    )
    assert resp.status_code == 400


def test_mov_sniffs_as_quicktime_mime():
    """A MOV (ftyp 'qt  ' major brand) must sniff to video/quicktime, not video/mp4."""
    from app.api.detect.views import _sniff_modality_and_mime

    mov = b"\x00\x00\x00\x14ftypqt  " + b"\x00" * 16
    assert _sniff_modality_and_mime(mov, "application/octet-stream") == ("video", "video/quicktime")
    # Declared video/quicktime is honoured even for a generic-brand ftyp box.
    mp4_brand = b"\x00\x00\x00\x18ftypisom" + b"\x00" * 16
    assert _sniff_modality_and_mime(mp4_brand, "video/quicktime") == ("video", "video/quicktime")
    # A plain mp4 brand stays video/mp4.
    assert _sniff_modality_and_mime(mp4_brand, "video/mp4") == ("video", "video/mp4")


def test_empty_file_returns_400():
    resp = _client().post("/v1/public/detect", files=multipart_file(b"", content_type="image/jpeg"))
    assert resp.status_code == 400


def test_body_over_cap_returns_413_before_endpoint(monkeypatch):
    """An over-limit body is rejected with 413 by the middleware, before the route runs.

    We shrink MAX_UPLOAD_BYTES via env so the test is fast, and assert the route's
    detection code is NEVER reached (the body-cap middleware short-circuits).
    """
    monkeypatch.setenv("MAX_UPLOAD_BYTES", "1024")

    called = {"run": False}

    def _boom(*args, **kwargs):
        called["run"] = True
        raise AssertionError("run_detection must not be called for an over-limit body")

    monkeypatch.setattr(orchestrator_module, "run_detection", _boom)

    oversized = jpeg_bytes((256, 256))  # comfortably over 1 KiB
    assert len(oversized) > 1024
    resp = _client().post("/v1/public/detect", files=multipart_file(oversized))

    assert resp.status_code == 413
    assert resp.json()["detail"] == "Upload exceeds 50 MB limit."
    assert called["run"] is False


def test_no_pii_persistence_records_only_allowed_columns(monkeypatch):
    """The audit row must contain exactly the no-PII columns and no IP/UA/filename/body."""
    captured: list[dict] = []

    class _FakeTable:
        def insert(self, row):
            captured.append(row)
            return self

        def execute(self):
            return None

    class _FakeClient:
        def table(self, name):
            assert name == "compliance_detection_requests"
            return _FakeTable()

    monkeypatch.setattr(persistence_module, "get_supabase_client", lambda: _FakeClient())

    resp = _client().post(
        "/v1/public/detect",
        files=multipart_file(jpeg_bytes(), filename="secret-name.jpg"),
        headers={"CF-IPCountry": "DE", "User-Agent": "pii-ua/1.0", "X-Forwarded-For": "203.0.113.7"},
    )
    assert resp.status_code == 200
    # The audit write is fire-and-forget on a bounded executor; drain it before asserting.
    assert persistence_module.flush_audit_writes()
    assert len(captured) == 1
    row = captured[0]

    assert set(row) == {
        "request_id",
        "region_bucket",
        # No-PII verdict enums (SAM-165): categorical labels only, used by the signed-PDF result
        # endpoint. Still no PII.
        "detected",
        "metadata_result",
        "detected_signed",
        "watermark_detected",
        "watermark_vendor_id",
        "confidence",
        "responded_at",
    }
    assert row["region_bucket"] == "eu"
    assert row["detected_signed"] is False
    assert row["watermark_detected"] is False
    # The no-PII verdict columns carry the true verdict for this unsigned upload.
    assert row["detected"] == "unknown"
    assert row["metadata_result"] == "absent"
    # No PII anywhere in the row.
    blob = repr(row)
    for pii in ("secret-name", "pii-ua", "203.0.113.7", "ip", "user_agent", "filename"):
        assert pii not in blob


def test_hung_audit_write_does_not_block_response(monkeypatch):
    """A HUNG audit insert must not stall the response (fire-and-forget on the executor)."""
    import threading
    import time

    release = threading.Event()

    class _HungTable:
        def insert(self, row):
            return self

        def execute(self):
            release.wait(10)  # block until the test releases it (simulates a hung DB)
            return None

    class _HungClient:
        def table(self, name):
            return _HungTable()

    monkeypatch.setattr(persistence_module, "get_supabase_client", lambda: _HungClient())

    try:
        start = time.monotonic()
        resp = _client().post("/v1/public/detect", files=multipart_file(jpeg_bytes()))
        elapsed = time.monotonic() - start
        assert resp.status_code == 200
        assert resp.json()["detected"] == "unknown"
        # Response returns immediately even though the audit write is blocked in a thread.
        assert elapsed < 2.0
    finally:
        release.set()  # let the background worker finish so it doesn't leak into other tests
        persistence_module.flush_audit_writes()


@pytest.mark.parametrize(
    ("country", "expected_bucket"),
    [("DE", "eu"), ("US", "us"), ("JP", "other"), (None, None)],
)
def test_region_bucket_from_cf_header(monkeypatch, country, expected_bucket):
    captured: list[dict] = []

    class _FakeTable:
        def insert(self, row):
            captured.append(row)
            return self

        def execute(self):
            return None

    class _FakeClient:
        def table(self, name):
            return _FakeTable()

    monkeypatch.setattr(persistence_module, "get_supabase_client", lambda: _FakeClient())

    headers = {"CF-IPCountry": country} if country is not None else {}
    resp = _client().post("/v1/public/detect", files=multipart_file(jpeg_bytes()), headers=headers)
    assert resp.status_code == 200
    assert persistence_module.flush_audit_writes()
    assert captured[0]["region_bucket"] == expected_bucket


def _capture_region_bucket(monkeypatch, headers: dict) -> str | None:
    """POST a detect request with the given headers; return the persisted region_bucket."""
    captured: list[dict] = []

    class _FakeTable:
        def insert(self, row):
            captured.append(row)
            return self

        def execute(self):
            return None

    class _FakeClient:
        def table(self, name):
            return _FakeTable()

    monkeypatch.setattr(persistence_module, "get_supabase_client", lambda: _FakeClient())
    resp = _client().post("/v1/public/detect", files=multipart_file(jpeg_bytes()), headers=headers)
    assert resp.status_code == 200
    assert persistence_module.flush_audit_writes()
    return captured[0]["region_bucket"]


def test_region_bucket_prefers_worker_header(monkeypatch):
    """The Worker-forwarded X-Samsa-Region-Bucket wins over CF-IPCountry."""
    # Worker says "us"; the stale country header says DE. The pre-coarsened bucket wins.
    bucket = _capture_region_bucket(
        monkeypatch, {"X-Samsa-Region-Bucket": "us", "CF-IPCountry": "DE"}
    )
    assert bucket == "us"


def test_region_bucket_invalid_header_falls_back_to_country(monkeypatch):
    """An unrecognised X-Samsa-Region-Bucket value falls back to CF-IPCountry."""
    bucket = _capture_region_bucket(
        monkeypatch, {"X-Samsa-Region-Bucket": "europe", "CF-IPCountry": "DE"}
    )
    assert bucket == "eu"


def test_region_bucket_absent_header_uses_country(monkeypatch):
    """With no X-Samsa-Region-Bucket header, the legacy CF-IPCountry path is used."""
    bucket = _capture_region_bucket(monkeypatch, {"CF-IPCountry": "US"})
    assert bucket == "us"


def test_persistence_failure_does_not_break_response(monkeypatch):
    """A DB insert failure is swallowed; the detection result is still returned."""

    class _BoomClient:
        def table(self, name):
            raise RuntimeError("db down")

    monkeypatch.setattr(persistence_module, "get_supabase_client", lambda: _BoomClient())

    resp = _client().post("/v1/public/detect", files=multipart_file(jpeg_bytes()))
    assert resp.status_code == 200
    assert resp.json()["detected"] == "unknown"


def test_failing_audit_write_does_not_break_response_and_trips_breaker(monkeypatch):
    """A failing Supabase insert is swallowed; repeated failures trip the circuit breaker.

    The real hung-DB protection is the supabase client's postgrest_client_timeout (the
    sync call returns on its own); here we simulate fast failures and assert (a) the
    detection response is always 200 and (b) after the failure threshold the breaker
    opens and short-circuits further write attempts.
    """
    import app.detection.persistence as pmod

    attempts = {"n": 0}

    class _FailingClient:
        def table(self, name):
            return self

        def insert(self, row):
            return self

        def execute(self):
            attempts["n"] += 1
            raise RuntimeError("db down")

    # Fresh breaker so the test is independent of others.
    monkeypatch.setattr(pmod, "_breaker", pmod._CircuitBreaker(pmod._FAILURE_THRESHOLD, 30.0))
    monkeypatch.setattr(persistence_module, "get_supabase_client", lambda: _FailingClient())

    # Drive enough requests to exceed the failure threshold; every response is 200. The
    # writes are fire-and-forget, so flush after each so the breaker state is settled.
    for _ in range(pmod._FAILURE_THRESHOLD + 3):
        resp = _client().post("/v1/public/detect", files=multipart_file(jpeg_bytes()))
        assert resp.status_code == 200
        assert resp.json()["detected"] == "unknown"
        assert pmod.flush_audit_writes()

    # Once the breaker opened, it stopped calling the DB: attempts capped at the threshold.
    assert attempts["n"] == pmod._FAILURE_THRESHOLD
    assert pmod._breaker.is_open() is True


def test_available_decoder_inference_failure_returns_503(monkeypatch):
    """An AVAILABLE decoder raising mid-inference -> 503 + Retry-After (per AC)."""

    def _failing_decoders(asset_bytes, modality):
        return [
            WatermarkOutcome(
                technique="trustmark",
                result="no_hit",
                confidence="none",
                available=True,
                failed=True,
            )
        ]

    monkeypatch.setattr(watermarks_module, "decode_for_modality", _failing_decoders)
    # orchestrator imported decode_for_modality by name; patch there too.
    monkeypatch.setattr(orchestrator_module, "decode_for_modality", _failing_decoders)

    resp = _client().post("/v1/public/detect", files=multipart_file(jpeg_bytes()))
    assert resp.status_code == 503
    assert resp.headers["Retry-After"] == "30"


def test_unavailable_decoder_is_not_503(monkeypatch):
    """An UNAVAILABLE decoder must NOT 503 (it degrades to a 200 'absent')."""

    def _unavailable_decoders(asset_bytes, modality):
        return [
            WatermarkOutcome(
                technique="trustmark",
                result="unavailable",
                confidence="none",
                available=False,
                failed=False,
            )
        ]

    monkeypatch.setattr(orchestrator_module, "decode_for_modality", _unavailable_decoders)

    resp = _client().post("/v1/public/detect", files=multipart_file(jpeg_bytes()))
    assert resp.status_code == 200


def test_c2pa_verifier_infra_error_returns_503(monkeypatch):
    """A genuine C2PA verifier infrastructure error -> 503."""
    from app.detection.c2pa_verify import C2paResult

    monkeypatch.setattr(
        orchestrator_module,
        "verify_c2pa",
        lambda *a, **k: C2paResult(present=False, failed=True),
    )

    resp = _client().post("/v1/public/detect", files=multipart_file(jpeg_bytes()))
    assert resp.status_code == 503
    assert resp.headers["Retry-After"] == "30"
