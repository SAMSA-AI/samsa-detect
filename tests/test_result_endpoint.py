"""Endpoint tests for GET /v1/public/detect/result/{request_id} (SAM-165 / E5.7).

Covers the signed-PDF result endpoint contract:
  * 200 + application/pdf for a persisted row within the 24h window (+ the /pdf alias);
  * the returned PDF's signature verifies against the dev CA (AC#4);
  * 410 Gone past the 24h window;
  * 404 for an unknown request_id and for a non-UUID path param;
  * 503 (not 404) when the detection store is unavailable;
  * 503 when result signing material is unconfigured.
"""

from __future__ import annotations

import io
import os
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pypdf import PdfReader

import app.detection.persistence as persistence_module
from app.application import get_app
from app.detection.persistence import DetectionResultRow, ResultLookup, ResultLookupStatus
from app.result.pdf_signer import extract_signature_byterange

from ._c2pa_signing import dev_pdf_signer_material, signing_prereqs_available

_SKIP = os.environ.get("SAMSA_DETECT_SKIP_SIGNING_TESTS") == "1" or not signing_prereqs_available()
pytestmark = pytest.mark.skipif(
    _SKIP, reason="result-PDF signing prereqs (openssl / dev-CA script) not available locally"
)

_REQUEST_ID = "550e8400-e29b-41d4-a716-446655440000"


def _client() -> TestClient:
    return TestClient(get_app())


def _row(*, responded_at: datetime, detected: str | None = "samsa") -> DetectionResultRow:
    return DetectionResultRow(
        request_id=_REQUEST_ID,
        region_bucket="eu",
        detected=detected,
        metadata_result="samsa" if detected == "samsa" else None,
        detected_signed=detected == "samsa",
        watermark_detected=detected == "samsa",
        watermark_vendor_id="samsa-trustmark-v1" if detected == "samsa" else None,
        confidence=0.99 if detected == "samsa" else 0.0,
        responded_at=responded_at,
    )


def _configure_signer(monkeypatch, tmp_path: Path):
    material = dev_pdf_signer_material(tmp_path / "ca")
    monkeypatch.setenv("RESULT_PDF_SIGNER_CERT_PEM", material.signer_cert_pem)
    monkeypatch.setenv("RESULT_PDF_SIGNER_KEY_PEM", material.signer_key_pem)
    return material


def _stub_lookup(monkeypatch, result: ResultLookup):
    monkeypatch.setattr(
        persistence_module, "fetch_detection_request", lambda request_id: result
    )
    # The view imported the symbol into its module namespace; patch there too.
    import app.api.detect.views as views_module

    monkeypatch.setattr(views_module, "fetch_detection_request", lambda request_id: result)


def test_result_returns_signed_pdf_within_window(tmp_path, monkeypatch):
    material = _configure_signer(monkeypatch, tmp_path)
    fresh = datetime.now(timezone.utc) - timedelta(hours=1)
    _stub_lookup(monkeypatch, ResultLookup(ResultLookupStatus.FOUND, _row(responded_at=fresh)))

    resp = _client().get(f"/v1/public/detect/result/{_REQUEST_ID}")

    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/pdf"
    assert resp.content.startswith(b"%PDF")
    assert "attachment" in resp.headers["content-disposition"]
    assert _REQUEST_ID in resp.headers["content-disposition"]
    assert resp.headers["x-content-type-options"] == "nosniff"
    # Cache-Control max-age is positive and within the remaining TTL (<= 24h).
    cache = resp.headers["cache-control"]
    assert cache.startswith("private, max-age=")
    max_age = int(cache.rsplit("=", 1)[1])
    assert 0 < max_age <= 24 * 3600

    # The returned PDF is parseable and its signature verifies against the dev CA (AC#4).
    reader = PdfReader(io.BytesIO(resp.content))
    assert len(reader.pages) >= 1
    content, cms_der = extract_signature_byterange(resp.content)
    content_f = tmp_path / "c.bin"
    sig_f = tmp_path / "s.p7s"
    ca_f = tmp_path / "ca-root.crt"
    content_f.write_bytes(content)
    sig_f.write_bytes(cms_der)
    ca_f.write_text(material.ca_root_pem)
    rc = subprocess.run(
        ["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", str(sig_f),
         "-content", str(content_f), "-CAfile", str(ca_f), "-purpose", "any", "-out", os.devnull],
        capture_output=True, timeout=30,
    ).returncode
    assert rc == 0


def test_pdf_alias_route_serves_same_resource(tmp_path, monkeypatch):
    """The ARCH-8.3 /result/{id}/pdf alias serves a signed PDF too."""
    _configure_signer(monkeypatch, tmp_path)
    fresh = datetime.now(timezone.utc) - timedelta(hours=2)
    _stub_lookup(monkeypatch, ResultLookup(ResultLookupStatus.FOUND, _row(responded_at=fresh)))

    resp = _client().get(f"/v1/public/detect/result/{_REQUEST_ID}/pdf")
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/pdf"
    assert resp.content.startswith(b"%PDF")


def test_result_expired_returns_410(tmp_path, monkeypatch):
    _configure_signer(monkeypatch, tmp_path)
    stale = datetime.now(timezone.utc) - timedelta(hours=25)
    _stub_lookup(monkeypatch, ResultLookup(ResultLookupStatus.FOUND, _row(responded_at=stale)))

    resp = _client().get(f"/v1/public/detect/result/{_REQUEST_ID}")
    assert resp.status_code == 410
    assert "expired" in resp.json()["detail"].lower()


def test_result_just_inside_window_returns_200(tmp_path, monkeypatch):
    _configure_signer(monkeypatch, tmp_path)
    edge = datetime.now(timezone.utc) - timedelta(hours=23, minutes=59)
    _stub_lookup(monkeypatch, ResultLookup(ResultLookupStatus.FOUND, _row(responded_at=edge)))

    resp = _client().get(f"/v1/public/detect/result/{_REQUEST_ID}")
    assert resp.status_code == 200


def test_unknown_request_id_returns_404(tmp_path, monkeypatch):
    _configure_signer(monkeypatch, tmp_path)
    _stub_lookup(monkeypatch, ResultLookup(ResultLookupStatus.NOT_FOUND))

    resp = _client().get(f"/v1/public/detect/result/{_REQUEST_ID}")
    assert resp.status_code == 404


def test_non_uuid_request_id_returns_404(tmp_path, monkeypatch):
    _configure_signer(monkeypatch, tmp_path)
    # No lookup should even happen for a non-UUID; make the stub explode if it is called.
    def _boom(request_id):
        raise AssertionError("lookup must not run for a non-UUID id")

    import app.api.detect.views as views_module

    monkeypatch.setattr(views_module, "fetch_detection_request", _boom)

    resp = _client().get("/v1/public/detect/result/not-a-uuid")
    assert resp.status_code == 404


def test_store_unavailable_returns_503_not_404(tmp_path, monkeypatch):
    """A down detection store must 503 (+Retry-After), never a misleading 404."""
    _configure_signer(monkeypatch, tmp_path)
    _stub_lookup(monkeypatch, ResultLookup(ResultLookupStatus.STORE_UNAVAILABLE))

    resp = _client().get(f"/v1/public/detect/result/{_REQUEST_ID}")
    assert resp.status_code == 503
    assert "retry-after" in {k.lower() for k in resp.headers}


def test_signer_unconfigured_returns_503(tmp_path, monkeypatch):
    """When signing material is unset the endpoint 503s -- it never serves an unsigned PDF."""
    monkeypatch.delenv("RESULT_PDF_SIGNER_CERT_PEM", raising=False)
    monkeypatch.delenv("RESULT_PDF_SIGNER_KEY_PEM", raising=False)
    fresh = datetime.now(timezone.utc) - timedelta(hours=1)
    _stub_lookup(monkeypatch, ResultLookup(ResultLookupStatus.FOUND, _row(responded_at=fresh)))

    resp = _client().get(f"/v1/public/detect/result/{_REQUEST_ID}")
    assert resp.status_code == 503
    assert "retry-after" in {k.lower() for k in resp.headers}


def test_legacy_null_verdict_row_still_serves_pdf(tmp_path, monkeypatch):
    """A pre-migration row (detected=NULL) renders a 'verdict unavailable' PDF, still 200."""
    _configure_signer(monkeypatch, tmp_path)
    fresh = datetime.now(timezone.utc) - timedelta(hours=1)
    _stub_lookup(
        monkeypatch, ResultLookup(ResultLookupStatus.FOUND, _row(responded_at=fresh, detected=None))
    )

    resp = _client().get(f"/v1/public/detect/result/{_REQUEST_ID}")
    assert resp.status_code == 200
    assert resp.content.startswith(b"%PDF")
    text = "\n".join(p.extract_text() or "" for p in PdfReader(io.BytesIO(resp.content)).pages)
    assert "unavailable" in text.lower()


def test_result_endpoint_in_openapi():
    spec = _client().get("/openapi.json").json()
    assert "/v1/public/detect/result/{request_id}" in spec["paths"]
    op = spec["paths"]["/v1/public/detect/result/{request_id}"]["get"]
    assert {"404", "410", "503"} <= set(op["responses"])
