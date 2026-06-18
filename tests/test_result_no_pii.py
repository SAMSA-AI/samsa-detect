"""No-PII HARD test for the signed-PDF detection result (SAM-165 / E5.7, Code Measure 2.1).

The result PDF must contain ONLY no-PII fields. This asserts BOTH:
  * a STRUCTURAL guarantee -- ``DetectionResultRow`` (the only data the renderer sees) has no
    IP / User-Agent / filename / upload-bytes field; and
  * a RENDERED-CONTENT guarantee -- the text extracted from the rendered PDF (via pypdf) contains
    none of a battery of PII probes.

It also asserts the signed PDF re-parses cleanly (parseability after the incremental-update
signature).
"""

from __future__ import annotations

import dataclasses
import io
import os
from datetime import datetime, timezone

import pytest
from pypdf import PdfReader

from app.detection.persistence import DetectionResultRow
from app.result.pdf_render import ResultPdfFields, render_result_pdf
from app.result.pdf_signer import LocalKeyCmsSigner, sign_pdf

from ._c2pa_signing import dev_pdf_signer_material, signing_prereqs_available

_SKIP = os.environ.get("SAMSA_DETECT_SKIP_SIGNING_TESTS") == "1" or not signing_prereqs_available()

# Probes that must NEVER appear in the PDF (IP, UA, filename, upload-bytes marker).
_PII_PROBES = (
    "203.0.113.7",            # client IP
    "2001:db8::dead:beef",    # IPv6
    "Mozilla/5.0 pii-agent",  # User-Agent
    "secret-upload.jpg",      # filename
    "UPLOAD_BYTES_MARKER",    # a byte sequence from the uploaded asset
    "user_agent",
)


def _fields() -> ResultPdfFields:
    return ResultPdfFields(
        request_id="550e8400-e29b-41d4-a716-446655440000",
        detected="samsa",
        metadata_result="samsa",
        watermark_detected=True,
        watermark_vendor_id="samsa-trustmark-v1",
        confidence=0.99,
        region_bucket="eu",
        responded_at=datetime(2026, 8, 15, 12, 35, 1, tzinfo=timezone.utc),
        verify_url="https://verify.contentauthenticity.org",
    )


def test_detection_result_row_has_no_pii_fields():
    """Structural guarantee: the row the renderer consumes carries NO PII field."""
    field_names = {f.name for f in dataclasses.fields(DetectionResultRow)}
    forbidden = {"ip", "ip_address", "client_ip", "user_agent", "ua", "filename",
                 "file_name", "upload", "upload_bytes", "body", "content"}
    leaked = field_names & forbidden
    assert not leaked, f"unexpected PII-ish field(s): {leaked}"
    # The exact no-PII column set (verdict enums + aggregates + coarse region + timestamp).
    assert field_names == {
        "request_id", "region_bucket", "detected", "metadata_result", "detected_signed",
        "watermark_detected", "watermark_vendor_id", "confidence", "responded_at",
    }


def test_rendered_pdf_text_contains_no_pii():
    """Rendered-content guarantee: extracted PDF text has none of the PII probes."""
    pdf = render_result_pdf(_fields())
    reader = PdfReader(io.BytesIO(pdf))
    text = "\n".join(page.extract_text() or "" for page in reader.pages)
    lowered = text.lower()
    for probe in _PII_PROBES:
        assert probe.lower() not in lowered, f"PII probe leaked into PDF: {probe!r}"
    # Sanity: the legitimate no-PII content IS present, so the extraction is actually reading text.
    assert "550e8400-e29b-41d4-a716-446655440000" in text
    assert "samsa" in lowered


@pytest.mark.skipif(_SKIP, reason="signing prereqs not available locally")
def test_signed_pdf_text_contains_no_pii_and_parses(tmp_path):
    """The SIGNED PDF re-parses and its extracted text still contains no PII."""
    material = dev_pdf_signer_material(tmp_path / "ca")
    signer = LocalKeyCmsSigner(
        cert_chain_pem=material.signer_cert_pem, private_key_pem=material.signer_key_pem
    )
    signed = sign_pdf(render_result_pdf(_fields()), signer)

    reader = PdfReader(io.BytesIO(signed))
    assert len(reader.pages) >= 1
    text = "\n".join(page.extract_text() or "" for page in reader.pages).lower()
    for probe in _PII_PROBES:
        assert probe.lower() not in text


def test_responded_at_rendered_in_utc_regardless_of_tz():
    """A non-UTC aware responded_at must render its UTC-converted clock time, labelled UTC.

    Guards against astimezone() (no arg) rendering the host's local timezone while the label
    claims UTC.
    """
    from datetime import timedelta

    # 14:35:01 at +02:00 == 12:35:01 UTC.
    plus_two = timezone(timedelta(hours=2))
    fields = ResultPdfFields(
        request_id="550e8400-e29b-41d4-a716-446655440000",
        detected="samsa",
        metadata_result="samsa",
        watermark_detected=False,
        watermark_vendor_id=None,
        confidence=0.99,
        region_bucket="eu",
        responded_at=datetime(2026, 8, 15, 14, 35, 1, tzinfo=plus_two),
        verify_url="https://verify.contentauthenticity.org",
    )
    pdf = render_result_pdf(fields)
    text = "\n".join(p.extract_text() or "" for p in PdfReader(io.BytesIO(pdf)).pages)
    assert "2026-08-15 12:35:01 UTC" in text
    assert "14:35:01" not in text  # not the original +02:00 wall-clock


def test_watermark_never_labelled_primary():
    """Lean-on-C2PA: the watermark line must NEVER call the watermark 'primary'."""
    pdf = render_result_pdf(_fields())
    reader = PdfReader(io.BytesIO(pdf))
    text = "\n".join(page.extract_text() or "" for page in reader.pages).lower()
    # The PDF explicitly frames the watermark as corroboration; assert it never asserts primacy.
    assert "corroboration" in text
    assert "watermark is the primary" not in text
    assert "primary signal: a samsa watermark" not in text


def test_watermark_only_verdict_not_attributed_to_c2pa():
    """A watermark-only samsa verdict (no C2PA manifest) must NOT claim it was C2PA-determined.

    Mirrors orchestrator._derive_verdict: when no manifest is present, a watermark hit yields
    detected="samsa" with metadata_result="absent". The PDF must attribute the verdict to the
    watermark, not to C2PA metadata.
    """
    fields = ResultPdfFields(
        request_id="550e8400-e29b-41d4-a716-446655440000",
        detected="samsa",
        metadata_result="absent",  # no C2PA manifest
        watermark_detected=True,
        watermark_vendor_id="samsa-trustmark-v1",
        confidence=0.75,
        region_bucket="eu",
        responded_at=datetime(2026, 8, 15, 12, 35, 1, tzinfo=timezone.utc),
        verify_url="https://verify.contentauthenticity.org",
    )
    raw = "\n".join(
        p.extract_text() or "" for p in PdfReader(io.BytesIO(render_result_pdf(fields))).pages
    )
    # Normalise whitespace so a line-wrap in the rendered PDF does not break the phrase match.
    text = " ".join(raw.split())
    assert "determined by C2PA provenance metadata" not in text
    assert "based on a detected Samsa watermark" in text


def test_c2pa_present_verdict_attributed_to_c2pa():
    """When a C2PA manifest IS present, the PDF attributes the verdict to C2PA (authoritative)."""
    text = "\n".join(
        p.extract_text() or "" for p in PdfReader(io.BytesIO(render_result_pdf(_fields()))).pages
    )
    # _fields() has metadata_result="samsa" (manifest present).
    assert "determined by C2PA provenance metadata, which is authoritative" in text
