"""Detection orchestrator: combine C2PA verify + watermark decodes into the verdict.

Lean-on-C2PA (ARCHITECTURE.md 8.2/8.3, SAM-160 posture): the C2PA manifest verify is
authoritative. A Trusted, allowlisted Samsa manifest yields ``detected="samsa"`` even if
every watermark decode is unavailable. Watermark hits only add attribution when there is
NO manifest (metadata stripped); they never override a manifest verdict.

503 rule: only a genuine inference/infrastructure failure of an AVAILABLE backend
(``C2paResult.failed`` or a watermark ``WatermarkOutcome.failed``) raises
:class:`UpstreamInferenceError`. A missing/unavailable backend is NOT a failure.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import uuid4

from c2pa import Context

from app.api.detect.schemas import (
    Confidence,
    DetectedVerdict,
    DetectResponse,
    MetadataResult,
    MetadataTechnique,
    Technique,
    WatermarkResult,
    WatermarkTechnique,
)
from app.detection.c2pa_verify import C2paResult, verify_c2pa
from app.detection.watermarks import WatermarkOutcome, decode_for_modality

# Categorical confidence -> numeric(4,3) for the no-PII DB row (in [0, 1]).
_CONFIDENCE_TO_NUMERIC: dict[Confidence, float] = {"high": 0.99, "medium": 0.75, "low": 0.5}


class UpstreamInferenceError(Exception):
    """Raised when an AVAILABLE decoder / the C2PA verifier failed at inference time.

    The view converts this to HTTP 503 + Retry-After. Distinct from graceful
    degradation (an unavailable backend), which is NOT an error.
    """


@dataclass
class DetectionResult:
    """The assembled response plus the derived no-PII DB fields."""

    response: DetectResponse
    detected_signed: bool
    watermark_detected: bool
    watermark_vendor_id: str | None
    confidence_numeric: float | None
    # No-PII verdict enums persisted for the signed-PDF result endpoint (SAM-165): the top-level
    # verdict and the C2PA-metadata technique result. Categorical labels only -- no PII.
    detected: DetectedVerdict
    metadata_result: MetadataResult


def _metadata_technique(c2pa: C2paResult) -> tuple[MetadataTechnique, bool]:
    """Build the metadata technique and return (technique, is_samsa)."""
    result: MetadataResult
    confidence: Confidence
    if not c2pa.present:
        result, confidence = "absent", "low"
    elif c2pa.is_samsa:
        result, confidence = "samsa", "high"
    elif c2pa.tampered:
        result, confidence = "tampered", "high"
    else:
        # Present, validly signed, but not attributable to Samsa (other issuer, or
        # Valid-but-untrusted, or vendor-id/signer not allowlisted).
        result, confidence = "non_samsa", "medium"
    return (
        MetadataTechnique(result=result, confidence=confidence, manifest=c2pa.manifest),
        c2pa.is_samsa,
    )


def _watermark_technique(outcome: WatermarkOutcome) -> WatermarkTechnique:
    """Map an internal WatermarkOutcome to a public ARCH-8.3 watermark technique.

    The public enum has no "unavailable": an unavailable/no-hit decode is reported as
    ``result="absent"`` with ``confidence="low"``. A weak hit is "low_confidence".
    """
    result: WatermarkResult
    confidence: Confidence
    if outcome.result == "samsa":
        result = "samsa"
        confidence = outcome.confidence if outcome.confidence in ("high", "medium", "low") else "medium"
    elif outcome.result == "low_confidence":
        result, confidence = "low_confidence", "low"
    else:  # "no_hit" or "unavailable"
        result, confidence = "absent", "low"
    return WatermarkTechnique(
        result=result,
        confidence=confidence,
        vendor_id=outcome.vendor_id if result == "samsa" else None,
    )


def _derive_verdict(c2pa: C2paResult, watermark_hit: bool) -> DetectedVerdict:
    """The lean-on-C2PA verdict.

    C2PA is authoritative: a Trusted allowlisted Samsa manifest is always "samsa";
    a present-but-not-Samsa manifest (other issuer or tampered) is "non_samsa".
    Only when no manifest is present do watermark hits provide attribution.
    """
    if c2pa.present:
        return "samsa" if c2pa.is_samsa else "non_samsa"
    return "samsa" if watermark_hit else "unknown"


def run_detection(
    asset_bytes: bytes,
    mime_type: str,
    modality: str,
    *,
    trust_context: Context,
    samsa_signer_allowlist: frozenset[str],
    c2pa_verify_url: str,
) -> DetectionResult:
    """Run the full detection pipeline (sync; offload to a thread from the async route)."""
    c2pa = verify_c2pa(
        asset_bytes,
        mime_type,
        trust_context=trust_context,
        samsa_signer_allowlist=samsa_signer_allowlist,
    )

    watermark_outcomes = decode_for_modality(asset_bytes, modality)

    # 503 on a genuine inference/infrastructure failure of an AVAILABLE backend.
    if c2pa.failed or any(o.failed for o in watermark_outcomes):
        raise UpstreamInferenceError("upstream detection inference failure")

    metadata_tech, c2pa_is_samsa = _metadata_technique(c2pa)
    watermark_techs = [_watermark_technique(o) for o in watermark_outcomes]
    techniques: list[Technique] = [metadata_tech, *watermark_techs]

    watermark_hit = any(o.result == "samsa" for o in watermark_outcomes)
    detected = _derive_verdict(c2pa, watermark_hit)

    # No-PII DB fields.
    detected_signed = c2pa.present and c2pa_is_samsa
    watermark_detected = watermark_hit
    samsa_watermark_vendor = next(
        (o.vendor_id for o in watermark_outcomes if o.result == "samsa" and o.vendor_id),
        None,
    )
    watermark_vendor_id = samsa_watermark_vendor or (c2pa.vendor_id if c2pa_is_samsa else None)

    # Confidence numeric: the strongest contributing technique.
    confidence_numeric: float | None
    if detected == "samsa":
        confidence_numeric = _CONFIDENCE_TO_NUMERIC[metadata_tech.confidence] if c2pa_is_samsa else 0.75
    elif detected == "non_samsa":
        confidence_numeric = _CONFIDENCE_TO_NUMERIC[metadata_tech.confidence]
    else:
        confidence_numeric = 0.0

    response = DetectResponse(
        request_id=str(uuid4()),
        detected=detected,
        techniques=techniques,
        external_verification={"c2pa": c2pa_verify_url},
        # ACCEPTED SAM-160 scope deviation: the signed-PDF result GET
        # (GET /v1/public/detect/result/{id}/pdf, ARCH 4.2) is a separate E5.x ticket.
        # The field is shipped (schema-complete) as None to avoid advertising a 404.
        result_pdf_url=None,
        responded_at=datetime.now(timezone.utc),
    )

    return DetectionResult(
        response=response,
        detected_signed=detected_signed,
        watermark_detected=watermark_detected,
        watermark_vendor_id=watermark_vendor_id,
        confidence_numeric=confidence_numeric,
        detected=detected,
        metadata_result=metadata_tech.result,
    )


__all__ = ["DetectionResult", "UpstreamInferenceError", "run_detection"]
