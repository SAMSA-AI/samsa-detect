"""Response schemas for POST /v1/public/detect.

These models follow ARCHITECTURE.md section 8.3 EXACTLY. In particular the
``result`` and ``confidence`` enums match the documented contract verbatim, so the
public response is literally "per ARCHITECTURE.md section 8.3":

  * metadata technique ``result`` in {samsa, non_samsa, absent, tampered}
  * watermark technique ``result`` in {samsa, absent, low_confidence}
  * confidence in {high, medium, low}
  * top-level ``detected`` in {samsa, unknown, non_samsa}

Graceful degradation (an unavailable / GPU-only / not-merged decoder) is NOT a new
enum value here: it maps to the watermark ``result="absent"`` with ``confidence="low"``.
The richer availability/failure state lives only in the internal
``app.detection.watermarks.WatermarkOutcome`` dataclass (used for logging, the 503
decision, and the no-PII DB confidence), never on this public contract.

Lean-on-C2PA posture: the top-level ``detected`` verdict is driven by the
authoritative C2PA manifest verify, not by any watermark. A valid, Trusted,
allowlisted Samsa manifest yields ``detected="samsa"`` even when every watermark
decode is unavailable; watermark hits are corroboration only.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, Field

DetectedVerdict = Literal["samsa", "unknown", "non_samsa"]
Confidence = Literal["high", "medium", "low"]
MetadataResult = Literal["samsa", "non_samsa", "absent", "tampered"]
WatermarkResult = Literal["samsa", "absent", "low_confidence"]


class ManifestSummary(BaseModel):
    """Layperson-readable summary of a verified C2PA manifest (ARCH 8.3)."""

    claim_generator: str | None = None
    digital_source_type: str | None = None
    upstream_provider: str | None = None
    upstream_model: str | None = None
    timestamp: str | None = None
    assertions: list[str] = Field(default_factory=list)


class MetadataTechnique(BaseModel):
    """The C2PA-metadata detection technique (authoritative layer)."""

    type: Literal["metadata"] = "metadata"
    result: MetadataResult
    confidence: Confidence
    manifest: ManifestSummary | None = None


class WatermarkTechnique(BaseModel):
    """A watermark detection technique (best-effort corroboration only)."""

    type: Literal["watermark"] = "watermark"
    result: WatermarkResult
    confidence: Confidence
    vendor_id: str | None = None


Technique = Annotated[
    MetadataTechnique | WatermarkTechnique,
    Field(discriminator="type"),
]


class DetectResponse(BaseModel):
    """Response envelope for POST /v1/public/detect (ARCHITECTURE.md section 8.3)."""

    request_id: str
    detected: DetectedVerdict
    techniques: list[Technique]
    external_verification: dict[str, str] = Field(default_factory=dict)
    result_pdf_url: str | None = None
    responded_at: datetime


__all__ = [
    "Confidence",
    "DetectResponse",
    "DetectedVerdict",
    "ManifestSummary",
    "MetadataResult",
    "MetadataTechnique",
    "Technique",
    "WatermarkResult",
    "WatermarkTechnique",
]
