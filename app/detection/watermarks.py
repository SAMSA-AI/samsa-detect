"""Best-effort watermark decoder adapters (corroboration only).

Lean-on-C2PA: these are NEVER the authoritative signal. They corroborate a C2PA
verdict and can positively attribute an asset to Samsa only when there is no manifest
at all (metadata stripped). The per-technique breakdown reports each decoder's result,
but the top-level ``detected`` verdict is driven by C2PA verify.

Graceful degradation (the core Phase-1 behaviour):
  * Each adapter lazily imports its heavy backend (onnxruntime+trustmark / torch+
    videoseal / opencv). samsa-detect deliberately does NOT ship those deps or the model
    artefacts, so in the Phase-1 deployment ALL FOUR adapters report ``available=False``
    and the endpoint leans entirely on C2PA. The adapter seam is the integration point
    for when the decoder libraries are added to the detect image (OPS-TODO / follow-up).
  * An ImportError / missing-artefact / unsupported-backend condition means the
    technique is unavailable: ``available=False``, never an exception, never a 503.
  * Only when a backend IS importable but raises DURING inference does the adapter set
    ``failed=True`` -- the orchestrator translates that (an available library failing)
    into HTTP 503 + Retry-After, per the AC. A missing library is NOT a failure.

The public ARCH-8.3 response never exposes "unavailable": the orchestrator maps an
unavailable/no-hit outcome to ``result="absent"`` (see app/detection/orchestrator.py).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

import structlog

logger = structlog.stdlib.get_logger(__name__)

# Internal result enum (richer than the public ARCH-8.3 watermark result enum).
# "unavailable" lives ONLY here; the orchestrator maps it to the public "absent".
InternalResult = str  # "samsa" | "low_confidence" | "no_hit" | "unavailable"


@dataclass
class WatermarkOutcome:
    """Internal outcome of one watermark decode attempt (not the public schema)."""

    technique: str  # "trustmark" | "video_seal" | "invisible_watermark" | "corner_badge"
    result: InternalResult
    confidence: str  # "high" | "medium" | "low" | "none"
    vendor_id: str | None = None
    available: bool = True
    failed: bool = False  # available backend raised during inference -> 503


def _unavailable(technique: str, reason: str) -> WatermarkOutcome:
    """Build the graceful-degradation outcome for an absent/GPU-only backend."""
    logger.info("watermark.unavailable", technique=technique, reason=reason)
    return WatermarkOutcome(
        technique=technique,
        result="unavailable",
        confidence="none",
        available=False,
    )


def _failed(technique: str, error_type: str) -> WatermarkOutcome:
    """Build the outcome for an AVAILABLE backend that raised during inference."""
    logger.warning("watermark.inference_failed", technique=technique, error_type=error_type)
    return WatermarkOutcome(
        technique=technique,
        result="no_hit",
        confidence="none",
        available=True,
        failed=True,
    )


class BackendNotProvisioned(RuntimeError):
    """Raised by a Phase-1 decoder seam whose backend lib is importable but the decode
    path / model artefact is not yet wired. Classified as UNAVAILABLE, never a failure.
    """


def _run_adapter(technique: str, backend: Callable[[], WatermarkOutcome]) -> WatermarkOutcome:
    """Run a decode backend, classifying not-provisioned as unavailable, runtime as failed.

    The backend callable imports its heavy deps lazily (raising ImportError when absent)
    and performs the decode. We never let any exception escape:
      * ImportError / ModuleNotFoundError (lib absent)                  -> unavailable
      * BackendNotProvisioned / NotImplementedError (decode not wired)  -> unavailable
      * anything else (an AVAILABLE backend raising mid-inference)      -> failed (-> 503)
    """
    try:
        return backend()
    except (ImportError, ModuleNotFoundError) as exc:
        return _unavailable(technique, reason=type(exc).__name__)
    except (BackendNotProvisioned, NotImplementedError):
        return _unavailable(technique, reason="backend_not_provisioned")
    except Exception as exc:  # noqa: BLE001 - available backend failed during inference
        return _failed(technique, error_type=type(exc).__name__)


# --- The four decoders ------------------------------------------------------------
#
# Phase 1: samsa-detect ships none of the heavy backends, so each lazy import raises
# ImportError and the adapter degrades to "unavailable". The decode bodies below are
# the integration seams: when ops adds the libraries + artefacts to the detect image,
# the real decode wiring (mirroring daku-main's app/services/compliance/watermarking
# decoders) is dropped in here behind the same lazy import.


def decode_trustmark_image(image_bytes: bytes) -> WatermarkOutcome:
    """TrustMark image watermark decode (image primary, soft-binding corroboration)."""

    def _backend() -> WatermarkOutcome:
        import onnxruntime  # noqa: F401 - presence probe; absent in Phase-1 image
        import trustmark  # noqa: F401 - absent in Phase-1 image

        # Integration seam: real decode lands here once the backend + ONNX artefacts
        # are provisioned. Until then the imports above raise ImportError -> unavailable.
        raise BackendNotProvisioned("trustmark decode backend not provisioned")

    return _run_adapter("trustmark", _backend)


def decode_invisible_watermark_image(image_bytes: bytes) -> WatermarkOutcome:
    """invisible-watermark (DCT/DWT) image public-secondary decode."""

    def _backend() -> WatermarkOutcome:
        import cv2  # noqa: F401 - absent in Phase-1 image (no opencv dep)

        raise BackendNotProvisioned("invisible-watermark decode backend not provisioned")

    return _run_adapter("invisible_watermark", _backend)


def decode_video_seal(video_bytes: bytes) -> WatermarkOutcome:
    """Meta Video Seal video watermark detect (video primary, GPU-only)."""

    def _backend() -> WatermarkOutcome:
        import torch  # noqa: F401 - absent in Phase-1 image (GPU-only)
        import videoseal  # noqa: F401 - absent in Phase-1 image

        raise BackendNotProvisioned("video-seal detect backend not provisioned")

    return _run_adapter("video_seal", _backend)


def decode_corner_badge_video(video_bytes: bytes) -> WatermarkOutcome:
    """Corner-of-frame video badge pixel-steg decode (video public-secondary)."""

    def _backend() -> WatermarkOutcome:
        import cv2  # noqa: F401 - absent in Phase-1 image (no opencv/ffmpeg)

        raise BackendNotProvisioned("corner-badge decode backend not provisioned")

    return _run_adapter("corner_badge", _backend)


def decode_for_modality(asset_bytes: bytes, modality: str) -> list[WatermarkOutcome]:
    """Run the watermark decoders appropriate for the asset modality.

    image -> TrustMark (primary) + invisible-watermark (public secondary)
    video -> Meta Video Seal (primary) + corner-of-frame badge (public secondary)
    """
    if modality == "image":
        return [
            decode_trustmark_image(asset_bytes),
            decode_invisible_watermark_image(asset_bytes),
        ]
    if modality == "video":
        return [
            decode_video_seal(asset_bytes),
            decode_corner_badge_video(asset_bytes),
        ]
    return []


__all__ = [
    "WatermarkOutcome",
    "decode_corner_badge_video",
    "decode_for_modality",
    "decode_invisible_watermark_image",
    "decode_trustmark_image",
    "decode_video_seal",
]
