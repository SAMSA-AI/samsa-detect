"""Unit tests for the watermark decoder adapters' graceful degradation.

In the Phase-1 samsa-detect image none of the heavy backends (onnxruntime+trustmark,
torch+videoseal, opencv) are installed, so every adapter must report unavailable
WITHOUT raising. This is the lean-on-C2PA degradation contract.
"""

from app.detection.watermarks import (
    WatermarkOutcome,
    decode_corner_badge_video,
    decode_for_modality,
    decode_invisible_watermark_image,
    decode_trustmark_image,
    decode_video_seal,
)


def test_trustmark_adapter_unavailable_when_backend_absent():
    outcome = decode_trustmark_image(b"not-a-real-image")
    assert outcome.available is False
    assert outcome.result == "unavailable"
    assert outcome.failed is False
    assert outcome.technique == "trustmark"


def test_invisible_watermark_adapter_unavailable_when_backend_absent():
    outcome = decode_invisible_watermark_image(b"x")
    assert outcome.available is False
    assert outcome.failed is False


def test_video_seal_adapter_unavailable_when_backend_absent():
    outcome = decode_video_seal(b"x")
    assert outcome.available is False
    assert outcome.failed is False


def test_corner_badge_adapter_unavailable_when_backend_absent():
    outcome = decode_corner_badge_video(b"x")
    assert outcome.available is False
    assert outcome.failed is False


def test_decode_for_modality_image_runs_two_decoders():
    outcomes = decode_for_modality(b"x", "image")
    assert [o.technique for o in outcomes] == ["trustmark", "invisible_watermark"]
    assert all(isinstance(o, WatermarkOutcome) for o in outcomes)


def test_decode_for_modality_video_runs_two_decoders():
    outcomes = decode_for_modality(b"x", "video")
    assert [o.technique for o in outcomes] == ["video_seal", "corner_badge"]


def test_decode_for_modality_unknown_is_empty():
    assert decode_for_modality(b"x", "audio") == []
