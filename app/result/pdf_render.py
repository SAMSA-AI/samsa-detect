"""Render the no-PII detection-result PDF (SAM-165 / E5.7).

Produces a layperson-comprehensible PDF "of the detection result" (Code Measure 2.3) from the
stored no-PII ``compliance_detection_requests`` row. The PDF contains ONLY no-PII fields: the
request id (a server-generated UUID), the categorical verdict + per-technique results, the
confidence band, the coarse region bucket, and the responded-at timestamp. It NEVER contains the
client IP, User-Agent, upload bytes, or filename -- none of which are even present on the row
(``DetectionResultRow``), a structural no-PII guarantee.

Lean-on-C2PA (ARCHITECTURE.md 8.2/8.3): the top-level verdict is C2PA-authoritative; the
watermark line is explicitly described as "best-effort corroboration" and is NEVER labelled
"primary".

Determinism: the UNSIGNED PDF is deterministic (creation date derived from the row's
``responded_at``, fixed metadata), so its content is stable for assertions. (The detached CMS
signature added later is NOT byte-reproducible -- ECDSA -- which is expected; tests assert
signature VALIDITY, not signed-byte equality.)
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from fpdf import FPDF


# Inverse of the orchestrator's categorical->numeric confidence map (orchestrator.py
# _CONFIDENCE_TO_NUMERIC: high=0.99, medium=0.75, low=0.5). The stored confidence is numeric(4,3)
# in [0,1]; render a layperson band. Watermark-only "samsa" was stored as 0.75 (medium); unknown
# as 0.0.
def _confidence_band(confidence: float | None) -> str:
    if confidence is None:
        return "unavailable"
    if confidence >= 0.9:
        return "high"
    if confidence >= 0.7:
        return "medium"
    if confidence > 0.0:
        return "low"
    return "not applicable"


_VERDICT_HEADLINE: dict[str, str] = {
    "samsa": "This content carries Samsa AI provenance.",
    "non_samsa": "This content carries provenance metadata, but it is NOT from Samsa AI.",
    "unknown": "No Samsa AI provenance was found. We cannot determine whether it is AI-generated.",
}

_METADATA_RESULT_TEXT: dict[str, str] = {
    "samsa": "A valid, trusted Samsa C2PA manifest was found.",
    "non_samsa": "A C2PA manifest was found, but it is not attributable to Samsa.",
    "absent": "No C2PA manifest was found.",
    "tampered": "A C2PA manifest was found but failed validation (tampered or invalid signature).",
}


@dataclass(frozen=True, slots=True)
class ResultPdfFields:
    """The no-PII fields rendered into the result PDF.

    A thin view over the stored row so the renderer does not depend on the persistence module's
    full dataclass. NO PII: there is deliberately no IP / User-Agent / filename / bytes field.
    """

    request_id: str
    detected: str | None  # top-level verdict enum, NULL on a legacy row
    metadata_result: str | None
    watermark_detected: bool
    watermark_vendor_id: str | None
    confidence: float | None
    region_bucket: str | None
    responded_at: datetime
    verify_url: str


def render_result_pdf(fields: ResultPdfFields) -> bytes:
    """Render the no-PII detection-result PDF and return its bytes (unsigned)."""
    pdf = FPDF()
    # Explicit margins so multi_cell(w=0) has a well-defined wrap width (A4 ~ 210mm wide;
    # 15mm margins => ~180mm content width). Without this fpdf2 can fail to break a long token.
    pdf.set_margins(left=15, top=15, right=15)
    # Deterministic document metadata (no PII, stable creation date from responded_at).
    pdf.set_creation_date(fields.responded_at)
    pdf.set_title("Samsa AI Detection Result")
    pdf.set_author("Samsa AI Detection Service")
    pdf.set_creator("samsa-detect")
    pdf.set_subject("AI-content provenance detection result")
    pdf.set_compression(False)  # uncompressed streams keep the rendered text greppable for tests

    pdf.add_page()

    pdf.set_font("Helvetica", style="B", size=18)
    pdf.cell(0, 12, "Samsa AI - Detection Result", new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Helvetica", size=11)
    pdf.set_text_color(90, 90, 90)
    pdf.cell(
        0, 7,
        "Digitally signed record of an AI-content provenance check (EU AI Act, Article 50).",
        new_x="LMARGIN", new_y="NEXT",
    )
    pdf.set_text_color(0, 0, 0)
    pdf.ln(4)

    # multi_cell defaults to leaving the cursor at the RIGHT edge; always reset to the left
    # margin + next line so consecutive multi_cell(w=0) calls keep the full content width
    # (otherwise the available width collapses to ~0 -> "not enough space" from fpdf2).
    def _para(text: str, *, height: float = 6.0, wrap_char: bool = False) -> None:
        pdf.multi_cell(
            0, height, text, new_x="LMARGIN", new_y="NEXT",
            wrapmode="CHAR" if wrap_char else "WORD",
        )

    # --- Verdict (C2PA-authoritative) ---
    verdict = fields.detected
    pdf.set_font("Helvetica", style="B", size=13)
    if verdict in _VERDICT_HEADLINE:
        _para(_VERDICT_HEADLINE[verdict], height=8)
    else:
        _para(
            "Verdict unavailable for this archived result. "
            "Re-run the detection to obtain a current verdict.",
            height=8,
        )
    pdf.ln(1)
    pdf.set_font("Helvetica", size=11)
    verdict_label = verdict if verdict in _VERDICT_HEADLINE else "unavailable"
    # Attribute the verdict to the RIGHT signal (lean-on-C2PA): C2PA metadata is authoritative WHEN
    # a manifest is present, but a "samsa" verdict can also come from a watermark hit when NO C2PA
    # manifest was found (orchestrator._derive_verdict). Do not claim "determined by C2PA" in that
    # watermark-only case -- it would misattribute the verdict.
    c2pa_present = fields.metadata_result not in (None, "absent")
    if c2pa_present:
        basis = (
            "The verdict above is determined by C2PA provenance metadata, which is authoritative."
        )
    elif verdict == "samsa":
        basis = (
            "No C2PA provenance metadata was present; the verdict above is based on a detected "
            "Samsa watermark."
        )
    elif verdict == "unknown":
        basis = (
            "No C2PA provenance metadata and no Samsa watermark were found, so no Samsa "
            "provenance could be established."
        )
    else:
        basis = "The verdict above is based on the detection signals listed below."
    _para(f"Verdict: {verdict_label}\n{basis}")
    pdf.ln(3)

    # --- Per-technique breakdown ---
    pdf.set_font("Helvetica", style="B", size=12)
    pdf.cell(0, 7, "How this was determined", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", size=11)

    meta_text = _METADATA_RESULT_TEXT.get(
        fields.metadata_result or "",
        "C2PA metadata result unavailable for this archived record."
        if fields.metadata_result is None
        else f"C2PA metadata result: {fields.metadata_result}.",
    )
    _para(f"1) C2PA provenance metadata (authoritative): {meta_text}")

    if fields.watermark_detected:
        wm = "A Samsa watermark was detected"
        if fields.watermark_vendor_id:
            wm += f" (vendor id: {fields.watermark_vendor_id})"
        wm += "."
    else:
        wm = "No Samsa watermark was detected."
    _para(f"2) Watermark (best-effort corroboration only, never the primary signal): {wm}")
    pdf.ln(2)

    _para(f"Confidence: {_confidence_band(fields.confidence)}")
    pdf.ln(3)

    # --- Record metadata (no PII) ---
    pdf.set_font("Helvetica", style="B", size=12)
    pdf.cell(0, 7, "Record details", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", size=11)
    # Always render in UTC to match the label (an aware datetime is converted to UTC; a naive one
    # is assumed UTC). Using astimezone() with no argument would render the HOST's local timezone
    # while claiming UTC -- wrong on a non-UTC host.
    responded_at_utc = (
        fields.responded_at.astimezone(timezone.utc)
        if fields.responded_at.tzinfo is not None
        else fields.responded_at.replace(tzinfo=timezone.utc)
    )
    responded_at_text = responded_at_utc.strftime("%Y-%m-%d %H:%M:%S UTC")
    _para(
        f"Request ID: {fields.request_id}\n"
        f"Responded at: {responded_at_text}\n"
        f"Request region (coarse): {fields.region_bucket or 'not recorded'}"
    )
    pdf.ln(3)

    # --- Independent verification ---
    pdf.set_font("Helvetica", style="B", size=12)
    pdf.cell(0, 7, "Independent verification", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", size=11)
    _para("You can independently verify C2PA provenance of the original asset at:")
    # The URL is one long unbreakable token; wrap on characters so it never overflows the width.
    _para(fields.verify_url, wrap_char=True)
    pdf.ln(4)

    # --- Footer ---
    pdf.set_font("Helvetica", style="I", size=9)
    pdf.set_text_color(110, 110, 110)
    _para(
        "This document is digitally signed by Samsa AI's detection-signing certificate and is "
        "available for 24 hours after the detection request. It contains no personal data: no IP "
        "address, no device information, and no copy of the uploaded content.",
        height=5,
    )

    return bytes(pdf.output())


__all__ = ["ResultPdfFields", "render_result_pdf"]
