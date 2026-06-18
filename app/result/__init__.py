"""Signed-PDF detection result (SAM-165 / E5.7).

Renders a no-PII PDF of a detection result (``pdf_render``) and applies a PAdES-style
PKCS#7/CMS digital signature with the same dev-CA C2PA signer identity (``pdf_signer``),
for ``GET /v1/public/detect/result/{request_id}`` (Code Measure 2.3).
"""
