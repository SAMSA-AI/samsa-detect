"""PAdES-style PKCS#7/CMS digital signature for the detection-result PDF (SAM-165 / E5.7).

Code Measure 2.3 requires the downloadable detection result to be a "digitally signed
document". The result PDF is signed with the **same dev-CA EC P-256 (ES256) C2PA signer
identity** the C2PA signing path uses (``scripts/dev-ca/generate_dev_ca.sh``), so authenticity
is verifiable against the same cert chain (AC: "signed by the same C2PA cert chain (or a
sibling cert)").

Why PAdES (a PDF signature) and NOT an embedded C2PA manifest
-------------------------------------------------------------
``c2pa-python`` (the ``c2pa`` SDK, pinned 0.32.12) cannot embed a manifest into
``application/pdf`` -- ``Builder.sign(..., "application/pdf", ...)`` raises
``_C2paNotSupported: Builder does not support application/pdf`` (verified empirically). The
implementation direction explicitly allows EITHER an embedded C2PA manifest OR a PAdES-style
PDF digital signature using the cert; since the SDK cannot do the former for PDFs, we apply the
latter. The signing IDENTITY (the dev-CA EC P-256 signer cert) is identical to the C2PA path,
so "the same cert chain" holds; verification is a standard CMS verify against the dev CA root.

Mechanism
---------
A standard detached-signature embed via a PDF **incremental update**:

  1. Append an incremental update that adds an AcroForm with one signature field whose ``/V`` is
     a signature dict carrying ``/Contents <...hex placeholder...>`` and a ``/ByteRange
     [0 a b c]`` covering every byte of the file EXCEPT the ``/Contents`` hex span.
  2. Compute a **detached CMS (PKCS#7)** over exactly those ByteRange bytes, using the dev
     signer cert + key. ``cryptography``'s ``PKCS7SignatureBuilder`` is used with options
     ``[DetachedSignature, Binary]`` -- ``Binary`` is REQUIRED so no S/MIME CRLF text
     canonicalization is applied to the binary PDF bytes (without it the detached signature
     fails to verify; this was root-caused empirically).
  3. Splice the DER CMS (hex, zero-padded to the reserved placeholder width) into ``/Contents``.

The resulting PDF verifies with ``openssl cms -verify -binary -inform DER -in <sig> -content
<byterange-bytes> -CAfile <dev-ca-root>`` (-> rc 0), and a tampered byte or a wrong CA root is
rejected (-> rc != 0). The signed PDF re-parses cleanly as a normal PDF (the signature is
purely additive via the incremental update).

Production seam (honest scoping)
--------------------------------
:class:`LocalKeyCmsSigner` holds the dev EC P-256 key **in-process** and signs locally with
``cryptography``. This is DEV / local only and is NOT a KMS external-signer callback. Production
external CMS signing (so the key never leaves GCP KMS / DigiCert) would be a FUTURE
implementation of the :class:`DetachedCmsSigner` protocol using CMS-over-a-precomputed-digest
(KMS asymmetric-sign of the CMS SignedAttributes digest) or a library with an external-signer
hook (e.g. pyHanko) -- this is documented-only / OPS-TODO, NOT a trivial swap of the in-process
``cryptography.add_signer`` call below. (The seam parallels daku-main's
``app/services/compliance/signing/signer.py`` ``KmsExternalSigner`` documented-only seam.)

Synchronous only (no asyncio, per ``daku/CLAUDE.md``). No network, no production system.
"""

from __future__ import annotations

import re
from typing import Final, Protocol, runtime_checkable

import structlog
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, load_pem_private_key, pkcs7

logger = structlog.stdlib.get_logger(__name__)

# Reserved byte width for the hex-encoded DER CMS spliced into /Contents. A dev-CA ES256
# detached CMS (single cert, no timestamp) is well under 4 KiB of DER => under 8 KiB of hex;
# 16384 hex chars (8 KiB DER) is a generous, fixed reservation so the ByteRange offsets are
# known once the body is laid out. Signing fails loudly if the CMS ever exceeds this (it never
# does for the dev chain) rather than silently truncating.
_CONTENTS_HEX_RESERVE: Final[int] = 16384

# Each /ByteRange integer is zero-padded to a fixed width so it can be patched in place without
# shifting any offsets. 10 digits covers files up to ~9.9 GB (the result PDF is a few KB);
# PDF integer syntax permits leading zeros and every CMS/PAdES verifier parses them.
_BR_INT_WIDTH: Final[int] = 10


class PdfSignerUnavailable(Exception):
    """Raised when result-PDF signing material is not configured.

    The result endpoint maps this to HTTP 503 -- it NEVER serves an unsigned PDF.
    """


@runtime_checkable
class DetachedCmsSigner(Protocol):
    """The signing seam: a signer cert chain plus a detached-CMS callback.

    :meth:`sign_detached_cms` returns a DER-encoded detached CMS (PKCS#7) ``SignedData`` over
    the given content bytes. Production swaps the *implementation* (KMS/DigiCert external CMS
    signer) without changing :func:`sign_pdf`.
    """

    @property
    def cert_chain_pem(self) -> str:
        """PEM signer cert chain (end-entity + any intermediates, NOT the trust-anchor root)."""
        ...

    def sign_detached_cms(self, content: bytes) -> bytes:
        """Return a DER detached CMS/PKCS#7 SignedData over ``content``."""
        ...


class LocalKeyCmsSigner:
    """DEV / local-only :class:`DetachedCmsSigner` backed by an in-process EC P-256 key.

    Loads the dev signer cert + private key from PEM and produces a detached CMS via
    ``cryptography`` PKCS#7 with ``[DetachedSignature, Binary]``. MUST NEVER hold a production
    key -- production external CMS signing is a different (documented-only) implementation of the
    protocol (see the module docstring). ``Binary`` is REQUIRED so the signed digest is over the
    raw PDF bytes (no S/MIME CRLF canonicalization).
    """

    def __init__(self, *, cert_chain_pem: str, private_key_pem: str) -> None:
        key = load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
            key.curve, ec.SECP256R1
        ):
            raise ValueError(
                "LocalKeyCmsSigner requires an EC P-256 (secp256r1) private key for ES256 "
                "PDF signing (the C2PA signer identity)."
            )
        # Parse the WHOLE chain PEM. The first cert is the signer (leaf); any following certs are
        # intermediates that must be embedded in the CMS so a verifier that trusts the root but
        # lacks the intermediate locally can still build the chain. (For the dev CA there are no
        # intermediates -- the leaf chains directly to the root -- so this is a single cert there.)
        chain = x509.load_pem_x509_certificates(cert_chain_pem.encode("utf-8"))
        if not chain:
            raise ValueError("LocalKeyCmsSigner: no certificate found in the signer chain PEM.")
        signer_cert = chain[0]
        # Fail CLOSED on a mismatched cert/key: the CMS would otherwise be built with a public key
        # that does not correspond to the signing key, producing a 200 with an UNVERIFIABLE
        # signature (the verifier rejects it). An operator misconfiguration (cert A + key B) must
        # surface as PdfSignerUnavailable -> 503, never a bogus "signed" PDF.
        if signer_cert.public_key().public_numbers() != key.public_key().public_numbers():
            raise ValueError(
                "LocalKeyCmsSigner: the signer certificate's public key does not match the "
                "private key (mismatched cert/key material)."
            )
        # Embed intermediates (every chain cert after the leaf) EXCEPT a self-signed root: per the
        # C2PA / PAdES x5chain convention the trust-anchor root is supplied to the verifier, not
        # carried in the signature. A self-signed cert (issuer == subject) is treated as the root.
        self._intermediate_certs = [
            cert for cert in chain[1:] if cert.issuer != cert.subject
        ]
        self._signer_cert = signer_cert
        self._key: ec.EllipticCurvePrivateKey = key
        self._cert_chain_pem = cert_chain_pem

    @property
    def cert_chain_pem(self) -> str:
        return self._cert_chain_pem

    def sign_detached_cms(self, content: bytes) -> bytes:
        builder = (
            pkcs7.PKCS7SignatureBuilder()
            .set_data(content)
            .add_signer(self._signer_cert, self._key, hashes.SHA256())
        )
        # Embed any intermediates so the CMS carries a buildable chain to the trust-anchor root.
        for intermediate in self._intermediate_certs:
            builder = builder.add_certificate(intermediate)
        return builder.sign(
            Encoding.DER,
            [pkcs7.PKCS7Options.DetachedSignature, pkcs7.PKCS7Options.Binary],
        )


def build_local_signer(
    *, cert_chain_pem: str | None, private_key_pem: str | None
) -> LocalKeyCmsSigner:
    """Build the DEV :class:`LocalKeyCmsSigner` from the settings PEMs.

    Raises :class:`PdfSignerUnavailable` when either PEM is missing (the endpoint -> 503).
    """
    if not cert_chain_pem or not private_key_pem:
        raise PdfSignerUnavailable("result-PDF signing material is not configured")
    try:
        return LocalKeyCmsSigner(cert_chain_pem=cert_chain_pem, private_key_pem=private_key_pem)
    except (ValueError, TypeError) as exc:
        # Malformed/incompatible signing material is an operator configuration error, not a
        # caller error -> surface as unavailable (the endpoint maps it to 503), logged no-PII.
        logger.error("result_pdf.signer_material_invalid", error_type=type(exc).__name__)
        raise PdfSignerUnavailable("result-PDF signing material is invalid") from exc


# --- PDF incremental-update signature embed ---------------------------------------------------


def _highest_object_number(pdf: bytes) -> int:
    """The highest ``N 0 obj`` object number declared in the PDF (0 if none)."""
    highest = 0
    for match in re.finditer(rb"(?m)^\s*(\d+)\s+\d+\s+obj\b", pdf):
        highest = max(highest, int(match.group(1)))
    return highest


def _extract_pages_ref(pdf: bytes) -> bytes:
    """Return the original catalog's ``/Pages N G R`` reference bytes (e.g. b'2 0 R')."""
    match = re.search(rb"/Type\s*/Catalog\b.*?/Pages\s+(\d+)\s+(\d+)\s+R", pdf, re.DOTALL)
    if not match:
        # Some writers order /Pages before /Type; fall back to any /Pages reference.
        match = re.search(rb"/Pages\s+(\d+)\s+(\d+)\s+R", pdf)
    if not match:
        raise RuntimeError("signature embed: could not locate /Pages reference in the PDF")
    return b"%s %s R" % (match.group(1), match.group(2))


def _find_prev_startxref(pdf: bytes) -> int:
    """Return the byte offset recorded in the PDF's last ``startxref``."""
    idx = pdf.rfind(b"startxref")
    if idx < 0:
        raise RuntimeError("signature embed: no startxref in the base PDF")
    match = re.search(rb"startxref\s+(\d+)", pdf[idx:])
    if not match:
        raise RuntimeError("signature embed: malformed startxref in the base PDF")
    return int(match.group(1))


def _build_incremental_signature_update(pdf: bytes) -> tuple[bytes, int]:
    """Append the signature objects + xref as an incremental update.

    The update is laid out ONCE with a ``/Contents`` zero placeholder and a fixed-width
    ``/ByteRange`` placeholder; offsets are then read back from the assembled bytes and the
    ``/ByteRange`` is patched IN PLACE (same widths => nothing shifts).

    Returns ``(staged_pdf, contents_hex_start)`` where ``staged_pdf`` has the finalized
    ``/ByteRange`` and a still-zero ``/Contents`` hex placeholder of width
    :data:`_CONTENTS_HEX_RESERVE` starting at absolute offset ``contents_hex_start``.
    """
    base_len = len(pdf)
    prefix = b"" if pdf.endswith(b"\n") else b"\n"

    base = _highest_object_number(pdf)
    sig_obj, annot_obj, acro_obj, catalog_obj = base + 1, base + 2, base + 3, base + 4
    pages_ref = _extract_pages_ref(pdf)
    prev_xref = _find_prev_startxref(pdf)

    _zeros = b"0" * _BR_INT_WIDTH
    br_placeholder = b"[" + b" ".join([_zeros, _zeros, _zeros, _zeros]) + b"]"
    contents_placeholder = b"0" * _CONTENTS_HEX_RESERVE

    # --- objects (the /Contents hex sits between the '<' and '>' of the Sig dict) ---
    sig_head = (
        b"%d 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached "
        b"/ByteRange " % sig_obj
        + br_placeholder
        + b" /Contents <"
    )
    sig_tail = b"> >>\nendobj\n"
    annot = (
        b"%d 0 obj\n<< /Type /Annot /Subtype /Widget /FT /Sig "
        b"/T (Samsa Detection Result Signature) /Rect [0 0 0 0] /V %d 0 R /F 132 >>\nendobj\n"
        % (annot_obj, sig_obj)
    )
    acro = b"%d 0 obj\n<< /Fields [%d 0 R] /SigFlags 3 >>\nendobj\n" % (acro_obj, annot_obj)
    catalog = (
        b"%d 0 obj\n<< /Type /Catalog /Pages %s /AcroForm %d 0 R >>\nendobj\n"
        % (catalog_obj, pages_ref, acro_obj)
    )

    # Absolute offsets are base_len + position-within-the-appended-body (which starts with prefix).
    sig_obj_off = base_len + len(prefix)
    contents_hex_start = sig_obj_off + len(sig_head)

    body = prefix + sig_head + contents_placeholder + sig_tail
    annot_off = base_len + len(body)
    body += annot
    acro_off = base_len + len(body)
    body += acro
    catalog_off = base_len + len(body)
    body += catalog

    # Cross-reference table for the 4 new objects, chained to the previous xref via /Prev.
    startxref_pos = base_len + len(body)
    offsets = {sig_obj: sig_obj_off, annot_obj: annot_off, acro_obj: acro_off,
               catalog_obj: catalog_off}
    xref = b"xref\n%d %d\n" % (sig_obj, 4)
    for obj in (sig_obj, annot_obj, acro_obj, catalog_obj):
        xref += b"%010d 00000 n \n" % offsets[obj]
    trailer = (
        b"trailer\n<< /Size %d /Root %d 0 R /Prev %d >>\nstartxref\n%d\n%%%%EOF\n"
        % (catalog_obj + 1, catalog_obj, prev_xref, startxref_pos)
    )
    body += xref + trailer

    staged = pdf + body

    # Patch /ByteRange in place: cover everything except the /Contents hex span.
    after_start = contents_hex_start + _CONTENTS_HEX_RESERVE
    after_len = len(staged) - after_start
    real_br = b"[%0*d %0*d %0*d %0*d]" % (
        _BR_INT_WIDTH, 0, _BR_INT_WIDTH, contents_hex_start,
        _BR_INT_WIDTH, after_start, _BR_INT_WIDTH, after_len,
    )
    if len(real_br) != len(br_placeholder):
        raise RuntimeError("signature embed: ByteRange width mismatch")
    br_at = staged.find(br_placeholder, sig_obj_off)
    if br_at < 0 or br_at >= contents_hex_start:
        raise RuntimeError("signature embed: ByteRange placeholder not found")
    staged = staged[:br_at] + real_br + staged[br_at + len(br_placeholder):]
    return staged, contents_hex_start


def sign_pdf(pdf_bytes: bytes, signer: DetachedCmsSigner) -> bytes:
    """Embed a PAdES-style detached CMS signature into ``pdf_bytes`` via an incremental update.

    The signature is computed over the ``/ByteRange`` of the updated file (everything except the
    ``/Contents`` hex) by ``signer`` and spliced into ``/Contents``. Returns the signed PDF.

    Raises ``RuntimeError`` if the produced CMS exceeds the reserved placeholder width (loud
    failure, never silent truncation).
    """
    staged, contents_hex_start = _build_incremental_signature_update(pdf_bytes)

    # The signed content is the concatenation of the two ByteRange spans (everything except the
    # hex placeholder) -- exactly what a PAdES/openssl verifier reconstructs from /ByteRange.
    before = staged[:contents_hex_start]
    after = staged[contents_hex_start + _CONTENTS_HEX_RESERVE:]
    signed_content = before + after

    cms_der = signer.sign_detached_cms(signed_content)
    cms_hex = cms_der.hex().encode("ascii")
    if len(cms_hex) > _CONTENTS_HEX_RESERVE:
        raise RuntimeError(
            f"signature embed: CMS hex ({len(cms_hex)}) exceeds reserved /Contents width "
            f"({_CONTENTS_HEX_RESERVE}); increase _CONTENTS_HEX_RESERVE"
        )
    # Zero-pad the hex to the full reserved width so the ByteRange offsets stay valid.
    padded = cms_hex + b"0" * (_CONTENTS_HEX_RESERVE - len(cms_hex))
    return before + padded + after


def _der_object_length(der: bytes) -> int:
    """Return the total byte length of the leading DER (ASN.1) object in ``der``.

    The CMS ``SignedData`` is a top-level SEQUENCE: tag byte (0x30) + length octets + content.
    We read the definite-form length so the exact object is sliced from the zero-padded
    ``/Contents`` hex (rstrip-ing trailing '0' nibbles would clip a real DER ending in 0x00).
    """
    if len(der) < 2:
        raise RuntimeError("CMS DER too short to contain a tag + length")
    length_byte = der[1]
    if length_byte < 0x80:  # short form: length is this byte
        return 2 + length_byte
    num_octets = length_byte & 0x7F  # long form: low 7 bits = number of length octets
    if num_octets == 0 or len(der) < 2 + num_octets:
        raise RuntimeError("malformed DER length encoding in CMS /Contents")
    content_len = int.from_bytes(der[2 : 2 + num_octets], "big")
    return 2 + num_octets + content_len


def extract_signature_byterange(signed_pdf: bytes) -> tuple[bytes, bytes]:
    """Return ``(byterange_content, cms_der)`` extracted from a signed PDF (for verification).

    Parses the LAST ``/ByteRange [a b c d]`` and its following ``/Contents <hex>``; reconstructs
    the signed content from the two spans and decodes the DER CMS, slicing it to its exact ASN.1
    length (the ``/Contents`` hex is zero-padded, so the trailing pad is dropped by length, NOT by
    stripping '0' nibbles -- which could clip a real DER object ending in 0x00). A thin,
    dependency-free parser sufficient for our own output (used by the signature-verify test).
    """
    matches = list(
        re.finditer(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]", signed_pdf)
    )
    if not matches:
        raise RuntimeError("no /ByteRange in signed PDF")
    last = matches[-1]
    a, b, c, d = (int(last.group(i)) for i in range(1, 5))
    byterange_content = signed_pdf[a : a + b] + signed_pdf[c : c + d]

    match = re.search(rb"/Contents\s*<([0-9A-Fa-f]*)>", signed_pdf[last.start() :])
    if not match:
        raise RuntimeError("no /Contents hex after /ByteRange")
    hex_blob = match.group(1)
    if len(hex_blob) % 2:
        raise RuntimeError("odd-length /Contents hex")
    der_padded = bytes.fromhex(hex_blob.decode("ascii"))
    cms_der = der_padded[: _der_object_length(der_padded)]
    return byterange_content, cms_der


__all__ = [
    "DetachedCmsSigner",
    "LocalKeyCmsSigner",
    "PdfSignerUnavailable",
    "build_local_signer",
    "extract_signature_byterange",
    "sign_pdf",
]
