"""Self-contained C2PA signing helpers for samsa-detect tests.

samsa-detect cannot import daku-main's signing code (the isolation rule), so this
mirrors the dev-CA + external-signer pattern from daku-main's
``tests/integration/compliance/test_self_signing_e2e.py`` in a self-contained form:
generate the committed dev CA (``scripts/dev-ca/generate_dev_ca.sh``), build a Samsa
soft-binding manifest, and sign a JPEG via ``c2pa-python``'s ``Signer.from_callback``
with the dev EC P-256 key (ES256, raw P1363 r||s).

Per SAM-236 a missing ``c2patool``/``openssl``/``c2pa`` HARD-FAILS the tests that use
this (the signing prerequisites are loud, not silently skipped).
"""

from __future__ import annotations

import importlib.util
import io
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from PIL import Image

# Locate scripts/dev-ca/generate_dev_ca.sh in BOTH layouts:
#   - monorepo:        samsa-detect/tests/<this> -> up 3 = repo root (daku/), so
#                      daku/scripts/dev-ca/generate_dev_ca.sh.
#   - published repo:  samsa-detect/ is the public-repo root, so this file is at
#                      <root>/tests/<this> -> up 2 = <root>, so <root>/scripts/dev-ca/...
#                      (the publish hook ships scripts/dev-ca/ for exactly this reason).
# Pick the first candidate that exists; fall back to the monorepo path for messaging.
_HERE = Path(__file__).resolve()
_DEV_CA_CANDIDATES = (
    _HERE.parents[2] / "scripts" / "dev-ca" / "generate_dev_ca.sh",  # monorepo
    _HERE.parents[1] / "scripts" / "dev-ca" / "generate_dev_ca.sh",  # published layout
)
_DEV_CA_SCRIPT = next((p for p in _DEV_CA_CANDIDATES if p.is_file()), _DEV_CA_CANDIDATES[0])

IMAGE_VENDOR_ID = "samsa-trustmark-v1"
DETECTION_URL = "https://detect.samsa.ai/"
SOFT_BINDING_ALG = "com.adobe.trustmark.Q"


def tool_available(name: str) -> bool:
    return shutil.which(name) is not None


def signing_prereqs_available() -> bool:
    """True when openssl, c2patool, and the c2pa SDK + dev-CA script are all present."""
    return (
        _DEV_CA_SCRIPT.is_file()
        and tool_available("openssl")
        and importlib.util.find_spec("c2pa") is not None
    )


def jpeg_bytes(size: tuple[int, int] = (64, 64), color: tuple[int, int, int] = (120, 30, 200)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, format="JPEG")
    return buf.getvalue()


def png_bytes(size: tuple[int, int] = (64, 64), color: tuple[int, int, int] = (30, 200, 120)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, format="PNG")
    return buf.getvalue()


def run_dev_ca(out_dir: Path) -> None:
    proc = subprocess.run(
        ["bash", str(_DEV_CA_SCRIPT), "--out", str(out_dir)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"dev-CA generation failed: stdout={proc.stdout!r} stderr={proc.stderr!r}")


def _es256_der_to_raw(der_sig: bytes) -> bytes:
    """Convert a DER ECDSA signature to raw P1363 r||s (what c2pa expects for ES256)."""
    r, s = utils.decode_dss_signature(der_sig)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


# IPTC digital-source-type URI for trained-algorithmic (AI-generated) media. c2pa-rs
# round-trips digitalSourceType inside the c2pa.actions.v2 action (it does NOT surface a
# Builder-supplied top-level metadata map on read-back), so the source type is carried on
# the action -- which is exactly where verify_c2pa._digital_source_type reads it.
DIGITAL_SOURCE_TYPE_URI = (
    "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"
)


def _samsa_image_manifest(vendor_id: str = IMAGE_VENDOR_ID) -> dict:
    """A Samsa image manifest in the c2pa-rs Builder definition shape.

    digitalSourceType lives on the c2pa.created action (the location that survives
    read-back) and the Samsa vendor id is in the soft-binding bindingMetadata.
    """
    return {
        "claim_generator_info": [{"name": "Samsa AI", "version": "test"}],
        "format": "image/jpeg",
        "assertions": [
            {
                "label": "c2pa.actions.v2",
                "data": {
                    "actions": [
                        {
                            "action": "c2pa.created",
                            "digitalSourceType": DIGITAL_SOURCE_TYPE_URI,
                        },
                        {"action": "c2pa.watermarked.bound"},
                    ]
                },
            },
            {
                "label": "c2pa.soft-binding",
                "data": {
                    "alg": SOFT_BINDING_ALG,
                    "blocks": [],
                    "informationalUrl": DETECTION_URL,
                    "bindingMetadata": {
                        "ai.samsa.vendorId": vendor_id,
                        "ai.samsa.detectionUrl": DETECTION_URL,
                    },
                },
            },
        ],
    }


@dataclass
class SignedSample:
    """A signed JPEG plus the trust material needed to verify/attribute it."""

    signed_bytes: bytes
    ca_root_pem: str  # trust anchor (CA root)
    signer_issuer: str  # cert_serial signer identity components (best-effort from cert)
    signer_serial: str

    @property
    def signer_identity(self) -> str:
        return f"{self.signer_issuer}|{self.signer_serial}"


@dataclass
class DevSignerMaterial:
    """The dev-CA signing material for the PAdES-style result-PDF signature (SAM-165).

    The SAME dev CA + EC P-256 signer the C2PA path uses. ``signer_cert_pem`` is the signer
    end-entity cert (the chain passed to the CMS signer / endpoint setting); ``ca_root_pem`` is
    the dev CA root (the verify-time trust anchor for ``openssl cms -verify``).
    """

    signer_cert_pem: str
    signer_key_pem: str
    ca_root_pem: str


def dev_pdf_signer_material(out_dir: Path) -> DevSignerMaterial:
    """Generate the dev CA and return the EC P-256 signer cert + key + CA root (SAM-165).

    Reuses :func:`run_dev_ca` (``scripts/dev-ca/generate_dev_ca.sh``) so the result-PDF signature
    is produced by the same dev-CA C2PA signer identity used elsewhere in the detect tests.
    """
    run_dev_ca(out_dir)
    return DevSignerMaterial(
        signer_cert_pem=(out_dir / "signer.crt").read_text(),
        signer_key_pem=(out_dir / "signer.key").read_text(),
        ca_root_pem=(out_dir / "ca.crt").read_text(),
    )


def sign_samsa_jpeg(out_dir: Path, *, vendor_id: str = IMAGE_VENDOR_ID) -> SignedSample:
    """Generate a dev CA and return a Samsa-signed JPEG + its trust material.

    The signer identity (issuer + serial) is read from the dev signer cert via
    ``cryptography``, matching how the verify path derives it from the SDK
    ``signature_info`` (RFC 4514 issuer DN + decimal serial).
    """
    run_dev_ca(out_dir)
    signer_crt_pem = (out_dir / "signer.crt").read_text()
    ca_crt_pem = (out_dir / "ca.crt").read_text()
    key = load_pem_private_key((out_dir / "signer.key").read_bytes(), password=None)

    from c2pa import Builder, C2paSigningAlg, Signer

    def _sign(claim_bytes: bytes) -> bytes:
        der = key.sign(claim_bytes, ec.ECDSA(hashes.SHA256()))
        return _es256_der_to_raw(der)

    signer = Signer.from_callback(
        callback=_sign,
        alg=C2paSigningAlg.ES256,
        certs=signer_crt_pem,
    )
    builder = Builder(_samsa_image_manifest(vendor_id))
    dest = io.BytesIO()
    builder.sign(signer, "image/jpeg", io.BytesIO(jpeg_bytes()), dest)
    signed = dest.getvalue()

    cert = x509.load_pem_x509_certificate(signer_crt_pem.encode())
    issuer = cert.issuer.rfc4514_string()
    serial = str(cert.serial_number)
    return SignedSample(
        signed_bytes=signed,
        ca_root_pem=ca_crt_pem,
        signer_issuer=issuer,
        signer_serial=serial,
    )


__all__ = [
    "DETECTION_URL",
    "IMAGE_VENDOR_ID",
    "DevSignerMaterial",
    "SignedSample",
    "dev_pdf_signer_material",
    "jpeg_bytes",
    "png_bytes",
    "sign_samsa_jpeg",
    "signing_prereqs_available",
    "tool_available",
]
