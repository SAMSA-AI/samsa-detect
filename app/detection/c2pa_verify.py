"""C2PA manifest verification -- the AUTHORITATIVE detection layer.

Lean-on-C2PA posture (ARCHITECTURE.md sections 8.2, 8.3; SAM-160 posture correction):
the top-level detection verdict is driven by this C2PA verify, not by any watermark.
A manifest is attributed to Samsa ONLY when it is cryptographically Trusted against
Samsa-controlled trust material AND its soft-binding carries a Samsa vendor id AND its
signer identity is in the Samsa signer allowlist. This three-condition rule is the
spoof defence: under a broad C2PA Trust List root, a third-party signer that chains to
the same root could otherwise forge ``ai.samsa.vendorId``.

``c2pa-python`` is a HARD runtime dependency: the import is module-level, so a missing
SDK fails app startup loudly rather than silently degrading a signed Samsa asset to
"absent". "absent" is reserved for "no manifest present" (``Reader.try_create`` returns
None); an invalid/failed manifest is "tampered"; a genuine verifier runtime error
surfaces as ``failed`` and is translated to HTTP 503 by the orchestrator.
"""

from __future__ import annotations

import io
from dataclasses import dataclass

import structlog
from c2pa import Context, Reader
from c2pa.c2pa import C2paError

from app.api.detect.schemas import ManifestSummary

logger = structlog.stdlib.get_logger(__name__)

# Validation states the c2pa SDK / c2patool report. "Trusted" requires a configured
# trust anchor the signer chains to; "Valid" is a good signature with no trust anchor
# supplied (or a signer outside the configured anchors). Anything else is a failure.
_TRUSTED = "Trusted"
_VALID = "Valid"
_GOOD_STATES = frozenset({_TRUSTED, _VALID})

# Known Samsa watermark / soft-binding vendor ids (mirrored from daku-main's
# app/services/compliance/watermarking constants; samsa-detect cannot import them).
_SAMSA_VENDOR_IDS = frozenset(
    {
        "samsa-trustmark-v1",
        "samsa-video-seal-v1",
        "samsa-wam-v1",
        "samsa-invisible-watermark-v1",
        "samsa-corner-badge-v1",
    }
)

_SOFT_BINDING_LABEL = "c2pa.soft-binding"
_ACTIONS_LABEL_PREFIX = "c2pa.actions"


@dataclass
class C2paResult:
    """Outcome of a C2PA verify pass over one asset."""

    present: bool
    validation_state: str | None = None
    is_samsa: bool = False
    tampered: bool = False
    failed: bool = False  # genuine verifier infrastructure error -> 503
    manifest: ManifestSummary | None = None
    vendor_id: str | None = None
    detection_url: str | None = None
    signer_identity: str | None = None  # "issuer|cert_serial_number"


def build_trust_context(trust_anchors_pem: str | None) -> Context:
    """Build a Reader Context with optional trust anchors and remote fetch DISABLED.

    With trust anchors, the verifier can reach the "Trusted" state for signers that
    chain to them; without, verification still runs but caps at "Valid"/untrusted.

    SECURITY: ``verify.remote_manifest_fetch`` is forced to ``False``. This is a public,
    unauthenticated endpoint accepting arbitrary uploads; the C2PA Reader's default is to
    FETCH remote manifests referenced by the asset, which would let attacker-controlled
    media drive outbound requests from the service during verification (SSRF / egress).
    We only ever read an EMBEDDED manifest. (A remote-only reference surfaces as
    C2paError.RemoteManifest, which verify_c2pa classifies as "no manifest present".)
    """
    verify: dict[str, object] = {"remote_manifest_fetch": False}
    config: dict[str, object]
    if trust_anchors_pem:
        verify["verify_trust"] = True
        config = {"trust": {"trust_anchors": trust_anchors_pem}, "verify": verify}
    else:
        # Verify signatures but do not assert trust (no anchors configured).
        verify["verify_trust"] = False
        config = {"verify": verify}
    return Context.from_dict(config)


def _signer_identity(manifest: dict) -> str | None:
    """Build the "issuer|cert_serial_number" signer identity from signature_info.

    These are the only stable signer fields the SDK exposes (the leaf PEM/x5chain is
    not surfaced), so the Samsa signer allowlist matches on this tuple.
    """
    info = manifest.get("signature_info")
    if not isinstance(info, dict):
        return None
    issuer = info.get("issuer")
    serial = info.get("cert_serial_number")
    if not issuer or not serial:
        return None
    return f"{issuer}|{serial}"


def _soft_binding_metadata(manifest: dict) -> dict:
    """Return the c2pa.soft-binding bindingMetadata dict, or {}."""
    for assertion in manifest.get("assertions", []) or []:
        if not isinstance(assertion, dict):
            continue
        if assertion.get("label") == _SOFT_BINDING_LABEL:
            data = assertion.get("data")
            if isinstance(data, dict):
                meta = data.get("bindingMetadata")
                if isinstance(meta, dict):
                    return meta
    return {}


def _assertion_labels(manifest: dict) -> list[str]:
    """Render the manifest's assertion labels for the response summary."""
    labels: list[str] = []
    for assertion in manifest.get("assertions", []) or []:
        if isinstance(assertion, dict) and assertion.get("label"):
            labels.append(str(assertion["label"]))
    return labels


def _claim_generator(manifest: dict) -> str | None:
    """Render a human-readable claim generator from claim_generator_info[0]."""
    info = manifest.get("claim_generator_info")
    if isinstance(info, list) and info and isinstance(info[0], dict):
        name = _opt_str(info[0].get("name"))
        version = _opt_str(info[0].get("version"))
        if name and version:
            return f"{name} {version}"
        return name
    # Fall back to the legacy top-level string field if present.
    return _opt_str(manifest.get("claim_generator"))


def _manifest_metadata(manifest: dict) -> dict:
    """Return the manifest's top-level ``metadata`` block, or {}.

    The Samsa signing pipeline (manifest_builder._build_manifest_metadata) writes
    digital_source_type / upstream_provider / upstream_model under this block, NOT as
    top-level fields or soft-binding entries.
    """
    meta = manifest.get("metadata")
    return meta if isinstance(meta, dict) else {}


def _digital_source_type(manifest: dict, metadata: dict) -> str | None:
    """Resolve digital_source_type from the metadata block, then the actions assertion."""
    from_meta = _opt_str(metadata.get("digital_source_type"))
    if from_meta:
        return from_meta
    # Fallback: the c2pa.actions.v2 action may carry a digitalSourceType field.
    for assertion in manifest.get("assertions", []) or []:
        if not isinstance(assertion, dict) or not str(assertion.get("label", "")).startswith(
            _ACTIONS_LABEL_PREFIX
        ):
            continue
        data = assertion.get("data")
        if isinstance(data, dict):
            for action in data.get("actions", []) or []:
                if isinstance(action, dict):
                    dst = _opt_str(action.get("digitalSourceType"))
                    if dst:
                        return dst
    # Last resort: a legacy top-level field.
    return _opt_str(manifest.get("digital_source_type"))


def _build_summary(manifest: dict) -> ManifestSummary:
    """Map a c2pa manifest dict to the ARCH 8.3 ManifestSummary.

    Article-50 fields (digital_source_type, upstream_provider, upstream_model) are read
    from the manifest ``metadata`` block written by the Samsa signing pipeline.
    """
    metadata = _manifest_metadata(manifest)
    return ManifestSummary(
        claim_generator=_claim_generator(manifest),
        digital_source_type=_digital_source_type(manifest, metadata),
        upstream_provider=_opt_str(metadata.get("upstream_provider")),
        upstream_model=_opt_str(metadata.get("upstream_model")),
        timestamp=_opt_str(metadata.get("timestamp"))
        or _opt_str(
            manifest.get("signature_info", {}).get("time")
            if isinstance(manifest.get("signature_info"), dict)
            else None
        ),
        assertions=_assertion_labels(manifest),
    )


def _opt_str(value: object) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text or None


def verify_c2pa(
    asset_bytes: bytes,
    mime_type: str,
    *,
    trust_context: Context,
    samsa_signer_allowlist: frozenset[str],
) -> C2paResult:
    """Verify the C2PA manifest embedded in ``asset_bytes`` (authoritative layer).

    Returns a :class:`C2paResult`. ``present=False`` means no manifest (the only
    "absent" path). ``is_samsa`` is true ONLY when the manifest is Trusted, carries a
    Samsa vendor id, AND the signer identity is in ``samsa_signer_allowlist`` (all
    three; fail-closed when trust/allowlist are unconfigured). ``tampered`` marks an
    invalid manifest. ``failed`` marks a genuine verifier runtime error (-> 503).
    """
    try:
        reader = Reader.try_create(mime_type, io.BytesIO(asset_bytes), context=trust_context)
    except (
        C2paError.Manifest,
        C2paError.Json,
        C2paError.Verify,
        C2paError.Assertion,
        C2paError.Signature,
    ) as exc:
        # A manifest WAS detected but its claim/assertion/signature structure could not
        # be parsed or validated -> tampered (200, non_samsa), not absent and not 503.
        # C2paError.Signature specifically means an embedded manifest is present but its
        # CLAIM SIGNATURE is damaged/invalid: under lean-on-C2PA that is a meaningful
        # detection state (the asset WAS C2PA-signed, signature broken => tampered), so it
        # must NOT fall through to the generic "absent" handler and look like an unsigned
        # upload.
        logger.info("c2pa.manifest_invalid", error_type=type(exc).__name__)
        return C2paResult(present=True, validation_state="Invalid", tampered=True)
    except (
        C2paError.NotSupported,
        C2paError.Decoding,
        C2paError.Io,
        C2paError.RemoteManifest,
    ) as exc:
        # The SDK could not read the asset as a C2PA container (malformed / unsupported
        # format / no parseable manifest / remote-only manifest we do not fetch). This is
        # a property of the caller-supplied bytes -> "no manifest present" (absent), not a
        # 503. (try_create already returns None for the clean ManifestNotFound case.)
        logger.info("c2pa.unreadable", error_type=type(exc).__name__)
        return C2paResult(present=False)
    except C2paError as exc:
        # Any other SDK error on caller bytes: be conservative and treat as absent
        # (do NOT 503 on an input-driven error we did not specifically classify).
        logger.info("c2pa.verify_other", error_type=type(exc).__name__)
        return C2paResult(present=False)
    except Exception as exc:  # noqa: BLE001 - genuine verifier INFRASTRUCTURE error -> 503
        logger.warning("c2pa.verify_infra_error", error_type=type(exc).__name__)
        return C2paResult(present=False, failed=True)

    if reader is None:
        return C2paResult(present=False)

    try:
        with reader:
            state = reader.get_validation_state()
            manifest = reader.get_active_manifest()
    except (C2paError, KeyError, ValueError, TypeError) as exc:
        # A C2PA store was detected (the Reader constructed) but its manifest could not
        # be read/parsed: a C2paError, or a KeyError from get_active_manifest when the
        # store is missing active_manifest/manifests, or other parse errors. This is
        # caller-controlled corrupt metadata -> tampered (200, non_samsa), NOT a 503.
        # (A 503 here would make bad uploads look like a service outage.)
        logger.info("c2pa.read_error", error_type=type(exc).__name__)
        return C2paResult(present=True, validation_state="Invalid", tampered=True)
    except Exception as exc:  # noqa: BLE001 - genuine verifier infra error -> 503
        logger.warning("c2pa.read_infra_error", error_type=type(exc).__name__)
        return C2paResult(present=False, failed=True)

    if not isinstance(manifest, dict):
        # A manifest was detected but could not be parsed -> treat as tampered.
        return C2paResult(present=True, validation_state=state, tampered=True)

    binding = _soft_binding_metadata(manifest)
    vendor_id = _opt_str(binding.get("ai.samsa.vendorId"))
    detection_url = _opt_str(binding.get("ai.samsa.detectionUrl"))
    signer_identity = _signer_identity(manifest)
    summary = _build_summary(manifest)

    is_good = state in _GOOD_STATES
    tampered = not is_good

    # THREE-condition Samsa attribution (security-critical, fail-closed):
    #   (a) Trusted against configured Samsa trust material,
    #   (b) soft-binding vendor id is a known Samsa id,
    #   (c) signer identity is in the Samsa signer allowlist.
    is_samsa = (
        state == _TRUSTED
        and vendor_id in _SAMSA_VENDOR_IDS
        and signer_identity is not None
        and signer_identity in samsa_signer_allowlist
    )

    return C2paResult(
        present=True,
        validation_state=state,
        is_samsa=is_samsa,
        tampered=tampered,
        manifest=summary,
        vendor_id=vendor_id,
        detection_url=detection_url,
        signer_identity=signer_identity,
    )


__all__ = ["C2paResult", "build_trust_context", "verify_c2pa"]
