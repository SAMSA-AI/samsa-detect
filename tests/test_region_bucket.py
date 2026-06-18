"""Unit tests for region bucketing + the Samsa signer-allowlist parser."""

import pytest

from app.detection.region import region_bucket_from_country, region_bucket_from_header
from app.settings import Settings


def test_signer_allowlist_preserves_comma_in_issuer_dn():
    """An issuer DN contains commas; the allowlist must split on newlines only.

    Comma-splitting would shred a valid 'issuer|serial' identity (the dev CA subject is
    multi-RDN) and fail-close a genuinely trusted Samsa manifest.
    """
    issuer = "CN=Samsa Dev C2PA Signer,O=Samsa AI (DEV - TEST ONLY),C=CH"
    serial = "125322520911456423838493225258609393127398206511"
    identity = f"{issuer}|{serial}"
    s = Settings(C2PA_SAMSA_SIGNER_ALLOWLIST=identity)
    assert s.samsa_signer_allowlist == frozenset({identity})
    # The full identity (commas intact) is one entry, not fragments.
    assert identity in s.samsa_signer_allowlist


def test_signer_allowlist_multiple_newline_separated_entries():
    s = Settings(C2PA_SAMSA_SIGNER_ALLOWLIST="CN=A,O=Org|111\nCN=B,O=Org|222\n")
    assert s.samsa_signer_allowlist == frozenset({"CN=A,O=Org|111", "CN=B,O=Org|222"})


def test_signer_allowlist_empty_when_unset():
    assert Settings(C2PA_SAMSA_SIGNER_ALLOWLIST=None).samsa_signer_allowlist == frozenset()


@pytest.mark.parametrize(
    ("country", "expected"),
    [
        ("DE", "eu"),
        ("de", "eu"),
        ("FR", "eu"),
        ("NO", "eu"),  # EEA
        ("IS", "eu"),  # EEA
        ("US", "us"),
        ("us", "us"),
        ("JP", "other"),
        ("BR", "other"),
        ("GB", "other"),  # post-Brexit: not EU/EEA
        (None, None),
        ("", None),
        ("XX", None),  # Cloudflare unresolved
        ("T1", None),  # Cloudflare Tor
    ],
)
def test_region_bucket(country, expected):
    assert region_bucket_from_country(country) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("eu", "eu"),
        ("us", "us"),
        ("other", "other"),
        ("EU", "eu"),  # case-insensitive
        (" us ", "us"),  # trimmed
        (None, None),
        ("", None),
        ("de", None),  # a country code is NOT a valid bucket
        ("europe", None),  # unrecognised -> rejected (no arbitrary injection)
        ("'; drop table", None),
    ],
)
def test_region_bucket_from_header(value, expected):
    assert region_bucket_from_header(value) == expected
