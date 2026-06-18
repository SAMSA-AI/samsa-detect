#!/usr/bin/env bash
# generate_dev_ca.sh — TEST-ONLY internal C2PA dev CA + dev signer cert (SAM-137).
#
# DEV / TEST ONLY. This script stands up a self-signed internal Certificate
# Authority and a dev end-entity C2PA signer certificate issued by it, so the
# C2PA self-signing path can be exercised locally and in CI with a cert + key
# WE control. It is NOT a production trust root and MUST NEVER sign production
# assets.
#
# In production this dev CA root is replaced by a DigiCert (or alternative
# C2PA trust-list) certificate, with the private key held in GCP KMS
# (eu-central region, sign-only IAM, never exported) and signing performed via
# an external-signer callback. See scripts/dev-ca/README.md and SAM-132 /
# SAM-137.
#
# Crypto: EC P-256 (prime256v1 / ES256) — the C2PA norm for claim signing.
#   - CA root cert: CA:TRUE, pathlen:0, keyUsage keyCertSign,cRLSign.
#   - Signer cert:  CA:FALSE, keyUsage digitalSignature,
#                   extendedKeyUsage emailProtection (id-kp-emailProtection).
#
# Produces (into the output dir, default scripts/dev-ca/out/ — all gitignored):
#   ca.key                 internal CA root private key        (SECRET, 0600)
#   ca.crt                 internal CA root self-signed cert   (public)
#   signer.key             dev signer private key              (SECRET, 0600)
#   signer.crt             dev signer cert issued by ca.crt    (public)
#   signer_fullchain.crt   signer.crt + ca.crt concatenated    (public; the
#                          `sign_cert` chain c2patool needs)
#
# Idempotent: a re-run without --force VALIDATES existing material (existence,
# key parse, chain verify, key<->cert public-key match, fullchain composition)
# and skips if all checks pass; it fails loudly on partial/invalid/mismatched
# material instead of silently reusing stale files. --force regenerates from
# scratch.
#
# Usage:
#   bash scripts/dev-ca/generate_dev_ca.sh [--force] [--out <dir>] [--help]
#
# Env:
#   DEV_CA_OUT_DIR   default output dir override (same as --out)

set -euo pipefail

# Private key material must never be group/world-readable, even test-only.
umask 077

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_OUT_DIR="${SCRIPT_DIR}/out"
CURVE="prime256v1"            # EC P-256
SIG_HASH="sha256"
CA_DAYS=3650                  # 10y — dev root
SIGNER_DAYS=825              # ~27mo — dev signer

CA_SUBJECT="/C=DE/O=Samsa AI (DEV CA - TEST ONLY)/CN=Samsa Dev C2PA Root CA"
SIGNER_SUBJECT="/C=DE/O=Samsa AI (DEV - TEST ONLY)/CN=Samsa Dev C2PA Signer"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
info() { printf ':: %s\n' "$*"; }

usage() {
  cat <<USAGE
generate_dev_ca.sh — TEST-ONLY internal C2PA dev CA + dev signer cert (SAM-137)

  DEV / TEST ONLY. Not a production trust root; never signs production assets.
  In production a DigiCert (or alternative trust-list) cert replaces the dev
  root and the private key lives in GCP KMS. See scripts/dev-ca/README.md.

Usage:
  bash scripts/dev-ca/generate_dev_ca.sh [--force] [--out <dir>] [--help]

Options:
  --force         Regenerate all material from scratch (overwrites existing).
  --out <dir>     Output directory (default: ${DEFAULT_OUT_DIR}).
                  Overridable via DEV_CA_OUT_DIR. Output is gitignored.
  --help          Show this help.

Produces (EC P-256 / ES256), into the output dir:
  ca.key, ca.crt, signer.key, signer.crt, signer_fullchain.crt
Private keys (*.key) are created 0600 and are gitignored — never committed.
USAGE
}

require_openssl() {
  command -v openssl >/dev/null 2>&1 || die "openssl is required but not found on PATH"
}

# SHA-256 of a PEM public key extracted from a private key.
pubkey_fp_from_key() {
  openssl pkey -in "$1" -pubout 2>/dev/null | openssl sha256 2>/dev/null | awk '{print $NF}'
}

# SHA-256 of a PEM public key extracted from a cert.
pubkey_fp_from_cert() {
  openssl x509 -in "$1" -pubkey -noout 2>/dev/null | openssl sha256 2>/dev/null | awk '{print $NF}'
}

# Octal permission bits of a file (portable across GNU/BSD/macOS stat).
file_mode_octal() {
  stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1" 2>/dev/null
}

# True if the file is owner-only (no group/other bits) — i.e. private-key safe.
is_owner_only() {
  local mode
  mode="$(file_mode_octal "$1")"
  # Normalize to 3 octal digits; group+other are the last two. Owner-only means
  # those are both 0 (e.g. 600, 400, 700).
  [[ -n "$mode" && "${mode: -2}" == "00" ]]
}

# Assert the signer cert matches the C2PA signer profile this script issues:
# EC P-256 (prime256v1), CA:FALSE, keyUsage digitalSignature, EKU
# emailProtection. Echoes a reason + returns non-zero on the first mismatch.
# (Reused by both validate-before-skip and the post-generation self-check so a
# stale/manual cert with the wrong algorithm/curve or missing EKU is rejected
# rather than silently reused — see Codex PR review P2.)
#
# Each property is read from the SPECIFIC source (the parsed public key for the
# curve; the named X509v3 extension via `openssl x509 -ext <name>` for BC/KU/EKU)
# rather than grepping the whole `openssl x509 -text` dump. A full-text grep can
# be fooled by an attacker-chosen field — e.g. a subject CN of
# "E-mail Protection Digital Signature" would falsely satisfy the EKU/KU checks
# even with no such extension present (Codex PR review P2, post-simplify round).
validate_signer_profile() {
  local signer_crt="$1"

  # Cert must parse at all.
  openssl x509 -in "$signer_crt" -noout >/dev/null 2>&1 || {
    echo "signer.crt failed to parse for profile check"; return 1
  }

  # EC P-256: read from the parsed PUBLIC KEY, not the cert text.
  local curve
  curve="$(openssl x509 -in "$signer_crt" -noout -pubkey 2>/dev/null \
    | openssl pkey -pubin -text -noout 2>/dev/null)"
  if ! grep -Eq 'ASN1 OID: prime256v1|NIST CURVE: P-256' <<<"$curve"; then
    echo "signer.crt is not EC P-256 (prime256v1)"; return 1
  fi

  # End-entity, not a CA — from the basicConstraints extension specifically.
  local bc
  bc="$(openssl x509 -in "$signer_crt" -noout -ext basicConstraints 2>/dev/null)"
  if ! grep -Eq 'CA:FALSE' <<<"$bc"; then
    echo "signer.crt is not an end-entity cert (expected CA:FALSE)"; return 1
  fi

  # keyUsage digitalSignature — from the keyUsage extension specifically.
  local ku
  ku="$(openssl x509 -in "$signer_crt" -noout -ext keyUsage 2>/dev/null)"
  if ! grep -Eq 'Digital Signature' <<<"$ku"; then
    echo "signer.crt is missing keyUsage digitalSignature"; return 1
  fi

  # EKU emailProtection (the C2PA-norm claim-signer EKU) — from the
  # extendedKeyUsage extension specifically.
  local eku
  eku="$(openssl x509 -in "$signer_crt" -noout -ext extendedKeyUsage 2>/dev/null)"
  if ! grep -Eq 'E-mail Protection' <<<"$eku"; then
    echo "signer.crt is missing the emailProtection EKU required for C2PA signing"
    return 1
  fi
  return 0
}

# Validate existing material fully. Returns:
#   0 = all present + valid (safe to skip)
#   1 = nothing present yet (fresh generation expected)
#   2 = partial / invalid / mismatched (must fail loudly)
validate_existing() {
  local out="$1"
  local ca_key="${out}/ca.key" ca_crt="${out}/ca.crt"
  local signer_key="${out}/signer.key" signer_crt="${out}/signer.crt"
  local fullchain="${out}/signer_fullchain.crt"
  local artifacts=("$ca_key" "$ca_crt" "$signer_key" "$signer_crt" "$fullchain")

  local present=0 total=${#artifacts[@]}
  local f
  for f in "${artifacts[@]}"; do
    [[ -s "$f" ]] && present=$((present + 1))
  done

  if [[ "$present" -eq 0 ]]; then
    return 1   # fresh
  fi
  if [[ "$present" -ne "$total" ]]; then
    info "validation: $present/$total artifacts present (partial)"
    return 2   # partial → loud failure
  fi

  # All 5 present + non-empty. Now verify they form a coherent, matching set.
  if ! openssl pkey -check -in "$ca_key" -noout >/dev/null 2>&1; then
    info "validation: ca.key failed to parse"; return 2
  fi
  if ! openssl pkey -check -in "$signer_key" -noout >/dev/null 2>&1; then
    info "validation: signer.key failed to parse"; return 2
  fi

  # Private-key permissions (Codex PR review P2, post-simplify): reused material
  # copied from another machine (or after a prior chmod) may have group/world-
  # readable keys, which the summary would still report as 0600. Reject keys
  # whose mode is broader than owner-only rather than silently bless them.
  local key
  for key in "$ca_key" "$signer_key"; do
    if ! is_owner_only "$key"; then
      info "validation: $(basename "$key") is not owner-only (mode $(file_mode_octal "$key")); refusing to reuse group/world-readable private key"
      return 2
    fi
  done
  if ! openssl verify -CAfile "$ca_crt" "$signer_crt" >/dev/null 2>&1; then
    info "validation: signer.crt does not chain to ca.crt"; return 2
  fi

  # key <-> cert public-key match (catches stale/swapped keys that still chain).
  local fp_a fp_b
  fp_a="$(pubkey_fp_from_key "$ca_key")"; fp_b="$(pubkey_fp_from_cert "$ca_crt")"
  if [[ -z "$fp_a" || "$fp_a" != "$fp_b" ]]; then
    info "validation: ca.key does not match ca.crt"; return 2
  fi
  fp_a="$(pubkey_fp_from_key "$signer_key")"; fp_b="$(pubkey_fp_from_cert "$signer_crt")"
  if [[ -z "$fp_a" || "$fp_a" != "$fp_b" ]]; then
    info "validation: signer.key does not match signer.crt"; return 2
  fi

  # Fullchain composition: byte-for-byte exactly `cat signer.crt ca.crt`.
  # An exact `cmp` (vs. an awk/fingerprint split) rejects ANY extra bytes —
  # junk around the blocks, a trailing third cert, or appended private-key
  # material — which a tolerant cert-block splitter would silently bless.
  # Portable: the script already builds the fullchain with `cat`, so the
  # expected bytes are reproducible the same way here.
  local expected_fullchain
  expected_fullchain="$(mktemp)"
  cat "$signer_crt" "$ca_crt" > "$expected_fullchain"
  if ! cmp -s "$fullchain" "$expected_fullchain"; then
    rm -f "$expected_fullchain"
    info "validation: signer_fullchain.crt is not exactly signer.crt followed by ca.crt"
    return 2
  fi
  rm -f "$expected_fullchain"

  # Signer cert PROFILE (Codex PR review P2): a coherent but non-conformant
  # signer cert (wrong curve/algorithm, or missing emailProtection EKU) — e.g.
  # left by a manual/older run — must not be silently skipped as usable C2PA
  # signer material.
  local profile_err
  if ! profile_err="$(validate_signer_profile "$signer_crt")"; then
    info "validation: ${profile_err}"
    return 2
  fi

  return 0
}

generate() {
  local out="$1"
  local ca_key="${out}/ca.key" ca_crt="${out}/ca.crt"
  local signer_key="${out}/signer.key" signer_crt="${out}/signer.crt"
  local fullchain="${out}/signer_fullchain.crt"
  local signer_csr="${out}/signer.csr"
  local signer_ext="${out}/signer_ext.cnf"

  info "generating EC P-256 dev CA material into ${out}"

  # 1. CA root key + self-signed cert.
  openssl ecparam -name "$CURVE" -genkey -noout -out "$ca_key"
  chmod 600 "$ca_key"
  openssl req -x509 -new -key "$ca_key" -"$SIG_HASH" -days "$CA_DAYS" \
    -subj "$CA_SUBJECT" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$ca_crt"

  # 2. Signer key + CSR.
  openssl ecparam -name "$CURVE" -genkey -noout -out "$signer_key"
  chmod 600 "$signer_key"
  openssl req -new -key "$signer_key" -subj "$SIGNER_SUBJECT" -out "$signer_csr"

  # 3. Issue the signer cert from the CA with the C2PA-norm extensions.
  cat > "$signer_ext" <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,emailProtection
EXT
  openssl x509 -req -in "$signer_csr" -CA "$ca_crt" -CAkey "$ca_key" \
    -CAcreateserial -days "$SIGNER_DAYS" -"$SIG_HASH" \
    -extfile "$signer_ext" -out "$signer_crt"

  # 4. Fullchain (signer first, then CA) — the chain c2patool's sign_cert needs.
  cat "$signer_crt" "$ca_crt" > "$fullchain"

  # Tidy intermediates that aren't part of the published artifact set.
  rm -f "$signer_csr" "$signer_ext"

  # Post-generation self-check: the freshly issued signer cert must match the
  # C2PA signer profile (same assertion the skip path enforces). Guards against
  # an openssl version emitting an unexpected cert shape.
  local profile_err
  if ! profile_err="$(validate_signer_profile "$signer_crt")"; then
    die "generated signer.crt failed its C2PA profile self-check: ${profile_err}"
  fi
}

print_summary() {
  local out="$1"
  local ca_crt="${out}/ca.crt" signer_crt="${out}/signer.crt"
  local verify_result
  verify_result="$(openssl verify -CAfile "$ca_crt" "$signer_crt" 2>&1 || true)"
  cat <<SUMMARY

dev CA material ready in: ${out}
  ca.key                 internal CA root private key   (SECRET, gitignored, 0600)
  ca.crt                 internal CA root cert          (public)
  signer.key             dev signer private key         (SECRET, gitignored, 0600)
  signer.crt             dev signer cert (EC P-256, EKU emailProtection)
  signer_fullchain.crt   signer.crt + ca.crt            (c2patool sign_cert chain)

  curve: ${CURVE} (P-256 / ES256)   chain check: ${verify_result}

DEV / TEST ONLY — never sign production assets with this material.
Production swap (DigiCert cert + GCP KMS key): see scripts/dev-ca/README.md (SAM-132 / SAM-137).
SUMMARY
}

# ---------------------------------------------------------------------------
# Arg parsing
# ---------------------------------------------------------------------------
FORCE=0
OUT_DIR="${DEV_CA_OUT_DIR:-$DEFAULT_OUT_DIR}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --force) FORCE=1; shift ;;
    --out)
      [[ $# -ge 2 ]] || die "--out requires a directory argument"
      OUT_DIR="$2"; shift 2 ;;
    --out=*) OUT_DIR="${1#--out=}"; shift ;;
    --help|-h) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
require_openssl
mkdir -p "$OUT_DIR"

if [[ "$FORCE" -eq 1 ]]; then
  info "--force: removing prior dev CA material in ${OUT_DIR}"
  rm -f "${OUT_DIR}"/ca.key "${OUT_DIR}"/ca.crt \
        "${OUT_DIR}"/signer.key "${OUT_DIR}"/signer.crt \
        "${OUT_DIR}"/signer_fullchain.crt \
        "${OUT_DIR}"/signer.csr "${OUT_DIR}"/signer_ext.cnf \
        "${OUT_DIR}"/ca.srl
  generate "$OUT_DIR"
  print_summary "$OUT_DIR"
  exit 0
fi

set +e
validate_existing "$OUT_DIR"
status=$?
set -e
case "$status" in
  0)
    info "valid dev CA material already present in ${OUT_DIR}, skipping (use --force to regenerate)"
    print_summary "$OUT_DIR"
    ;;
  1)
    generate "$OUT_DIR"
    print_summary "$OUT_DIR"
    ;;
  2)
    die "incomplete/invalid/mismatched dev CA material in ${OUT_DIR}; re-run with --force to regenerate from scratch"
    ;;
  *)
    die "unexpected validation status: ${status}"
    ;;
esac
