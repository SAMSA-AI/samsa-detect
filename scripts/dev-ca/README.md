# C2PA dev CA — DEV / TEST ONLY (SAM-137)

> **⚠️ DEV / TEST ONLY.** The Certificate Authority and signer key produced here exist purely to
> exercise the C2PA self-signing path in tests and local development. They are **NOT** a production
> trust root and **MUST NEVER** be used to sign production assets. The private keys are throwaway
> test material; treat any asset signed with them as untrusted outside the test harness.

This directory holds an idempotent script that stands up a self-signed internal Certificate Authority
plus a dev end-entity **C2PA signer** certificate issued by it. This gives the signing path
(implemented in Phase 2, `app/services/compliance/signing/signer.py`) a cert + key **we control** —
standing in for the future production trust-list cert (DigiCert or alternative) whose key will live in
GCP KMS.

## What the script produces

`generate_dev_ca.sh` writes the following into the output directory (default `scripts/dev-ca/out/`,
all gitignored):

| File | Contents | Secrecy |
|------|----------|---------|
| `ca.key` | internal CA root private key | **SECRET** — gitignored, created `0600` |
| `ca.crt` | internal CA root self-signed cert | public |
| `signer.key` | dev end-entity signer private key | **SECRET** — gitignored, created `0600` |
| `signer.crt` | dev signer cert issued by `ca.crt` | public |
| `signer_fullchain.crt` | `signer.crt` + `ca.crt` concatenated (the `sign_cert` chain c2patool needs) | public |

Crypto: **EC P-256 (`prime256v1` / ES256)** — the C2PA norm for claim signing.

- CA root: `basicConstraints=critical,CA:TRUE,pathlen:0`, `keyUsage=critical,keyCertSign,cRLSign`.
- Signer: `basicConstraints=critical,CA:FALSE`, `keyUsage=critical,digitalSignature`,
  `extendedKeyUsage=critical,emailProtection` (`id-kp-emailProtection` — the EKU C2PA expects on a
  claim signer).

## How to run

```bash
# Generate into the default scripts/dev-ca/out/ (gitignored)
bash scripts/dev-ca/generate_dev_ca.sh

# Custom output dir (also gitignored if under scripts/dev-ca/; the test harness
# passes a pytest tmp_path here so nothing lands in the working tree)
bash scripts/dev-ca/generate_dev_ca.sh --out /tmp/my-dev-ca
DEV_CA_OUT_DIR=/tmp/my-dev-ca bash scripts/dev-ca/generate_dev_ca.sh

# Force a clean regeneration (overwrites existing material)
bash scripts/dev-ca/generate_dev_ca.sh --force

bash scripts/dev-ca/generate_dev_ca.sh --help
```

**Idempotency.** A re-run without `--force` validates the existing material — existence + non-empty,
both private keys parse, the signer cert chains to the CA, each private key's public key matches its
cert, and `signer_fullchain.crt` is exactly `[signer.crt, ca.crt]` in order — and **skips** if all
checks pass. If the material is partial, invalid, or mismatched (e.g. a stale or swapped key), the
script **fails loudly** and tells you to re-run with `--force` rather than silently reusing broken
files. `--force` removes the prior material (including the openssl serial file) and regenerates from
scratch.

**Gitignore.** `out/`, `*.key`, `*.srl`, and `*.csr` under `scripts/dev-ca/` (recursively) are
gitignored. Only the script and this README are committed — never key material.

## Using the signer with c2patool

The dev signer signs a C2PA manifest when the manifest JSON embeds the key + chain:

```json
{
  "alg": "es256",
  "private_key": "scripts/dev-ca/out/signer.key",
  "sign_cert": "scripts/dev-ca/out/signer_fullchain.crt",
  "claim_generator": "...",
  "assertions": [ /* ... */ ]
}
```

```bash
c2patool input.jpg -m manifest.json -o output.jpg -f
```

To have c2patool treat our dev signer as **trusted** (rather than merely cryptographically valid),
supply the dev CA root as a trust anchor via a settings file whose `[trust].trust_anchors` is the
**inline PEM** of `ca.crt` and `[verify].verify_trust = true`:

```bash
c2patool --settings dev-ca-trust.json output.jpg   # validation_state: "Trusted"
```

Without the trust anchor the same asset reports `signingCredential.untrusted` /
`validation_state: "Valid"`. The integration test
`tests/integration/compliance/test_dev_ca_signer.py` asserts both halves.

## Production swap (explicit — not a redesign)

In production this dev CA root is **replaced** by a real trust-list certificate, and the dev key is
**not** used:

1. **Certificate:** a **DigiCert** (or alternative C2PA trust-list) certificate replaces the dev
   `ca.crt`/`signer.crt` chain. (The exact cert-model is pending the DigiCert answer.)
2. **Key custody:** the signing private key is held in **GCP KMS** (EU region, e.g.
   `europe-central1`), under a **sign-only IAM** policy — the key is never exported. Signing happens
   through an **external-signer callback** (`sign(claim_bytes) -> signature`) that calls KMS, wired in
   Phase 2's `signer.py`. The Phase-1 dev key is just the test implementation of that same seam.

Because the signer is built around an external-signer abstraction (Phase 2), the production swap is a
**configuration / implementation change at the seam**, not a structural redesign.

## References

- **SAM-132** — E1.1 C2PA crypto / self-signing spike.
- **SAM-137** — internal dev CA (this directory).
- Manifest structure: `app/services/compliance/signing/manifest_builder.py` (dormant).
- Existing c2patool conformance harness:
  `tests/integration/compliance/test_signing_pipeline_e2e.py::TestC2PAToolHarness`.
