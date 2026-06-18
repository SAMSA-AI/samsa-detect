<!--
  PUBLIC-DISTRIBUTION README for the open-source samsa-detect repository
  (SAMSA-AI/samsa-detect, EUPL-1.2).

  This file is the README of the PUBLIC repo, NOT of the in-monorepo sibling
  package. The monorepo developer README stays at `daku-detect/README.md` (the
  in-monorepo package directory keeps its internal `daku-detect/` name). The
  initial publish hook (`scripts/publish_daku_detect.sh`, SAM-164 / E5.6) copies
  this file to `README.md` at the root of the published tree, so contributors who
  clone SAMSA-AI/samsa-detect see this content. Keep both READMEs coherent.
-->

# samsa-detect

Free, EU-hosted, no-PII AI-content **detection** API and web UI for the Samsa
platform. It is the public detection interface that satisfies Article 50 of the
EU AI Act (Code of Practice Measure 2.1 "make a detection mechanism available" and
Measure 2.3 "layperson-comprehensible result"), and it is published openly under
the [EUPL-1.2](./LICENSE) as the Code Measure 4.4 cooperation-continuity baseline
(see [Discontinuation handover](#discontinuation-handover-bundle) below).

## Purpose

samsa-detect answers one question about a piece of media: **was this created or
edited by Samsa, and how do we know?** It does so with two independent signals,
ranked by trust:

- **C2PA manifest verification is AUTHORITATIVE.** The service reads any embedded
  [C2PA](https://c2pa.org/) Content Credential, verifies its cryptographic
  signature against a configured trust anchor, and confirms the signer is an
  allowlisted Samsa signing identity. A Trusted, Samsa-allowlisted manifest yields
  `detected = "samsa"`. This is a tamper-evident proof of origin.
- **Watermark decoding is best-effort corroboration.** Imperceptible watermark
  decoders (Adobe TrustMark for images, Meta Video Seal for video, plus the public
  secondary watermarks) provide a soft-binding hint that **degrades gracefully**:
  when a decoder backend or model artefact is absent, that technique simply reports
  "unavailable" and the verdict leans entirely on C2PA. Watermarks are not
  tamper-proof — a within-budget diffusion regeneration can strip them — so they
  never override the C2PA verdict (see the project ARCHITECTURE for the benchmark
  rationale behind this "lean-on-C2PA" posture).

The service retains **nothing**: uploads are verified in memory and discarded.
The only persisted record is a no-PII audit row (request id, coarse region bucket,
detection booleans, watermark vendor id, confidence, timestamp) — never the client
IP, User-Agent, filename, or upload bytes.

For additional independent C2PA verification, results also link out to
[verify.contentauthenticity.org](https://verify.contentauthenticity.org).

## Architecture at a glance

```
                 ┌─────────────────────────┐
  end user ───▶  │ Cloudflare Pages (web)  │  static Nuxt UI, drag-and-drop upload
                 └────────────┬────────────┘
                              │ POST /v1/public/detect
                 ┌────────────▼────────────┐
                 │ Cloudflare Worker (edge)│  rate-limit, Turnstile, no body logging
                 └────────────┬────────────┘
                              │ pass-through
                 ┌────────────▼────────────┐
                 │ samsa-detect API (k8s)  │  FastAPI, EU region, stateless,
                 │  POST /v1/public/detect │  send_default_pii=False, no retention
                 └─────────────────────────┘
```

- **`app/`** — the FastAPI detection service. C2PA verify is a hard dependency; the
  watermark decoders are optional and report "unavailable" when their backends or
  pinned model artefacts are not present in the image.
- **`k8s/daku-detect/`** — Kubernetes manifests (kustomize base + preview/production
  overlays) with cert-manager TLS.
- **`infra/cloudflare/daku-detect-edge/`** — the Cloudflare Worker that fronts the
  API (rate limiting, Turnstile, DDoS protection, request-body-logging disabled).
- **`infra/cloudflare/daku-detect-web/`** — the static Nuxt 3 web UI (no SSR),
  deployed as Cloudflare Pages.

> Note on paths: in this public repo the four directories above sit at the repo
> root. Inside the Samsa monorepo they live under `daku-detect/`, `daku/k8s/`, and
> `daku/infra/cloudflare/` (the in-monorepo package keeps its internal
> `daku-detect/` name — "daku" is the private backend name); the publish hook
> rewrites the layout when it exports the subtree.

## Run locally

```bash
# API
cd app/..            # repo root that contains pyproject.toml
uv sync
uv run python -m app.main          # http://localhost:8080

# tests
uv run pytest
uv run ruff check .                 # optional lint
```

The service runs without any configuration — detection still works, the audit
write becomes a no-op, and C2PA cannot attribute to Samsa until trust material is
provisioned. Optional environment (see the deployment notes for the full list):
`SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `C2PA_TRUST_ANCHORS_PEM`,
`C2PA_SAMSA_SIGNER_ALLOWLIST`. **None of these are secrets that ship in this
repository — they are provided at deploy time as Kubernetes secrets** (see
[no-private-key constraint](#no-private-key-constraint)).

## Deployment

samsa-detect deploys as config-as-code; the live provisioning steps are operator
actions documented alongside the manifests.

1. **Kubernetes API** (`k8s/daku-detect/`): a dedicated namespace in an EU region,
   a Deployment + Service + Ingress, and a cert-manager `Certificate` issued by a
   Let's Encrypt `ClusterIssuer` for the detection host. Render the manifests with
   `kubectl kustomize k8s/daku-detect/overlays/production` (or `overlays/preview`) and
   adapt them to your own cluster: provide your own `ClusterIssuer`, image pull secret,
   container image, DNS records, and (if you use GitOps) your own ArgoCD/Flux
   Application. The kustomize base + overlays are the reusable, environment-agnostic
   parts; cluster-specific wiring is left to the operator.
2. **Cloudflare Worker** (`infra/cloudflare/daku-detect-edge/`): fronts the origin
   for rate limiting (30 req/IP/min, 1000/IP/day, 100 req/s global), Turnstile
   challenges for suspicious traffic, and DDoS protection, with request-body logging
   disabled. Deploy with `wrangler deploy`; see that package's `README.md` OPS-TODO.
3. **Cloudflare Pages** (`infra/cloudflare/daku-detect-web/`): the static Nuxt UI.
   Build the static output and publish to Pages; the UI calls the Worker-fronted
   API. WCAG 2.1 AA, drag-and-drop upload, plain-language per-technique result card,
   and an explicit "we do not retain your upload" privacy notice.

Each subdirectory carries its own `README.md` with the exact, environment-specific
operator steps (DNS, secrets, TLS, routes). Nothing in this repo provisions live
infrastructure or holds any credential.

## No-private-key constraint

**samsa-detect performs VERIFICATION ONLY. It never holds, and must never be given,
a C2PA signing private key.**

- The detector *reads and verifies* C2PA manifests using **public** trust material:
  a trust-anchor certificate bundle (`C2PA_TRUST_ANCHORS_PEM`) and an allowlist of
  Samsa signer identities (`C2PA_SAMSA_SIGNER_ALLOWLIST`, `issuer|cert-serial`).
  Both are public information — they let anyone confirm a Samsa signature, but they
  cannot *produce* one.
- The C2PA **signing** private key lives entirely in the separate Samsa signing
  service, isolated in a cloud KMS / HSM with IAM-scoped access. It is never part
  of this codebase, this container image, or this deployment's configuration.
- Consequently this repository ships **no secrets**: no `.env` files, no `*.key` /
  `*.pem` private keys, no DSNs, no service-role keys, no trust-anchor PEM payloads.
  All such values are injected at deploy time as Kubernetes secrets. The initial
  publish hook enforces this with an automated secret-scan that aborts the publish
  if any secret-shaped file or pattern is found in the export tree.

This separation is what makes the discontinuation handover safe: the public repo
can be handed to a market-surveillance authority verbatim, because it contains only
verification logic and public trust material — nothing that could be used to forge a
Samsa signature.

## Discontinuation handover (bundle)

If Samsa ever discontinues the service, a third party (e.g. a market-surveillance
authority under EU AI Act Article 50 / Code Measure 4.4) can continue verifying
historic Samsa content using a self-contained handover bundle. Because the watermark
stack is open source (Adobe TrustMark and Meta Video Seal / WAM are MIT-licensed) and
C2PA is an open standard, **no vendor escrow contract is required.** The bundle is:

- **(a) This repository** — the samsa-detect detection application, published on
  GitHub under EUPL-1.2.
- **(b) The Samsa C2PA certificate chain** — the public signing certificate(s) plus
  the issuing chain, so the authority can verify past signatures. The corresponding
  **private signing key is revoked** at discontinuation; only the public certificate
  is handed over.
- **(c) Pinned model-artefact SHA-256 hashes plus upstream pointers** — the exact
  SHA-256 digests of every watermark model artefact, together with pointers to the
  upstream Adobe TrustMark and Meta Seal repositories, so the authority can pull the
  identical artefacts and reproduce decoding.
- **(d) The samsa-detect configuration, sans private key** — the deployment
  configuration (trust anchors, signer allowlist, environment) needed to run the
  detector, with every secret and the signing private key excluded.

This is the Code Measure 4.4 cooperation-continuity baseline. The **full, detailed
handover runbook** (exact artefact list, key-revocation procedure, step-by-step
operator instructions) is maintained separately as part of E5.8 (Linear SAM-166) and
is the authoritative source; this section is the summary, not a substitute for it.

## Contributing

Contributions are welcome under the EUPL-1.2 (see [Licence](#licence)).

- **Open an issue** for bugs or proposals before large changes.
- **Pull requests**: keep them focused, include tests, and ensure
  `uv run pytest` and `uv run ruff check .` pass for the API; run the relevant
  package's own test command for the Worker and web UI.
- **Hard review rules** (a PR that violates either is rejected):
  - **No PII**: never log or persist a client IP, User-Agent, filename, or any
    upload bytes; the service must remain stateless and retention-free.
  - **No secrets**: never commit a private key, `.env` file, DSN, service-role key,
    or trust-anchor PEM payload. Configuration values are injected at deploy time.
- **Inbound = outbound**: by submitting a contribution you agree it is licensed
  under the EUPL-1.2, consistent with this repository's licence.
- **Style**: avoid em dashes in prose (use commas, colons, or parentheses); follow
  the existing FastAPI / Pydantic / structlog patterns in `app/`.

## Licence

Licensed under the EUPL-1.2. See [LICENSE](./LICENSE). Copyright © Samsa AI.

The EUPL-1.2 is a copyleft licence approved by the European Commission and listed by
the OSI; its appendix lists the licences it is compatible with (GPL, AGPL, LGPL, MPL,
EPL, OSL, CeCILL, CC BY-SA 3.0, EUPL, LiLiQ).
