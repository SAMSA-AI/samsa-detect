"""Settings for the samsa-detect service.

Env-driven via pydantic-settings, mirroring daku-main's settings approach but
flattened to a single class for this small, stateless service. The service holds
no database, no Celery, and no secrets beyond an optional Sentry DSN.
"""

from pydantic_settings import BaseSettings, SettingsConfigDict

from app.__version__ import __version__


class Settings(BaseSettings):
    """Application settings, populated from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Runtime
    ENVIRONMENT: str = "local"
    HOST: str = "0.0.0.0"  # noqa: S104 - container binds all interfaces by design
    PORT: int = 8080
    WORKERS_COUNT: int = 1
    LOG_LEVEL: str = "INFO"

    # Observability
    SERVICE_NAME: str = "samsa-detect"
    # Intentionally optional and unset by default. OpenTelemetry instrumentation is
    # only enabled when this is populated AND ENVIRONMENT != "local". The k8s overlays
    # ship it unset (commented placeholder) until ops wires the collector + a
    # cross-namespace NetworkPolicy allowance (see the k8s overlays' configmap comments).
    OPENTELEMETRY_ENDPOINT: str | None = None

    # samsa-detect's OWN Sentry DSN (SAM-163 / E5.5). Canonical, deliberately
    # service-specific name so it can never be confused with daku-main's DSN. When
    # unset, Sentry init is a no-op. Provisioned live into the per-namespace secret
    # (OPS-TODO); the init always sets send_default_pii=False (distinct from daku-main).
    SAMSA_DETECT_SENTRY_DSN: str | None = None

    # Back-compat alias for SAMSA_DETECT_SENTRY_DSN. The SAM-159 scaffold (and its k8s
    # README/secret) documented the generic SENTRY_DSN key; it is still accepted as a
    # FALLBACK so an already-set secret keeps working. SAMSA_DETECT_SENTRY_DSN takes
    # precedence when both are set. Prefer the canonical name for new deployments.
    SENTRY_DSN: str | None = None

    # Sentry traces sample rate, surfaced as deploy-time config (k8s ConfigMap) so the
    # no-PII posture is enforced as config-as-code, not only code-hardcoded (SAM-163 AC5).
    # Read live by the Sentry init.
    SENTRY_TRACES_SAMPLE_RATE: float = 0.1

    # Deploy-time intent pin for the no-PII posture (k8s ConfigMap). The Sentry init
    # ALWAYS passes send_default_pii=False to sentry_sdk.init regardless of this value:
    # the ConfigMap can document/keep the False posture but can NEVER flip PII collection
    # on. Defaults False; asserted in tests + the rendered-manifest check (SAM-163 AC5).
    SENTRY_SEND_DEFAULT_PII: bool = False

    # CORS allowlist for the public detection UI/clients (Phase 1: none by default).
    CORS: list[str] = []

    # --- Detection endpoint (SAM-160 / E5.2) ---------------------------------

    # Hard upload-body cap for POST /v1/public/detect (ARCHITECTURE.md sections 4.2,
    # 4.5). 50 MiB. Enforced before multipart parsing by BodySizeLimitMiddleware so
    # over-limit bodies are rejected without ever being spooled to disk.
    MAX_UPLOAD_BYTES: int = 52_428_800

    # Retry-After (seconds) returned with a 503 when an AVAILABLE upstream decoder /
    # the C2PA verifier raises a genuine inference/infrastructure error.
    RETRY_AFTER_SECONDS: int = 30


    # Detection no-PII audit row (compliance_detection_requests) is written via a
    # service-role Supabase client. Both must be set for the write to happen; when
    # either is unset the insert is a logged no-op (the detection RESULT is still
    # returned). The table already exists (migration 20260509000001_compliance_phase1).
    # Env names match daku-main's SupabaseSettings so the same preview secret applies.
    SUPABASE_URL: str | None = None
    SUPABASE_SERVICE_ROLE_KEY: str | None = None

    # Hard HTTP timeout (seconds) on the PostgREST call for the audit insert, so a
    # hung/slow DB makes the blocking write RETURN (and its worker thread free) rather
    # than accumulating abandoned threads under a sustained DB incident.
    SUPABASE_REQUEST_TIMEOUT_SECONDS: float = 3.0

    # C2PA trust material. PEM bundle of trust anchors the verifier uses to reach the
    # "Trusted" validation state. When unset, verification still runs but caps at
    # "Valid"/untrusted and NOTHING is attributed to Samsa (fail-closed).
    C2PA_TRUST_ANCHORS_PEM: str | None = None

    # Samsa C2PA signer allowlist: NEWLINE-separated "<issuer>|<cert_serial_number>"
    # identities, one per line (matching the SDK signature_info fields). NOT
    # comma-separated -- the issuer is an RFC 4514 DN that contains commas. REQUIRED for
    # any Samsa C2PA attribution: a manifest is only classified "samsa" when it is
    # Trusted, carries our vendor id, AND its signer identity is in this allowlist. This
    # is the spoof defence under broad C2PA Trust List roots (a third party chaining to
    # the same root cannot be attributed to Samsa). Fail-closed when unset.
    C2PA_SAMSA_SIGNER_ALLOWLIST: str | None = None

    # External verifier URL surfaced in the response's external_verification.c2pa link.
    C2PA_VERIFY_URL: str = "https://verify.contentauthenticity.org"

    # --- Signed-PDF result endpoint (SAM-165 / E5.7) ---------------------------------

    # PAdES-style PKCS#7/CMS PDF signing material for GET /v1/public/detect/result/{request_id}.
    # The SAME dev-CA EC P-256 (ES256) C2PA signer identity (scripts/dev-ca/generate_dev_ca.sh)
    # signs the result PDF so authenticity is verifiable against the same cert chain (Code
    # Measure 2.3). BOTH must be set for signing to happen; when either is unset the result
    # endpoint returns 503 (the PDF cannot be produced) -- it never serves an unsigned PDF.
    #   * RESULT_PDF_SIGNER_CERT_PEM -- the signer end-entity cert chain (PEM); NOT the CA root.
    #   * RESULT_PDF_SIGNER_KEY_PEM  -- the signer private key (PEM), EC P-256.
    # In CI/local the dev-CA material is generated and injected. In production these are wired
    # from the cert seam (OPS-TODO; prod KMS/DigiCert external CMS signing is a future
    # DetachedCmsSigner implementation, NOT this in-process local-key path -- see
    # app/result/pdf_signer.py). The private key is a secret: env/k8s-secret only, never logged.
    RESULT_PDF_SIGNER_CERT_PEM: str | None = None
    RESULT_PDF_SIGNER_KEY_PEM: str | None = None

    # Availability window (hours) for the signed-PDF result endpoint, AC-pinned at 24h (Code
    # Measure 2.3 / ARCHITECTURE.md 4.2: "Available for 24 hours"). Config-as-code so the window
    # is explicit. The underlying compliance_detection_requests row may persist far longer (24mo
    # retention); the PDF endpoint is a 24h convenience and returns 410 Gone past this window.
    RESULT_PDF_TTL_HOURS: int = 24

    @property
    def VERSION(self) -> str:  # noqa: N802 - match daku-main casing convention
        """Service version string, sourced from app.__version__."""
        return __version__

    @property
    def sentry_dsn(self) -> str | None:
        """Resolved Sentry DSN: the canonical SAMSA_DETECT_SENTRY_DSN, else the legacy
        SENTRY_DSN alias.

        The service-specific name wins so a deployment that sets both never silently
        uses the generic key. Returns None when neither is set (Sentry init no-ops).
        """
        return self.SAMSA_DETECT_SENTRY_DSN or self.SENTRY_DSN

    @property
    def samsa_signer_allowlist(self) -> frozenset[str]:
        """Parsed, normalised Samsa signer identities ("issuer|serial").

        Empty when ``C2PA_SAMSA_SIGNER_ALLOWLIST`` is unset; an empty allowlist
        means no asset is ever attributed to Samsa via C2PA (fail-closed).

        Entries are NEWLINE-separated only -- NOT comma-separated -- because the
        ``issuer`` half is an RFC 4514 DN that legitimately contains commas (the dev CA
        subject is multi-RDN), so splitting on commas would shred a valid identity and
        fail-close a genuinely trusted Samsa manifest.
        """
        raw = self.C2PA_SAMSA_SIGNER_ALLOWLIST
        if not raw:
            return frozenset()
        entries = (line.strip() for line in raw.splitlines())
        return frozenset(entry for entry in entries if entry)

    @property
    def result_pdf_signer_configured(self) -> bool:
        """True when BOTH result-PDF signing PEMs are set (signing is possible).

        When False the result endpoint returns 503 rather than serving an unsigned PDF.
        """
        return bool(self.RESULT_PDF_SIGNER_CERT_PEM and self.RESULT_PDF_SIGNER_KEY_PEM)


_settings: Settings | None = None


def get_settings() -> Settings:
    """Return a cached Settings instance."""
    global _settings  # noqa: PLW0603 - module-level singleton, matches daku pattern
    if _settings is None:
        _settings = Settings()
    return _settings
