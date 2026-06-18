"""FastAPI application factory for samsa-detect.

Deliberately minimal and isolated from daku-main's app package: no database, no
Celery, no auth middleware, and crucially NO request-logging middleware (the
no-PII rule, Code Measure 2.1, forbids capturing client IP / User-Agent / bodies).
Rate limiting and DDoS protection are handled at the Cloudflare Worker layer in
front of this deployment (ARCHITECTURE.md sections 4.5, 8.1), not in-app.
"""

from datetime import datetime, timezone

import structlog
from asgi_correlation_id import CorrelationIdMiddleware
from fastapi import FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, UJSONResponse

from app.__version__ import __version__
from app.api.body_limit import BodySizeLimitMiddleware
from app.api.router import router
from app.logging_config import setup_logging
from app.otel import setup_instrumentation
from app.sentry_config import init_sentry
from app.settings import get_settings

logger = structlog.stdlib.get_logger(__name__)


def get_app() -> FastAPI:
    """Construct and return the samsa-detect FastAPI application."""
    setup_logging()
    init_sentry()

    settings = get_settings()

    app = FastAPI(
        title="Samsa AI Detection API",
        version=__version__,
        # Docs disabled: this is a public, unauthenticated service; no interactive
        # docs surface. Matches daku-main (docs_url=None, redoc_url=None).
        docs_url=None,
        redoc_url=None,
        openapi_url="/openapi.json",
        default_response_class=UJSONResponse,
    )

    # Body-size cap for the detection upload endpoint. Added before CORS so CORS stays
    # the outermost wrapper (preflight handling), while this runs before routing/form
    # parsing so an over-limit upload is rejected with 413 BEFORE Starlette's multipart
    # parser can spool any bytes to disk (Code Measure 2.1 no-retention). Only guards
    # POST /v1/public/detect; all other routes pass through untouched.
    app.add_middleware(BodySizeLimitMiddleware, max_body_bytes=settings.MAX_UPLOAD_BYTES)

    # Correlation IDs for tracing without any PII.
    app.add_middleware(CorrelationIdMiddleware, header_name="X-Request-ID")

    # CORS added last so it is the outermost wrapper (matches daku-main ordering).
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS,
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["*"],
    )

    app.include_router(router)

    @app.get("/health", name="root_health", include_in_schema=False)
    def health_check() -> dict[str, str]:
        """Liveness/readiness probe target for Kubernetes.

        The externally documented health endpoint is GET /v1/public/detect/health
        (ARCHITECTURE.md section 4.2); this root path exists for k8s probes.
        """
        return {
            "status": "healthy",
            "service": settings.SERVICE_NAME,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    @app.exception_handler(404)
    def not_found_handler(request: Request, exc: HTTPException) -> JSONResponse:
        """Return a clean JSON 404 without echoing request details."""
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"detail": "Not Found"},
        )

    setup_instrumentation(app)

    logger.info("samsa_detect.started", environment=settings.ENVIRONMENT, version=__version__)
    return app
