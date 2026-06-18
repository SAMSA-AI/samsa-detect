"""Top-level API router for samsa-detect.

Public detection endpoints live under /v1/public/detect. The scaffold ships only
the health endpoint; the detection endpoint (POST /v1/public/detect) is added by
E5.2 (SAM-160) into the same detect router.
"""

from fastapi import APIRouter

from app.api.detect.views import router as detect_router

router = APIRouter()
router.include_router(detect_router, prefix="/v1/public/detect", tags=["detect"])
