"""Local pytest fixtures for samsa-detect.

Deliberately self-contained: it does NOT reuse daku-main's heavy root conftest
(database, Supabase, RabbitMQ, etc.). The detection service writes at most one no-PII
audit row via a service-role Supabase client, which tests stub out, so a plain
synchronous TestClient is all that is needed.
"""

from __future__ import annotations

import io

import pytest
from fastapi.testclient import TestClient

import app.settings as settings_module
from app.application import get_app


@pytest.fixture
def client() -> TestClient:
    """Return a synchronous TestClient bound to a fresh app instance."""
    return TestClient(get_app())


@pytest.fixture(autouse=True)
def _reset_settings_cache():
    """Reset the cached Settings + trust-context singletons around each test.

    Tests monkeypatch env (SUPABASE_*, C2PA_*); the module-level Settings cache and the
    detect router's trust-context singleton must not leak across tests.
    """
    import app.api.detect.views as views_module
    import app.db.supabase_client as supabase_module

    settings_module._settings = None  # noqa: SLF001 - intentional test reset
    views_module._TRUST_CONTEXT = None  # noqa: SLF001
    supabase_module.get_supabase_client.cache_clear()
    yield
    settings_module._settings = None  # noqa: SLF001
    views_module._TRUST_CONTEXT = None  # noqa: SLF001
    supabase_module.get_supabase_client.cache_clear()


def multipart_file(data: bytes, *, filename: str = "upload.bin", content_type: str = "image/jpeg"):
    """Build the (files=) mapping for TestClient multipart POSTs."""
    return {"file": (filename, io.BytesIO(data), content_type)}
