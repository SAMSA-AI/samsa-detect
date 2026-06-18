"""Tests for the samsa-detect application factory and Sentry no-op behaviour."""

from fastapi import FastAPI

from app.application import get_app
from app.sentry_config import init_sentry


def test_get_app_returns_fastapi_instance() -> None:
    """get_app() builds a FastAPI application."""
    assert isinstance(get_app(), FastAPI)


def test_detect_health_route_is_registered() -> None:
    """The detect health route is mounted at the AC-specified path."""
    app = get_app()
    paths = {route.path for route in app.routes}
    assert "/v1/public/detect/health" in paths


def test_interactive_docs_disabled() -> None:
    """Interactive docs are disabled for this public, unauthenticated service."""
    app = get_app()
    assert app.docs_url is None
    assert app.redoc_url is None


def test_init_sentry_is_noop_without_dsn(monkeypatch) -> None:
    """init_sentry() returns False and does not raise when no DSN is configured.

    Both the canonical SAMSA_DETECT_SENTRY_DSN and the legacy SENTRY_DSN alias must be
    unset for the no-op path.
    """
    from app import settings as settings_module

    monkeypatch.setattr(settings_module, "_settings", None)
    monkeypatch.delenv("SAMSA_DETECT_SENTRY_DSN", raising=False)
    monkeypatch.delenv("SENTRY_DSN", raising=False)

    assert init_sentry() is False
