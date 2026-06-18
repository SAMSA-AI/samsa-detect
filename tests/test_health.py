"""Tests for the samsa-detect health endpoints and the no-PII logging guarantee."""

import logging

from fastapi.testclient import TestClient


def test_detect_health_returns_minimal_payload(client: TestClient) -> None:
    """GET /v1/public/detect/health returns a 200 with the documented schema."""
    response = client.get("/v1/public/detect/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "healthy"
    assert body["service"] == "samsa-detect"
    assert body["version"]
    assert body["timestamp"]


def test_detect_health_body_has_no_pii(client: TestClient) -> None:
    """The health payload must not leak any PII-shaped fields."""
    body = client.get("/v1/public/detect/health").json()

    for pii_key in ("ip", "ip_address", "user_agent", "client", "headers", "request"):
        assert pii_key not in body


def test_root_health_probe(client: TestClient) -> None:
    """The root /health probe target (used by k8s) returns 200."""
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_no_pii_in_logs(client: TestClient, caplog) -> None:
    """A request carrying UA + X-Forwarded-For must not surface them in logs.

    Guards the hard no-PII rule (Code Measure 2.1): the service must not log the
    client IP/User-Agent. We send identifiable header values and assert no captured
    log record contains them.
    """
    probe_ua = "pii-probe-user-agent/9.9"
    probe_ip = "203.0.113.7"

    with caplog.at_level(logging.DEBUG):
        response = client.get(
            "/v1/public/detect/health",
            headers={"User-Agent": probe_ua, "X-Forwarded-For": probe_ip},
        )

    assert response.status_code == 200
    captured = "\n".join(record.getMessage() for record in caplog.records)
    assert probe_ua not in captured
    assert probe_ip not in captured


def test_unknown_path_returns_clean_404(client: TestClient) -> None:
    """Unknown paths return a clean JSON 404 without echoing request details."""
    response = client.get("/v1/public/detect/does-not-exist")

    assert response.status_code == 404
    assert response.json() == {"detail": "Not Found"}
