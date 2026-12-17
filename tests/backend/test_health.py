"""Pytest suite for UniNet Phase 00 FastAPI health and overview endpoints."""

from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from app.core.config import DEFAULT_SCHEMA_PATH, Settings
from app.main import create_app


@pytest.fixture()
def client(tmp_path: Path):
    """Create a FastAPI TestClient backed by an isolated temporary SQLite DB."""
    test_db = tmp_path / "test_uninet.db"
    settings = Settings(
        UNINET_ENV="testing",
        UNINET_DB_PATH=str(test_db),
        UNINET_SCHEMA_PATH=str(DEFAULT_SCHEMA_PATH),
    )
    app = create_app(settings=settings)
    with TestClient(app) as test_client:
        yield test_client


def test_root_endpoint_returns_service_metadata(client: TestClient):
    response = client.get("/")
    assert response.status_code == 200
    payload = response.json()
    assert payload["service"] == "UniNet API"
    assert payload["phase"] == "Phase 00 - Project Initialization"
    assert payload["health_endpoint"] == "/api/v1/health"


@pytest.mark.parametrize("endpoint", ["/health", "/api/health", "/api/v1/health"])
def test_health_endpoints_report_healthy_and_sqlite_connected(
    client: TestClient, endpoint: str
):
    response = client.get(endpoint)
    assert response.status_code == 200
    data = response.json()

    assert data["status"] == "healthy"
    assert data["service"] == "UniNet API"
    assert data["environment"] == "testing"
    assert data["uptime_seconds"] >= 0
    assert data["database"]["connected"] is True
    assert data["database"]["engine"] == "SQLite"
    assert data["database"]["status"] == "operational"
    assert data["database"]["schema_version"] == "0.1.0"


def test_system_overview_exposes_only_uninitialized_future_modules(client: TestClient):
    response = client.get("/api/v1/system/overview")
    assert response.status_code == 200
    data = response.json()

    assert data["current_phase"] == "Phase 00 - Project Initialization"
    assert len(data["modules"]) == 4
    assert all(module["status"] == "not_initialized" for module in data["modules"])
