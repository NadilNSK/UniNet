"""Phase 00 API routes: health checks and baseline architecture status."""

import time
from datetime import datetime, timezone
from pathlib import Path
from fastapi import APIRouter, Request

from app.core.config import get_settings
from app.db.sqlite import check_database_health
from app.schemas.health import (
    DatabaseHealth,
    HealthCheckResponse,
    ModulePlaceholder,
    SystemOverviewResponse,
)

router = APIRouter()


def _build_health_response(request: Request) -> HealthCheckResponse:
    settings = getattr(request.app.state, "settings", None) or get_settings()
    start_time = getattr(request.app.state, "start_time", time.monotonic())
    uptime_seconds = round(max(0.0, time.monotonic() - start_time), 3)

    db_info = check_database_health(settings.resolved_db_path)
    overall_status = "healthy" if db_info["connected"] else "degraded"

    return HealthCheckResponse(
        status=overall_status,
        service=settings.short_name,
        platform=settings.app_name,
        phase=settings.phase,
        version=settings.version,
        environment=settings.env,
        timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        uptime_seconds=uptime_seconds,
        database=DatabaseHealth(**db_info),
    )


@router.get("/health", response_model=HealthCheckResponse, tags=["Health"])
def health_root(request: Request) -> HealthCheckResponse:
    """Root-level health-check endpoint."""
    return _build_health_response(request)


@router.get("/api/health", response_model=HealthCheckResponse, tags=["Health"])
def health_api(request: Request) -> HealthCheckResponse:
    """API-prefixed health-check endpoint for proxy integration."""
    return _build_health_response(request)


@router.get("/api/v1/health", response_model=HealthCheckResponse, tags=["Health"])
def health_v1(request: Request) -> HealthCheckResponse:
    """Versioned v1 health-check endpoint."""
    return _build_health_response(request)


@router.get(
    "/api/v1/system/overview",
    response_model=SystemOverviewResponse,
    tags=["System"],
)
def system_overview(request: Request) -> SystemOverviewResponse:
    """Return Phase 00 architecture baseline and uninitialized module roadmap."""
    settings = getattr(request.app.state, "settings", None) or get_settings()
    return SystemOverviewResponse(
        platform=settings.app_name,
        version=settings.version,
        current_phase=settings.phase,
        architecture={
            "frontend": "React + Vite + Tailwind CSS + Recharts",
            "backend": "Python + FastAPI + Pydantic",
            "database": "SQLite (Development Baseline)",
            "testing": "Vitest (Frontend) + Pytest (Backend)",
        },
        modules=[
            ModulePlaceholder(
                id="network-scanning",
                name="Network Topology & Scanning Engine",
                phase_target="Future Phase",
                status="not_initialized",
            ),
            ModulePlaceholder(
                id="device-discovery",
                name="Asset & Device Discovery",
                phase_target="Future Phase",
                status="not_initialized",
            ),
            ModulePlaceholder(
                id="security-monitoring",
                name="SOC Security Telemetry & Threat Monitor",
                phase_target="Future Phase",
                status="not_initialized",
            ),
            ModulePlaceholder(
                id="alert-correlation",
                name="Incident & Alert Correlation",
                phase_target="Future Phase",
                status="not_initialized",
            ),
        ],
    )
