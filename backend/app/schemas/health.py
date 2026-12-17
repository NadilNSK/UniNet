"""Pydantic schemas for UniNet Phase 00 API endpoints."""

from pydantic import BaseModel, Field


class DatabaseHealth(BaseModel):
    connected: bool = Field(..., description="Whether SQLite database query succeeded")
    engine: str = Field(default="SQLite", description="Configured database engine")
    status: str = Field(..., description="Database operational state")
    schema_version: str = Field(..., description="Initialized baseline schema version")


class HealthCheckResponse(BaseModel):
    status: str = Field(..., description="Overall API health status ('healthy' or 'degraded')")
    service: str = Field(..., description="Service identifier")
    platform: str = Field(..., description="Full platform title")
    phase: str = Field(..., description="Current project lifecycle phase")
    version: str = Field(..., description="Semantic version of the service")
    environment: str = Field(..., description="Runtime environment name")
    timestamp: str = Field(..., description="UTC ISO-8601 response timestamp")
    uptime_seconds: float = Field(..., ge=0, description="Process uptime in seconds")
    database: DatabaseHealth = Field(..., description="SQLite subsystem status")


class ModulePlaceholder(BaseModel):
    id: str
    name: str
    phase_target: str
    status: str = "planned"


class SystemOverviewResponse(BaseModel):
    platform: str
    version: str
    current_phase: str
    architecture: dict[str, str]
    modules: list[ModulePlaceholder]
