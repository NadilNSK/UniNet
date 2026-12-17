"""FastAPI application entrypoint for UniNet."""

import time
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.discovery_routes import router as discovery_router
from app.api.network_routes import router as network_router
from app.api.routes import router as api_router
from app.core.config import Settings, get_settings
from app.db.sqlite import init_database
from app.services.device_intelligence import DeviceNameResolutionService
from app.services.network_discovery import WindowsNetworkDiscoveryService
from app.services.network_manager import (
    NetworkServiceError,
    WindowsNetworkManagerService,
    redact_credentials,
)
from app.services.router_integration import RouterIntegrationService


def create_app(
    settings: Settings | None = None,
    network_service: WindowsNetworkManagerService | None = None,
    discovery_service: WindowsNetworkDiscoveryService | None = None,
) -> FastAPI:
    """Application factory creating and configuring the FastAPI instance."""
    resolved_settings = settings or get_settings()
    resolved_network_service = network_service or WindowsNetworkManagerService(
        db_path=resolved_settings.resolved_db_path
    )
    if discovery_service is not None:
        resolved_discovery_service = discovery_service
    else:
        dhcp_token = (
            resolved_settings.dhcp_api_token.get_secret_value()
            if resolved_settings.dhcp_api_token
            else None
        )
        name_service = DeviceNameResolutionService(
            dhcp_leases_file=resolved_settings.dhcp_leases_file,
            dhcp_api_url=resolved_settings.dhcp_api_url,
            dhcp_api_token=dhcp_token,
        )
        router_service = RouterIntegrationService(
            db_path=resolved_settings.resolved_db_path,
            env_adapter_type=resolved_settings.router_adapter_type,
            env_api_url=resolved_settings.router_api_url,
            env_api_token=resolved_settings.router_api_token,
            env_leases_file=resolved_settings.router_leases_file,
            env_verify_tls=resolved_settings.router_verify_tls,
        )
        resolved_discovery_service = WindowsNetworkDiscoveryService(
            network_service=resolved_network_service,
            db_path=resolved_settings.resolved_db_path,
            name_resolution_service=name_service,
            router_integration_service=router_service,
        )

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        application.state.settings = resolved_settings
        application.state.start_time = time.monotonic()
        application.state.network_service = resolved_network_service
        application.state.discovery_service = resolved_discovery_service
        init_database(
            db_path=resolved_settings.resolved_db_path,
            schema_path=Path(resolved_settings.schema_path),
        )
        yield

    application = FastAPI(
        title=resolved_settings.app_name,
        version=resolved_settings.version,
        description=(
            "API for UniNet – Universal Network Intelligence & Security Monitoring Platform."
        ),
        lifespan=lifespan,
    )

    application.state.settings = resolved_settings
    application.state.start_time = time.monotonic()
    application.state.network_service = resolved_network_service
    application.state.discovery_service = resolved_discovery_service

    application.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origin_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    @application.exception_handler(NetworkServiceError)
    async def handle_network_service_error(
        _request: Request, exc: NetworkServiceError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": redact_credentials(exc.message)},
        )

    @application.exception_handler(RequestValidationError)
    async def handle_validation_error(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        sanitized_errors = []
        for err in exc.errors():
            entry = dict(err)
            loc = tuple(str(part).lower() for part in entry.get("loc", ()))
            if any(
                part
                in {
                    "password",
                    "passphrase",
                    "secret",
                    "token",
                    "api_token",
                    "api_key",
                    "api_url",
                    "leases_file_path",
                }
                for part in loc
            ):
                entry["input"] = "[REDACTED]"
            if "ctx" in entry and isinstance(entry["ctx"], dict):
                entry["ctx"] = {
                    k: redact_credentials(str(v)) for k, v in entry["ctx"].items()
                }
            if "msg" in entry:
                entry["msg"] = redact_credentials(str(entry["msg"]))
            sanitized_errors.append(entry)
        return JSONResponse(
            status_code=422,
            content={"detail": jsonable_encoder(sanitized_errors)},
        )

    @application.get("/", tags=["Root"])
    def root() -> dict[str, str]:
        return {
            "service": resolved_settings.short_name,
            "platform": resolved_settings.app_name,
            "phase": resolved_settings.phase,
            "version": resolved_settings.version,
            "health_endpoint": "/api/v1/health",
            "docs_endpoint": "/docs",
        }

    application.include_router(api_router)
    application.include_router(network_router)
    application.include_router(discovery_router)
    return application


app = create_app()
