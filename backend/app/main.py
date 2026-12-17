"""FastAPI application entrypoint for UniNet Phase 00."""

import time
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router as api_router
from app.core.config import Settings, get_settings
from app.db.sqlite import init_database


def create_app(settings: Settings | None = None) -> FastAPI:
    """Application factory creating and configuring the FastAPI instance."""
    resolved_settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        application.state.settings = resolved_settings
        application.state.start_time = time.monotonic()
        init_database(
            db_path=resolved_settings.resolved_db_path,
            schema_path=Path(resolved_settings.schema_path),
        )
        yield

    application = FastAPI(
        title=resolved_settings.app_name,
        version=resolved_settings.version,
        description=(
            "Phase 00 Project Initialization API for UniNet – Universal Network "
            "Intelligence & Security Monitoring Platform."
        ),
        lifespan=lifespan,
    )

    application.state.settings = resolved_settings
    application.state.start_time = time.monotonic()

    application.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origin_list,
        allow_credentials=False,
        allow_methods=["GET", "OPTIONS"],
        allow_headers=["*"],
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
    return application


app = create_app()
