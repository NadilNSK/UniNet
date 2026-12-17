"""Application settings managed via Pydantic Settings."""

from pathlib import Path
from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DB_PATH = PROJECT_ROOT / "database" / "uninet_dev.db"
DEFAULT_SCHEMA_PATH = PROJECT_ROOT / "database" / "schema.sql"


class Settings(BaseSettings):
    """Runtime configuration for the UniNet Phase 00 API service."""

    app_name: str = "UniNet – Universal Network Intelligence & Security Monitoring Platform"
    short_name: str = "UniNet API"
    version: str = "0.1.0"
    phase: str = "Phase 00 - Project Initialization"
    env: str = Field(default="development", alias="UNINET_ENV")
    host: str = Field(default="127.0.0.1", alias="UNINET_HOST")
    port: int = Field(default=8000, alias="UNINET_PORT")
    cors_origins: str = Field(
        default="http://localhost:5173,http://127.0.0.1:5173",
        alias="UNINET_CORS_ORIGINS",
    )
    db_path: str = Field(default=str(DEFAULT_DB_PATH), alias="UNINET_DB_PATH")
    schema_path: str = Field(default=str(DEFAULT_SCHEMA_PATH), alias="UNINET_SCHEMA_PATH")
    dhcp_leases_file: str | None = Field(
        default=None,
        alias="UNINET_DHCP_LEASES_FILE",
        description="Optional path to an authorized exported DHCP leases JSON or dnsmasq file",
    )
    dhcp_api_url: str | None = Field(
        default=None,
        alias="UNINET_DHCP_API_URL",
        description="Optional explicitly configured documented router/DHCP JSON API URL",
    )
    dhcp_api_token: SecretStr | None = Field(
        default=None,
        alias="UNINET_DHCP_API_TOKEN",
        description="Optional API bearer token for an explicitly configured DHCP API integration",
    )

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def resolved_db_path(self) -> Path:
        path = Path(self.db_path)
        if not path.is_absolute():
            return (PROJECT_ROOT / "backend" / path).resolve()
        return path


def get_settings() -> Settings:
    return Settings()
