"""Mocked tests for authorized router/AP client-list adapters."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr

from app.schemas.discovery import RouterIntegrationConfigRequest
from app.services.router_integration import (
    RouterIntegrationConfigError,
    RouterIntegrationService,
    parse_dnsmasq_leases,
    parse_router_client_payload,
)


def test_parses_router_json_and_dnsmasq_leases():
    rows = parse_router_client_payload(
        '{"clients":[{"ip":"192.168.1.20","mac":"70-db-98-11-22-33","hostname":"printer.local","ap_name":"AP-East"}]}'
    )
    assert len(rows) == 1
    assert rows[0].mac_address == "70:DB:98:11:22:33"
    assert rows[0].access_point == "AP-East"
    leases = parse_dnsmasq_leases(
        "1900000000 70:db:98:11:22:33 192.168.1.20 printer.local client-id\n"
    )
    assert leases[0].ip_address == "192.168.1.20"
    assert leases[0].hostname == "printer.local"


def test_router_authentication_failure_is_safe_and_token_is_not_persisted(tmp_path: Path):
    db_path = tmp_path / "router.db"
    token = "router-secret-token-123"

    def unauthorized(url, **kwargs):
        return httpx.Response(
            401,
            request=httpx.Request("GET", url),
            text="Unauthorized",
        )

    service = RouterIntegrationService(db_path=db_path, http_get=unauthorized)
    status = service.configure(RouterIntegrationConfigRequest(
        enabled=True,
        confirm_authorized_access=True,
        adapter_type="rest_json",
        api_url="https://router.lan/api/clients",
        api_token=SecretStr(token),
    ))
    payload = status.model_dump_json()
    assert status.status == "error"
    assert "HTTP 401" in (status.error_detail or "")
    assert token not in payload

    with sqlite3.connect(db_path) as connection:
        stored = connection.execute(
            "SELECT enabled, adapter_type, api_url FROM router_integration_settings"
        ).fetchone()
    assert stored == (1, "rest_json", "https://router.lan/api/clients")
    assert token.encode() not in db_path.read_bytes()


def test_router_config_rejects_unconfirmed_public_and_query_credentials(tmp_path: Path):
    service = RouterIntegrationService(db_path=tmp_path / "router.db")
    with pytest.raises(RouterIntegrationConfigError, match="authorization"):
        service.configure(RouterIntegrationConfigRequest(
            enabled=True, adapter_type="rest_json", api_url="http://192.168.1.1/api"
        ))
    with pytest.raises(RouterIntegrationConfigError, match="private local"):
        service.configure(RouterIntegrationConfigRequest(
            enabled=True, confirm_authorized_access=True,
            adapter_type="rest_json", api_url="https://8.8.8.8/api"
        ))
    with pytest.raises(RouterIntegrationConfigError, match="query strings"):
        service.configure(RouterIntegrationConfigRequest(
            enabled=True, confirm_authorized_access=True,
            adapter_type="rest_json", api_url="http://192.168.1.1/api?api_key=private"
        ))


def test_authorized_dhcp_json_file_adapter_reports_clients(tmp_path: Path):
    lease_file = tmp_path / "clients.json"
    lease_file.write_text(
        '{"leases":[{"ip":"192.168.1.22","mac":"02:aa:bb:cc:dd:ee","hostname":"tablet"}]}',
        encoding="utf-8",
    )
    service = RouterIntegrationService(db_path=tmp_path / "router.db")
    status = service.configure(RouterIntegrationConfigRequest(
        enabled=True,
        confirm_authorized_access=True,
        adapter_type="dhcp_json_file",
        leases_file_path=str(lease_file),
    ))
    assert status.status == "connected"
    assert status.reported_client_count == 1
    assert status.endpoint_or_path is None
