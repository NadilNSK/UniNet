"""Phase 03.1 – Authorized Router / Access Point Integration (vendor adapter architecture).

Security guarantees:
- Only explicitly configured, authorized integrations are queried (documented REST JSON client
  lists, MikroTik RouterOS REST DHCP leases, exported DHCP JSON files, dnsmasq lease files).
- Credentials are NEVER guessed, NEVER persisted to SQLite, NEVER returned in API responses,
  and are redacted from every error message. Tokens live only in process memory (`SecretStr`)
  or come from the operator's environment (`UNINET_ROUTER_API_TOKEN`).
- HTML responses are rejected: protected router administration web pages are never scraped.
- HTTP redirects are not followed (prevents credential forwarding to unexpected hosts).
- Authentication failures (401/403) are reported as-is; bypass is never attempted.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Protocol

import httpx
from pydantic import SecretStr

from app.db.sqlite import (
    get_router_integration_settings,
    save_router_integration_settings,
)
from app.schemas.discovery import (
    ROUTER_NOT_CONFIGURED_MESSAGE,
    RouterAdapterDescriptor,
    RouterIntegrationConfigRequest,
    RouterIntegrationStatusResponse,
)
from app.services.device_intelligence import sanitize_resolved_hostname
from app.services.network_manager import (
    NetworkServiceError,
    redact_credentials,
    utc_now_iso,
)

DEFAULT_ROUTER_TIMEOUT_SECONDS = 4.0
MAX_ROUTER_RESPONSE_BYTES = 2_000_000
MAX_ROUTER_CLIENTS = 2048

FILE_ADAPTERS = {"dhcp_json_file", "dnsmasq_leases"}
API_ADAPTERS = {"rest_json", "mikrotik_rest"}

SUPPORTED_ROUTER_ADAPTERS: list[RouterAdapterDescriptor] = [
    RouterAdapterDescriptor(
        adapter_type="rest_json",
        label="Documented REST JSON Client List",
        mode="api",
        description=(
            "Generic documented router/AP/controller API returning a JSON list of connected "
            "clients (fields such as ip, mac, hostname, ssid, ap_name). Optional bearer token."
        ),
    ),
    RouterAdapterDescriptor(
        adapter_type="mikrotik_rest",
        label="MikroTik RouterOS REST (DHCP leases)",
        mode="api",
        description=(
            "RouterOS v7 documented REST endpoint /rest/ip/dhcp-server/lease. "
            "Token format 'username:password' is sent as HTTP Basic auth to the configured URL only."
        ),
    ),
    RouterAdapterDescriptor(
        adapter_type="dhcp_json_file",
        label="Authorized DHCP Lease Export (JSON)",
        mode="file",
        description="Locally stored JSON export of DHCP leases or connected clients.",
    ),
    RouterAdapterDescriptor(
        adapter_type="dnsmasq_leases",
        label="dnsmasq Lease File",
        mode="file",
        description="Locally accessible dnsmasq.leases file (<epoch> <mac> <ip> <hostname> <client-id>).",
    ),
]


class RouterIntegrationConfigError(NetworkServiceError):
    status_code = 400


class RouterIntegrationFetchError(Exception):
    """Raised by adapters with an already-redacted, user-safe message."""


@dataclass
class RouterClientRecord:
    ip_address: str
    mac_address: str | None = None
    hostname: str | None = None
    ssid: str | None = None
    access_point: str | None = None
    interface: str | None = None
    connection_type: str | None = None
    device_type: str | None = None
    operating_system: str | None = None
    lease_status: str | None = None
    extra: dict = field(default_factory=dict)

    def to_metadata(self) -> dict:
        data = {
            "ssid": self.ssid,
            "access_point": self.access_point,
            "interface": self.interface,
            "connection_type": self.connection_type,
            "lease_status": self.lease_status,
            "router_hostname": self.hostname,
            "router_device_type": self.device_type,
            "router_operating_system": self.operating_system,
        }
        return {k: v for k, v in data.items() if v}


def _normalize_router_mac(raw: str | None) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.strip().upper().replace("-", ":")
    parts = cleaned.split(":")
    if len(parts) != 6 or not all(len(p) == 2 for p in parts):
        return None
    try:
        first = int(parts[0], 16)
        for p in parts:
            int(p, 16)
    except ValueError:
        return None
    if cleaned in {"00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"} or (first & 0x01):
        return None
    return cleaned


def _first_str(item: dict, *keys: str) -> str | None:
    for key in keys:
        val = item.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _reject_html(raw: str) -> None:
    head = raw.lstrip()[:200].lower()
    if head.startswith("<!doctype html") or head.startswith("<html") or "<body" in head:
        raise RouterIntegrationFetchError(
            "HTML response rejected; UniNet never scrapes router web administration pages."
        )


def parse_router_client_payload(raw_content: str) -> list[RouterClientRecord]:
    """Parse documented JSON client lists / DHCP lease exports into RouterClientRecords.

    Unlike Phase 04 hostname leases, a hostname is optional here: a router-reported
    client with only IP + MAC is still a valid observation.
    """
    stripped = (raw_content or "").strip()
    if not stripped:
        return []
    _reject_html(stripped)

    if stripped[0] not in {"[", "{"}:
        return parse_dnsmasq_leases(stripped)

    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError as exc:
        raise RouterIntegrationFetchError(
            f"Router response is not valid JSON (line {exc.lineno})."
        ) from exc

    if isinstance(parsed, dict):
        records = None
        for key in ("clients", "leases", "devices", "data", "items", "result", "stations"):
            val = parsed.get(key)
            if isinstance(val, list):
                records = val
                break
            if isinstance(val, dict):
                for sub in ("clients", "leases", "devices", "items"):
                    if isinstance(val.get(sub), list):
                        records = val[sub]
                        break
                if records is not None:
                    break
        records = records or []
    elif isinstance(parsed, list):
        records = parsed
    else:
        records = []

    clients: list[RouterClientRecord] = []
    for item in records[:MAX_ROUTER_CLIENTS]:
        if not isinstance(item, dict):
            continue
        ip_val = _first_str(item, "ip", "ip_address", "ipv4", "address", "active-address", "ipAddress")
        if not ip_val:
            continue
        try:
            addr = ipaddress.IPv4Address(ip_val)
        except ipaddress.AddressValueError:
            continue
        mac_val = _normalize_router_mac(
            _first_str(item, "mac", "mac_address", "hwaddr", "mac-address", "active-mac-address", "macAddress")
        )
        host_val = sanitize_resolved_hostname(
            _first_str(item, "hostname", "name", "host-name", "client_hostname", "hostName"),
            target_ip=str(addr),
        )
        clients.append(
            RouterClientRecord(
                ip_address=str(addr),
                mac_address=mac_val,
                hostname=host_val,
                ssid=_first_str(item, "ssid", "essid", "network"),
                access_point=_first_str(item, "ap", "ap_name", "access_point", "apName", "ap_mac"),
                interface=_first_str(item, "interface", "iface", "port", "server"),
                connection_type=_first_str(item, "connection_type", "connection", "band", "radio", "medium"),
                device_type=_first_str(item, "device_type", "deviceType", "category"),
                operating_system=_first_str(item, "os", "operating_system", "osName"),
                lease_status=_first_str(item, "status", "state"),
            )
        )
    return clients


def parse_dnsmasq_leases(raw_content: str) -> list[RouterClientRecord]:
    """Parse plaintext dnsmasq.leases: `<epoch> <mac> <ip> <hostname|*> <client-id>`."""
    _reject_html(raw_content)
    clients: list[RouterClientRecord] = []
    for line in raw_content.splitlines():
        row = line.strip()
        if not row or row.startswith("#"):
            continue
        parts = row.split()
        if len(parts) < 3:
            continue
        mac_raw, ip_raw = parts[1], parts[2]
        try:
            addr = ipaddress.IPv4Address(ip_raw)
        except ipaddress.AddressValueError:
            continue
        host_raw = parts[3] if len(parts) > 3 and parts[3] != "*" else None
        clients.append(
            RouterClientRecord(
                ip_address=str(addr),
                mac_address=_normalize_router_mac(mac_raw),
                hostname=sanitize_resolved_hostname(host_raw, target_ip=str(addr)) if host_raw else None,
                lease_status="dhcp_lease",
            )
        )
        if len(clients) >= MAX_ROUTER_CLIENTS:
            break
    return clients


HttpGetCallable = Callable[..., httpx.Response]


class BaseRouterClientAdapter(Protocol):
    adapter_type: str

    def fetch_clients(self, timeout_seconds: float) -> list[RouterClientRecord]: ...


class _HttpAdapterMixin:
    def __init__(
        self,
        *,
        api_url: str,
        token: SecretStr | None,
        verify_tls: bool,
        http_get: HttpGetCallable | None = None,
    ) -> None:
        self._url = api_url
        self._token = token
        self._verify_tls = verify_tls
        self._http_get = http_get or httpx.get

    def _secrets(self) -> list[str]:
        return [self._token.get_secret_value()] if self._token else []

    def _auth_headers(self) -> dict[str, str]:
        raise NotImplementedError

    def _get_text(self, timeout_seconds: float) -> str:
        headers = {"Accept": "application/json", **self._auth_headers()}
        try:
            resp = self._http_get(
                self._url,
                headers=headers,
                timeout=max(0.2, min(10.0, timeout_seconds)),
                follow_redirects=False,
                verify=self._verify_tls,
            )
        except httpx.TimeoutException as exc:
            raise RouterIntegrationFetchError(
                f"Router API request timed out after {timeout_seconds:.1f}s."
            ) from exc
        except httpx.HTTPError as exc:
            # Exception strings often include the full URL; never return paths or query data.
            safe = type(exc).__name__
            raise RouterIntegrationFetchError(
                f"Router API connection failed: {safe}"
            ) from exc

        if resp.status_code in {401, 403}:
            raise RouterIntegrationFetchError(
                f"Router API rejected the configured credentials (HTTP {resp.status_code}). "
                "UniNet never guesses credentials or bypasses authentication."
            )
        if 300 <= resp.status_code < 400:
            raise RouterIntegrationFetchError(
                f"Router API returned redirect HTTP {resp.status_code}; redirects are not followed "
                "to avoid sending credentials to unexpected locations."
            )
        if resp.status_code != 200:
            raise RouterIntegrationFetchError(
                f"Router API returned HTTP {resp.status_code}."
            )
        content_type = (resp.headers.get("content-type") or "").lower()
        if "text/html" in content_type:
            raise RouterIntegrationFetchError(
                "HTML response rejected; UniNet never scrapes router web administration pages."
            )
        text = resp.text or ""
        if len(text) > MAX_ROUTER_RESPONSE_BYTES:
            raise RouterIntegrationFetchError(
                "Router API response exceeds the safe size limit."
            )
        return text


class RestJsonClientListAdapter(_HttpAdapterMixin):
    adapter_type = "rest_json"

    def _auth_headers(self) -> dict[str, str]:
        if self._token:
            return {"Authorization": f"Bearer {self._token.get_secret_value()}"}
        return {}

    def fetch_clients(self, timeout_seconds: float) -> list[RouterClientRecord]:
        return parse_router_client_payload(self._get_text(timeout_seconds))


class MikroTikRestLeaseAdapter(_HttpAdapterMixin):
    adapter_type = "mikrotik_rest"

    def _auth_headers(self) -> dict[str, str]:
        if not self._token:
            return {}
        raw = self._token.get_secret_value()
        if ":" in raw:
            encoded = base64.b64encode(raw.encode("utf-8")).decode("ascii")
            return {"Authorization": f"Basic {encoded}"}
        return {"Authorization": f"Bearer {raw}"}

    def fetch_clients(self, timeout_seconds: float) -> list[RouterClientRecord]:
        clients = parse_router_client_payload(self._get_text(timeout_seconds))
        # RouterOS reports waiting/expired leases too; keep only bound (actively leased) entries
        return [
            c
            for c in clients
            if not c.lease_status or c.lease_status.lower() in {"bound", "dhcp_lease"}
        ]


class _FileAdapterBase:
    def __init__(self, *, leases_file_path: str) -> None:
        self._path = Path(leases_file_path)

    def _read(self) -> str:
        if not self._path.exists():
            raise RouterIntegrationFetchError(
                f"Configured lease file was not found: {self._path.name}"
            )
        if not self._path.is_file():
            raise RouterIntegrationFetchError("Configured lease path is not a regular file.")
        if self._path.stat().st_size > MAX_ROUTER_RESPONSE_BYTES:
            raise RouterIntegrationFetchError("Configured lease file exceeds the safe size limit.")
        try:
            return self._path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise RouterIntegrationFetchError(
                "Configured lease file could not be read (access denied or unavailable)."
            ) from exc


class DhcpLeasesJsonFileAdapter(_FileAdapterBase):
    adapter_type = "dhcp_json_file"

    def fetch_clients(self, timeout_seconds: float) -> list[RouterClientRecord]:
        return parse_router_client_payload(self._read())


class DnsmasqLeasesFileAdapter(_FileAdapterBase):
    adapter_type = "dnsmasq_leases"

    def fetch_clients(self, timeout_seconds: float) -> list[RouterClientRecord]:
        return parse_dnsmasq_leases(self._read())


def _validate_api_url_host(api_url: str) -> None:
    try:
        parsed = httpx.URL(api_url)
    except Exception as exc:  # noqa: BLE001
        raise RouterIntegrationConfigError("Router API URL is malformed.") from exc
    host = parsed.host or ""
    if not host:
        raise RouterIntegrationConfigError("Router API URL must include a host.")
    if parsed.scheme not in {"http", "https"}:
        raise RouterIntegrationConfigError("Router API URL must use HTTP or HTTPS.")
    if parsed.username or parsed.password:
        raise RouterIntegrationConfigError(
            "Router API URL must not embed credentials. Supply an API token separately."
        )
    if parsed.query:
        raise RouterIntegrationConfigError(
            "Router API URL query strings are not accepted; provide credentials separately."
        )
    try:
        addr = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        # Accept explicit local names only. A public DNS name could route credentials or
        # router client data outside the authorized local network.
        local_suffixes = (".local", ".lan", ".home", ".internal", ".localhost")
        if "." in host and not host.lower().endswith(local_suffixes):
            raise RouterIntegrationConfigError(
                "Router API hostname must be a private IP or an explicitly local DNS name."
            )
        return
    if not (addr.is_private or addr.is_loopback) or addr.is_link_local or addr.is_multicast:
        raise RouterIntegrationConfigError(
            "Router API URL must point to a private local network or loopback address; "
            "public Internet router endpoints are not accepted."
        )


class RouterIntegrationService:
    """Manages authorized router/AP integration configuration and client-list retrieval."""

    def __init__(
        self,
        *,
        db_path: Path | None = None,
        env_adapter_type: str | None = None,
        env_api_url: str | None = None,
        env_api_token: SecretStr | None = None,
        env_leases_file: str | None = None,
        env_verify_tls: bool = True,
        http_get: HttpGetCallable | None = None,
        timeout_seconds: float = DEFAULT_ROUTER_TIMEOUT_SECONDS,
    ) -> None:
        self._db_path = db_path
        self._http_get = http_get
        self._timeout = timeout_seconds
        self._lock = threading.Lock()
        self._token: SecretStr | None = env_api_token
        self._env_config: dict | None = None
        if env_adapter_type and (env_api_url or env_leases_file):
            self._env_config = {
                "enabled": True,
                "adapter_type": env_adapter_type,
                "display_name": "Environment-configured integration",
                "api_url": env_api_url,
                "leases_file_path": env_leases_file,
                "verify_tls": env_verify_tls,
            }
        self._last_checked_at: str | None = None
        self._last_error: str | None = None
        self._last_client_count = 0

    # ------------------------------------------------------------------ config
    def _load_config(self) -> dict | None:
        stored = get_router_integration_settings(self._db_path) if self._db_path else None
        return stored or self._env_config

    def _secrets(self) -> list[str]:
        return [self._token.get_secret_value()] if self._token else []

    def is_configured(self) -> bool:
        cfg = self._load_config()
        return bool(cfg and cfg.get("enabled"))

    def _build_adapter(self, cfg: dict):
        adapter_type = cfg.get("adapter_type")
        if adapter_type == "rest_json":
            _validate_api_url_host(cfg["api_url"])
            return RestJsonClientListAdapter(
                api_url=cfg["api_url"],
                token=self._token,
                verify_tls=bool(cfg.get("verify_tls", True)),
                http_get=self._http_get,
            )
        if adapter_type == "mikrotik_rest":
            _validate_api_url_host(cfg["api_url"])
            return MikroTikRestLeaseAdapter(
                api_url=cfg["api_url"],
                token=self._token,
                verify_tls=bool(cfg.get("verify_tls", True)),
                http_get=self._http_get,
            )
        if adapter_type == "dhcp_json_file":
            return DhcpLeasesJsonFileAdapter(leases_file_path=cfg["leases_file_path"])
        if adapter_type == "dnsmasq_leases":
            return DnsmasqLeasesFileAdapter(leases_file_path=cfg["leases_file_path"])
        raise RouterIntegrationConfigError(f"Unsupported router adapter type '{adapter_type}'.")

    def configure(self, request: RouterIntegrationConfigRequest) -> RouterIntegrationStatusResponse:
        """Validate and persist non-secret settings; keep any token in memory only."""
        if request.enabled:
            if not request.confirm_authorized_access:
                raise RouterIntegrationConfigError(
                    "Explicit authorization confirmation is required before configuring router/AP access."
                )
            if request.adapter_type in API_ADAPTERS:
                if not request.api_url:
                    raise RouterIntegrationConfigError(
                        f"Adapter '{request.adapter_type}' requires a documented router API URL."
                    )
                _validate_api_url_host(request.api_url)
            if request.adapter_type in FILE_ADAPTERS and not request.leases_file_path:
                raise RouterIntegrationConfigError(
                    f"Adapter '{request.adapter_type}' requires an authorized lease file path."
                )

        previous = self._load_config() or {}
        requested_endpoint = (
            request.api_url if request.adapter_type in API_ADAPTERS
            else request.leases_file_path if request.adapter_type in FILE_ADAPTERS
            else None
        )
        previous_endpoint = (
            previous.get("api_url") if previous.get("adapter_type") in API_ADAPTERS
            else previous.get("leases_file_path")
        )
        changed_target = (
            previous.get("adapter_type") != request.adapter_type
            or previous_endpoint != requested_endpoint
        )
        with self._lock:
            if request.api_token is not None:
                token_val = request.api_token.get_secret_value().strip()
                self._token = SecretStr(token_val) if token_val else None
            elif changed_target:
                # Never forward a previously configured router credential to a new endpoint.
                self._token = None
            if not request.enabled:
                self._token = None
            self._last_error = None
            self._last_checked_at = None
            self._last_client_count = 0

        if self._db_path:
            save_router_integration_settings(
                self._db_path,
                enabled=request.enabled,
                adapter_type=request.adapter_type,
                display_name=request.display_name,
                api_url=request.api_url if request.adapter_type in API_ADAPTERS else None,
                leases_file_path=(
                    request.leases_file_path if request.adapter_type in FILE_ADAPTERS else None
                ),
                verify_tls=request.verify_tls,
                updated_at=utc_now_iso(),
            )
        else:
            self._env_config = {
                "enabled": request.enabled,
                "adapter_type": request.adapter_type,
                "display_name": request.display_name,
                "api_url": request.api_url,
                "leases_file_path": request.leases_file_path,
                "verify_tls": request.verify_tls,
            }

        if request.enabled:
            # Validate connectivity immediately so the user sees the actual (redacted) result
            self.fetch_clients()
        return self.get_status()

    # ------------------------------------------------------------------ fetch
    def fetch_clients(self) -> tuple[list[RouterClientRecord], str | None]:
        """Return (clients, error). Never raises; errors are redacted and user-safe."""
        cfg = self._load_config()
        if not cfg or not cfg.get("enabled"):
            return [], None
        now = utc_now_iso()
        try:
            adapter = self._build_adapter(cfg)
            clients = adapter.fetch_clients(self._timeout)
            with self._lock:
                self._last_checked_at = now
                self._last_error = None
                self._last_client_count = len(clients)
            return clients, None
        except (RouterIntegrationFetchError, RouterIntegrationConfigError) as exc:
            msg = redact_credentials(
                getattr(exc, "message", None) or str(exc), secrets=self._secrets()
            )
        except Exception as exc:  # noqa: BLE001 - adapters must never crash discovery
            msg = redact_credentials(
                f"Router integration failed: {type(exc).__name__}", secrets=self._secrets()
            )
        with self._lock:
            self._last_checked_at = now
            self._last_error = msg
            self._last_client_count = 0
        return [], msg

    # ------------------------------------------------------------------ status
    def get_status(self) -> RouterIntegrationStatusResponse:
        cfg = self._load_config()
        now = utc_now_iso()
        if not cfg:
            return RouterIntegrationStatusResponse(
                configured=False,
                enabled=False,
                status="not_configured",
                message=ROUTER_NOT_CONFIGURED_MESSAGE,
                supported_adapters=SUPPORTED_ROUTER_ADAPTERS,
                timestamp=now,
            )
        adapter_type = cfg.get("adapter_type")
        base = dict(
            configured=True,
            enabled=bool(cfg.get("enabled")),
            adapter_type=adapter_type if adapter_type in API_ADAPTERS | FILE_ADAPTERS else None,
            display_name=cfg.get("display_name"),
            # Full URLs and paths can contain deployment-specific credentials; keep them out of API responses.
            endpoint_or_path=None,
            has_token_in_memory=self._token is not None,
            verify_tls=bool(cfg.get("verify_tls", True)),
            last_checked_at=self._last_checked_at,
            reported_client_count=self._last_client_count,
            supported_adapters=SUPPORTED_ROUTER_ADAPTERS,
            timestamp=now,
        )
        if not cfg.get("enabled"):
            return RouterIntegrationStatusResponse(
                **base,
                status="disabled",
                message="Router integration is configured but disabled.",
            )
        if self._last_error:
            return RouterIntegrationStatusResponse(
                **base,
                status="error",
                message="Router integration is configured but currently unavailable.",
                error_detail=self._last_error,
            )
        if self._last_checked_at:
            return RouterIntegrationStatusResponse(
                **base,
                status="connected",
                message=f"Router integration reported {self._last_client_count} client(s) at last check.",
            )
        return RouterIntegrationStatusResponse(
            **base,
            status="configured",
            message="Router integration is configured; connectivity has not yet been checked.",
        )
