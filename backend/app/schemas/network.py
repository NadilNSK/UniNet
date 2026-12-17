"""Pydantic v2 schemas for Phase 01 – Network Connection Manager.

Security invariants:
- Passwords use SecretStr so model dumps, logs, and repr() never expose plaintext.
- Strict input validation rejects control characters, oversized SSIDs, and malformed inputs.
"""

import re
from typing import Literal
from pydantic import BaseModel, Field, SecretStr, field_validator

CONTROL_CHAR_PATTERN = re.compile(r"[\x00-\x1f\x7f]")


def _validate_safe_text(value: str, field_label: str, max_bytes: int | None = None) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_label} must not be empty.")
    if CONTROL_CHAR_PATTERN.search(value):
        raise ValueError(f"{field_label} contains invalid control characters.")
    if max_bytes is not None and len(value.encode("utf-8")) > max_bytes:
        raise ValueError(f"{field_label} must not exceed {max_bytes} UTF-8 bytes.")
    return value


class NetworkSwitchEvent(BaseModel):
    id: int | None = None
    previous_connection_type: str
    previous_interface: str | None = None
    previous_ssid: str | None = None
    previous_ipv4: str | None = None
    current_connection_type: str
    current_interface: str | None = None
    current_ssid: str | None = None
    current_ipv4: str | None = None
    summary: str
    detected_at: str


class CurrentNetworkResponse(BaseModel):
    connected: bool = Field(..., description="Whether an active network connection is up")
    status: Literal["connected", "disconnected"] = Field(
        ..., description="Normalized connection status"
    )
    connection_type: Literal["Wi-Fi", "Ethernet", "None"] = Field(
        ..., description="Active primary transport type"
    )
    interface_name: str | None = Field(default=None, description="Active OS interface name")
    adapter_description: str | None = Field(
        default=None, description="Hardware or driver description"
    )
    ssid: str | None = Field(default=None, description="Connected Wi-Fi SSID when on Wi-Fi")
    ipv4_address: str | None = Field(default=None, description="Assigned local IPv4 address")
    subnet_mask: str | None = Field(default=None, description="IPv4 subnet mask")
    default_gateway: str | None = Field(default=None, description="IPv4 default gateway")
    dns_servers: list[str] = Field(default_factory=list, description="Configured DNS servers")
    signal_percent: int | None = Field(
        default=None, ge=0, le=100, description="Wi-Fi signal percentage"
    )
    security: str | None = Field(default=None, description="Wi-Fi authentication type")
    band: str | None = Field(default=None, description="Wi-Fi frequency band (e.g. 2.4 GHz, 5 GHz)")
    channel: int | None = Field(default=None, description="Wi-Fi channel number")
    profile_name: str | None = Field(default=None, description="Active Windows WLAN profile")
    fingerprint: str = Field(..., description="Deterministic hash/key for switch detection")
    network_switched: bool = Field(
        default=False,
        description="True when a network change occurred since the previous observation",
    )
    latest_switch_event: NetworkSwitchEvent | None = Field(
        default=None, description="Most recent recorded network switch event"
    )
    timestamp: str = Field(..., description="UTC ISO-8601 observation timestamp")


class WifiNetworkItem(BaseModel):
    ssid: str
    signal_percent: int = Field(..., ge=0, le=100)
    security: str
    encryption: str | None = None
    is_open: bool
    band: str | None = None
    channel: int | None = None
    radio_type: str | None = None
    bssid_count: int = Field(default=1, ge=1)
    is_connected: bool = False
    has_saved_profile: bool = False


class AvailableWifiResponse(BaseModel):
    wifi_available: bool = Field(..., description="Whether a wireless adapter is available")
    interface_name: str | None = None
    connected_ssid: str | None = None
    count: int = Field(..., ge=0)
    networks: list[WifiNetworkItem] = Field(default_factory=list)
    warning: str | None = Field(
        default=None,
        description="Non-fatal OS/permission warning (e.g. missing adapter or Windows Location restriction)",
    )
    timestamp: str


class NetworkInterfaceItem(BaseModel):
    name: str
    description: str | None = None
    interface_type: Literal["Ethernet", "Wi-Fi", "Other"]
    status: Literal["connected", "disconnected"]
    is_active: bool
    is_primary: bool = False
    is_virtual: bool = False
    mac_address: str | None = None
    ipv4_address: str | None = None
    subnet_mask: str | None = None
    default_gateway: str | None = None
    dns_servers: list[str] = Field(default_factory=list)
    ssid: str | None = None
    signal_percent: int | None = None


class NetworkInterfacesResponse(BaseModel):
    total_count: int = Field(..., ge=0)
    active_ethernet_count: int = Field(..., ge=0)
    ethernet_connected: bool
    interfaces: list[NetworkInterfaceItem] = Field(default_factory=list)
    timestamp: str


class WifiConnectRequest(BaseModel):
    ssid: str = Field(..., min_length=1, max_length=32, description="Target Wi-Fi SSID")
    password: SecretStr | None = Field(
        default=None,
        description="Optional Wi-Fi passphrase; handled transiently and never logged or stored",
    )
    security: str | None = Field(
        default=None,
        max_length=64,
        description="Detected authentication type (e.g., Open, WPA2-Personal, WPA3-Personal)",
    )
    use_saved_profile: bool = Field(
        default=False,
        description="Connect using an existing authorized Windows Wi-Fi profile without supplying a password",
    )
    interface_name: str | None = Field(
        default=None, max_length=128, description="Optional target Wi-Fi adapter name"
    )

    @field_validator("ssid")
    @classmethod
    def validate_ssid(cls, value: str) -> str:
        return _validate_safe_text(value, "SSID", max_bytes=32)

    @field_validator("interface_name")
    @classmethod
    def validate_interface_name(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        return _validate_safe_text(value, "Interface name", max_bytes=128)

    @field_validator("security")
    @classmethod
    def validate_security(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        return _validate_safe_text(value, "Security type", max_bytes=64)

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        secret = value.get_secret_value()
        if secret == "":
            return None
        if CONTROL_CHAR_PATTERN.search(secret):
            raise ValueError("Password contains invalid control characters.")
        if len(secret) < 8 or len(secret) > 63:
            raise ValueError("Wi-Fi password must be between 8 and 63 characters.")
        return value


class WifiDisconnectRequest(BaseModel):
    interface_name: str | None = Field(
        default=None, max_length=128, description="Optional Wi-Fi adapter name to disconnect"
    )

    @field_validator("interface_name")
    @classmethod
    def validate_interface_name(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        return _validate_safe_text(value, "Interface name", max_bytes=128)


class WifiActionResponse(BaseModel):
    success: bool
    action: Literal["connect", "disconnect"]
    ssid: str | None = None
    interface_name: str | None = None
    message: str
    used_saved_profile: bool = False
    timestamp: str
