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


SUPPORTED_NETWORK_TYPES = (
    "Wi-Fi",
    "Ethernet",
    "University Wi-Fi",
    "Home Wi-Fi",
    "Office Wi-Fi",
    "Corporate LAN",
    "Mobile Hotspot",
    "Public Wi-Fi",
    "VPN",
    "Other private networks",
)

ALLOWED_USER_LABELS = (
    "Home",
    "University",
    "Office",
    "Public",
    "Corporate",
)

DetectionSource = Literal["detected", "inferred", "user-labelled", "unavailable"]
DetectionConfidence = Literal["high", "medium", "low", "user-defined"]


class NetworkInterfaceItem(BaseModel):
    name: str
    description: str | None = None
    interface_type: Literal["Ethernet", "Wi-Fi", "Other"]
    status: Literal["connected", "disconnected"]
    is_active: bool
    is_primary: bool = False
    is_virtual: bool = False
    is_vpn: bool = False
    is_mobile_hotspot: bool = False
    mac_address: str | None = None
    ipv4_address: str | None = None
    ipv6_address: str | None = None
    ipv6_addresses: list[str] = Field(default_factory=list)
    subnet_mask: str | None = None
    default_gateway: str | None = None
    dns_servers: list[str] = Field(default_factory=list)
    ssid: str | None = None
    signal_percent: int | None = None
    detected_network_type: str = "Unknown"
    detection_source: DetectionSource = "detected"


class NetworkInterfacesResponse(BaseModel):
    total_count: int = Field(..., ge=0)
    active_count: int = Field(default=0, ge=0)
    inactive_count: int = Field(default=0, ge=0)
    active_ethernet_count: int = Field(..., ge=0)
    ethernet_connected: bool
    vpn_connected: bool = False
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


class NetworkEnvironmentProfile(BaseModel):
    network_id: str = Field(..., description="Deterministic local network environment ID")
    ssid: str | None = Field(
        default=None, description="Wi-Fi SSID if applicable; None when unavailable"
    )
    interface_name: str
    connection_type: str = Field(
        ..., description="Underlying connection transport (Wi-Fi, Ethernet, VPN, Other)"
    )
    detected_category: str = Field(
        ..., description="OS/adapter classification prior to any user-assigned label"
    )
    user_label: str | None = Field(
        default=None,
        description="User-provided manual label (Home, University, Office, Public, Corporate)",
    )
    network_category: str = Field(
        ..., description="Effective network classification combining detection and user label"
    )
    gateway_address: str | None = None
    local_ip: str | None = None
    ipv6_address: str | None = None
    subnet_mask: str | None = None
    dns_servers: list[str] = Field(default_factory=list)
    first_detected_at: str
    last_detected_at: str
    detection_source: DetectionSource
    detection_confidence: DetectionConfidence
    classification_notes: list[str] = Field(default_factory=list)
    is_active: bool = False


class VpnStatusSummary(BaseModel):
    vpn_detected: bool = Field(
        ..., description="Whether one or more VPN/tunnel interfaces exist on the host"
    )
    vpn_connected: bool = Field(
        ..., description="Whether at least one VPN interface is currently active"
    )
    active_vpn_interfaces: list[str] = Field(default_factory=list)
    vpn_interfaces: list[NetworkInterfaceItem] = Field(default_factory=list)
    detection_source: DetectionSource = "detected"


class InterfacesCountSummary(BaseModel):
    total_count: int = Field(..., ge=0)
    active_count: int = Field(..., ge=0)
    inactive_count: int = Field(..., ge=0)


class NetworkChangeSummary(BaseModel):
    changed: bool = False
    changes: list[str] = Field(default_factory=list)
    last_change_at: str | None = None


class UniversalNetworkDetectionResponse(BaseModel):
    connected: bool
    active_network: NetworkEnvironmentProfile | None = None
    detected_network_type: str = Field(
        ..., description="Effective network classification for the active primary network"
    )
    raw_detected_category: str = Field(
        ..., description="OS/heuristic classification ignoring user labels"
    )
    user_label: str | None = None
    detection_source: DetectionSource
    detection_confidence: DetectionConfidence
    vpn_status: VpnStatusSummary
    interfaces_summary: InterfacesCountSummary
    interfaces: list[NetworkInterfaceItem] = Field(default_factory=list)
    active_profiles: list[NetworkEnvironmentProfile] = Field(default_factory=list)
    change_detection: NetworkChangeSummary
    supported_network_types: list[str] = Field(
        default_factory=lambda: list(SUPPORTED_NETWORK_TYPES)
    )
    allowed_user_labels: list[str] = Field(
        default_factory=lambda: list(ALLOWED_USER_LABELS)
    )
    accuracy_notice: str = Field(
        default=(
            "Classifications distinguish OS-detected facts, technical inferences, and "
            "user-provided labels. An SSID alone never proves organizational ownership, "
            "and local interface telemetry does not imply full visibility into remote networks."
        )
    )
    last_updated: str


class NetworkProfilesListResponse(BaseModel):
    count: int = Field(..., ge=0)
    profiles: list[NetworkEnvironmentProfile] = Field(default_factory=list)
    allowed_user_labels: list[str] = Field(
        default_factory=lambda: list(ALLOWED_USER_LABELS)
    )
    timestamp: str


class NetworkProfileLabelRequest(BaseModel):
    network_id: str = Field(..., min_length=1, max_length=128)
    label: str | None = Field(
        default=None,
        description="One of Home, University, Office, Public, Corporate, or null/empty to clear",
    )

    @field_validator("network_id")
    @classmethod
    def validate_network_id(cls, value: str) -> str:
        return _validate_safe_text(value, "Network ID", max_bytes=128)

    @field_validator("label")
    @classmethod
    def validate_label(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if cleaned == "":
            return None
        if CONTROL_CHAR_PATTERN.search(cleaned):
            raise ValueError("Label contains invalid control characters.")
        normalized_map = {item.lower(): item for item in ALLOWED_USER_LABELS}
        matched = normalized_map.get(cleaned.lower())
        if matched is None:
            allowed_str = ", ".join(ALLOWED_USER_LABELS)
            raise ValueError(f"Unsupported network label '{cleaned}'. Allowed labels: {allowed_str}.")
        return matched


class NetworkProfileLabelResponse(BaseModel):
    success: bool
    message: str
    profile: NetworkEnvironmentProfile
    timestamp: str
