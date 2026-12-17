"""Pydantic v2 schemas for Phase 03 – Network Discovery.

Enforces conservative scan bounds, explicit user authorization confirmation,
and transparent separation of discovered, inferred, and unavailable values.
"""

from typing import Literal
from pydantic import BaseModel, Field

DeviceStatusLiteral = Literal["online", "offline", "unknown"]
DataOriginLiteral = Literal["discovered", "inferred", "unavailable"]
ScanStatusLiteral = Literal["running", "completed", "timed_out", "failed"]

VISIBILITY_AND_ACCURACY_NOTICE = (
    "Discovery is strictly bounded to the currently connected local IPv4 subnet using "
    "passive OS ARP/neighbor caches, bounded ICMP availability checks, and reverse DNS. "
    "VLAN segmentation, Wi-Fi client isolation, and host firewalls can hide active devices; "
    "UniNet never claims complete network visibility, and MAC addresses or hostnames "
    "do not establish a person's identity."
)


class DiscoveryScopeInfo(BaseModel):
    eligible: bool = Field(
        ..., description="Whether the active connection is an authorized private local IPv4 subnet"
    )
    eligibility_reason: str | None = Field(
        default=None,
        description="Reason discovery is disabled when eligible is False",
    )
    network_profile_id: str | None = None
    network_category: str | None = None
    ssid: str | None = None
    interface_name: str | None = None
    local_ipv4: str | None = None
    local_mac: str | None = None
    subnet_mask: str | None = None
    subnet_cidr: str | None = None
    usable_host_count: int = Field(default=0, ge=0)
    max_probe_hosts_limit: int = Field(default=24, ge=1)
    default_gateway: str | None = None
    gateway_detection_source: str | None = None


class GatewaySummary(BaseModel):
    gateway_ip: str | None = None
    present_in_inventory: bool = False
    device_id: str | None = None
    mac_address: str | None = None
    hostname: str | None = None
    status: DeviceStatusLiteral | None = None
    detection_source: str = "unavailable"


class DeviceStatusCounts(BaseModel):
    total: int = Field(default=0, ge=0)
    online: int = Field(default=0, ge=0)
    offline: int = Field(default=0, ge=0)
    unknown: int = Field(default=0, ge=0)


class DiscoveredDeviceRecord(BaseModel):
    device_id: str
    network_profile_id: str
    ip_address: str
    previous_ip: str | None = None
    mac_address: str | None = None
    mac_origin: DataOriginLiteral = "unavailable"
    is_randomized_mac: bool = False
    randomized_mac_origin: DataOriginLiteral = "unavailable"
    hostname: str | None = None
    hostname_origin: DataOriginLiteral = "unavailable"
    interface_name: str
    is_gateway: bool = False
    is_local_host: bool = False
    gateway_detection_source: str | None = None
    discovery_source: str
    discovery_sources: list[str] = Field(default_factory=list)
    status: DeviceStatusLiteral
    first_seen_at: str
    last_seen_at: str
    last_availability_check_at: str | None = None
    last_successful_check_at: str | None = None
    accuracy_notes: list[str] = Field(default_factory=list)


class DiscoveryScanRecord(BaseModel):
    scan_id: str
    network_profile_id: str
    interface_name: str
    local_ip: str
    subnet_cidr: str
    gateway_ip: str | None = None
    status: ScanStatusLiteral
    started_at: str
    completed_at: str | None = None
    duration_ms: int | None = None
    probed_count: int = Field(default=0, ge=0)
    discovered_count: int = Field(default=0, ge=0)
    online_count: int = Field(default=0, ge=0)
    offline_count: int = Field(default=0, ge=0)
    unknown_count: int = Field(default=0, ge=0)
    warnings: list[str] = Field(default_factory=list)


class DiscoveryStatusResponse(BaseModel):
    scope: DiscoveryScopeInfo
    gateway: GatewaySummary
    scan_in_progress: bool = False
    active_scan_id: str | None = None
    progress_percent: int = Field(default=0, ge=0, le=100)
    current_stage: str = "idle"
    last_scan: DiscoveryScanRecord | None = None
    counts: DeviceStatusCounts
    visibility_notice: str = VISIBILITY_AND_ACCURACY_NOTICE
    timestamp: str


class DiscoveryScanRequest(BaseModel):
    confirm_authorized_local_scan: bool = Field(
        default=False,
        description="Must be explicitly set to True by an authorized user before scanning",
    )
    target_interface: str | None = Field(
        default=None,
        max_length=128,
        description="Optional interface check; rejected if different from active interface",
    )
    target_subnet_cidr: str | None = Field(
        default=None,
        max_length=64,
        description="Optional CIDR check; rejected if different from active local subnet or public",
    )
    max_probe_hosts: int | None = Field(
        default=None,
        ge=1,
        le=64,
        description="Optional cap on bounded ICMP availability checks (1-64)",
    )


class DiscoveryScanResponse(BaseModel):
    success: bool
    scan: DiscoveryScanRecord
    scope: DiscoveryScopeInfo
    gateway: GatewaySummary
    counts: DeviceStatusCounts
    devices: list[DiscoveredDeviceRecord] = Field(default_factory=list)
    visibility_notice: str = VISIBILITY_AND_ACCURACY_NOTICE
    timestamp: str


class DiscoveryDevicesListResponse(BaseModel):
    network_profile_id: str | None = None
    gateway: GatewaySummary
    counts: DeviceStatusCounts
    filtered_count: int = Field(..., ge=0)
    devices: list[DiscoveredDeviceRecord] = Field(default_factory=list)
    visibility_notice: str = VISIBILITY_AND_ACCURACY_NOTICE
    timestamp: str


class DiscoveryDeviceDetailResponse(BaseModel):
    device: DiscoveredDeviceRecord
    visibility_notice: str = VISIBILITY_AND_ACCURACY_NOTICE
    timestamp: str


class DiscoveryHistoryResponse(BaseModel):
    count: int = Field(..., ge=0)
    scans: list[DiscoveryScanRecord] = Field(default_factory=list)
    timestamp: str
