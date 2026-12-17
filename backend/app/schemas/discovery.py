"""Pydantic v2 schemas for Phase 03 (Network Discovery), Phase 03.1 (Enhanced Universal
Discovery & Network Visibility), and Phase 04 (Device Intelligence).

Enforces conservative scan bounds, explicit user authorization confirmation,
multi-source hostname attribution, manual device naming separation, authorized
router integration contracts, targeted IP investigation, visibility diagnostics,
relationship modeling, and transparent separation of detected, inferred, and
unavailable values.
"""

import re
from typing import Literal
from pydantic import BaseModel, Field, SecretStr, field_validator

CONTROL_CHAR_PATTERN = re.compile(r"[\x00-\x1f\x7f]")

DeviceStatusLiteral = Literal["online", "offline", "unknown"]
DataOriginLiteral = Literal["discovered", "inferred", "unavailable"]
EvidenceOriginLiteral = Literal["detected", "inferred", "unavailable"]
ConfidenceLevelLiteral = Literal["high", "medium", "low", "none"]
ScanStatusLiteral = Literal["running", "completed", "timed_out", "failed"]

DetectionClassificationLiteral = Literal[
    "LIVE_OBSERVED",
    "ICMP_VERIFIED",
    "CACHE_ONLY",
    "ROUTER_REPORTED",
    "HISTORICAL",
    "MANUALLY_IDENTIFIED",
]

RouterAdapterTypeLiteral = Literal[
    "rest_json",
    "dhcp_json_file",
    "dnsmasq_leases",
    "mikrotik_rest",
]

RelationshipTypeLiteral = Literal[
    "IS_LOCAL_HOST",
    "IS_DEFAULT_GATEWAY",
    "DEFAULT_GATEWAY_FOR_SUBNET",
    "SAME_OBSERVED_SUBNET",
    "SAME_GATEWAY",
    "SAME_NETWORK_INTERFACE",
    "SAME_NETWORK_PROFILE",
    "PROFILE_HAS_OBSERVED_SUBNET",
    "INTERFACE_ON_SUBNET",
    "ROUTER_REPORTED_CLIENT",
    "HISTORICAL_NETWORK_ASSOCIATION",
]

AutoNameSourceLiteral = Literal["Reverse DNS", "mDNS", "NetBIOS", "LLMNR", "DHCP"]
NameSourceLiteral = Literal[
    "Reverse DNS", "mDNS", "NetBIOS", "LLMNR", "DHCP", "Manual"
]
HostnameConfidenceLiteral = Literal["high", "medium", "low", "none"]
ResolutionAttemptStatusLiteral = Literal[
    "resolved", "not_found", "timeout", "unavailable", "error"
]

NAME_RESOLUTION_PRIORITY: tuple[AutoNameSourceLiteral, ...] = (
    "Reverse DNS",
    "mDNS",
    "NetBIOS",
    "LLMNR",
    "DHCP",
)

VISIBILITY_AND_ACCURACY_NOTICE = (
    "Discovery is strictly bounded to the currently connected local IPv4 subnet using "
    "passive OS ARP/neighbor caches, bounded ICMP availability checks, and multi-source "
    "local name resolution. VLAN segmentation, Wi-Fi client isolation, and host firewalls "
    "can hide active devices or block multicast/NetBIOS queries; UniNet never claims "
    "complete network visibility, and MAC addresses or hostnames do not establish a person's identity."
)

DEVICE_INTELLIGENCE_PRIVACY_NOTICE = (
    "Name resolution runs read-only local queries (Reverse DNS, mDNS PTR, NetBIOS Node Status, "
    "client LLMNR PTR, and explicitly configured DHCP leases) without credential guessing, "
    "spoofing, or broad service enumeration. Manual custom names take display priority and "
    "never overwrite OS-detected hostnames. Hostnames do not prove human identity."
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


class DeviceClassificationCounts(BaseModel):
    """Phase 03.1 source-classification counts (kept separate to preserve Phase 03 `counts` contract)."""

    newly_discovered: int = Field(default=0, ge=0)
    router_reported: int = Field(default=0, ge=0)
    cache_only: int = Field(default=0, ge=0)
    historical: int = Field(default=0, ge=0)
    icmp_verified: int = Field(default=0, ge=0)
    live_observed: int = Field(default=0, ge=0)
    manually_identified: int = Field(default=0, ge=0)


class DeviceRelationshipItem(BaseModel):
    relationship_type: RelationshipTypeLiteral
    label: str
    target_id: str | None = None
    evidence: str
    origin: EvidenceOriginLiteral = "detected"
    confidence: ConfidenceLevelLiteral = "high"


class NameCandidateRecord(BaseModel):
    source: AutoNameSourceLiteral
    hostname: str
    confidence: HostnameConfidenceLiteral


class NameResolutionAttemptRecord(BaseModel):
    source: AutoNameSourceLiteral
    status: ResolutionAttemptStatusLiteral
    hostname: str | None = None
    confidence: HostnameConfidenceLiteral = "none"
    duration_ms: int = Field(default=0, ge=0)
    detail: str | None = None
    attempted_at: str


class DhcpIntegrationStatus(BaseModel):
    configured: bool
    mode: Literal["api", "leases_file", "unconfigured"]
    detail: str


class RouterAdapterDescriptor(BaseModel):
    adapter_type: RouterAdapterTypeLiteral
    label: str
    mode: Literal["api", "file"]
    description: str


class RouterIntegrationStatusResponse(BaseModel):
    configured: bool = False
    enabled: bool = False
    status: Literal["not_configured", "configured", "connected", "disabled", "error"] = "not_configured"
    message: str = "Router integration is not configured."
    adapter_type: RouterAdapterTypeLiteral | None = None
    display_name: str | None = None
    endpoint_or_path: str | None = None
    has_token_in_memory: bool = False
    verify_tls: bool = True
    last_checked_at: str | None = None
    reported_client_count: int = Field(default=0, ge=0)
    error_detail: str | None = None
    supported_adapters: list[RouterAdapterDescriptor] = Field(default_factory=list)
    timestamp: str | None = None


class DiscoveredDeviceRecord(BaseModel):
    device_id: str
    network_profile_id: str
    ip_address: str
    previous_ip: str | None = None
    ipv6_address: str | None = None
    historical_ips: list[str] = Field(default_factory=list)
    mac_address: str | None = None
    mac_origin: DataOriginLiteral = "unavailable"
    is_randomized_mac: bool = False
    randomized_mac_origin: DataOriginLiteral = "unavailable"
    manufacturer: str | None = None
    manufacturer_origin: EvidenceOriginLiteral = "unavailable"
    device_type: str | None = None
    device_type_origin: EvidenceOriginLiteral = "unavailable"
    operating_system: str | None = None
    os_origin: EvidenceOriginLiteral = "unavailable"
    # Phase 03 backward-compatible hostname fields
    hostname: str | None = None
    hostname_origin: DataOriginLiteral = "unavailable"
    # Phase 04 Device Intelligence fields
    display_name: str | None = None
    effective_name_source: NameSourceLiteral | None = None
    detected_hostname: str | None = None
    hostname_source: AutoNameSourceLiteral | None = None
    custom_device_name: str | None = None
    hostname_confidence: HostnameConfidenceLiteral = "none"
    last_hostname_resolution_at: str | None = None
    available_name_sources: list[NameSourceLiteral] = Field(default_factory=list)
    name_candidates: list[NameCandidateRecord] = Field(default_factory=list)
    interface_name: str
    is_gateway: bool = False
    is_local_host: bool = False
    gateway_detection_source: str | None = None
    gateway_relationship: str = "Same Subnet / Gateway Unverified"
    discovery_source: str
    discovery_sources: list[str] = Field(default_factory=list)
    detection_classification: DetectionClassificationLiteral = "CACHE_ONLY"
    source_classifications: list[DetectionClassificationLiteral] = Field(
        default_factory=list
    )
    confidence: ConfidenceLevelLiteral = "medium"
    is_historical: bool = False
    is_newly_discovered: bool = False
    relationships: list[DeviceRelationshipItem] = Field(default_factory=list)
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
    classification_counts: DeviceClassificationCounts | None = None
    router_integration: RouterIntegrationStatusResponse | None = None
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
    classification_counts: DeviceClassificationCounts | None = None
    devices: list[DiscoveredDeviceRecord] = Field(default_factory=list)
    visibility_notice: str = VISIBILITY_AND_ACCURACY_NOTICE
    timestamp: str


class DiscoveryDevicesListResponse(BaseModel):
    network_profile_id: str | None = None
    gateway: GatewaySummary
    counts: DeviceStatusCounts
    classification_counts: DeviceClassificationCounts | None = None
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


class DeviceResolveNameRequest(BaseModel):
    force_refresh: bool = Field(
        default=True,
        description="When True, bypass cached resolution results and re-query local name sources",
    )


class DeviceCustomNameRequest(BaseModel):
    custom_name: str = Field(
        ...,
        min_length=1,
        max_length=64,
        description="User-defined friendly device label (1-64 printable characters)",
    )

    @field_validator("custom_name")
    @classmethod
    def validate_custom_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Custom device name must not be empty.")
        if CONTROL_CHAR_PATTERN.search(value):
            raise ValueError("Custom device name contains invalid control characters.")
        if len(cleaned) > 64:
            raise ValueError("Custom device name must not exceed 64 characters.")
        return cleaned


class DeviceNameMutationResponse(BaseModel):
    success: bool
    message: str
    device: DiscoveredDeviceRecord
    timestamp: str


class DeviceIntelligenceResponse(BaseModel):
    device: DiscoveredDeviceRecord
    display_name: str | None = None
    effective_name_source: NameSourceLiteral | None = None
    detected_hostname: str | None = None
    hostname_source: AutoNameSourceLiteral | None = None
    custom_device_name: str | None = None
    hostname_confidence: HostnameConfidenceLiteral = "none"
    last_hostname_resolution_at: str | None = None
    available_name_sources: list[NameSourceLiteral] = Field(default_factory=list)
    name_candidates: list[NameCandidateRecord] = Field(default_factory=list)
    resolution_attempts: list[NameResolutionAttemptRecord] = Field(default_factory=list)
    resolution_priority: list[AutoNameSourceLiteral] = Field(
        default_factory=lambda: list(NAME_RESOLUTION_PRIORITY)
    )
    dhcp_integration: DhcpIntegrationStatus
    privacy_notice: str = DEVICE_INTELLIGENCE_PRIVACY_NOTICE
    timestamp: str


# =============================================================================
# Phase 03.1 – Enhanced Universal Discovery & Network Visibility
# =============================================================================

ROUTER_NOT_CONFIGURED_MESSAGE = "Router integration is not configured."

RELATIONSHIP_SCOPE_DISCLAIMERS = [
    "Relationships are derived only from locally observed evidence (subnet, gateway, interface, "
    "network profile, authorized router telemetry, and historical records).",
    "Sharing an SSID does not prove that two devices share a subnet, VLAN, or network path.",
    "Physical access point associations are only shown when authorized router/AP telemetry reports them.",
]


class RouterIntegrationConfigRequest(BaseModel):
    enabled: bool = Field(default=True)
    confirm_authorized_access: bool = Field(
        default=False,
        description="Explicitly confirms the operator is authorized to access this router/AP client list.",
    )
    adapter_type: RouterAdapterTypeLiteral = "rest_json"
    display_name: str | None = Field(default=None, max_length=64)
    api_url: str | None = Field(default=None, max_length=512)
    leases_file_path: str | None = Field(default=None, max_length=1024)
    api_token: SecretStr | None = Field(
        default=None,
        description="Optional authorized API token. Kept in process memory only; never persisted or returned.",
    )
    verify_tls: bool = True

    @field_validator("display_name", "api_url", "leases_file_path")
    @classmethod
    def reject_control_chars(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if CONTROL_CHAR_PATTERN.search(cleaned):
            raise ValueError("Value contains invalid control characters.")
        return cleaned or None

    @field_validator("api_url")
    @classmethod
    def validate_api_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        lowered = value.lower()
        if not (lowered.startswith("http://") or lowered.startswith("https://")):
            raise ValueError("Router API URL must start with http:// or https://.")
        if "@" in value.split("//", 1)[-1].split("/", 1)[0]:
            raise ValueError(
                "Router API URL must not embed credentials. Supply an API token separately."
            )
        return value


class RouterIntegrationConfigResponse(BaseModel):
    success: bool
    message: str
    status: RouterIntegrationStatusResponse
    timestamp: str


class TargetedIpInvestigationRequest(BaseModel):
    ip_address: str = Field(..., min_length=7, max_length=45)
    confirm_authorized_local_scan: bool = Field(
        default=False,
        description="Must be explicitly True before any bounded connectivity check is sent",
    )
    persist_observation: bool = Field(
        default=True,
        description="Persist evidence-backed observations into the device inventory",
    )

    @field_validator("ip_address")
    @classmethod
    def strip_ip(cls, value: str) -> str:
        cleaned = value.strip()
        if CONTROL_CHAR_PATTERN.search(cleaned) or " " in cleaned:
            raise ValueError("IP address contains invalid characters.")
        return cleaned


class InvestigationCheckRecord(BaseModel):
    check: str
    status: Literal["passed", "failed", "timeout", "skipped", "unavailable"]
    detail: str
    origin: EvidenceOriginLiteral = "detected"
    duration_ms: int = Field(default=0, ge=0)


class TargetedIpInvestigationResponse(BaseModel):
    target_ip: str
    in_scope: bool
    scope_reason: str
    subnet_cidr: str | None = None
    interface_name: str | None = None
    mac_address: str | None = None
    mac_origin: EvidenceOriginLiteral = "unavailable"
    ipv6_addresses: list[str] = Field(default_factory=list)
    hostname: str | None = None
    hostname_source: AutoNameSourceLiteral | None = None
    status: DeviceStatusLiteral = "unknown"
    status_explanation: str = ""
    detection_sources: list[str] = Field(default_factory=list)
    source_classifications: list[DetectionClassificationLiteral] = Field(
        default_factory=list
    )
    last_observation_at: str | None = None
    known_device_id: str | None = None
    checks: list[InvestigationCheckRecord] = Field(default_factory=list)
    failed_checks: list[str] = Field(default_factory=list)
    visibility_limitations: list[str] = Field(default_factory=list)
    suggested_next_steps: list[str] = Field(default_factory=list)
    device: DiscoveredDeviceRecord | None = None
    timestamp: str


class DiagnosticCapabilityItem(BaseModel):
    key: str
    label: str
    available: bool | None = None
    result: str
    evidence: str
    origin: EvidenceOriginLiteral
    confidence: ConfidenceLevelLiteral
    last_checked_at: str


class DiagnosticLimitationItem(BaseModel):
    key: str
    label: str
    indicated: bool | None = None
    result: str
    evidence: str
    origin: EvidenceOriginLiteral
    confidence: ConfidenceLevelLiteral
    last_checked_at: str


class NetworkVisibilityInfo(BaseModel):
    ssid: str | None = None
    interface_name: str | None = None
    interface_type: str | None = None
    local_ipv4: str | None = None
    local_ipv6_addresses: list[str] = Field(default_factory=list)
    subnet_mask: str | None = None
    network_cidr: str | None = None
    default_gateway: str | None = None
    dns_servers: list[str] = Field(default_factory=list)


class NetworkVisibilityDiagnosticsResponse(BaseModel):
    supported: bool = True
    network: NetworkVisibilityInfo
    capabilities: list[DiagnosticCapabilityItem] = Field(default_factory=list)
    limitations: list[DiagnosticLimitationItem] = Field(default_factory=list)
    summary: str
    visibility_notice: str = VISIBILITY_AND_ACCURACY_NOTICE
    timestamp: str


class NetworkRelationshipNode(BaseModel):
    node_id: str
    node_type: Literal[
        "device", "gateway", "local_host", "network_profile", "subnet",
        "network_interface", "access_point",
    ]
    label: str
    ip_address: str | None = None
    ipv6_address: str | None = None
    mac_address: str | None = None
    status: DeviceStatusLiteral | None = None
    detection_classification: DetectionClassificationLiteral | None = None
    display_name: str | None = None
    manufacturer: str | None = None
    manufacturer_origin: EvidenceOriginLiteral = "unavailable"
    device_type: str | None = None
    device_type_origin: EvidenceOriginLiteral = "unavailable"
    operating_system: str | None = None
    os_origin: EvidenceOriginLiteral = "unavailable"
    network_profile_id: str | None = None
    interface_name: str | None = None
    gateway_relationship: str | None = None
    discovery_sources: list[str] = Field(default_factory=list)
    source_classifications: list[DetectionClassificationLiteral] = Field(default_factory=list)
    confidence: ConfidenceLevelLiteral = "none"
    first_seen_at: str | None = None
    last_seen_at: str | None = None
    is_gateway: bool = False
    is_local_host: bool = False
    is_historical: bool = False
    is_newly_discovered: bool = False
    historical_ips: list[str] = Field(default_factory=list)
    relationships: list[DeviceRelationshipItem] = Field(default_factory=list)


class NetworkRelationshipEdge(BaseModel):
    source_id: str
    target_id: str
    relationship_type: RelationshipTypeLiteral
    evidence: str
    origin: EvidenceOriginLiteral = "detected"
    confidence: ConfidenceLevelLiteral = "high"


class NetworkRelationshipGraphResponse(BaseModel):
    network_profile_id: str | None = None
    subnet_cidr: str | None = None
    gateway_ip: str | None = None
    scope: DiscoveryScopeInfo | None = None
    counts: DeviceStatusCounts = Field(default_factory=DeviceStatusCounts)
    classification_counts: DeviceClassificationCounts = Field(default_factory=DeviceClassificationCounts)
    nodes: list[NetworkRelationshipNode] = Field(default_factory=list)
    edges: list[NetworkRelationshipEdge] = Field(default_factory=list)
    scope_disclaimers: list[str] = Field(
        default_factory=lambda: list(RELATIONSHIP_SCOPE_DISCLAIMERS)
    )
    timestamp: str
