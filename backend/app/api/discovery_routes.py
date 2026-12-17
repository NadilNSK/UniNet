"""Modular FastAPI routes for Phase 03 (Network Discovery) & Phase 04 (Device Intelligence).

Exposes local network scope status, user-confirmed bounded discovery scanning,
persistent device inventory queries, single-device inspection, multi-source name
resolution, manual custom device naming, and scan history.
"""

from fastapi import APIRouter, Depends, Query, Request

from app.api.network_routes import get_network_service
from app.schemas.discovery import (
    DeviceCustomNameRequest,
    DeviceIntelligenceResponse,
    DeviceNameMutationResponse,
    DeviceResolveNameRequest,
    DiscoveryDeviceDetailResponse,
    DiscoveryDevicesListResponse,
    DiscoveryHistoryResponse,
    DiscoveryScanRequest,
    DiscoveryScanResponse,
    DiscoveryStatusResponse,
    RouterIntegrationConfigRequest,
    RouterIntegrationConfigResponse,
    RouterIntegrationStatusResponse,
    TargetedIpInvestigationRequest,
    TargetedIpInvestigationResponse,
    NetworkVisibilityDiagnosticsResponse,
    NetworkRelationshipGraphResponse,
)
from app.services.device_intelligence import DeviceNameResolutionService
from app.services.network_discovery import WindowsNetworkDiscoveryService
from app.services.router_integration import RouterIntegrationService
from app.services.network_manager import utc_now_iso

router = APIRouter(prefix="/api/v1/discovery", tags=["Network Discovery & Device Intelligence"])


def get_discovery_service(request: Request) -> WindowsNetworkDiscoveryService:
    """Resolve the application-scoped Network Discovery service instance."""
    service = getattr(request.app.state, "discovery_service", None)
    if service is None:
        settings = getattr(request.app.state, "settings", None)
        db_path = settings.resolved_db_path if settings else None
        net_service = get_network_service(request)
        dhcp_token = (
            settings.dhcp_api_token.get_secret_value()
            if (settings and settings.dhcp_api_token)
            else None
        )
        name_service = DeviceNameResolutionService(
            dhcp_leases_file=settings.dhcp_leases_file if settings else None,
            dhcp_api_url=settings.dhcp_api_url if settings else None,
            dhcp_api_token=dhcp_token,
        )
        router_service = RouterIntegrationService(
            db_path=db_path,
            env_adapter_type=settings.router_adapter_type if settings else None,
            env_api_url=settings.router_api_url if settings else None,
            env_api_token=settings.router_api_token if settings else None,
            env_leases_file=settings.router_leases_file if settings else None,
            env_verify_tls=settings.router_verify_tls if settings else True,
        )
        service = WindowsNetworkDiscoveryService(
            network_service=net_service,
            db_path=db_path,
            name_resolution_service=name_service,
            router_integration_service=router_service,
        )
        request.app.state.discovery_service = service
    return service


@router.get("/router/status", response_model=RouterIntegrationStatusResponse)
def get_router_integration_status(
    service: WindowsNetworkDiscoveryService = Depends(get_discovery_service),
) -> RouterIntegrationStatusResponse:
    """Return authorized router integration state without exposing credentials."""
    return service.get_router_integration_status()


@router.post("/router/config", response_model=RouterIntegrationConfigResponse)
def configure_router_integration(
    payload: RouterIntegrationConfigRequest,
    service: WindowsNetworkDiscoveryService = Depends(get_discovery_service),
) -> RouterIntegrationConfigResponse:
    """Configure an explicitly authorized client-list API or lease file."""
    status = service.configure_router_integration(payload)
    return RouterIntegrationConfigResponse(
        success=status.status != "error",
        message=status.message,
        status=status,
        timestamp=utc_now_iso(),
    )


@router.post("/investigate", response_model=TargetedIpInvestigationResponse)
def investigate_ip(
    payload: TargetedIpInvestigationRequest,
    service: WindowsNetworkDiscoveryService = Depends(get_discovery_service),
) -> TargetedIpInvestigationResponse:
    """Investigate one user-selected address within the active authorized subnet."""
    return service.investigate_ip(
        ip_address=payload.ip_address,
        confirm_authorized_local_scan=payload.confirm_authorized_local_scan,
        persist_observation=payload.persist_observation,
    )


@router.get("/diagnostics", response_model=NetworkVisibilityDiagnosticsResponse)
def get_network_visibility_diagnostics(
    service: WindowsNetworkDiscoveryService = Depends(get_discovery_service),
) -> NetworkVisibilityDiagnosticsResponse:
    """Return evidence-backed network visibility and discovery capability diagnostics."""
    return service.get_network_visibility_diagnostics()


@router.get("/relationships", response_model=NetworkRelationshipGraphResponse)
def get_network_relationships(
    service: WindowsNetworkDiscoveryService = Depends(get_discovery_service),
) -> NetworkRelationshipGraphResponse:
    """Return Phase 05-ready network relationship nodes and evidence-backed edges."""
    return service.get_network_relationship_graph()


@router.get("/status", response_model=DiscoveryStatusResponse)
def get_discovery_status(
    service: WindowsNetworkDiscoveryService = Depends(get_discovery_service),
) -> DiscoveryStatusResponse:
    """Return active local subnet scope, gateway status, scan state, and device counts."""
    return service.get_discovery_status()


@router.post("/scan", response_model=DiscoveryScanResponse)
def start_discovery_scan(
    payload: DiscoveryScanRequest,
    service: WindowsNetworkDiscoveryService = Depends(get_discovery_service),
) -> DiscoveryScanResponse:
    """Execute a bounded local subnet discovery scan after explicit user confirmation."""
    return service.run_discovery_scan(
        confirm_authorized_local_scan=payload.confirm_authorized_local_scan,
        target_interface=payload.target_interface,
        target_subnet_cidr=payload.target_subnet_cidr,
        max_probe_hosts=payload.max_probe_hosts,
    )


@router.get("/devices", response_model=DiscoveryDevicesListResponse)
def list_discovered_devices(
    network_profile_id: str | None = Query(default=None, max_length=128),
    status: str | None = Query(default=None, max_length=32),
    role: str | None = Query(default=None, max_length=32),
    search: str | None = Query(default=None, max_length=128),
    service: WindowsNetworkDiscoveryService = Depends(get_discovery_service),
) -> DiscoveryDevicesListResponse:
    """List inventoried local network devices with search and status/role filtering."""
    return service.list_devices(
        network_profile_id=network_profile_id,
        status_filter=status,
        role_filter=role,
        search=search,
    )


@router.get("/devices/{device_id}", response_model=DiscoveryDeviceDetailResponse)
def get_discovered_device_detail(
    device_id: str,
    service: WindowsNetworkDiscoveryService = Depends(get_discovery_service),
) -> DiscoveryDeviceDetailResponse:
    """Retrieve full telemetry and epistemic notes for a single discovered device."""
    return service.get_device_detail(device_id)


@router.get(
    "/devices/{device_id}/intelligence",
    response_model=DeviceIntelligenceResponse,
)
def get_device_intelligence(
    device_id: str,
    service: WindowsNetworkDiscoveryService = Depends(get_discovery_service),
) -> DeviceIntelligenceResponse:
    """Retrieve multi-source name attribution, candidates, and attempt audit for a device."""
    return service.get_device_intelligence(device_id)


@router.post(
    "/devices/{device_id}/resolve-name",
    response_model=DeviceIntelligenceResponse,
)
def resolve_device_name(
    device_id: str,
    payload: DeviceResolveNameRequest | None = None,
    service: WindowsNetworkDiscoveryService = Depends(get_discovery_service),
) -> DeviceIntelligenceResponse:
    """Trigger bounded multi-source local name resolution for a single device."""
    force_refresh = payload.force_refresh if payload is not None else True
    return service.resolve_device_name_by_id(
        device_id=device_id,
        force_refresh=force_refresh,
    )


@router.patch(
    "/devices/{device_id}/name",
    response_model=DeviceNameMutationResponse,
)
def set_custom_device_name(
    device_id: str,
    payload: DeviceCustomNameRequest,
    service: WindowsNetworkDiscoveryService = Depends(get_discovery_service),
) -> DeviceNameMutationResponse:
    """Create or edit a user-defined custom name on a discovered device."""
    return service.set_custom_device_name(
        device_id=device_id,
        custom_name=payload.custom_name,
    )


@router.delete(
    "/devices/{device_id}/name",
    response_model=DeviceNameMutationResponse,
)
def delete_custom_device_name(
    device_id: str,
    service: WindowsNetworkDiscoveryService = Depends(get_discovery_service),
) -> DeviceNameMutationResponse:
    """Remove a user-defined custom name without altering detected hostnames."""
    return service.clear_custom_device_name(device_id=device_id)


@router.get("/history", response_model=DiscoveryHistoryResponse)
def get_discovery_history(
    network_profile_id: str | None = Query(default=None, max_length=128),
    limit: int = Query(default=20, ge=1, le=100),
    service: WindowsNetworkDiscoveryService = Depends(get_discovery_service),
) -> DiscoveryHistoryResponse:
    """List historical local network discovery scans."""
    return service.get_scan_history(
        network_profile_id=network_profile_id,
        limit=limit,
    )
