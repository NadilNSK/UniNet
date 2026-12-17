"""Modular FastAPI routes for Phase 01 (Connection Manager) & Phase 02 (Universal Network Detection).

Keeps HTTP routing strictly separated from OS networking business logic in
`WindowsNetworkManagerService` and reuses `/api/v1/network/interfaces` without duplication.
"""

from fastapi import APIRouter, Depends, Request

from app.schemas.network import (
    AvailableWifiResponse,
    CurrentNetworkResponse,
    NetworkInterfacesResponse,
    NetworkProfileLabelRequest,
    NetworkProfileLabelResponse,
    NetworkProfilesListResponse,
    UniversalNetworkDetectionResponse,
    WifiActionResponse,
    WifiConnectRequest,
    WifiDisconnectRequest,
)
from app.services.network_manager import WindowsNetworkManagerService

router = APIRouter(prefix="/api/v1/network", tags=["Network Intelligence"])


def get_network_service(request: Request) -> WindowsNetworkManagerService:
    """Resolve the application-scoped Network Manager service instance."""
    service = getattr(request.app.state, "network_service", None)
    if service is None:
        settings = getattr(request.app.state, "settings", None)
        db_path = settings.resolved_db_path if settings else None
        service = WindowsNetworkManagerService(db_path=db_path)
        request.app.state.network_service = service
    return service


@router.get("/current", response_model=CurrentNetworkResponse)
def get_current_network(
    service: WindowsNetworkManagerService = Depends(get_network_service),
) -> CurrentNetworkResponse:
    """Return current primary network connection details and switch detection state."""
    return service.get_current_network()


@router.get("/wifi/networks", response_model=AvailableWifiResponse)
def list_available_wifi_networks(
    service: WindowsNetworkManagerService = Depends(get_network_service),
) -> AvailableWifiResponse:
    """Scan and list available Wi-Fi SSIDs, signal strengths, bands, and security types."""
    return service.get_available_wifi_networks()


@router.post("/wifi/connect", response_model=WifiActionResponse)
def connect_to_wifi(
    payload: WifiConnectRequest,
    service: WindowsNetworkManagerService = Depends(get_network_service),
) -> WifiActionResponse:
    """Connect to an open, saved-profile, or user-authenticated Wi-Fi network."""
    raw_password = (
        payload.password.get_secret_value() if payload.password is not None else None
    )
    return service.connect_wifi(
        ssid=payload.ssid,
        password=raw_password,
        security=payload.security,
        use_saved_profile=payload.use_saved_profile,
        interface_name=payload.interface_name,
    )


@router.post("/wifi/disconnect", response_model=WifiActionResponse)
def disconnect_from_wifi(
    payload: WifiDisconnectRequest | None = None,
    service: WindowsNetworkManagerService = Depends(get_network_service),
) -> WifiActionResponse:
    """Disconnect the current Wi-Fi interface."""
    target_iface = payload.interface_name if payload else None
    return service.disconnect_wifi(interface_name=target_iface)


@router.get("/interfaces", response_model=NetworkInterfacesResponse)
def list_network_interfaces(
    service: WindowsNetworkManagerService = Depends(get_network_service),
) -> NetworkInterfacesResponse:
    """List active and inactive Ethernet, Wi-Fi, and VPN interfaces (shared Phase 01/02 endpoint)."""
    return service.get_network_interfaces()


@router.get("/detection", response_model=UniversalNetworkDetectionResponse)
def get_universal_detection(
    service: WindowsNetworkManagerService = Depends(get_network_service),
) -> UniversalNetworkDetectionResponse:
    """Identify and classify active/inactive interfaces, VPN state, and environment profiles."""
    return service.get_universal_network_detection()


@router.get("/profiles", response_model=NetworkProfilesListResponse)
def list_environment_profiles(
    service: WindowsNetworkManagerService = Depends(get_network_service),
) -> NetworkProfilesListResponse:
    """Return observed network environment profiles persisted in SQLite."""
    return service.get_network_profiles()


@router.post("/profiles/label", response_model=NetworkProfileLabelResponse)
def assign_network_profile_label(
    payload: NetworkProfileLabelRequest,
    service: WindowsNetworkManagerService = Depends(get_network_service),
) -> NetworkProfileLabelResponse:
    """Assign or clear a user-provided manual classification label on an observed network profile."""
    return service.label_network_profile(
        network_id=payload.network_id,
        label=payload.label,
    )
