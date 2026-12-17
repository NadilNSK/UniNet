"""Phase 03.1 – Future-ready service contracts (interfaces only; no implementation of Phases 05–08).

These `typing.Protocol` contracts define the data that later phases can consume from the
Phase 03/03.1/04 discovery layer without coupling to its internals.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from app.schemas.discovery import (
    DiscoveredDeviceRecord,
    DiscoveryScanRecord,
    NetworkRelationshipGraphResponse,
)


@runtime_checkable
class TopologyGraphProvider(Protocol):
    """Phase 05 – Network Topology Visualization input contract."""

    def get_network_relationships(self) -> NetworkRelationshipGraphResponse: ...


@runtime_checkable
class MonitoringTargetProvider(Protocol):
    """Phase 06 – Network Monitoring: devices eligible for authorized availability monitoring."""

    def get_monitoring_targets(self) -> list[DiscoveredDeviceRecord]: ...


@runtime_checkable
class NetworkAnalyticsProvider(Protocol):
    """Phase 07 – Network Analytics: historical scan and inventory data."""

    def get_scan_records(self, limit: int = 20) -> list[DiscoveryScanRecord]: ...

    def get_inventory_snapshot(self) -> list[DiscoveredDeviceRecord]: ...


@runtime_checkable
class InventoryExportProvider(Protocol):
    """Phase 08 – Reporting & Export: redaction-safe inventory rows."""

    def export_inventory_rows(self) -> list[dict]: ...
