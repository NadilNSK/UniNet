"""Phase 03.1 – Network Relationship Analysis.

Produces evidence-based relationships between discovered devices and the observed network
context. The structured graph (`NetworkRelationshipGraphResponse`) is the contract that
Phase 05 – Network Topology Visualization will consume.

Accuracy rules:
- Relationships are only emitted when local evidence supports them.
- Sharing an SSID never implies a shared subnet, VLAN, or path.
- Physical AP associations are only emitted when authorized router/AP telemetry reports them.
"""

from __future__ import annotations

import ipaddress

from app.schemas.discovery import (
    DeviceRelationshipItem,
    DiscoveredDeviceRecord,
    NetworkRelationshipEdge,
    NetworkRelationshipGraphResponse,
    NetworkRelationshipNode,
)
from app.services.network_manager import utc_now_iso


class NetworkRelationshipService:
    """Computes per-device relationships and a Phase-05-ready relationship graph."""

    @staticmethod
    def _in_subnet(ip_str: str, subnet_cidr: str | None) -> bool:
        if not subnet_cidr:
            return False
        try:
            return ipaddress.IPv4Address(ip_str) in ipaddress.IPv4Network(subnet_cidr, strict=False)
        except (ipaddress.AddressValueError, ValueError):
            return False

    def relationships_for_device(
        self,
        device: DiscoveredDeviceRecord,
        *,
        subnet_cidr: str | None,
        gateway_ip: str | None,
        active_interface: str | None,
        active_profile_id: str | None,
        router_metadata: dict | None = None,
    ) -> list[DeviceRelationshipItem]:
        rels: list[DeviceRelationshipItem] = []
        profile_node = f"profile:{device.network_profile_id}"

        if device.is_local_host:
            rels.append(
                DeviceRelationshipItem(
                    relationship_type="IS_LOCAL_HOST",
                    label="This computer",
                    evidence="Matched the active OS network interface address.",
                )
            )
        if device.is_gateway:
            rels.append(
                DeviceRelationshipItem(
                    relationship_type="IS_DEFAULT_GATEWAY",
                    label="Default gateway",
                    evidence=f"Reported by the OS as the default gateway ({device.gateway_detection_source or 'ipconfig'}).",
                )
            )

        is_current_profile = bool(active_profile_id and device.network_profile_id == active_profile_id)

        if is_current_profile and not device.is_historical and self._in_subnet(device.ip_address, subnet_cidr):
            rels.append(
                DeviceRelationshipItem(
                    relationship_type="SAME_OBSERVED_SUBNET",
                    label=f"Same observed subnet {subnet_cidr}",
                    target_id=f"subnet:{subnet_cidr}",
                    evidence=f"IPv4 {device.ip_address} lies within the active interface subnet {subnet_cidr}.",
                )
            )
            if gateway_ip and not device.is_gateway:
                l2_evidence = any(
                    s in device.discovery_sources for s in ("arp_cache", "neighbor_cache")
                )
                rels.append(
                    DeviceRelationshipItem(
                        relationship_type="SAME_GATEWAY",
                        label=f"Shares default gateway {gateway_ip}",
                        target_id=f"gateway:{gateway_ip}",
                        evidence=(
                            "Observed on the same Layer-2 segment as this computer, whose default gateway is "
                            f"{gateway_ip}." if l2_evidence else
                            f"Same subnet as gateway {gateway_ip}; the device's own gateway setting is not observable."
                        ),
                        origin="detected" if l2_evidence else "inferred",
                        confidence="medium" if l2_evidence else "low",
                    )
                )

        if is_current_profile and active_interface and device.interface_name == active_interface and not device.is_historical:
            rels.append(
                DeviceRelationshipItem(
                    relationship_type="SAME_NETWORK_INTERFACE",
                    label=f"Observed via interface {active_interface}",
                    evidence=f"Device was observed through local interface '{active_interface}'.",
                )
            )

        rels.append(
            DeviceRelationshipItem(
                relationship_type="SAME_NETWORK_PROFILE",
                label="Same network profile" if is_current_profile else "Different network profile",
                target_id=profile_node,
                evidence=f"Recorded under network profile {device.network_profile_id}.",
                confidence="high" if is_current_profile else "medium",
            )
        )

        if "ROUTER_REPORTED" in device.source_classifications:
            meta = router_metadata or {}
            ap_info = meta.get("access_point")
            evidence = "Listed as a connected client by the authorized router/AP integration."
            if ap_info:
                evidence += f" Router telemetry reports access point '{ap_info}'."
            rels.append(
                DeviceRelationshipItem(
                    relationship_type="ROUTER_REPORTED_CLIENT",
                    label="Router-reported client" + (f" on AP {ap_info}" if ap_info else ""),
                    target_id=f"gateway:{gateway_ip}" if gateway_ip else None,
                    evidence=evidence,
                )
            )

        if device.is_historical or device.historical_ips:
            rels.append(
                DeviceRelationshipItem(
                    relationship_type="HISTORICAL_NETWORK_ASSOCIATION",
                    label="Historical association",
                    target_id=profile_node,
                    evidence=(
                        f"Previously observed on this network profile (last seen {device.last_seen_at})"
                        + (f"; prior IPs: {', '.join(device.historical_ips)}" if device.historical_ips else "")
                        + "."
                    ),
                    origin="detected",
                    confidence="medium",
                )
            )
        return rels

    def build_graph(
        self,
        devices: list[DiscoveredDeviceRecord],
        *,
        network_profile_id: str | None,
        subnet_cidr: str | None,
        gateway_ip: str | None,
    ) -> NetworkRelationshipGraphResponse:
        nodes: list[NetworkRelationshipNode] = []
        edges: list[NetworkRelationshipEdge] = []
        node_ids: set[str] = set()

        def _add_node(node: NetworkRelationshipNode) -> None:
            if node.node_id not in node_ids:
                node_ids.add(node.node_id)
                nodes.append(node)

        if network_profile_id:
            _add_node(NetworkRelationshipNode(
                node_id=f"profile:{network_profile_id}", node_type="network_profile",
                label=f"Network profile {network_profile_id}",
            ))
        if subnet_cidr:
            _add_node(NetworkRelationshipNode(
                node_id=f"subnet:{subnet_cidr}", node_type="subnet", label=subnet_cidr,
            ))
        if gateway_ip:
            _add_node(NetworkRelationshipNode(
                node_id=f"gateway:{gateway_ip}", node_type="gateway",
                label=f"Gateway {gateway_ip}", ip_address=gateway_ip,
            ))

        for dev in devices:
            node_type = "local_host" if dev.is_local_host else ("gateway" if dev.is_gateway else "device")
            _add_node(NetworkRelationshipNode(
                node_id=dev.device_id,
                node_type=node_type,
                label=dev.display_name or dev.ip_address,
                ip_address=dev.ip_address,
                status=dev.status,
                detection_classification=dev.detection_classification,
            ))
            for rel in dev.relationships:
                if rel.relationship_type in {"IS_LOCAL_HOST", "SAME_NETWORK_INTERFACE"}:
                    continue
                target = rel.target_id
                if rel.relationship_type == "IS_DEFAULT_GATEWAY" and gateway_ip:
                    target = f"gateway:{gateway_ip}"
                if not target or target not in node_ids:
                    continue
                if target == dev.device_id:
                    continue
                edges.append(NetworkRelationshipEdge(
                    source_id=dev.device_id,
                    target_id=target,
                    relationship_type=rel.relationship_type,
                    evidence=rel.evidence,
                    origin=rel.origin,
                    confidence=rel.confidence,
                ))

        return NetworkRelationshipGraphResponse(
            network_profile_id=network_profile_id,
            subnet_cidr=subnet_cidr,
            gateway_ip=gateway_ip,
            nodes=nodes,
            edges=edges,
            timestamp=utc_now_iso(),
        )
