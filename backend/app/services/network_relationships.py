"""Evidence-backed network relationships and the Phase 05 topology contract."""

from __future__ import annotations

import hashlib
import ipaddress
import re

from app.schemas.discovery import (
    DeviceClassificationCounts,
    DeviceRelationshipItem,
    DeviceStatusCounts,
    DiscoveryScopeInfo,
    DiscoveredDeviceRecord,
    NetworkRelationshipEdge,
    NetworkRelationshipGraphResponse,
    NetworkRelationshipNode,
)
from app.services.network_manager import utc_now_iso

_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$")


def _stable_node_id(prefix: str, *parts: str) -> str:
    value = "|".join(part.strip().casefold() for part in parts)
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
    return f"{prefix}:{digest}"


def network_interface_node_id(profile_id: str, interface_name: str) -> str:
    return _stable_node_id("interface", profile_id, interface_name)


def access_point_node_id(profile_id: str, access_point: str) -> str:
    return _stable_node_id("access-point", profile_id, access_point)


class NetworkRelationshipService:
    """Computes relationships only where interface, inventory, or router evidence supports them."""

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
            rels.append(DeviceRelationshipItem(
                relationship_type="IS_LOCAL_HOST",
                label="This computer",
                evidence="Matched the active OS network interface address.",
            ))
        if device.is_gateway:
            rels.append(DeviceRelationshipItem(
                relationship_type="IS_DEFAULT_GATEWAY",
                label="Default gateway",
                evidence=f"Reported by the OS as the default gateway ({device.gateway_detection_source or 'ipconfig'}).",
            ))

        is_current_profile = bool(active_profile_id and device.network_profile_id == active_profile_id)
        if is_current_profile and not device.is_historical and self._in_subnet(device.ip_address, subnet_cidr):
            rels.append(DeviceRelationshipItem(
                relationship_type="SAME_OBSERVED_SUBNET",
                label=f"Same observed subnet {subnet_cidr}",
                target_id=f"subnet:{subnet_cidr}",
                evidence=f"IPv4 {device.ip_address} lies within the active interface subnet {subnet_cidr}.",
            ))
            if gateway_ip and not device.is_gateway:
                l2_evidence = any(source in device.discovery_sources for source in ("arp_cache", "neighbor_cache"))
                local_route_evidence = device.is_local_host
                if local_route_evidence:
                    relationship_label = f"This host's default gateway {gateway_ip}"
                    relationship_evidence = f"The active OS interface reports {gateway_ip} as this host's default gateway."
                    relationship_origin = "detected"
                    relationship_confidence = "high"
                elif l2_evidence:
                    relationship_label = f"Same subnet as gateway {gateway_ip}"
                    relationship_evidence = (
                        "The device was present in the active interface's Layer 2 neighbor evidence; "
                        f"the OS reports {gateway_ip} as the default gateway."
                    )
                    relationship_origin = "detected"
                    relationship_confidence = "medium"
                else:
                    relationship_label = f"Same subnet as gateway {gateway_ip}"
                    relationship_evidence = (
                        f"The device IP shares the active subnet with gateway {gateway_ip}; "
                        "the device's own gateway is not observable."
                    )
                    relationship_origin = "inferred"
                    relationship_confidence = "low"
                rels.append(DeviceRelationshipItem(
                    relationship_type="SAME_GATEWAY",
                    label=relationship_label,
                    target_id=f"gateway:{gateway_ip}",
                    evidence=relationship_evidence,
                    origin=relationship_origin,
                    confidence=relationship_confidence,
                ))

        if is_current_profile and active_interface and device.interface_name == active_interface and not device.is_historical:
            rels.append(DeviceRelationshipItem(
                relationship_type="SAME_NETWORK_INTERFACE",
                label=f"Observed via interface {active_interface}",
                target_id=network_interface_node_id(active_profile_id or device.network_profile_id, active_interface),
                evidence=f"Local discovery observed this address through OS interface '{active_interface}'.",
                origin="detected",
                confidence="high",
            ))

        rels.append(DeviceRelationshipItem(
            relationship_type="SAME_NETWORK_PROFILE",
            label="Same network profile" if is_current_profile else "Different network profile",
            target_id=profile_node,
            evidence=f"Recorded under network profile {device.network_profile_id}.",
            confidence="high" if is_current_profile else "medium",
        ))

        if "ROUTER_REPORTED" in device.source_classifications:
            meta = router_metadata or {}
            ap_info = meta.get("access_point")
            evidence = "Listed as a connected client by the explicitly configured router/AP integration."
            target_id = f"gateway:{gateway_ip}" if gateway_ip else None
            if ap_info:
                evidence += f" Router telemetry reports access point '{ap_info}'."
                target_id = access_point_node_id(device.network_profile_id, str(ap_info))
            rels.append(DeviceRelationshipItem(
                relationship_type="ROUTER_REPORTED_CLIENT",
                label="Router-reported client" + (f" on AP {ap_info}" if ap_info else ""),
                target_id=target_id,
                evidence=evidence,
                origin="detected",
                confidence="high",
            ))

        if device.is_historical or device.historical_ips:
            rels.append(DeviceRelationshipItem(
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
            ))
        return rels

    def build_graph(
        self,
        devices: list[DiscoveredDeviceRecord],
        *,
        network_profile_id: str | None,
        subnet_cidr: str | None,
        gateway_ip: str | None,
        scope: DiscoveryScopeInfo | None = None,
        counts: DeviceStatusCounts | None = None,
        classification_counts: DeviceClassificationCounts | None = None,
        interface_type: str | None = None,
        router_metadata_by_device: dict[str, dict] | None = None,
    ) -> NetworkRelationshipGraphResponse:
        """Create stable node IDs and deduplicated edges; never infer physical cabling."""
        nodes: list[NetworkRelationshipNode] = []
        edges: list[NetworkRelationshipEdge] = []
        node_ids: set[str] = set()
        edge_ids: set[tuple[str, str, str]] = set()
        metadata = router_metadata_by_device or {}

        def add_node(node: NetworkRelationshipNode) -> None:
            if node.node_id not in node_ids:
                node_ids.add(node.node_id)
                nodes.append(node)

        def add_edge(edge: NetworkRelationshipEdge) -> None:
            key = (edge.source_id, edge.target_id, edge.relationship_type)
            if edge.source_id != edge.target_id and key not in edge_ids:
                edge_ids.add(key)
                edges.append(edge)

        profile_node = f"profile:{network_profile_id}" if network_profile_id else None
        subnet_node = f"subnet:{subnet_cidr}" if subnet_cidr else None
        if profile_node:
            add_node(NetworkRelationshipNode(
                node_id=profile_node, node_type="network_profile",
                label=scope.network_category if scope and scope.network_category else f"Network profile {network_profile_id}",
                network_profile_id=network_profile_id,
            ))
        if subnet_node:
            add_node(NetworkRelationshipNode(
                node_id=subnet_node, node_type="subnet", label=subnet_cidr or "Observed subnet",
            ))
        if profile_node and subnet_node:
            add_edge(NetworkRelationshipEdge(
                source_id=profile_node, target_id=subnet_node,
                relationship_type="PROFILE_HAS_OBSERVED_SUBNET",
                evidence=f"The active OS interface reports subnet {subnet_cidr} for this profile.",
                origin="detected", confidence="high",
            ))

        iface_node: str | None = None
        if network_profile_id and scope and scope.interface_name:
            iface_node = network_interface_node_id(network_profile_id, scope.interface_name)
            iface_label = scope.interface_name + (f" · {interface_type}" if interface_type else "")
            add_node(NetworkRelationshipNode(
                node_id=iface_node, node_type="network_interface", label=iface_label,
                ip_address=scope.local_ipv4, network_profile_id=network_profile_id,
                interface_name=scope.interface_name,
            ))
            if subnet_node:
                add_edge(NetworkRelationshipEdge(
                    source_id=iface_node, target_id=subnet_node,
                    relationship_type="INTERFACE_ON_SUBNET",
                    evidence=(
                        f"OS interface {scope.interface_name} has local address {scope.local_ipv4} "
                        f"and subnet mask {scope.subnet_mask}."
                    ),
                    origin="detected", confidence="high",
                ))

        gateway_record = next(
            (d for d in devices if d.is_gateway or (gateway_ip and d.ip_address == gateway_ip)),
            None,
        )
        gateway_node = gateway_record.device_id if gateway_record else (f"gateway:{gateway_ip}" if gateway_ip else None)

        # The gateway setting is real OS evidence. If no device row exists, this is a route
        # node with unknown reachability, not a fabricated online router.
        if gateway_ip and gateway_record is None:
            add_node(NetworkRelationshipNode(
                node_id=gateway_node or f"gateway:{gateway_ip}", node_type="gateway",
                label=f"Default gateway · {gateway_ip}", ip_address=gateway_ip,
                detection_classification=None, status="unknown",
            ))
        if subnet_node and gateway_node:
            add_edge(NetworkRelationshipEdge(
                source_id=subnet_node, target_id=gateway_node,
                relationship_type="DEFAULT_GATEWAY_FOR_SUBNET",
                evidence=(
                    f"Windows reports {gateway_ip} as the default gateway on interface "
                    f"{scope.interface_name if scope else 'unavailable'}."
                ),
                origin="detected", confidence="high",
            ))

        for device in devices:
            node_type = "local_host" if device.is_local_host else (
                "gateway" if (device.is_gateway or (gateway_ip and device.ip_address == gateway_ip)) else "device"
            )
            add_node(NetworkRelationshipNode(
                node_id=device.device_id,
                node_type=node_type,
                label=device.display_name or device.ip_address,
                ip_address=device.ip_address,
                ipv6_address=device.ipv6_address,
                mac_address=device.mac_address,
                status=device.status,
                detection_classification=device.detection_classification,
                display_name=device.display_name,
                manufacturer=device.manufacturer,
                manufacturer_origin=device.manufacturer_origin,
                device_type=device.device_type,
                device_type_origin=device.device_type_origin,
                operating_system=device.operating_system,
                os_origin=device.os_origin,
                network_profile_id=device.network_profile_id,
                interface_name=device.interface_name,
                gateway_relationship=device.gateway_relationship,
                discovery_sources=list(device.discovery_sources),
                source_classifications=list(device.source_classifications),
                confidence=device.confidence,
                first_seen_at=device.first_seen_at,
                last_seen_at=device.last_seen_at,
                is_gateway=device.is_gateway or (gateway_ip is not None and device.ip_address == gateway_ip),
                is_local_host=device.is_local_host,
                is_historical=device.is_historical,
                is_newly_discovered=device.is_newly_discovered,
                historical_ips=list(device.historical_ips),
                relationships=list(device.relationships),
            ))

        # Physical AP nodes exist only when the authorized router/AP integration reports one.
        ap_node_by_device: dict[str, str] = {}
        for device in devices:
            reported_ap = (metadata.get(device.device_id) or {}).get("access_point")
            if not reported_ap or "ROUTER_REPORTED" not in device.source_classifications:
                continue
            ap_id = access_point_node_id(device.network_profile_id, str(reported_ap))
            ap_node_by_device[device.device_id] = ap_id
            ap_mac = str(reported_ap) if _MAC_RE.fullmatch(str(reported_ap)) else None
            add_node(NetworkRelationshipNode(
                node_id=ap_id, node_type="access_point",
                label=f"Reported AP · {reported_ap}", mac_address=ap_mac,
                network_profile_id=device.network_profile_id,
            ))

        for device in devices:
            for relationship in device.relationships:
                rel_type = relationship.relationship_type
                if rel_type in {"IS_LOCAL_HOST", "IS_DEFAULT_GATEWAY", "SAME_NETWORK_PROFILE"}:
                    continue
                target = relationship.target_id
                if rel_type == "SAME_GATEWAY":
                    target = gateway_node
                elif rel_type == "ROUTER_REPORTED_CLIENT":
                    target = ap_node_by_device.get(device.device_id) or gateway_node or target
                elif rel_type == "SAME_NETWORK_INTERFACE":
                    target = iface_node or target
                elif rel_type == "SAME_OBSERVED_SUBNET":
                    target = subnet_node or target
                elif rel_type == "HISTORICAL_NETWORK_ASSOCIATION":
                    target = profile_node or target
                if not target or target not in node_ids:
                    continue
                add_edge(NetworkRelationshipEdge(
                    source_id=device.device_id,
                    target_id=target,
                    relationship_type=rel_type,
                    evidence=relationship.evidence,
                    origin=relationship.origin,
                    confidence=relationship.confidence,
                ))

        return NetworkRelationshipGraphResponse(
            network_profile_id=network_profile_id,
            subnet_cidr=subnet_cidr,
            gateway_ip=gateway_ip,
            scope=scope,
            counts=counts or DeviceStatusCounts(total=len(devices)),
            classification_counts=classification_counts or DeviceClassificationCounts(),
            nodes=nodes,
            edges=edges,
            timestamp=utc_now_iso(),
        )
