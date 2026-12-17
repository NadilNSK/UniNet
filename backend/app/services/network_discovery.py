"""Phase 03 – Safe Local Network Discovery Service (Windows-first).

Security & Accuracy Guarantees:
- Strictly restricted to the currently connected private RFC1918 IPv4 local subnet.
- Refuses public IP ranges, disconnected interfaces, and unconfirmed scan requests.
- Executes OS commands exclusively with `shell=False` argument lists and conservative timeouts.
- Combines passive Windows ARP table + IPv4 Neighbor Cache inspection with bounded ICMP
  availability checks and reverse DNS lookup.
- Never merges distinct MAC addresses solely because they share an IPv4 address.
- Never invents missing MAC addresses or hostnames, and never attributes human identity.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import re
import socket
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Callable, Iterable

from app.db.sqlite import (
    get_discovered_device,
    list_discovered_devices,
    list_discovery_scans,
    record_discovery_scan,
    sync_discovered_devices_batch,
    update_device_custom_name,
    update_device_name_intelligence,
)
from app.schemas.discovery import (
    DEVICE_INTELLIGENCE_PRIVACY_NOTICE,
    NAME_RESOLUTION_PRIORITY,
    VISIBILITY_AND_ACCURACY_NOTICE,
    DeviceIntelligenceResponse,
    DeviceNameMutationResponse,
    DeviceStatusCounts,
    DiscoveredDeviceRecord,
    DiscoveryDeviceDetailResponse,
    DiscoveryDevicesListResponse,
    DiscoveryHistoryResponse,
    DiscoveryScanRecord,
    DiscoveryScanResponse,
    DiscoveryScopeInfo,
    DiscoveryStatusResponse,
    GatewaySummary,
    NameCandidateRecord,
    NameResolutionAttemptRecord,
)
from app.services.device_intelligence import (
    DeviceNameResolutionService,
    MethodOutcome,
    MultiSourceResolutionResult,
)
from app.services.network_manager import (
    CommandResult,
    CommandRunner,
    NetworkServiceError,
    UnsupportedPlatformError,
    WindowsNetworkManagerService,
    default_command_runner,
    utc_now_iso,
)

RFC1918_PRIVATE_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

DEFAULT_MAX_PROBE_HOSTS = 24
HARD_MAX_PROBE_HOSTS = 64
DEFAULT_PING_TIMEOUT_MS = 350
DEFAULT_SCAN_TIMEOUT_SECONDS = 20.0
DEFAULT_DNS_TIMEOUT_SECONDS = 1.0
MAX_PING_WORKERS = 8

MAC_RAW_RE = re.compile(
    r"^([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]"
    r"([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})$"
)
ARP_INTERFACE_RE = re.compile(
    r"^Interface:\s*(\d{1,3}(?:\.\d{1,3}){3})\s*---", re.IGNORECASE
)
ARP_ENTRY_RE = re.compile(
    r"^(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9A-Fa-f:-]{17})\s+(\S+)",
)
NEIGHBOR_HEADER_RE = re.compile(r"^Interface\s+\d+\s*:\s*(.+)$", re.IGNORECASE)
NEIGHBOR_ENTRY_RE = re.compile(
    r"^(\d{1,3}(?:\.\d{1,3}){3})\s+(?:([0-9A-Fa-f:-]{17})\s+)?(\S+)$"
)
PING_TTL_RE = re.compile(r"\bTTL\s*=\s*\d+\b", re.IGNORECASE)


class DiscoveryConfirmationRequiredError(NetworkServiceError):
    status_code = 400


class DiscoveryUnavailableError(NetworkServiceError):
    status_code = 400


class DiscoveryScopeViolationError(NetworkServiceError):
    status_code = 403


class DiscoveryDeviceNotFoundError(NetworkServiceError):
    status_code = 404


class DiscoveryScanConflictError(NetworkServiceError):
    status_code = 409


class DiscoveryTimeoutError(NetworkServiceError):
    status_code = 504


def is_rfc1918_ipv4(addr: ipaddress.IPv4Address) -> bool:
    """Return True strictly for RFC1918 private local IPv4 addresses."""
    if (
        addr.is_loopback
        or addr.is_multicast
        or addr.is_link_local
        or addr.is_unspecified
        or addr == ipaddress.IPv4Address("255.255.255.255")
    ):
        return False
    return any(addr in net for net in RFC1918_PRIVATE_NETWORKS)


def validate_private_local_ipv4(ip_str: str) -> ipaddress.IPv4Address:
    """Validate that an IPv4 string is well-formed and within RFC1918 private local space."""
    if not ip_str or not isinstance(ip_str, str):
        raise DiscoveryUnavailableError("Local IPv4 address is unavailable.")
    try:
        addr = ipaddress.IPv4Address(ip_str.strip())
    except ipaddress.AddressValueError as exc:
        raise DiscoveryUnavailableError(
            f"Invalid IPv4 address '{ip_str}'."
        ) from exc

    if not is_rfc1918_ipv4(addr):
        raise DiscoveryScopeViolationError(
            f"IPv4 address '{addr}' is outside private RFC1918 local network ranges; scanning public, loopback, or link-local ranges is prohibited."
        )
    return addr


def calculate_local_subnet(
    local_ipv4: str, subnet_mask: str | None
) -> tuple[ipaddress.IPv4Network, int]:
    """Compute the active local IPv4 CIDR network and usable host count."""
    local_addr = validate_private_local_ipv4(local_ipv4)
    if not subnet_mask or not subnet_mask.strip():
        raise DiscoveryUnavailableError(
            "Subnet mask is unavailable on the active interface; cannot determine safe local discovery scope."
        )
    try:
        network = ipaddress.IPv4Network(
            f"{local_addr}/{subnet_mask.strip()}", strict=False
        )
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError) as exc:
        raise DiscoveryUnavailableError(
            f"Invalid subnet mask '{subnet_mask}' for local IPv4 '{local_addr}'."
        ) from exc

    if not any(network.subnet_of(priv) for priv in RFC1918_PRIVATE_NETWORKS):
        raise DiscoveryScopeViolationError(
            f"Calculated network '{network}' extends outside authorized RFC1918 private address space."
        )

    if network.prefixlen <= 30:
        usable_hosts = max(0, network.num_addresses - 2)
    elif network.prefixlen == 31:
        usable_hosts = 2
    else:
        usable_hosts = 1

    return network, usable_hosts


def normalize_mac_address(raw_mac: str | None) -> str | None:
    """Normalize a valid unicast MAC address to uppercase colon notation, or None if invalid."""
    if not raw_mac:
        return None
    match = MAC_RAW_RE.match(raw_mac.strip())
    if not match:
        return None
    octets = [part.upper() for part in match.groups()]
    normalized = ":".join(octets)
    if normalized in {"00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"}:
        return None
    first_byte = int(octets[0], 16)
    # Bit 0 == 1 denotes multicast/broadcast Layer-2 address, not a unicast host NIC
    if (first_byte & 0x01) != 0:
        return None
    return normalized


def is_locally_administered_mac(mac: str | None) -> bool:
    """Check IEEE 802 U/L bit (bit 1 of first octet) indicating locally administered / randomized MAC."""
    normalized = normalize_mac_address(mac)
    if not normalized:
        return False
    first_byte = int(normalized.split(":")[0], 16)
    return (first_byte & 0x02) != 0 and (first_byte & 0x01) == 0


def _is_usable_subnet_host(
    addr: ipaddress.IPv4Address, subnet: ipaddress.IPv4Network
) -> bool:
    if addr not in subnet or not is_rfc1918_ipv4(addr):
        return False
    if subnet.prefixlen <= 30 and addr in {
        subnet.network_address,
        subnet.broadcast_address,
    }:
        return False
    return True


def parse_windows_arp_table(
    output: str,
    *,
    interface_ipv4: str,
    subnet: ipaddress.IPv4Network,
) -> dict[str, dict]:
    """Parse `arp -a` output strictly for the active interface IPv4 and local subnet."""
    results: dict[str, dict] = {}
    current_iface_ip: str | None = None
    saw_interface_header = False

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        header_match = ARP_INTERFACE_RE.match(line)
        if header_match:
            saw_interface_header = True
            current_iface_ip = header_match.group(1)
            continue

        # Only parse entries under the active interface's ARP table
        if saw_interface_header and current_iface_ip != interface_ipv4:
            continue

        entry_match = ARP_ENTRY_RE.match(line)
        if not entry_match:
            continue

        ip_raw, mac_raw, arp_type = entry_match.groups()
        if arp_type.lower() == "invalid":
            continue

        try:
            addr = ipaddress.IPv4Address(ip_raw)
        except ipaddress.AddressValueError:
            continue

        if not _is_usable_subnet_host(addr, subnet):
            continue

        mac_norm = normalize_mac_address(mac_raw)
        if mac_norm is None:
            continue

        results[str(addr)] = {
            "ip_address": str(addr),
            "mac_address": mac_norm,
            "arp_type": arp_type.lower(),
        }

    return results


def parse_windows_neighbors(
    output: str,
    *,
    interface_name: str,
    subnet: ipaddress.IPv4Network,
) -> dict[str, dict]:
    """Parse `netsh interface ipv4 show neighbors` strictly for the active interface and subnet."""
    results: dict[str, dict] = {}
    in_target_interface = False
    target_lower = interface_name.strip().lower()

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("---"):
            continue

        hdr_match = NEIGHBOR_HEADER_RE.match(line)
        if hdr_match:
            in_target_interface = hdr_match.group(1).strip().lower() == target_lower
            continue

        if not in_target_interface:
            continue

        if line.lower().startswith("internet address"):
            continue

        entry_match = NEIGHBOR_ENTRY_RE.match(line)
        if not entry_match:
            continue

        ip_raw, mac_raw, state_raw = entry_match.groups()
        state_lower = state_raw.lower()
        if state_lower in {"unreachable", "incomplete"}:
            continue

        try:
            addr = ipaddress.IPv4Address(ip_raw)
        except ipaddress.AddressValueError:
            continue

        if not _is_usable_subnet_host(addr, subnet):
            continue

        mac_norm = normalize_mac_address(mac_raw)
        if mac_norm is None and state_lower not in {"reachable"}:
            continue

        results[str(addr)] = {
            "ip_address": str(addr),
            "mac_address": mac_norm,
            "neighbor_state": state_lower,
        }

    return results


def parse_windows_ping_reply(stdout: str, target_ip: str) -> bool:
    """Verify genuine ICMP echo reply (`Reply from <target_ip>: ... TTL=`) vs unreachable."""
    if not stdout:
        return False
    for line in stdout.splitlines():
        if target_ip in line and PING_TTL_RE.search(line):
            return True
    return False


def select_bounded_probe_targets(
    *,
    subnet: ipaddress.IPv4Network,
    local_ip: str,
    gateway_ip: str | None,
    cached_ips: Iterable[str],
    max_probe_hosts: int,
) -> list[str]:
    """Select a conservative, bounded list of local subnet IPv4 targets for ICMP checks."""
    cap = max(1, min(HARD_MAX_PROBE_HOSTS, max_probe_hosts))
    local_addr = ipaddress.IPv4Address(local_ip)
    targets: list[str] = []
    seen: set[str] = {str(local_addr)}

    def _try_add(candidate_str: str | None) -> None:
        if not candidate_str or len(targets) >= cap or candidate_str in seen:
            return
        try:
            addr = ipaddress.IPv4Address(candidate_str)
        except ipaddress.AddressValueError:
            return
        if _is_usable_subnet_host(addr, subnet):
            seen.add(str(addr))
            targets.append(str(addr))

    # 1) Prioritize Default Gateway
    _try_add(gateway_ip)

    # 2) Prioritize observed ARP / Neighbor Cache addresses
    for cached in sorted(set(cached_ips), key=lambda s: ipaddress.IPv4Address(s)):
        _try_add(cached)

    # 3) Fill remaining conservative budget with adjacent usable subnet hosts near local_ip
    if len(targets) < cap:
        local_int = int(local_addr)
        net_start = int(subnet.network_address) + (1 if subnet.prefixlen <= 30 else 0)
        net_end = int(subnet.broadcast_address) - (1 if subnet.prefixlen <= 30 else 0)

        # Also check low gateway-adjacent addresses (.1 .. .5)
        for low_int in range(net_start, min(net_end + 1, net_start + 5)):
            _try_add(str(ipaddress.IPv4Address(low_int)))
            if len(targets) >= cap:
                break

        delta = 1
        while len(targets) < cap and (
            local_int - delta >= net_start or local_int + delta <= net_end
        ):
            if local_int - delta >= net_start:
                _try_add(str(ipaddress.IPv4Address(local_int - delta)))
            if len(targets) < cap and local_int + delta <= net_end:
                _try_add(str(ipaddress.IPv4Address(local_int + delta)))
            delta += 1

    return targets


def default_reverse_dns_lookup(
    ip_str: str, timeout_seconds: float = DEFAULT_DNS_TIMEOUT_SECONDS
) -> str | None:
    """Perform a bounded reverse DNS lookup; returns None when unresolvable."""
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    future = pool.submit(socket.gethostbyaddr, ip_str)
    try:
        host, _, _ = future.result(timeout=max(0.05, timeout_seconds))
        cleaned = (host or "").strip().rstrip(".")
        if not cleaned or cleaned == ip_str:
            return None
        return cleaned
    except (
        concurrent.futures.TimeoutError,
        TimeoutError,
        socket.herror,
        socket.gaierror,
        OSError,
    ):
        return None
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def default_local_hostname_getter() -> str | None:
    try:
        name = socket.gethostname().strip()
        return name or None
    except OSError:
        return None


class WindowsNetworkDiscoveryService:
    """Safe, bounded local subnet device discovery service for UniNet Phase 03."""

    def __init__(
        self,
        *,
        network_service: WindowsNetworkManagerService,
        db_path: Path | None = None,
        command_runner: CommandRunner | None = None,
        platform_name: str | None = None,
        reverse_dns_resolver: Callable[[str], str | None] | None = None,
        local_hostname_getter: Callable[[], str | None] | None = None,
        name_resolution_service: DeviceNameResolutionService | None = None,
        default_max_probe_hosts: int = DEFAULT_MAX_PROBE_HOSTS,
        ping_timeout_ms: int = DEFAULT_PING_TIMEOUT_MS,
        scan_timeout_seconds: float = DEFAULT_SCAN_TIMEOUT_SECONDS,
    ) -> None:
        self._network_service = network_service
        self._db_path = db_path
        self._runner = command_runner or default_command_runner
        self._platform = platform_name or sys.platform
        self._reverse_dns = reverse_dns_resolver or default_reverse_dns_lookup
        self._local_hostname = local_hostname_getter or default_local_hostname_getter

        if name_resolution_service is not None:
            self._name_resolver = name_resolution_service
            self._use_multi_source_in_scan = True
        elif command_runner is not None:
            # Mocked OS command runner (Phase 03 tests): isolate external UDP sockets
            def _wrapped_rdns(ip_s: str, _mac: str | None, _t: float) -> MethodOutcome:
                resolved = self._reverse_dns(ip_s)
                if resolved:
                    return MethodOutcome(
                        status="resolved",
                        hostname=resolved,
                        detail="Resolved via reverse DNS resolver.",
                    )
                return MethodOutcome(status="not_found", detail="No PTR record.")

            def _mock_disabled(_ip: str, _mac: str | None, _t: float) -> MethodOutcome:
                return MethodOutcome(
                    status="unavailable",
                    detail="External multicast/NetBIOS socket disabled in mocked command test mode.",
                )

            self._name_resolver = DeviceNameResolutionService(
                reverse_dns_fn=_wrapped_rdns,
                mdns_fn=_mock_disabled,
                netbios_fn=_mock_disabled,
                llmnr_fn=_mock_disabled,
                cache_ttl_seconds=0.0,
            )
            self._use_multi_source_in_scan = False
        else:
            self._name_resolver = DeviceNameResolutionService()
            self._use_multi_source_in_scan = True

        self._default_max_probe_hosts = max(
            1, min(HARD_MAX_PROBE_HOSTS, default_max_probe_hosts)
        )
        self._ping_timeout_ms = max(100, min(2000, ping_timeout_ms))
        self._scan_timeout_seconds = max(0.05, scan_timeout_seconds)

        self._scan_lock = threading.Lock()
        self._scan_in_progress = False
        self._active_scan_id: str | None = None
        self._progress_percent = 0
        self._current_stage = "idle"

    def _ensure_windows(self) -> None:
        if self._platform != "win32":
            raise UnsupportedPlatformError(
                f"Network Discovery requires Windows (win32); current platform '{self._platform}' is not supported."
            )

    def _set_progress(self, percent: int, stage: str) -> None:
        self._progress_percent = max(0, min(100, percent))
        self._current_stage = stage

    def identify_active_scope(self) -> tuple[DiscoveryScopeInfo, ipaddress.IPv4Network | None]:
        """Resolve the active local network scope from Phase 02 Universal Network Detection."""
        self._ensure_windows()
        detection = self._network_service.get_universal_network_detection()

        if not detection.connected or detection.active_network is None:
            return (
                DiscoveryScopeInfo(
                    eligible=False,
                    eligibility_reason="No active network connection is currently established.",
                    max_probe_hosts_limit=self._default_max_probe_hosts,
                ),
                None,
            )

        active_prof = detection.active_network
        primary_iface = next(
            (i for i in detection.interfaces if i.name == active_prof.interface_name),
            None,
        )

        # Do not scan remote VPN overlay tunnels as a local Layer-2 broadcast domain
        if active_prof.connection_type == "VPN" or (primary_iface and primary_iface.is_vpn):
            return (
                DiscoveryScopeInfo(
                    eligible=False,
                    eligibility_reason="Active primary interface is a VPN tunnel; local LAN discovery is restricted to direct local subnets.",
                    network_profile_id=active_prof.network_id,
                    network_category=active_prof.network_category,
                    interface_name=active_prof.interface_name,
                    local_ipv4=primary_iface.ipv4_address if primary_iface else active_prof.local_ip,
                    max_probe_hosts_limit=self._default_max_probe_hosts,
                ),
                None,
            )

        local_ipv4 = (
            primary_iface.ipv4_address if primary_iface else active_prof.local_ip
        )
        subnet_mask = (
            primary_iface.subnet_mask if primary_iface else active_prof.subnet_mask
        )
        local_mac = normalize_mac_address(
            primary_iface.mac_address if primary_iface else None
        )
        gateway_ip = active_prof.gateway_address

        if not local_ipv4:
            return (
                DiscoveryScopeInfo(
                    eligible=False,
                    eligibility_reason="Active interface does not have an IPv4 address assigned.",
                    network_profile_id=active_prof.network_id,
                    network_category=active_prof.network_category,
                    ssid=active_prof.ssid,
                    interface_name=active_prof.interface_name,
                    max_probe_hosts_limit=self._default_max_probe_hosts,
                ),
                None,
            )

        try:
            subnet, usable_hosts = calculate_local_subnet(local_ipv4, subnet_mask)
        except (DiscoveryUnavailableError, DiscoveryScopeViolationError) as exc:
            return (
                DiscoveryScopeInfo(
                    eligible=False,
                    eligibility_reason=exc.message,
                    network_profile_id=active_prof.network_id,
                    network_category=active_prof.network_category,
                    ssid=active_prof.ssid,
                    interface_name=active_prof.interface_name,
                    local_ipv4=local_ipv4,
                    subnet_mask=subnet_mask,
                    max_probe_hosts_limit=self._default_max_probe_hosts,
                ),
                None,
            )

        # Validate gateway belongs to the same local subnet if reported
        gw_in_subnet: str | None = None
        gw_source: str | None = None
        if gateway_ip:
            try:
                gw_addr = ipaddress.IPv4Address(gateway_ip)
                if gw_addr in subnet:
                    gw_in_subnet = str(gw_addr)
                    gw_source = "os_ipconfig_default_gateway"
            except ipaddress.AddressValueError:
                gw_in_subnet = None

        return (
            DiscoveryScopeInfo(
                eligible=True,
                eligibility_reason=None,
                network_profile_id=active_prof.network_id,
                network_category=active_prof.network_category,
                ssid=active_prof.ssid,
                interface_name=active_prof.interface_name,
                local_ipv4=local_ipv4,
                local_mac=local_mac,
                subnet_mask=str(subnet.netmask),
                subnet_cidr=str(subnet),
                usable_host_count=usable_hosts,
                max_probe_hosts_limit=self._default_max_probe_hosts,
                default_gateway=gw_in_subnet,
                gateway_detection_source=gw_source,
            ),
            subnet,
        )

    @staticmethod
    def _to_device_record(row: dict) -> DiscoveredDeviceRecord:
        mac = row.get("mac_address")
        detected_hostname = row.get("detected_hostname") or row.get("hostname")
        custom_name = row.get("custom_device_name")
        hostname_source = row.get("hostname_source") or (
            "Reverse DNS" if detected_hostname else None
        )
        hostname_conf = row.get("hostname_confidence") or (
            "high" if detected_hostname else "none"
        )
        display_name = custom_name or detected_hostname
        effective_source = (
            "Manual"
            if custom_name
            else hostname_source
        )

        raw_avail_sources = list(row.get("available_name_sources", []))
        if hostname_source and hostname_source not in raw_avail_sources:
            raw_avail_sources.insert(0, hostname_source)
        if custom_name and "Manual" not in raw_avail_sources:
            raw_avail_sources.insert(0, "Manual")
        elif not custom_name:
            raw_avail_sources = [s for s in raw_avail_sources if s != "Manual"]

        raw_candidates = row.get("name_candidates", [])
        candidates = [
            c if isinstance(c, NameCandidateRecord) else NameCandidateRecord(**c)
            for c in raw_candidates
            if isinstance(c, (dict, NameCandidateRecord))
        ]
        if detected_hostname and hostname_source and not candidates:
            candidates = [
                NameCandidateRecord(
                    source=hostname_source,
                    hostname=detected_hostname,
                    confidence=hostname_conf if hostname_conf != "none" else "medium",
                )
            ]

        is_rand = bool(row.get("is_randomized_mac"))
        notes: list[str] = []

        if row.get("is_local_host"):
            notes.append("Identified directly from this computer's active OS network interface.")
        if row.get("is_gateway"):
            notes.append(
                f"Default gateway identified via {row.get('gateway_detection_source') or 'os_ipconfig_default_gateway'}."
            )
        if custom_name:
            notes.append(
                f"Display name '{custom_name}' is manually user-assigned (detected hostname: {detected_hostname or 'Unavailable'})."
            )
        if mac is None:
            notes.append("MAC address unavailable from local ARP/neighbor tables.")
        elif is_rand:
            notes.append(
                "Locally administered MAC bit (IEEE 802 U/L) set; may reflect OS Wi-Fi MAC randomization or virtual NIC."
            )
        if detected_hostname is None:
            notes.append("Hostname unresolvable across active local name resolution sources.")
        if row.get("previous_ip"):
            notes.append(
                f"Device IPv4 updated from previous address {row['previous_ip']} (matched by MAC on this network profile)."
            )
        notes.append("MAC addresses and hostnames do not prove a person's identity.")

        return DiscoveredDeviceRecord(
            device_id=row["device_id"],
            network_profile_id=row["network_profile_id"],
            ip_address=row["ip_address"],
            previous_ip=row.get("previous_ip"),
            mac_address=mac,
            mac_origin="discovered" if mac else "unavailable",
            is_randomized_mac=is_rand,
            randomized_mac_origin="inferred" if mac else "unavailable",
            hostname=detected_hostname,
            hostname_origin="discovered" if detected_hostname else "unavailable",
            display_name=display_name,
            effective_name_source=effective_source,
            detected_hostname=detected_hostname,
            hostname_source=hostname_source,
            custom_device_name=custom_name,
            hostname_confidence=hostname_conf,
            last_hostname_resolution_at=row.get("last_hostname_resolution_at"),
            available_name_sources=raw_avail_sources,
            name_candidates=candidates,
            interface_name=row["interface_name"],
            is_gateway=bool(row.get("is_gateway")),
            is_local_host=bool(row.get("is_local_host")),
            gateway_detection_source=row.get("gateway_detection_source"),
            discovery_source=row["discovery_source"],
            discovery_sources=row.get("discovery_sources", []),
            status=row["status"],
            first_seen_at=row["first_seen_at"],
            last_seen_at=row["last_seen_at"],
            last_availability_check_at=row.get("last_availability_check_at"),
            last_successful_check_at=row.get("last_successful_check_at"),
            accuracy_notes=notes,
        )

    @staticmethod
    def _sort_device_records(
        records: list[DiscoveredDeviceRecord],
    ) -> list[DiscoveredDeviceRecord]:
        status_rank = {"online": 0, "unknown": 1, "offline": 2}
        return sorted(
            records,
            key=lambda d: (
                0 if d.is_gateway else (1 if d.is_local_host else 2),
                status_rank.get(d.status, 3),
                ipaddress.IPv4Address(d.ip_address),
                d.device_id,
            ),
        )

    @staticmethod
    def _summarize_counts(records: list[DiscoveredDeviceRecord]) -> DeviceStatusCounts:
        online = sum(1 for r in records if r.status == "online")
        offline = sum(1 for r in records if r.status == "offline")
        unknown = sum(1 for r in records if r.status == "unknown")
        return DeviceStatusCounts(
            total=len(records),
            online=online,
            offline=offline,
            unknown=unknown,
        )

    @staticmethod
    def _build_gateway_summary(
        scope: DiscoveryScopeInfo, records: list[DiscoveredDeviceRecord]
    ) -> GatewaySummary:
        gw_ip = scope.default_gateway
        if not gw_ip:
            return GatewaySummary(
                gateway_ip=None,
                present_in_inventory=False,
                detection_source="unavailable",
            )
        gw_dev = next(
            (r for r in records if r.is_gateway or r.ip_address == gw_ip),
            None,
        )
        if gw_dev is None:
            return GatewaySummary(
                gateway_ip=gw_ip,
                present_in_inventory=False,
                detection_source=scope.gateway_detection_source
                or "os_ipconfig_default_gateway",
            )
        return GatewaySummary(
            gateway_ip=gw_ip,
            present_in_inventory=True,
            device_id=gw_dev.device_id,
            mac_address=gw_dev.mac_address,
            hostname=gw_dev.hostname,
            status=gw_dev.status,
            detection_source=gw_dev.gateway_detection_source
            or scope.gateway_detection_source
            or "os_ipconfig_default_gateway",
        )

    def get_discovery_status(self) -> DiscoveryStatusResponse:
        """Return active discovery scope, gateway info, live scan progress, and inventory summary."""
        scope, _ = self.identify_active_scope()
        profile_id = scope.network_profile_id

        raw_devices = (
            list_discovered_devices(self._db_path, network_profile_id=profile_id)
            if (self._db_path and profile_id)
            else []
        )
        records = self._sort_device_records(
            [self._to_device_record(r) for r in raw_devices]
        )
        counts = self._summarize_counts(records)
        gateway = self._build_gateway_summary(scope, records)

        recent_scans = (
            list_discovery_scans(
                self._db_path, network_profile_id=profile_id, limit=1
            )
            if (self._db_path and profile_id)
            else []
        )
        last_scan = (
            DiscoveryScanRecord(**recent_scans[0]) if recent_scans else None
        )

        return DiscoveryStatusResponse(
            scope=scope,
            gateway=gateway,
            scan_in_progress=self._scan_in_progress,
            active_scan_id=self._active_scan_id,
            progress_percent=self._progress_percent if self._scan_in_progress else 0,
            current_stage=self._current_stage if self._scan_in_progress else "idle",
            last_scan=last_scan,
            counts=counts,
            visibility_notice=VISIBILITY_AND_ACCURACY_NOTICE,
            timestamp=utc_now_iso(),
        )

    def _validate_requested_scope(
        self,
        *,
        scope: DiscoveryScopeInfo,
        subnet: ipaddress.IPv4Network | None,
        confirm_authorized_local_scan: bool,
        target_interface: str | None,
        target_subnet_cidr: str | None,
    ) -> ipaddress.IPv4Network:
        if not confirm_authorized_local_scan:
            raise DiscoveryConfirmationRequiredError(
                "Explicit user confirmation (`confirm_authorized_local_scan: true`) is required before starting a local network discovery scan."
            )

        if target_subnet_cidr:
            try:
                requested_net = ipaddress.IPv4Network(
                    target_subnet_cidr.strip(), strict=False
                )
            except ValueError as exc:
                raise DiscoveryUnavailableError(
                    f"Invalid requested subnet CIDR '{target_subnet_cidr}'."
                ) from exc

            if not any(
                requested_net.subnet_of(priv) for priv in RFC1918_PRIVATE_NETWORKS
            ):
                raise DiscoveryScopeViolationError(
                    f"Scanning public or non-RFC1918 IP range '{requested_net}' is strictly prohibited."
                )

            if subnet is not None and requested_net != subnet:
                raise DiscoveryScopeViolationError(
                    f"Requested subnet '{requested_net}' does not match the active local subnet '{subnet}'. Remote or cross-subnet scanning is prohibited."
                )

        if not scope.eligible or subnet is None:
            reason = (
                scope.eligibility_reason
                or "No eligible local IPv4 network is currently connected."
            )
            if "outside" in reason.lower() or "prohibited" in reason.lower():
                raise DiscoveryScopeViolationError(reason)
            raise DiscoveryUnavailableError(reason)

        if (
            target_interface
            and scope.interface_name
            and target_interface.strip().lower() != scope.interface_name.lower()
        ):
            raise DiscoveryScopeViolationError(
                f"Requested interface '{target_interface}' is not the active primary interface '{scope.interface_name}'. Unrelated interfaces are not scanned."
            )

        return subnet

    def _probe_single_icmp(self, target_ip: str) -> tuple[str, bool]:
        res: CommandResult = self._runner(
            [
                "ping",
                "-n",
                "1",
                "-w",
                str(self._ping_timeout_ms),
                target_ip,
            ]
        )
        alive = parse_windows_ping_reply(res.stdout, target_ip)
        return target_ip, alive

    def run_discovery_scan(
        self,
        *,
        confirm_authorized_local_scan: bool,
        target_interface: str | None = None,
        target_subnet_cidr: str | None = None,
        max_probe_hosts: int | None = None,
    ) -> DiscoveryScanResponse:
        """Execute a bounded, user-confirmed local subnet discovery scan."""
        scope, subnet = self.identify_active_scope()
        verified_subnet = self._validate_requested_scope(
            scope=scope,
            subnet=subnet,
            confirm_authorized_local_scan=confirm_authorized_local_scan,
            target_interface=target_interface,
            target_subnet_cidr=target_subnet_cidr,
        )

        if not self._scan_lock.acquire(blocking=False):
            raise DiscoveryScanConflictError(
                "A local network discovery scan is already in progress."
            )

        scan_id = f"scan-{uuid.uuid4().hex[:12]}"
        started_at = utc_now_iso()
        start_mono = time.monotonic()
        deadline = start_mono + self._scan_timeout_seconds
        warnings: list[str] = []
        probe_limit = max(
            1,
            min(
                HARD_MAX_PROBE_HOSTS,
                max_probe_hosts or self._default_max_probe_hosts,
            ),
        )

        assert scope.network_profile_id is not None
        assert scope.interface_name is not None
        assert scope.local_ipv4 is not None

        try:
            self._scan_in_progress = True
            self._active_scan_id = scan_id
            self._set_progress(10, "initializing_scan_record")

            if self._db_path:
                record_discovery_scan(
                    self._db_path,
                    scan_id=scan_id,
                    network_profile_id=scope.network_profile_id,
                    interface_name=scope.interface_name,
                    local_ip=scope.local_ipv4,
                    subnet_cidr=str(verified_subnet),
                    gateway_ip=scope.default_gateway,
                    status="running",
                    started_at=started_at,
                    completed_at=None,
                    duration_ms=None,
                    probed_count=0,
                    discovered_count=0,
                    online_count=0,
                    offline_count=0,
                    unknown_count=0,
                    warnings=[],
                )

            def _check_deadline(stage_label: str) -> None:
                if time.monotonic() > deadline:
                    raise DiscoveryTimeoutError(
                        f"Discovery scan timed out during '{stage_label}' (limit: {self._scan_timeout_seconds}s)."
                    )

            # Stage 1: Passive ARP & Neighbor Cache Inspection
            self._set_progress(25, "inspecting_arp_and_neighbor_cache")
            _check_deadline("arp_inspection")

            arp_res = self._runner(["arp", "-a", "-N", scope.local_ipv4])
            if arp_res.returncode != 0 or not arp_res.stdout.strip():
                arp_res = self._runner(["arp", "-a"])
            arp_entries = parse_windows_arp_table(
                arp_res.stdout,
                interface_ipv4=scope.local_ipv4,
                subnet=verified_subnet,
            )

            _check_deadline("neighbor_cache_inspection")
            neigh_res = self._runner(
                ["netsh", "interface", "ipv4", "show", "neighbors"]
            )
            neighbor_entries = (
                parse_windows_neighbors(
                    neigh_res.stdout,
                    interface_name=scope.interface_name,
                    subnet=verified_subnet,
                )
                if neigh_res.returncode == 0
                else {}
            )

            # Stage 2: Bounded ICMP Availability Checks within active subnet
            self._set_progress(50, "probing_bounded_local_hosts")
            _check_deadline("icmp_target_selection")

            cached_candidate_ips = set(arp_entries.keys()) | set(
                neighbor_entries.keys()
            )
            probe_targets = select_bounded_probe_targets(
                subnet=verified_subnet,
                local_ip=scope.local_ipv4,
                gateway_ip=scope.default_gateway,
                cached_ips=cached_candidate_ips,
                max_probe_hosts=probe_limit,
            )

            if scope.usable_host_count > len(probe_targets) + 1:
                warnings.append(
                    f"Subnet {verified_subnet} contains {scope.usable_host_count} usable addresses; "
                    f"active ICMP checks were conservatively capped at {len(probe_targets)} targets alongside full passive ARP/neighbor cache inspection."
                )

            icmp_alive: dict[str, bool] = {}
            remaining_time = deadline - time.monotonic()
            if remaining_time <= 0:
                raise DiscoveryTimeoutError(
                    f"Discovery scan timed out before ICMP availability checks (limit: {self._scan_timeout_seconds}s)."
                )

            if probe_targets:
                with concurrent.futures.ThreadPoolExecutor(
                    max_workers=min(MAX_PING_WORKERS, len(probe_targets))
                ) as pool:
                    future_to_ip = {
                        pool.submit(self._probe_single_icmp, ip): ip
                        for ip in probe_targets
                    }
                    done, not_done = concurrent.futures.wait(
                        future_to_ip.keys(), timeout=max(0.05, remaining_time)
                    )
                    if not_done:
                        for pending in not_done:
                            pending.cancel()
                        raise DiscoveryTimeoutError(
                            f"Discovery scan timed out during bounded ICMP checks (limit: {self._scan_timeout_seconds}s)."
                        )
                    for fut in done:
                        target_ip, is_up = fut.result()
                        icmp_alive[target_ip] = is_up

            # Stage 3: Refresh ARP table post-ICMP so newly answered hosts yield MAC addresses
            self._set_progress(75, "refreshing_post_probe_arp_and_dns")
            _check_deadline("post_probe_arp_refresh")

            arp_after = self._runner(["arp", "-a", "-N", scope.local_ipv4])
            if arp_after.returncode != 0 or not arp_after.stdout.strip():
                arp_after = self._runner(["arp", "-a"])
            arp_entries.update(
                parse_windows_arp_table(
                    arp_after.stdout,
                    interface_ipv4=scope.local_ipv4,
                    subnet=verified_subnet,
                )
            )

            # Assemble unique observed endpoints within active subnet
            scan_now = utc_now_iso()
            candidate_ips: set[str] = {scope.local_ipv4}
            candidate_ips |= set(arp_entries.keys())
            candidate_ips |= set(neighbor_entries.keys())
            candidate_ips |= {ip for ip, alive in icmp_alive.items() if alive}
            if scope.default_gateway:
                candidate_ips.add(scope.default_gateway)

            sorted_candidates = sorted(
                candidate_ips, key=lambda s: ipaddress.IPv4Address(s)
            )
            remote_targets: list[tuple[str, str | None]] = []
            for ip_s in sorted_candidates:
                if ip_s == scope.local_ipv4:
                    continue
                cand_mac = (arp_entries.get(ip_s) or {}).get("mac_address") or (
                    neighbor_entries.get(ip_s) or {}
                ).get("mac_address")
                remote_targets.append((ip_s, cand_mac))

            multi_results: dict[str, MultiSourceResolutionResult] = {}
            resolved_hostnames: dict[str, str | None] = {}

            if remote_targets:
                _check_deadline("reverse_dns_resolution")
                dns_remaining = max(0.05, deadline - time.monotonic())
                if self._use_multi_source_in_scan:
                    # Non-blocking bounded multi-source resolution across discovered targets
                    multi_results = self._name_resolver.resolve_batch(
                        remote_targets,
                        local_interface_ip=scope.local_ipv4,
                        total_budget_seconds=min(4.0, dns_remaining),
                    )
                else:
                    def _safe_resolve_remote_hostname(
                        target_ip: str,
                    ) -> tuple[str, str | None]:
                        try:
                            return target_ip, self._reverse_dns(target_ip)
                        except (
                            concurrent.futures.TimeoutError,
                            TimeoutError,
                            socket.herror,
                            socket.gaierror,
                            OSError,
                        ):
                            return target_ip, None

                    dns_pool = concurrent.futures.ThreadPoolExecutor(
                        max_workers=min(MAX_PING_WORKERS, len(remote_targets))
                    )
                    try:
                        dns_futures = {
                            dns_pool.submit(_safe_resolve_remote_hostname, ip_s): ip_s
                            for ip_s, _ in remote_targets
                        }
                        done_dns, not_done_dns = concurrent.futures.wait(
                            dns_futures.keys(), timeout=dns_remaining
                        )
                        if not_done_dns:
                            for pending in not_done_dns:
                                pending.cancel()
                            raise DiscoveryTimeoutError(
                                f"Discovery scan timed out during reverse DNS resolution (limit: {self._scan_timeout_seconds}s)."
                            )
                        for fut in done_dns:
                            r_ip, r_host = fut.result()
                            resolved_hostnames[r_ip] = r_host
                    finally:
                        dns_pool.shutdown(wait=False, cancel_futures=True)

            try:
                local_host_name = self._local_hostname()
            except OSError:
                local_host_name = None

            observations: list[dict] = []
            for ip_str in sorted_candidates:
                _check_deadline("assembling_observations")
                is_local = ip_str == scope.local_ipv4
                is_gw = bool(
                    scope.default_gateway and ip_str == scope.default_gateway
                )
                arp_item = arp_entries.get(ip_str)
                neigh_item = neighbor_entries.get(ip_str)
                ping_checked = ip_str in icmp_alive
                ping_ok = icmp_alive.get(ip_str, False)

                mac: str | None
                if is_local:
                    mac = scope.local_mac
                else:
                    mac = (arp_item or {}).get("mac_address") or (
                        neigh_item or {}
                    ).get("mac_address")

                sources: list[str] = []
                if is_local:
                    sources.append("local_interface")
                if is_gw:
                    sources.append("os_gateway_config")
                if arp_item:
                    sources.append("arp_cache")
                if neigh_item:
                    sources.append("neighbor_cache")
                if ping_ok:
                    sources.append("icmp_probe")

                if not sources:
                    continue

                neigh_state = (neigh_item or {}).get("neighbor_state")
                if is_local or ping_ok or neigh_state == "reachable":
                    dev_status = "online"
                else:
                    dev_status = "unknown"

                det_source: str | None = None
                det_conf: str = "none"
                avail_name_sources: list[str] = []
                name_candidates_payload: list[dict] = []
                attempts_payload: list[dict] = []
                last_res_at: str | None = scan_now

                if is_local:
                    hostname = local_host_name
                    if hostname:
                        det_source = "Reverse DNS"
                        det_conf = "high"
                        avail_name_sources = ["Reverse DNS"]
                        name_candidates_payload = [
                            {
                                "source": "Reverse DNS",
                                "hostname": hostname,
                                "confidence": "high",
                            }
                        ]
                elif ip_str in multi_results:
                    m_res = multi_results[ip_str]
                    hostname = m_res.detected_hostname
                    det_source = m_res.hostname_source
                    det_conf = m_res.hostname_confidence
                    avail_name_sources = list(m_res.available_name_sources)
                    name_candidates_payload = [
                        c.model_dump() for c in m_res.name_candidates
                    ]
                    attempts_payload = [
                        a.model_dump() for a in m_res.resolution_attempts
                    ]
                    last_res_at = m_res.resolved_at
                else:
                    hostname = resolved_hostnames.get(ip_str)
                    if hostname:
                        det_source = "Reverse DNS"
                        det_conf = "high"
                        avail_name_sources = ["Reverse DNS"]
                        name_candidates_payload = [
                            {
                                "source": "Reverse DNS",
                                "hostname": hostname,
                                "confidence": "high",
                            }
                        ]

                gw_det_source: str | None = None
                if is_gw:
                    if arp_item or ping_ok or neigh_item:
                        gw_det_source = (
                            "os_ipconfig_default_gateway+layer2_or_icmp_verified"
                        )
                    else:
                        gw_det_source = "os_ipconfig_default_gateway"

                observations.append(
                    {
                        "ip_address": ip_str,
                        "mac_address": mac,
                        "is_randomized_mac": is_locally_administered_mac(mac),
                        "hostname": hostname,
                        "detected_hostname": hostname,
                        "hostname_source": det_source,
                        "hostname_confidence": det_conf,
                        "last_hostname_resolution_at": last_res_at,
                        "available_name_sources": avail_name_sources,
                        "name_candidates": name_candidates_payload,
                        "resolution_attempts": attempts_payload,
                        "is_gateway": is_gw,
                        "is_local_host": is_local,
                        "gateway_detection_source": gw_det_source,
                        "discovery_source": sources[0],
                        "discovery_sources": sources,
                        "status": dev_status,
                        "last_availability_check_at": (
                            scan_now if (is_local or ping_checked or neigh_item) else None
                        ),
                        "last_successful_check_at": (
                            scan_now if dev_status == "online" else None
                        ),
                    }
                )

            # Stage 4: Persist Device Inventory & Scan History in SQLite
            self._set_progress(90, "persisting_device_inventory")
            if self._db_path:
                persisted_rows = sync_discovered_devices_batch(
                    self._db_path,
                    network_profile_id=scope.network_profile_id,
                    interface_name=scope.interface_name,
                    gateway_ip=scope.default_gateway,
                    observations=observations,
                    scan_timestamp=scan_now,
                )
            else:
                persisted_rows = [
                    {
                        "device_id": f"dev-{idx}",
                        "network_profile_id": scope.network_profile_id,
                        "interface_name": scope.interface_name,
                        "previous_ip": None,
                        "first_seen_at": scan_now,
                        "last_seen_at": scan_now,
                        **obs,
                    }
                    for idx, obs in enumerate(observations, start=1)
                ]

            records = self._sort_device_records(
                [self._to_device_record(r) for r in persisted_rows]
            )
            counts = self._summarize_counts(records)
            gateway_summary = self._build_gateway_summary(scope, records)

            completed_at = utc_now_iso()
            duration_ms = max(1, int(round((time.monotonic() - start_mono) * 1000)))

            scan_record = DiscoveryScanRecord(
                scan_id=scan_id,
                network_profile_id=scope.network_profile_id,
                interface_name=scope.interface_name,
                local_ip=scope.local_ipv4,
                subnet_cidr=str(verified_subnet),
                gateway_ip=scope.default_gateway,
                status="completed",
                started_at=started_at,
                completed_at=completed_at,
                duration_ms=duration_ms,
                probed_count=len(probe_targets),
                discovered_count=len(observations),
                online_count=counts.online,
                offline_count=counts.offline,
                unknown_count=counts.unknown,
                warnings=warnings,
            )

            if self._db_path:
                record_discovery_scan(
                    self._db_path,
                    **scan_record.model_dump(),
                )

            self._set_progress(100, "completed")
            return DiscoveryScanResponse(
                success=True,
                scan=scan_record,
                scope=scope,
                gateway=gateway_summary,
                counts=counts,
                devices=records,
                visibility_notice=VISIBILITY_AND_ACCURACY_NOTICE,
                timestamp=completed_at,
            )

        except DiscoveryTimeoutError as exc:
            completed_at = utc_now_iso()
            duration_ms = max(1, int(round((time.monotonic() - start_mono) * 1000)))
            if self._db_path:
                record_discovery_scan(
                    self._db_path,
                    scan_id=scan_id,
                    network_profile_id=scope.network_profile_id,
                    interface_name=scope.interface_name,
                    local_ip=scope.local_ipv4,
                    subnet_cidr=str(verified_subnet),
                    gateway_ip=scope.default_gateway,
                    status="timed_out",
                    started_at=started_at,
                    completed_at=completed_at,
                    duration_ms=duration_ms,
                    probed_count=0,
                    discovered_count=0,
                    online_count=0,
                    offline_count=0,
                    unknown_count=0,
                    warnings=[exc.message],
                )
            raise
        except Exception as exc:
            completed_at = utc_now_iso()
            duration_ms = max(1, int(round((time.monotonic() - start_mono) * 1000)))
            if self._db_path:
                record_discovery_scan(
                    self._db_path,
                    scan_id=scan_id,
                    network_profile_id=scope.network_profile_id,
                    interface_name=scope.interface_name,
                    local_ip=scope.local_ipv4,
                    subnet_cidr=str(verified_subnet),
                    gateway_ip=scope.default_gateway,
                    status="failed",
                    started_at=started_at,
                    completed_at=completed_at,
                    duration_ms=duration_ms,
                    probed_count=0,
                    discovered_count=0,
                    online_count=0,
                    offline_count=0,
                    unknown_count=0,
                    warnings=[str(exc)],
                )
            raise
        finally:
            self._scan_in_progress = False
            self._active_scan_id = None
            self._set_progress(0, "idle")
            self._scan_lock.release()

    def list_devices(
        self,
        *,
        network_profile_id: str | None = None,
        status_filter: str | None = None,
        role_filter: str | None = None,
        search: str | None = None,
    ) -> DiscoveryDevicesListResponse:
        """Return discovered devices for the active (or specified) network profile with filtering."""
        scope, _ = self.identify_active_scope()
        target_profile = network_profile_id or scope.network_profile_id

        raw_rows = (
            list_discovered_devices(
                self._db_path, network_profile_id=target_profile
            )
            if (self._db_path and target_profile)
            else []
        )
        all_records = self._sort_device_records(
            [self._to_device_record(r) for r in raw_rows]
        )
        overall_counts = self._summarize_counts(all_records)
        gateway_summary = self._build_gateway_summary(scope, all_records)

        filtered = all_records
        if status_filter and status_filter.lower() != "all":
            st = status_filter.strip().lower()
            filtered = [d for d in filtered if d.status == st]

        if role_filter and role_filter.lower() != "all":
            rf = role_filter.strip().lower()
            if rf == "gateway":
                filtered = [d for d in filtered if d.is_gateway]
            elif rf == "local":
                filtered = [d for d in filtered if d.is_local_host]
            elif rf == "peer":
                filtered = [
                    d for d in filtered if not d.is_gateway and not d.is_local_host
                ]

        if search and search.strip():
            q = search.strip().lower()
            filtered = [
                d
                for d in filtered
                if q in d.ip_address.lower()
                or (d.mac_address and q in d.mac_address.lower())
                or (d.hostname and q in d.hostname.lower())
                or (d.custom_device_name and q in d.custom_device_name.lower())
                or (d.display_name and q in d.display_name.lower())
                or q in d.discovery_source.lower()
                or any(q in s.lower() for s in d.discovery_sources)
                or any(q in ns.lower() for ns in d.available_name_sources)
            ]

        return DiscoveryDevicesListResponse(
            network_profile_id=target_profile,
            gateway=gateway_summary,
            counts=overall_counts,
            filtered_count=len(filtered),
            devices=filtered,
            visibility_notice=VISIBILITY_AND_ACCURACY_NOTICE,
            timestamp=utc_now_iso(),
        )

    def get_device_detail(self, device_id: str) -> DiscoveryDeviceDetailResponse:
        """Retrieve a single discovered device record by ID."""
        self._ensure_windows()
        row = (
            get_discovered_device(self._db_path, device_id)
            if self._db_path
            else None
        )
        if row is None:
            raise DiscoveryDeviceNotFoundError(
                f"Discovered device '{device_id}' was not found."
            )
        return DiscoveryDeviceDetailResponse(
            device=self._to_device_record(row),
            visibility_notice=VISIBILITY_AND_ACCURACY_NOTICE,
            timestamp=utc_now_iso(),
        )

    def get_scan_history(
        self,
        *,
        network_profile_id: str | None = None,
        limit: int = 20,
    ) -> DiscoveryHistoryResponse:
        """Return historical discovery scan summaries."""
        self._ensure_windows()
        rows = (
            list_discovery_scans(
                self._db_path,
                network_profile_id=network_profile_id,
                limit=limit,
            )
            if self._db_path
            else []
        )
        scans = [DiscoveryScanRecord(**r) for r in rows]
        return DiscoveryHistoryResponse(
            count=len(scans),
            scans=scans,
            timestamp=utc_now_iso(),
        )

    # -------------------------------------------------------------------------
    # Phase 04 – Device Intelligence & Multi-Source Name Resolution Actions
    # -------------------------------------------------------------------------

    def _build_intelligence_response(self, row: dict) -> DeviceIntelligenceResponse:
        device_rec = self._to_device_record(row)
        raw_attempts = row.get("resolution_attempts", [])
        attempts = [
            a
            if isinstance(a, NameResolutionAttemptRecord)
            else NameResolutionAttemptRecord(**a)
            for a in raw_attempts
            if isinstance(a, (dict, NameResolutionAttemptRecord))
        ]
        return DeviceIntelligenceResponse(
            device=device_rec,
            display_name=device_rec.display_name,
            effective_name_source=device_rec.effective_name_source,
            detected_hostname=device_rec.detected_hostname,
            hostname_source=device_rec.hostname_source,
            custom_device_name=device_rec.custom_device_name,
            hostname_confidence=device_rec.hostname_confidence,
            last_hostname_resolution_at=device_rec.last_hostname_resolution_at,
            available_name_sources=device_rec.available_name_sources,
            name_candidates=device_rec.name_candidates,
            resolution_attempts=attempts,
            resolution_priority=list(NAME_RESOLUTION_PRIORITY),
            dhcp_integration=self._name_resolver.get_dhcp_integration_status(),
            privacy_notice=DEVICE_INTELLIGENCE_PRIVACY_NOTICE,
            timestamp=utc_now_iso(),
        )

    def get_device_intelligence(self, device_id: str) -> DeviceIntelligenceResponse:
        """Return complete multi-source name attribution and attempt history for a device."""
        self._ensure_windows()
        row = (
            get_discovered_device(self._db_path, device_id)
            if self._db_path
            else None
        )
        if row is None:
            raise DiscoveryDeviceNotFoundError(
                f"Discovered device '{device_id}' was not found."
            )
        return self._build_intelligence_response(row)

    def resolve_device_name_by_id(
        self,
        device_id: str,
        *,
        force_refresh: bool = True,
    ) -> DeviceIntelligenceResponse:
        """Run bounded multi-source name resolution for an authorized local subnet device."""
        scope, subnet = self.identify_active_scope()
        row = (
            get_discovered_device(self._db_path, device_id)
            if self._db_path
            else None
        )
        if row is None:
            raise DiscoveryDeviceNotFoundError(
                f"Discovered device '{device_id}' was not found."
            )

        if not scope.eligible or subnet is None:
            raise DiscoveryUnavailableError(
                scope.eligibility_reason
                or "No eligible local IPv4 network is currently connected."
            )

        try:
            target_addr = ipaddress.IPv4Address(row["ip_address"])
        except ipaddress.AddressValueError as exc:
            raise DiscoveryUnavailableError(
                f"Invalid device IPv4 address '{row['ip_address']}'."
            ) from exc

        if (
            row["network_profile_id"] != scope.network_profile_id
            or not _is_usable_subnet_host(target_addr, subnet)
        ):
            raise DiscoveryScopeViolationError(
                f"Device '{row['ip_address']}' belongs to a different or out-of-scope network; "
                "name resolution queries are strictly restricted to the currently connected local subnet."
            )

        res = self._name_resolver.resolve_device_name(
            ip_address=row["ip_address"],
            mac_address=row.get("mac_address"),
            local_interface_ip=scope.local_ipv4,
            force_refresh=force_refresh,
        )

        det_host = res.detected_hostname
        det_src = res.hostname_source
        det_conf = res.hostname_confidence
        avail_sources = list(res.available_name_sources)
        candidates = [c.model_dump() for c in res.name_candidates]
        attempts = [a.model_dump() for a in res.resolution_attempts]

        # Ensure local computer's own OS hostname remains available if PTR is absent
        if row.get("is_local_host") and not det_host:
            local_name = self._local_hostname()
            if local_name:
                det_host = local_name
                det_src = "Reverse DNS"
                det_conf = "high"
                if "Reverse DNS" not in avail_sources:
                    avail_sources.insert(0, "Reverse DNS")
                candidates.insert(
                    0,
                    {
                        "source": "Reverse DNS",
                        "hostname": local_name,
                        "confidence": "high",
                    },
                )

        if self._db_path:
            updated_row = update_device_name_intelligence(
                self._db_path,
                device_id=device_id,
                detected_hostname=det_host,
                hostname_source=det_src,
                hostname_confidence=det_conf,
                last_hostname_resolution_at=res.resolved_at,
                available_name_sources=avail_sources,
                name_candidates=candidates,
                resolution_attempts=attempts,
            )
        else:
            updated_row = dict(row)

        if updated_row is None:
            raise DiscoveryDeviceNotFoundError(
                f"Discovered device '{device_id}' could not be updated."
            )
        return self._build_intelligence_response(updated_row)

    def set_custom_device_name(
        self,
        device_id: str,
        *,
        custom_name: str,
    ) -> DeviceNameMutationResponse:
        """Assign or update a manual custom device name without altering detected_hostname."""
        self._ensure_windows()
        if not self._db_path:
            raise DiscoveryUnavailableError("Device inventory database is not configured.")

        updated = update_device_custom_name(
            self._db_path,
            device_id=device_id,
            custom_device_name=custom_name,
        )
        if updated is None:
            raise DiscoveryDeviceNotFoundError(
                f"Discovered device '{device_id}' was not found."
            )
        record = self._to_device_record(updated)
        return DeviceNameMutationResponse(
            success=True,
            message=f"Saved custom name '{custom_name}' for device {record.ip_address}.",
            device=record,
            timestamp=utc_now_iso(),
        )

    def clear_custom_device_name(self, device_id: str) -> DeviceNameMutationResponse:
        """Remove a manual custom device name, reverting display priority to detected_hostname."""
        self._ensure_windows()
        if not self._db_path:
            raise DiscoveryUnavailableError("Device inventory database is not configured.")

        updated = update_device_custom_name(
            self._db_path,
            device_id=device_id,
            custom_device_name=None,
        )
        if updated is None:
            raise DiscoveryDeviceNotFoundError(
                f"Discovered device '{device_id}' was not found."
            )
        record = self._to_device_record(updated)
        return DeviceNameMutationResponse(
            success=True,
            message=f"Cleared custom name for device {record.ip_address}.",
            device=record,
            timestamp=utc_now_iso(),
        )
