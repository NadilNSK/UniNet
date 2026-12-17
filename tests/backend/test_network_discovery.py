"""Mocked Pytest suite for Phase 03 – Network Discovery.

Covers all 14 required test scenarios without executing any live network scan:
1. Subnet calculation
2. Gateway identification
3. ARP parsing (multi-interface, multicast/broadcast filtering)
4. IPv4 validation (RFC1918 enforcement)
5. Empty discovery results
6. Multiple discovered devices (online, unknown, randomized MAC, filtering, detail)
7. Duplicate observations
8. IP changes & non-merging of distinct MACs sharing an IP
9. MAC address unavailability
10. Hostname resolution failure
11. Scan timeout (504 + timed_out history record)
12. Scan scope restrictions (public IP, remote subnet, unrelated interface, VPN)
13. Database persistence across service instances
14. Unauthorized / unconfirmed or invalid scan requests
"""

from __future__ import annotations

import ipaddress
import socket
import time
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from app.core.config import DEFAULT_SCHEMA_PATH, Settings
from app.main import create_app
from app.services.network_discovery import (
    DiscoveryScopeViolationError,
    DiscoveryUnavailableError,
    WindowsNetworkDiscoveryService,
    calculate_local_subnet,
    default_reverse_dns_lookup,
    is_locally_administered_mac,
    normalize_mac_address,
    parse_windows_arp_table,
    parse_windows_ipv6_neighbors,
    validate_private_local_ipv4,
)
from app.services.network_manager import CommandResult, WindowsNetworkManagerService

IPCONFIG_LAN_24 = """
Windows IP Configuration


Ethernet adapter Ethernet:

   Description . . . . . . . . . . . : Intel(R) Ethernet Connection I219-V
   Physical Address. . . . . . . . . : AA-BB-CC-00-00-01
   IPv4 Address. . . . . . . . . . . : 192.168.10.10(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 192.168.10.1
   DNS Servers . . . . . . . . . . . : 192.168.10.1

Unknown adapter OpenVPN:

   Description . . . . . . . . . . . : TAP-Windows Adapter V9 for OpenVPN Connect
   Physical Address. . . . . . . . . : 00-FF-99-88-77-66
   IPv4 Address. . . . . . . . . . . : 10.98.0.7(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.248
"""

IPCONFIG_PUBLIC_IP = """
Windows IP Configuration


Ethernet adapter WAN0:

   Description . . . . . . . . . . . : Public Uplink NIC
   Physical Address. . . . . . . . . : AA-BB-CC-00-00-99
   IPv4 Address. . . . . . . . . . . : 8.8.8.45(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 8.8.8.1
"""

IPCONFIG_DISCONNECTED = """
Windows IP Configuration


Ethernet adapter Ethernet:

   Media State . . . . . . . . . . . : Media disconnected
   Description . . . . . . . . . . . : Intel(R) Ethernet Connection I219-V
"""

ARP_MULTI_INTERFACE = """
Interface: 10.98.0.7 --- 0x9
  Internet Address      Physical Address      Type
  10.98.0.1             00-ff-11-22-33-44     dynamic

Interface: 192.168.10.10 --- 0x12
  Internet Address      Physical Address      Type
  192.168.10.1          70-db-98-11-22-33     dynamic
  192.168.10.25         dc-a6-32-44-55-66     dynamic
  192.168.10.30         02-aa-bb-cc-dd-ee     dynamic
  192.168.10.255        ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
  10.99.99.99           12-34-56-78-9a-bc     dynamic
"""

NEIGHBORS_OUTPUT = """
Interface 18: Ethernet

Internet Address                              Physical Address   Type
--------------------------------------------  -----------------  -----------
192.168.10.1                                  70-db-98-11-22-33  Reachable
192.168.10.25                                 dc-a6-32-44-55-66  Stale
192.168.10.99                                 00-00-00-00-00-00  Unreachable
"""


class FakeDiscoveryCommandRunner:
    """Deterministic mock OS command runner for ipconfig, netsh, arp, and ping."""

    def __init__(self) -> None:
        self.ipconfig_out = IPCONFIG_LAN_24
        self.wlan_out = "There is no wireless interface on the system.\n"
        self.arp_out = ARP_MULTI_INTERFACE
        self.neighbors_out = NEIGHBORS_OUTPUT
        self.icmp_responders: set[str] = {"192.168.10.1", "192.168.10.25"}
        self.artificial_delay_seconds: float = 0.0
        self.pinged_ips: list[str] = []

    def __call__(self, args: list[str]) -> CommandResult:
        if self.artificial_delay_seconds > 0:
            time.sleep(self.artificial_delay_seconds)

        if args == ["ipconfig", "/all"]:
            return CommandResult(0, self.ipconfig_out)
        if args[:4] == ["netsh", "wlan", "show", "interfaces"]:
            return CommandResult(0, self.wlan_out)
        if args[0] == "arp":
            return CommandResult(0, self.arp_out)
        if args[:5] == ["netsh", "interface", "ipv4", "show", "neighbors"]:
            return CommandResult(0, self.neighbors_out)
        if args[:5] == ["netsh", "interface", "ipv6", "show", "neighbors"]:
            return CommandResult(0, "")
        if args[0] == "ping":
            target_ip = args[-1]
            self.pinged_ips.append(target_ip)
            if target_ip in self.icmp_responders:
                return CommandResult(
                    0,
                    f"Pinging {target_ip} with 32 bytes of data:\n"
                    f"Reply from {target_ip}: bytes=32 time=2ms TTL=64\n",
                )
            # Simulate Windows 'Destination host unreachable' (exits 0 without TTL=!)
            return CommandResult(
                0,
                f"Pinging {target_ip} with 32 bytes of data:\n"
                "Reply from 192.168.10.10: Destination host unreachable.\n",
            )
        raise AssertionError(f"Unexpected command in Phase 03 test: {args}")


@pytest.fixture()
def discovery_env(tmp_path: Path):
    db_file = tmp_path / "phase03_discovery.db"
    runner = FakeDiscoveryCommandRunner()
    dns_map: dict[str, str | None] = {
        "192.168.10.1": "core-gw.local",
        "192.168.10.25": "nas-storage.local",
        # 192.168.10.30 intentionally unresolvable -> None
    }

    settings = Settings(
        UNINET_ENV="testing",
        UNINET_DB_PATH=str(db_file),
        UNINET_SCHEMA_PATH=str(DEFAULT_SCHEMA_PATH),
    )
    net_service = WindowsNetworkManagerService(
        db_path=db_file,
        command_runner=runner,
        platform_name="win32",
    )
    disc_service = WindowsNetworkDiscoveryService(
        network_service=net_service,
        db_path=db_file,
        command_runner=runner,
        platform_name="win32",
        reverse_dns_resolver=lambda ip: dns_map.get(ip),
        local_hostname_getter=lambda: "uninet-workstation",
        default_max_probe_hosts=10,
        ping_timeout_ms=150,
        scan_timeout_seconds=10.0,
    )
    app = create_app(
        settings=settings,
        network_service=net_service,
        discovery_service=disc_service,
    )
    with TestClient(app) as client:
        yield client, runner, dns_map, db_file


def test_subnet_calculation_and_ipv4_validation():
    # Valid RFC1918 subnets
    net24, hosts24 = calculate_local_subnet("192.168.10.10", "255.255.255.0")
    assert str(net24) == "192.168.10.0/24"
    assert hosts24 == 254

    net20, hosts20 = calculate_local_subnet("192.168.179.168", "255.255.240.0")
    assert str(net20) == "192.168.176.0/20"
    assert hosts20 == 4094

    net28, hosts28 = calculate_local_subnet("10.0.5.19", "255.255.255.240")
    assert str(net28) == "10.0.5.16/28"
    assert hosts28 == 14

    # Invalid / prohibited IPv4 values
    for public_or_special in ["8.8.8.8", "1.1.1.1", "127.0.0.1", "169.254.5.10", "224.0.0.1"]:
        with pytest.raises(DiscoveryScopeViolationError):
            validate_private_local_ipv4(public_or_special)

    for malformed in ["", "999.999.1.1", "not-an-ip"]:
        with pytest.raises(DiscoveryUnavailableError):
            validate_private_local_ipv4(malformed)

    with pytest.raises(DiscoveryUnavailableError):
        calculate_local_subnet("192.168.1.5", None)


def test_arp_parsing_and_mac_normalization():
    subnet = ipaddress.IPv4Network("192.168.10.0/24")
    parsed = parse_windows_arp_table(
        ARP_MULTI_INTERFACE,
        interface_ipv4="192.168.10.10",
        subnet=subnet,
    )
    # Excludes OpenVPN (10.98.0.1), broadcast (.255), multicast (224.0.0.22), and out-of-subnet (10.99.99.99)
    assert set(parsed.keys()) == {"192.168.10.1", "192.168.10.25", "192.168.10.30"}
    assert parsed["192.168.10.1"]["mac_address"] == "70:DB:98:11:22:33"
    assert is_locally_administered_mac("70:DB:98:11:22:33") is False
    assert is_locally_administered_mac("02:AA:BB:CC:DD:EE") is True
    assert normalize_mac_address("ff-ff-ff-ff-ff-ff") is None
    assert normalize_mac_address("00-00-00-00-00-00") is None
    assert normalize_mac_address("01-00-5e-00-00-16") is None


def test_gateway_identification_multiple_devices_and_hostname_failure(discovery_env):
    client, _, _, _ = discovery_env

    # Initial status check before any scan
    st = client.get("/api/v1/discovery/status")
    assert st.status_code == 200
    assert st.json()["scope"]["eligible"] is True
    assert st.json()["scope"]["subnet_cidr"] == "192.168.10.0/24"
    assert st.json()["counts"]["total"] == 0

    # Run user-confirmed scan
    scan_res = client.post(
        "/api/v1/discovery/scan",
        json={"confirm_authorized_local_scan": True, "max_probe_hosts": 8},
    )
    assert scan_res.status_code == 200
    payload = scan_res.json()

    # Expected 4 devices: Gateway (.1), Local Host (.10), NAS (.25), ARP-only randomized MAC peer (.30)
    assert payload["counts"] == {
        "total": 4,
        "online": 3,
        "offline": 0,
        "unknown": 1,
    }

    # Gateway marked separately with detection source
    gw = payload["gateway"]
    assert gw["gateway_ip"] == "192.168.10.1"
    assert gw["present_in_inventory"] is True
    assert gw["mac_address"] == "70:DB:98:11:22:33"
    assert gw["hostname"] == "core-gw.local"
    assert "default_gateway" in gw["detection_source"]

    by_ip = {d["ip_address"]: d for d in payload["devices"]}
    assert by_ip["192.168.10.1"]["is_gateway"] is True
    assert by_ip["192.168.10.10"]["is_local_host"] is True
    assert by_ip["192.168.10.10"]["hostname"] == "uninet-workstation"

    # .30 had no ICMP reply (Stale/ARP only) and unresolvable reverse DNS
    peer30 = by_ip["192.168.10.30"]
    assert peer30["status"] == "unknown"
    assert peer30["hostname"] is None
    assert peer30["hostname_origin"] == "unavailable"
    assert peer30["is_randomized_mac"] is True
    assert peer30["randomized_mac_origin"] == "inferred"

    # Search, filter, and single device detail endpoints
    search_res = client.get("/api/v1/discovery/devices?search=nas-storage")
    assert search_res.status_code == 200
    assert search_res.json()["filtered_count"] == 1

    detail_res = client.get(f"/api/v1/discovery/devices/{peer30['device_id']}")
    assert detail_res.status_code == 200
    assert detail_res.json()["device"]["ip_address"] == "192.168.10.30"

    assert client.get("/api/v1/discovery/devices/dev-missing").status_code == 404


def test_duplicate_observations_ip_changes_mac_unavailability_and_persistence(
    discovery_env,
):
    client, runner, dns_map, db_file = discovery_env

    # Scan 1: NAS (.25, MAC DC:A6:32:44:55:66) + ICMP-only MAC-less host (.55)
    runner.icmp_responders = {"192.168.10.1", "192.168.10.12"}
    # Remove .30 from ARP so we focus cleanly on .1, .10, .25, and MAC-less .12
    runner.arp_out = """
Interface: 192.168.10.10 --- 0x12
  Internet Address      Physical Address      Type
  192.168.10.1          70-db-98-11-22-33     dynamic
  192.168.10.25         dc-a6-32-44-55-66     dynamic
"""
    runner.neighbors_out = ""

    s1 = client.post(
        "/api/v1/discovery/scan",
        json={"confirm_authorized_local_scan": True, "max_probe_hosts": 12},
    ).json()
    by_ip_1 = {d["ip_address"]: d for d in s1["devices"]}
    nas_id = by_ip_1["192.168.10.25"]["device_id"]
    nas_first_seen = by_ip_1["192.168.10.25"]["first_seen_at"]

    # .12 responded to ICMP but had no ARP MAC -> mac_address is None ('unavailable')
    macless = by_ip_1["192.168.10.12"]
    assert macless["mac_address"] is None
    assert macless["mac_origin"] == "unavailable"
    macless_id = macless["device_id"]

    # Scan 2 (Duplicate observation): exact same devices -> no duplicate rows created!
    s2 = client.post(
        "/api/v1/discovery/scan",
        json={"confirm_authorized_local_scan": True, "max_probe_hosts": 12},
    ).json()
    assert s2["counts"]["total"] == s1["counts"]["total"]
    by_ip_2 = {d["ip_address"]: d for d in s2["devices"]}
    assert by_ip_2["192.168.10.25"]["device_id"] == nas_id
    assert by_ip_2["192.168.10.12"]["device_id"] == macless_id

    # Scan 3:
    # - NAS (MAC DC:A6:32:44:55:66) changes IP from .25 to .88!
    # - A DIFFERENT device (MAC 06:99:88:77:66:55) now takes old IP .25!
    # Must NOT merge the new device into NAS, and NAS must update its IP to .88!
    runner.arp_out = """
Interface: 192.168.10.10 --- 0x12
  Internet Address      Physical Address      Type
  192.168.10.1          70-db-98-11-22-33     dynamic
  192.168.10.88         dc-a6-32-44-55-66     dynamic
  192.168.10.25         06-99-88-77-66-55     dynamic
"""
    runner.icmp_responders = {"192.168.10.1", "192.168.10.88"}

    s3 = client.post(
        "/api/v1/discovery/scan",
        json={"confirm_authorized_local_scan": True, "max_probe_hosts": 12},
    ).json()

    by_id_3 = {d["device_id"]: d for d in s3["devices"]}
    # NAS kept its device_id, preserved first_seen_at, updated IP to .88, and recorded previous_ip .25
    assert by_id_3[nas_id]["ip_address"] == "192.168.10.88"
    assert by_id_3[nas_id]["previous_ip"] == "192.168.10.25"
    assert by_id_3[nas_id]["first_seen_at"] == nas_first_seen

    # New device at .25 has a distinct device_id!
    new_dev_at_25 = next(
        d for d in s3["devices"] if d["mac_address"] == "06:99:88:77:66:55"
    )
    assert new_dev_at_25["device_id"] != nas_id
    assert new_dev_at_25["ip_address"] == "192.168.10.25"

    # Absence and ICMP timeout are not proof of offline status; preserve the record as historical/unknown.
    assert by_id_3[macless_id]["status"] == "unknown"
    assert by_id_3[macless_id]["is_historical"] is True

    # Database persistence check across a brand-new service instance
    fresh_net = WindowsNetworkManagerService(
        db_path=db_file, command_runner=runner, platform_name="win32"
    )
    fresh_disc = WindowsNetworkDiscoveryService(
        network_service=fresh_net,
        db_path=db_file,
        command_runner=runner,
        platform_name="win32",
    )
    persisted_list = fresh_disc.list_devices()
    assert persisted_list.counts.total == 5
    hist = fresh_disc.get_scan_history()
    assert hist.count == 3

    graph_res = client.get("/api/v1/discovery/relationships")
    assert graph_res.status_code == 200, graph_res.text
    graph = graph_res.json()
    historical_nodes = [node for node in graph["nodes"] if node.get("is_historical")]
    assert any(node["node_id"] == macless_id for node in historical_nodes)
    assert any(
        edge["source_id"] == macless_id
        and edge["relationship_type"] == "HISTORICAL_NETWORK_ASSOCIATION"
        for edge in graph["edges"]
    )
    assert all(edge.get("evidence") for edge in graph["edges"])


def test_empty_discovery_results(discovery_env):
    client, runner, _, _ = discovery_env
    # No gateway, empty ARP, empty neighbors, zero remote ICMP responders
    runner.ipconfig_out = IPCONFIG_LAN_24.replace(
        "Default Gateway . . . . . . . . . : 192.168.10.1",
        "Default Gateway . . . . . . . . . :",
    )
    runner.arp_out = ""
    runner.neighbors_out = ""
    runner.icmp_responders = set()

    res = client.post(
        "/api/v1/discovery/scan",
        json={"confirm_authorized_local_scan": True, "max_probe_hosts": 4},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["gateway"]["gateway_ip"] is None
    # Only the computer's own active interface is observed; 0 peer devices invented
    assert body["counts"]["total"] == 1
    assert body["devices"][0]["is_local_host"] is True


def test_unauthorized_scope_restrictions_and_scan_timeout(discovery_env):
    client, runner, _, _ = discovery_env

    # 1) Unconfirmed scan request -> 400
    unconfirmed = client.post(
        "/api/v1/discovery/scan",
        json={"confirm_authorized_local_scan": False},
    )
    assert unconfirmed.status_code == 400
    assert "confirmation" in unconfirmed.json()["detail"].lower()

    # 2) Attempting to target a public IP range -> 403
    pub_target = client.post(
        "/api/v1/discovery/scan",
        json={
            "confirm_authorized_local_scan": True,
            "target_subnet_cidr": "8.8.8.0/24",
        },
    )
    assert pub_target.status_code == 403

    # 3) Attempting to target a remote private subnet -> 403
    remote_target = client.post(
        "/api/v1/discovery/scan",
        json={
            "confirm_authorized_local_scan": True,
            "target_subnet_cidr": "10.200.0.0/24",
        },
    )
    assert remote_target.status_code == 403

    # 4) Attempting to scan an unrelated interface -> 403
    wrong_iface = client.post(
        "/api/v1/discovery/scan",
        json={
            "confirm_authorized_local_scan": True,
            "target_interface": "OpenVPN",
        },
    )
    assert wrong_iface.status_code == 403

    # 5) Active interface has a public IP -> scope ineligible & scan blocked (403)
    runner.ipconfig_out = IPCONFIG_PUBLIC_IP
    st_pub = client.get("/api/v1/discovery/status").json()
    assert st_pub["scope"]["eligible"] is False
    assert (
        client.post(
            "/api/v1/discovery/scan",
            json={"confirm_authorized_local_scan": True},
        ).status_code
        == 403
    )

    # 6) Disconnected host -> 400
    runner.ipconfig_out = IPCONFIG_DISCONNECTED
    assert (
        client.post(
            "/api/v1/discovery/scan",
            json={"confirm_authorized_local_scan": True},
        ).status_code
        == 400
    )

    # 7) Scan timeout enforcement -> 504 + 'timed_out' recorded in scan history
    runner.ipconfig_out = IPCONFIG_LAN_24
    client.app.state.discovery_service._scan_timeout_seconds = 0.05
    runner.artificial_delay_seconds = 0.08
    try:
        timeout_res = client.post(
            "/api/v1/discovery/scan",
            json={"confirm_authorized_local_scan": True, "max_probe_hosts": 4},
        )
        assert timeout_res.status_code == 504
    finally:
        runner.artificial_delay_seconds = 0.0
        client.app.state.discovery_service._scan_timeout_seconds = 10.0

    hist_res = client.get("/api/v1/discovery/history").json()
    assert any(scan["status"] == "timed_out" for scan in hist_res["scans"])


def test_default_reverse_dns_lookup_success_herror_gaierror_and_timeout(monkeypatch):
    # 1) Successful reverse DNS lookup (strips trailing dot)
    monkeypatch.setattr(
        socket,
        "gethostbyaddr",
        lambda ip: ("core-gateway.lan.", [], [ip]),
    )
    assert default_reverse_dns_lookup("192.168.10.1", timeout_seconds=0.5) == "core-gateway.lan"

    # Raw IP echo is treated as unresolvable
    monkeypatch.setattr(
        socket,
        "gethostbyaddr",
        lambda ip: (ip, [], [ip]),
    )
    assert default_reverse_dns_lookup("192.168.10.2", timeout_seconds=0.5) is None

    # 2) Hostname not found (Windows Errno 11004 socket.herror) -> None, no AttributeError
    def _raise_herror(_ip: str):
        raise socket.herror(11004, "host not found")

    monkeypatch.setattr(socket, "gethostbyaddr", _raise_herror)
    assert default_reverse_dns_lookup("192.168.10.25", timeout_seconds=0.5) is None

    # 3) Resolution failure (socket.gaierror) -> None
    def _raise_gaierror(_ip: str):
        raise socket.gaierror(11001, "getaddrinfo failed")

    monkeypatch.setattr(socket, "gethostbyaddr", _raise_gaierror)
    assert default_reverse_dns_lookup("192.168.10.30", timeout_seconds=0.5) is None

    # 4) Reverse DNS timeout -> returns None promptly without blocking
    def _slow_lookup(ip: str):
        time.sleep(0.35)
        return ("delayed.lan", [], [ip])

    monkeypatch.setattr(socket, "gethostbyaddr", _slow_lookup)
    t0 = time.monotonic()
    assert default_reverse_dns_lookup("192.168.10.40", timeout_seconds=0.05) is None
    assert (time.monotonic() - t0) < 0.30


def test_scan_continues_with_default_reverse_dns_when_hostnames_fail_and_persists(
    tmp_path: Path, monkeypatch
):
    """End-to-end scan using default_reverse_dns_lookup when PTR lookups fail."""
    db_file = tmp_path / "rdns_regression.db"
    runner = FakeDiscoveryCommandRunner()

    def _mixed_gethostbyaddr(ip: str):
        if ip == "192.168.10.1":
            return ("edge-gw.corp.", [], [ip])
        if ip == "192.168.10.25":
            raise socket.herror(11004, "host not found")
        raise socket.gaierror(11001, "non-recoverable failure in name resolution")

    monkeypatch.setattr(socket, "gethostbyaddr", _mixed_gethostbyaddr)

    settings = Settings(
        UNINET_ENV="testing",
        UNINET_DB_PATH=str(db_file),
        UNINET_SCHEMA_PATH=str(DEFAULT_SCHEMA_PATH),
    )
    net_service = WindowsNetworkManagerService(
        db_path=db_file,
        command_runner=runner,
        platform_name="win32",
    )
    # Use the real default_reverse_dns_lookup (no custom reverse_dns_resolver injected)
    disc_service = WindowsNetworkDiscoveryService(
        network_service=net_service,
        db_path=db_file,
        command_runner=runner,
        platform_name="win32",
        local_hostname_getter=lambda: "soc-analyst-pc",
        default_max_probe_hosts=8,
        ping_timeout_ms=100,
        scan_timeout_seconds=10.0,
    )
    app = create_app(
        settings=settings,
        network_service=net_service,
        discovery_service=disc_service,
    )

    with TestClient(app) as client:
        scan_res = client.post(
            "/api/v1/discovery/scan",
            json={"confirm_authorized_local_scan": True, "max_probe_hosts": 6},
        )
        assert scan_res.status_code == 200
        data = scan_res.json()
        assert data["success"] is True
        assert data["counts"]["total"] == 4

        by_ip = {d["ip_address"]: d for d in data["devices"]}
        assert by_ip["192.168.10.1"]["hostname"] == "edge-gw.corp"
        assert by_ip["192.168.10.1"]["hostname_origin"] == "discovered"
        assert by_ip["192.168.10.25"]["hostname"] is None
        assert by_ip["192.168.10.25"]["hostname_origin"] == "unavailable"
        assert by_ip["192.168.10.30"]["hostname"] is None
        assert by_ip["192.168.10.30"]["hostname_origin"] == "unavailable"

        # Verify SQLite persistence via /devices and /history
        devs_res = client.get("/api/v1/discovery/devices")
        assert devs_res.status_code == 200
        assert devs_res.json()["counts"]["total"] == 4

        hist_res = client.get("/api/v1/discovery/history")
        assert hist_res.status_code == 200
        assert hist_res.json()["count"] == 1
        assert hist_res.json()["scans"][0]["status"] == "completed"


def test_ipv6_neighbor_parser_correlates_valid_unicast_macs():
    output = """
Interface 18: Ethernet
Internet Address                              Physical Address   Type
--------------------------------------------  -----------------  -----------
2001:db8::45                                  70-db-98-11-22-33  Reachable
fe80::1234%18                                 70-db-98-11-22-33  Stale
ff02::1                                       33-33-00-00-00-01  Permanent
fe80::2%18                                    00-00-00-00-00-00  Unreachable
"""
    parsed = parse_windows_ipv6_neighbors(output, interface_name="Ethernet")
    assert parsed == {"70:DB:98:11:22:33": ["2001:db8::45", "fe80::1234"]}


def test_targeted_investigation_is_scoped_and_timeout_stays_unknown(discovery_env):
    client, runner, _, _ = discovery_env
    unconfirmed = client.post("/api/v1/discovery/investigate", json={"ip_address": "192.168.10.50"})
    assert unconfirmed.status_code == 400
    assert runner.pinged_ips == []

    public = client.post("/api/v1/discovery/investigate", json={
        "ip_address": "8.8.8.8", "confirm_authorized_local_scan": True,
    })
    assert public.status_code == 403
    assert runner.pinged_ips == []

    result = client.post("/api/v1/discovery/investigate", json={
        "ip_address": "192.168.10.50", "confirm_authorized_local_scan": True,
    })
    assert result.status_code == 200, result.text
    body = result.json()
    assert body["in_scope"] is True
    assert body["status"] == "unknown"
    assert "does not mean the target is offline" in next(
        check["detail"] for check in body["checks"] if check["check"] == "ICMP"
    )
    assert body["mac_address"] is None

    scan = client.post("/api/v1/discovery/scan", json={
        "confirm_authorized_local_scan": True, "max_probe_hosts": 4,
    })
    assert scan.status_code == 200
    local_record = next(d for d in scan.json()["devices"] if d["is_local_host"])
    before_count = scan.json()["counts"]["total"]
    local_inv = client.post("/api/v1/discovery/investigate", json={
        "ip_address": "192.168.10.10", "confirm_authorized_local_scan": True,
    })
    assert local_inv.status_code == 200, local_inv.text
    assert local_inv.json()["known_device_id"] == local_record["device_id"]
    assert local_inv.json()["mac_address"] == "AA:BB:CC:00:00:01"
    assert client.get("/api/v1/discovery/devices").json()["counts"]["total"] == before_count


def test_router_configuration_diagnostics_and_relationship_graph(discovery_env):
    client, _, _, _ = discovery_env
    status = client.get("/api/v1/discovery/router/status")
    assert status.status_code == 200
    assert status.json()["message"] == "Router integration is not configured."

    unauthorized = client.post("/api/v1/discovery/router/config", json={
        "enabled": True, "adapter_type": "rest_json", "api_url": "http://192.168.10.1/api/clients",
    })
    assert unauthorized.status_code == 400
    public = client.post("/api/v1/discovery/router/config", json={
        "enabled": True, "confirm_authorized_access": True,
        "adapter_type": "rest_json", "api_url": "https://8.8.8.8/api/clients",
    })
    assert public.status_code == 400

    scan = client.post("/api/v1/discovery/scan", json={
        "confirm_authorized_local_scan": True, "max_probe_hosts": 4,
    })
    assert scan.status_code == 200, scan.text
    assert "historical" in scan.json()["classification_counts"]
    diag = client.get("/api/v1/discovery/diagnostics")
    assert diag.status_code == 200, diag.text
    diag_body = diag.json()
    assert diag_body["network"]["network_cidr"] == "192.168.10.0/24"
    assert any(c["key"] == "ipv6_neighbor_cache" for c in diag_body["capabilities"])
    isolation = next(x for x in diag_body["limitations"] if x["key"] == "client_isolation")
    assert isolation["indicated"] is None

    graph = client.get("/api/v1/discovery/relationships")
    assert graph.status_code == 200, graph.text
    graph_body = graph.json()
    assert graph_body["network_profile_id"]
    assert any(edge["relationship_type"] == "SAME_OBSERVED_SUBNET" for edge in graph_body["edges"])

    node_ids = [node["node_id"] for node in graph_body["nodes"]]
    assert len(node_ids) == len(set(node_ids))
    device_ids = {
        device["device_id"]
        for device in client.get("/api/v1/discovery/devices").json()["devices"]
    }
    assert device_ids <= set(node_ids)
    gateway_record_id = next(
        device["device_id"]
        for device in client.get("/api/v1/discovery/devices").json()["devices"]
        if device["ip_address"] == "192.168.10.1"
    )
    gateway_nodes = [node for node in graph_body["nodes"] if node.get("ip_address") == "192.168.10.1"]
    assert len(gateway_nodes) == 1
    assert gateway_nodes[0]["node_id"] == gateway_record_id
    assert any(node["node_type"] == "network_interface" for node in graph_body["nodes"])
    gateway_edge = next(
        edge for edge in graph_body["edges"]
        if edge["relationship_type"] == "DEFAULT_GATEWAY_FOR_SUBNET"
    )
    assert gateway_edge["origin"] == "detected"
    assert gateway_edge["confidence"] == "high"
    assert "Windows reports" in gateway_edge["evidence"]
    interface_edge = next(
        edge for edge in graph_body["edges"]
        if edge["relationship_type"] == "SAME_NETWORK_INTERFACE"
    )
    assert interface_edge["target_id"].startswith("interface:")
    assert interface_edge["confidence"] == "high"
    same_gateway_edges = [
        edge for edge in graph_body["edges"]
        if edge["relationship_type"] == "SAME_GATEWAY"
    ]
    assert same_gateway_edges
    assert all(edge["confidence"] in {"medium", "high"} for edge in same_gateway_edges)
    assert any(edge["confidence"] == "medium" for edge in same_gateway_edges)
    assert any(edge["confidence"] == "high" for edge in same_gateway_edges)
    assert all(
        edge["source_id"] in set(node_ids) and edge["target_id"] in set(node_ids)
        for edge in graph_body["edges"]
    )
    assert all(edge.get("evidence") for edge in graph_body["edges"])

    repeated_graph = client.get("/api/v1/discovery/relationships").json()
    assert {node["node_id"] for node in repeated_graph["nodes"]} == set(node_ids)
