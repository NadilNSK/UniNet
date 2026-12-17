"""Pytest suite for Phase 02 – Universal Network Detection & Environment Profiles.

All OS networking commands (`ipconfig /all`, `netsh wlan show interfaces`) are
mocked to deterministically verify classification, epistemic data accuracy,
VPN/hotspot indicators, missing gateway/DNS handling, manual labels, profile
updates, and unsupported platform responses.
"""

from __future__ import annotations

from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from app.core.config import DEFAULT_SCHEMA_PATH, Settings
from app.main import create_app
from app.services.network_manager import CommandResult, WindowsNetworkManagerService

IPCONFIG_WIFI_AND_STANDBY_VPN = """
Windows IP Configuration


Ethernet adapter Ethernet:

   Media State . . . . . . . . . . . : Media disconnected
   Description . . . . . . . . . . . : Intel(R) Ethernet Connection I219-V
   Physical Address. . . . . . . . . : AA-BB-CC-00-11-22

Unknown adapter CorporateVPN:

   Media State . . . . . . . . . . . : Media disconnected
   Description . . . . . . . . . . . : WireGuard Tunnel
   Physical Address. . . . . . . . . :

Wireless LAN adapter Wi-Fi:

   Connection-specific DNS Suffix  . : example.org
   Description . . . . . . . . . . . : Intel(R) Wi-Fi 6 AX201 160MHz
   Physical Address. . . . . . . . . : D4-E9-8A-31-33-46
   IPv6 Address. . . . . . . . . . . : 2001:db8:85a3::8a2e:370:7334(Preferred)
   Link-local IPv6 Address . . . . . : fe80::54bf:b3bc:893:952c%19(Preferred)
   IPv4 Address. . . . . . . . . . . : 192.168.1.44(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 192.168.1.1
   DNS Servers . . . . . . . . . . . : 192.168.1.1
                                       9.9.9.9
"""

WLAN_CONNECTED_UNIVERSITY_NAMED_SSID = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6 AX201 160MHz
    State                  : connected
    SSID                   : State_University_Campus_WiFi
    Band                   : 5 GHz
    Channel                : 44
    Authentication         : WPA2-Personal
    Signal                 : 90%
"""

WLAN_DISCONNECTED = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6 AX201 160MHz
    State                  : disconnected
"""

IPCONFIG_MULTI_INTERFACE_ETHERNET_VPN_VIRTUAL = """
Windows IP Configuration


Ethernet adapter Ethernet:

   Description . . . . . . . . . . . : Intel(R) Ethernet Connection I219-V
   Physical Address. . . . . . . . . : AA-BB-CC-00-11-22
   IPv6 Address. . . . . . . . . . . : 2001:db8:100::25(Preferred)
   IPv4 Address. . . . . . . . . . . : 10.40.0.25(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 10.40.0.1
   DNS Servers . . . . . . . . . . . : 10.40.0.2

Unknown adapter OpenVPN Tunnel:

   Description . . . . . . . . . . . : TAP-Windows Adapter V9 for OpenVPN Connect
   Physical Address. . . . . . . . . : 00-FF-12-34-56-78
   IPv4 Address. . . . . . . . . . . : 10.98.0.7(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.248
   Default Gateway . . . . . . . . . :
   DNS Servers . . . . . . . . . . . : 10.98.0.1

Ethernet adapter vEthernet (WSL):

   Description . . . . . . . . . . . : Hyper-V Virtual Ethernet Adapter
   Physical Address. . . . . . . . . : 00-15-5D-AA-BB-CC
   IPv4 Address. . . . . . . . . . . : 172.28.80.1(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.240.0
   Default Gateway . . . . . . . . . :

Wireless LAN adapter Wi-Fi:

   Media State . . . . . . . . . . . : Media disconnected
   Description . . . . . . . . . . . : Intel(R) Wi-Fi 6 AX201 160MHz
"""

IPCONFIG_ALL_DISCONNECTED = """
Windows IP Configuration


Ethernet adapter Ethernet:

   Media State . . . . . . . . . . . : Media disconnected
   Description . . . . . . . . . . . : Intel(R) Ethernet Connection I219-V

Wireless LAN adapter Wi-Fi:

   Media State . . . . . . . . . . . : Media disconnected
   Description . . . . . . . . . . . : Intel(R) Wi-Fi 6 AX201 160MHz
"""

IPCONFIG_MISSING_GATEWAY_AND_DNS = """
Windows IP Configuration


Ethernet adapter IsolatedLAN:

   Description . . . . . . . . . . . : Realtek PCIe GbE Family Controller
   Physical Address. . . . . . . . . : 12-34-56-78-9A-BC
   IPv4 Address. . . . . . . . . . . : 192.168.77.15(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . :
"""

IPCONFIG_UNKNOWN_ADAPTER_TYPE = """
Windows IP Configuration


Unknown adapter CustomSerialLink0:

   Description . . . . . . . . . . . : Proprietary Diagnostic Bus Interface
   Autoconfiguration IPv4 Address. . : 169.254.99.12(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.0.0
   Default Gateway . . . . . . . . . :
"""

IPCONFIG_MOBILE_HOTSPOT = """
Windows IP Configuration


Wireless LAN adapter Wi-Fi:

   Description . . . . . . . . . . . : Intel(R) Wi-Fi 6 AX201 160MHz
   IPv4 Address. . . . . . . . . . . : 172.20.10.4(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.240
   Default Gateway . . . . . . . . . : 172.20.10.1
   DNS Servers . . . . . . . . . . . : 172.20.10.1
"""


class FakePhase02Runner:
    def __init__(self) -> None:
        self.ipconfig = IPCONFIG_WIFI_AND_STANDBY_VPN
        self.wlan = WLAN_CONNECTED_UNIVERSITY_NAMED_SSID

    def __call__(self, args: list[str]) -> CommandResult:
        if args == ["ipconfig", "/all"]:
            return CommandResult(0, self.ipconfig)
        if args[:4] == ["netsh", "wlan", "show", "interfaces"]:
            return CommandResult(0, self.wlan)
        raise AssertionError(f"Unexpected command in Phase 02 test: {args}")


@pytest.fixture()
def detection_env(tmp_path: Path):
    db_file = tmp_path / "phase02_test.db"
    runner = FakePhase02Runner()
    settings = Settings(
        UNINET_ENV="testing",
        UNINET_DB_PATH=str(db_file),
        UNINET_SCHEMA_PATH=str(DEFAULT_SCHEMA_PATH),
    )
    service = WindowsNetworkManagerService(
        db_path=db_file,
        command_runner=runner,
        platform_name="win32",
    )
    app = create_app(settings=settings, network_service=service)
    with TestClient(app) as client:
        yield client, runner


def test_wifi_detection_ipv6_and_no_ssid_ownership_assumption(detection_env):
    """Even when SSID contains 'University', OS detection must classify strictly as 'Wi-Fi'."""
    client, _ = detection_env

    res = client.get("/api/v1/network/detection")
    assert res.status_code == 200
    body = res.json()

    assert body["connected"] is True
    assert body["detected_network_type"] == "Wi-Fi"
    assert body["raw_detected_category"] == "Wi-Fi"
    assert body["user_label"] is None
    assert body["detection_source"] == "detected"
    assert body["detection_confidence"] == "high"

    active = body["active_network"]
    assert active["ssid"] == "State_University_Campus_WiFi"
    assert active["local_ip"] == "192.168.1.44"
    assert active["ipv6_address"] == "2001:db8:85a3::8a2e:370:7334"
    assert active["gateway_address"] == "192.168.1.1"
    assert active["dns_servers"] == ["192.168.1.1", "9.9.9.9"]

    # Standby VPN adapter is detected as installed but not connected
    assert body["vpn_status"]["vpn_detected"] is True
    assert body["vpn_status"]["vpn_connected"] is False


def test_ethernet_vpn_and_multiple_interfaces_detection(detection_env):
    client, runner = detection_env
    runner.ipconfig = IPCONFIG_MULTI_INTERFACE_ETHERNET_VPN_VIRTUAL
    runner.wlan = WLAN_DISCONNECTED

    res = client.get("/api/v1/network/detection")
    assert res.status_code == 200
    body = res.json()

    assert body["connected"] is True
    assert body["detected_network_type"] == "Ethernet"
    assert body["active_network"]["interface_name"] == "Ethernet"
    assert body["active_network"]["local_ip"] == "10.40.0.25"
    assert body["active_network"]["ipv6_address"] == "2001:db8:100::25"
    assert body["active_network"]["ssid"] is None

    # VPN tunnel is active simultaneously
    assert body["vpn_status"]["vpn_detected"] is True
    assert body["vpn_status"]["vpn_connected"] is True
    assert "OpenVPN Tunnel" in body["vpn_status"]["active_vpn_interfaces"]

    # Multiple interfaces summary: Ethernet (active), OpenVPN (active), vEthernet WSL (active), Wi-Fi (inactive)
    summary = body["interfaces_summary"]
    assert summary["total_count"] == 4
    assert summary["active_count"] == 3
    assert summary["inactive_count"] == 1

    # Virtual Hyper-V bridge is classified as 'Other private networks' (inferred)
    wsl_iface = next(i for i in body["interfaces"] if i["name"] == "vEthernet (WSL)")
    assert wsl_iface["detected_network_type"] == "Other private networks"
    assert wsl_iface["detection_source"] == "inferred"


def test_disconnected_interfaces_never_invent_values(detection_env):
    client, runner = detection_env
    runner.ipconfig = IPCONFIG_ALL_DISCONNECTED
    runner.wlan = WLAN_DISCONNECTED

    res = client.get("/api/v1/network/detection")
    assert res.status_code == 200
    body = res.json()

    assert body["connected"] is False
    assert body["active_network"] is None
    assert body["detected_network_type"] == "Disconnected"
    assert body["interfaces_summary"]["active_count"] == 0
    assert body["interfaces_summary"]["inactive_count"] == 2

    for iface in body["interfaces"]:
        assert iface["status"] == "disconnected"
        assert iface["ipv4_address"] is None
        assert iface["ipv6_address"] is None
        assert iface["default_gateway"] is None
        assert iface["dns_servers"] == []


def test_missing_gateway_and_missing_dns_handling(detection_env):
    client, runner = detection_env
    runner.ipconfig = IPCONFIG_MISSING_GATEWAY_AND_DNS
    runner.wlan = "There is no wireless interface on the system.\n"

    res = client.get("/api/v1/network/detection")
    assert res.status_code == 200
    body = res.json()

    assert body["connected"] is True
    assert body["detected_network_type"] == "Ethernet"
    active = body["active_network"]
    assert active["local_ip"] == "192.168.77.15"
    assert active["gateway_address"] is None
    assert active["dns_servers"] == []
    assert any("gateway is unavailable" in note.lower() for note in active["classification_notes"])
    assert any("dns server" in note.lower() for note in active["classification_notes"])


def test_unknown_network_type_and_mobile_hotspot_inference(detection_env):
    client, runner = detection_env

    # 1) Unrecognized APIPA adapter -> Unknown / unavailable
    runner.ipconfig = IPCONFIG_UNKNOWN_ADAPTER_TYPE
    runner.wlan = "There is no wireless interface on the system.\n"

    res_unknown = client.get("/api/v1/network/detection")
    assert res_unknown.status_code == 200
    data_unknown = res_unknown.json()
    assert data_unknown["detected_network_type"] == "Unknown"
    assert data_unknown["detection_source"] == "unavailable"
    assert data_unknown["detection_confidence"] == "low"

    # 2) Mobile hotspot tethering subnet -> Mobile Hotspot / inferred
    runner.ipconfig = IPCONFIG_MOBILE_HOTSPOT
    runner.wlan = WLAN_CONNECTED_UNIVERSITY_NAMED_SSID.replace(
        "State_University_Campus_WiFi", "Field_Link_AP"
    )
    res_hs = client.get("/api/v1/network/detection")
    assert res_hs.status_code == 200
    data_hs = res_hs.json()
    assert data_hs["detected_network_type"] == "Mobile Hotspot"
    assert data_hs["detection_source"] == "inferred"


def test_manual_network_labels_and_distinction_from_detected_facts(detection_env):
    client, _ = detection_env

    det_initial = client.get("/api/v1/network/detection").json()
    network_id = det_initial["active_network"]["network_id"]
    assert det_initial["detected_network_type"] == "Wi-Fi"

    # Apply manual 'University' label
    lbl_res = client.post(
        "/api/v1/network/profiles/label",
        json={"network_id": network_id, "label": "University"},
    )
    assert lbl_res.status_code == 200
    labelled_prof = lbl_res.json()["profile"]
    assert labelled_prof["user_label"] == "University"
    assert labelled_prof["network_category"] == "University Wi-Fi"
    assert labelled_prof["detected_category"] == "Wi-Fi"  # OS fact preserved!
    assert labelled_prof["detection_source"] == "user-labelled"
    assert labelled_prof["detection_confidence"] == "user-defined"

    # Subsequent /detection and /profiles calls reflect persisted user label
    det_after = client.get("/api/v1/network/detection").json()
    assert det_after["detected_network_type"] == "University Wi-Fi"
    assert det_after["raw_detected_category"] == "Wi-Fi"
    assert det_after["user_label"] == "University"
    assert det_after["detection_source"] == "user-labelled"

    # Clear manual label -> reverts cleanly to OS-detected 'Wi-Fi'
    clear_res = client.post(
        "/api/v1/network/profiles/label",
        json={"network_id": network_id, "label": None},
    )
    assert clear_res.status_code == 200
    assert clear_res.json()["profile"]["network_category"] == "Wi-Fi"
    assert clear_res.json()["profile"]["user_label"] is None
    assert clear_res.json()["profile"]["detection_source"] == "detected"

    # Invalid label -> 422; nonexistent profile -> 404
    assert (
        client.post(
            "/api/v1/network/profiles/label",
            json={"network_id": network_id, "label": "InvalidCategory"},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/network/profiles/label",
            json={"network_id": "wifi-doesnotexist", "label": "Home"},
        ).status_code
        == 404
    )


def test_network_profile_changes_ip_gateway_and_vpn_transitions(detection_env):
    client, runner = detection_env

    # Initial baseline on Wi-Fi (192.168.1.44, gw 192.168.1.1, VPN disconnected)
    initial = client.get("/api/v1/network/detection").json()
    assert initial["change_detection"]["changed"] is False
    net_id = initial["active_network"]["network_id"]
    first_seen = initial["active_network"]["first_detected_at"]

    # Label it 'Home' so we can verify profile refresh preserves user label
    client.post(
        "/api/v1/network/profiles/label",
        json={"network_id": net_id, "label": "Home"},
    )

    # Simulate DHCP IP change + Gateway change + WireGuard VPN connecting!
    runner.ipconfig = (
        IPCONFIG_WIFI_AND_STANDBY_VPN.replace("192.168.1.44", "192.168.1.188")
        .replace("Default Gateway . . . . . . . . . : 192.168.1.1", "Default Gateway . . . . . . . . . : 192.168.1.254")
        .replace(
            "Unknown adapter CorporateVPN:\n\n   Media State . . . . . . . . . . . : Media disconnected\n   Description . . . . . . . . . . . : WireGuard Tunnel",
            "Unknown adapter CorporateVPN:\n\n   Description . . . . . . . . . . . : WireGuard Tunnel\n   IPv4 Address. . . . . . . . . . . : 10.77.0.2(Preferred)",
        )
    )

    updated = client.get("/api/v1/network/detection").json()
    assert updated["change_detection"]["changed"] is True
    changes_joined = " | ".join(updated["change_detection"]["changes"])
    assert "192.168.1.188" in changes_joined
    assert "192.168.1.254" in changes_joined
    assert "VPN interface 'CorporateVPN' connected" in changes_joined

    # Profile refreshed IP & gateway while preserving first_detected_at and 'Home Wi-Fi' label
    refreshed_prof = updated["active_network"]
    assert refreshed_prof["network_id"] == net_id
    assert refreshed_prof["local_ip"] == "192.168.1.188"
    assert refreshed_prof["gateway_address"] == "192.168.1.254"
    assert refreshed_prof["first_detected_at"] == first_seen
    assert refreshed_prof["network_category"] == "Home Wi-Fi"

    # Now disconnect VPN -> detects VPN disconnection
    runner.ipconfig = IPCONFIG_WIFI_AND_STANDBY_VPN.replace(
        "192.168.1.44", "192.168.1.188"
    ).replace(
        "Default Gateway . . . . . . . . . : 192.168.1.1",
        "Default Gateway . . . . . . . . . : 192.168.1.254",
    )
    after_vpn_drop = client.get("/api/v1/network/detection").json()
    assert after_vpn_drop["change_detection"]["changed"] is True
    assert any(
        "VPN interface 'CorporateVPN' disconnected" in msg
        for msg in after_vpn_drop["change_detection"]["changes"]
    )

    # /api/v1/network/profiles lists both Wi-Fi (active) and CorporateVPN (historical)
    profiles_res = client.get("/api/v1/network/profiles").json()
    assert profiles_res["count"] == 2


def test_phase02_endpoints_unsupported_platform_handling(tmp_path: Path):
    db_file = tmp_path / "darwin.db"
    service = WindowsNetworkManagerService(
        db_path=db_file,
        command_runner=FakePhase02Runner(),
        platform_name="darwin",
    )
    app = create_app(
        settings=Settings(
            UNINET_ENV="testing",
            UNINET_DB_PATH=str(db_file),
            UNINET_SCHEMA_PATH=str(DEFAULT_SCHEMA_PATH),
        ),
        network_service=service,
    )
    with TestClient(app) as client:
        for method, path, payload in [
            ("GET", "/api/v1/network/detection", None),
            ("GET", "/api/v1/network/profiles", None),
            (
                "POST",
                "/api/v1/network/profiles/label",
                {"network_id": "wifi-1234567890ab", "label": "Home"},
            ),
        ]:
            resp = (
                client.get(path)
                if method == "GET"
                else client.post(path, json=payload)
            )
            assert resp.status_code == 501
            assert "requires Windows" in resp.json()["detail"]
