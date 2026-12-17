"""Comprehensive Pytest suite for Phase 01 – Network Connection Manager.

All operating-system networking commands (`ipconfig`, `netsh`) are mocked so tests
are fast, deterministic, and never touch the host's live Wi-Fi adapter.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from app.core.config import DEFAULT_SCHEMA_PATH, Settings
from app.main import create_app
from app.services.network_manager import (
    CommandResult,
    WindowsNetworkManagerService,
    build_wlan_profile_xml,
    redact_credentials,
)

SAMPLE_IPCONFIG_WIFI_CONNECTED = """
Windows IP Configuration


Ethernet adapter Ethernet:

   Media State . . . . . . . . . . . : Media disconnected
   Connection-specific DNS Suffix  . :
   Description . . . . . . . . . . . : Intel(R) Ethernet Connection I219-V
   Physical Address. . . . . . . . . : AA-BB-CC-DD-EE-01

Ethernet adapter vEthernet (WSL):

   Connection-specific DNS Suffix  . :
   Description . . . . . . . . . . . : Hyper-V Virtual Ethernet Adapter
   Physical Address. . . . . . . . . : 00-15-5D-11-22-33
   IPv4 Address. . . . . . . . . . . : 172.25.16.1(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.240.0
   Default Gateway . . . . . . . . . :

Wireless LAN adapter Wi-Fi:

   Connection-specific DNS Suffix  . : corp.local
   Description . . . . . . . . . . . : Intel(R) Wi-Fi 6 AX201 160MHz
   Physical Address. . . . . . . . . : D4-E9-8A-31-33-46
   DHCP Enabled. . . . . . . . . . . : Yes
   Link-local IPv6 Address . . . . . : fe80::1234:abcd%19(Preferred)
   IPv4 Address. . . . . . . . . . . : 192.168.10.42(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : fe80::1%19
                                       192.168.10.1
   DNS Servers . . . . . . . . . . . : 192.168.10.1
                                       1.1.1.1
   NetBIOS over Tcpip. . . . . . . . : Enabled
"""

SAMPLE_IPCONFIG_ETHERNET_PRIMARY = """
Windows IP Configuration


Ethernet adapter Ethernet:

   Connection-specific DNS Suffix  . : lab.local
   Description . . . . . . . . . . . : Intel(R) Ethernet Connection I219-V
   Physical Address. . . . . . . . . : AA-BB-CC-DD-EE-01
   IPv4 Address. . . . . . . . . . . : 10.20.30.55(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 10.20.30.1
   DNS Servers . . . . . . . . . . . : 10.20.30.2
                                       8.8.8.8

Wireless LAN adapter Wi-Fi:

   Media State . . . . . . . . . . . : Media disconnected
   Description . . . . . . . . . . . : Intel(R) Wi-Fi 6 AX201 160MHz
   Physical Address. . . . . . . . . : D4-E9-8A-31-33-46
"""

SAMPLE_WLAN_INTERFACES_CONNECTED = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6 AX201 160MHz
    GUID                   : a70d6069-d4c1-4157-88f9-441e929e6923
    Physical address       : d4:e9:8a:31:33:46
    State                  : connected
    SSID                   : UniNet_SOC_5G
    BSSID                  : ac:71:2e:f1:a7:91
    Band                   : 5 GHz
    Channel                : 36
    Radio type             : 802.11ax
    Authentication         : WPA3-Personal
    Cipher                 : CCMP
    Signal                 : 92%
    Profile                : UniNet_SOC_5G
"""

SAMPLE_WLAN_INTERFACES_DISCONNECTED = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6 AX201 160MHz
    State                  : disconnected
    Radio status           : Hardware On
                             Software On
"""

SAMPLE_WLAN_PROFILES = """
Profiles on interface Wi-Fi:

Group policy profiles (read only)
---------------------------------
    <None>

User profiles
-------------
    All User Profile     : UniNet_SOC_5G
    All User Profile     : Saved_Office_WiFi
"""

SAMPLE_WLAN_NETWORKS = """
Interface name : Wi-Fi
There are 4 networks currently visible.

SSID 1 : UniNet_SOC_5G
    Network type            : Infrastructure
    Authentication          : WPA3-Personal
    Encryption              : CCMP
    BSSID 1                 : ac:71:2e:f1:a7:90
         Signal             : 64%
         Radio type         : 802.11ax
         Band               : 5 GHz
         Channel            : 36
    BSSID 2                 : ac:71:2e:f1:a7:91
         Signal             : 92%
         Radio type         : 802.11ax
         Band               : 5 GHz
         Channel            : 44

SSID 2 : Saved_Office_WiFi
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : 11:22:33:44:55:66
         Signal             : 78%
         Radio type         : 802.11ac
         Channel            : 6

SSID 3 : Guest_Open_Lobby
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : 77:88:99:aa:bb:cc
         Signal             : 51%
         Radio type         : 802.11n
         Band               : 2.4 GHz
         Channel            : 11

SSID 4 :
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : 99:88:77:66:55:44
         Signal             : 40%
         Channel            : 1
"""

SAMPLE_WLAN_NETWORKS_EMPTY = """
Interface name : Wi-Fi
There are 0 networks currently visible.
"""

SAMPLE_NO_WLAN_ADAPTER = "There is no wireless interface on the system.\n"


class MockCommandRouter:
    """Configurable fake command runner recording executed argument lists."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.ipconfig_output = SAMPLE_IPCONFIG_WIFI_CONNECTED
        self.wlan_interfaces_output = SAMPLE_WLAN_INTERFACES_CONNECTED
        self.wlan_profiles_output = SAMPLE_WLAN_PROFILES
        self.wlan_networks_output = SAMPLE_WLAN_NETWORKS
        self.add_profile_result = CommandResult(0, "Profile added on interface Wi-Fi.")
        self.connect_result = CommandResult(
            0, "Connection request was completed successfully."
        )
        self.disconnect_result = CommandResult(
            0, "Disconnection request was completed successfully for interface Wi-Fi."
        )
        self.post_connect_interfaces_output: str | None = None
        self.captured_profile_xml_exists_during_add = False
        self.last_temp_xml_path: Path | None = None

    def __call__(self, args: list[str]) -> CommandResult:
        self.calls.append(list(args))
        cmd = " ".join(args[:4]).lower()

        if args == ["ipconfig", "/all"]:
            return CommandResult(0, self.ipconfig_output)

        if cmd == "netsh wlan show interfaces":
            return CommandResult(0, self.wlan_interfaces_output)

        if cmd == "netsh wlan show profiles":
            return CommandResult(0, self.wlan_profiles_output)

        if cmd.startswith("netsh wlan show networks"):
            return CommandResult(0, self.wlan_networks_output)

        if cmd == "netsh wlan add profile":
            filename_arg = next(
                (a.split("=", 1)[1] for a in args if a.startswith("filename=")),
                None,
            )
            if filename_arg:
                self.last_temp_xml_path = Path(filename_arg)
                self.captured_profile_xml_exists_during_add = (
                    self.last_temp_xml_path.exists()
                )
            return self.add_profile_result

        if cmd.startswith("netsh wlan connect"):
            if self.post_connect_interfaces_output is not None:
                self.wlan_interfaces_output = self.post_connect_interfaces_output
            return self.connect_result

        if cmd.startswith("netsh wlan disconnect"):
            self.wlan_interfaces_output = SAMPLE_WLAN_INTERFACES_DISCONNECTED
            return self.disconnect_result

        raise AssertionError(f"Unexpected OS command in test: {args}")


@pytest.fixture()
def net_env(tmp_path: Path):
    test_db = tmp_path / "test_network.db"
    mock_runner = MockCommandRouter()
    settings = Settings(
        UNINET_ENV="testing",
        UNINET_DB_PATH=str(test_db),
        UNINET_SCHEMA_PATH=str(DEFAULT_SCHEMA_PATH),
    )
    service = WindowsNetworkManagerService(
        db_path=test_db,
        command_runner=mock_runner,
        platform_name="win32",
        verify_attempts=1,
        verify_delay_seconds=0.0,
    )
    app = create_app(settings=settings, network_service=service)
    with TestClient(app) as client:
        yield client, mock_runner, test_db


def test_current_network_information_wifi_and_network_switching(net_env):
    client, mock_runner, test_db = net_env

    # 1. Initial observation on Wi-Fi (prefers gateway-routed Wi-Fi over virtual WSL bridge)
    res1 = client.get("/api/v1/network/current")
    assert res1.status_code == 200
    body1 = res1.json()
    assert body1["connected"] is True
    assert body1["status"] == "connected"
    assert body1["connection_type"] == "Wi-Fi"
    assert body1["ssid"] == "UniNet_SOC_5G"
    assert body1["interface_name"] == "Wi-Fi"
    assert body1["ipv4_address"] == "192.168.10.42"
    assert body1["default_gateway"] == "192.168.10.1"
    assert body1["dns_servers"] == ["192.168.10.1", "1.1.1.1"]
    assert body1["signal_percent"] == 92
    assert body1["band"] == "5 GHz"
    assert body1["network_switched"] is False

    # 2. Simulate host switching from Wi-Fi to physical Ethernet
    mock_runner.ipconfig_output = SAMPLE_IPCONFIG_ETHERNET_PRIMARY
    mock_runner.wlan_interfaces_output = SAMPLE_WLAN_INTERFACES_DISCONNECTED

    res2 = client.get("/api/v1/network/current")
    assert res2.status_code == 200
    body2 = res2.json()
    assert body2["connected"] is True
    assert body2["connection_type"] == "Ethernet"
    assert body2["interface_name"] == "Ethernet"
    assert body2["ssid"] is None
    assert body2["ipv4_address"] == "10.20.30.55"
    assert body2["default_gateway"] == "10.20.30.1"
    assert body2["dns_servers"] == ["10.20.30.2", "8.8.8.8"]
    assert body2["network_switched"] is True
    assert body2["latest_switch_event"] is not None
    assert "UniNet_SOC_5G" in body2["latest_switch_event"]["summary"]
    assert "Ethernet" in body2["latest_switch_event"]["summary"]

    # Verify non-sensitive switch event was persisted in SQLite
    with sqlite3.connect(test_db) as conn:
        rows = conn.execute("SELECT summary FROM network_switch_events").fetchall()
        assert len(rows) == 1


def test_ethernet_detection_and_interfaces_endpoint(net_env):
    client, mock_runner, _ = net_env
    mock_runner.ipconfig_output = SAMPLE_IPCONFIG_ETHERNET_PRIMARY
    mock_runner.wlan_interfaces_output = SAMPLE_WLAN_INTERFACES_DISCONNECTED

    res = client.get("/api/v1/network/interfaces")
    assert res.status_code == 200
    data = res.json()
    assert data["ethernet_connected"] is True
    assert data["active_ethernet_count"] == 1

    eth = next(i for i in data["interfaces"] if i["name"] == "Ethernet")
    assert eth["interface_type"] == "Ethernet"
    assert eth["status"] == "connected"
    assert eth["is_primary"] is True
    assert eth["ipv4_address"] == "10.20.30.55"


def test_available_wifi_networks_parsing(net_env):
    client, _, _ = net_env

    res = client.get("/api/v1/network/wifi/networks")
    assert res.status_code == 200
    data = res.json()

    assert data["wifi_available"] is True
    assert data["interface_name"] == "Wi-Fi"
    assert data["connected_ssid"] == "UniNet_SOC_5G"
    # Hidden empty SSID 4 is excluded; 3 named networks remain
    assert data["count"] == 3

    first = data["networks"][0]
    assert first["ssid"] == "UniNet_SOC_5G"
    assert first["signal_percent"] == 92  # Picks strongest BSSID (92% over 64%)
    assert first["bssid_count"] == 2
    assert first["security"] == "WPA3-Personal"
    assert first["band"] == "5 GHz"
    assert first["is_connected"] is True
    assert first["has_saved_profile"] is True

    second = data["networks"][1]
    assert second["ssid"] == "Saved_Office_WiFi"
    assert second["band"] == "2.4 GHz"  # Inferred from Channel 6
    assert second["has_saved_profile"] is True
    assert second["is_open"] is False

    third = data["networks"][2]
    assert third["ssid"] == "Guest_Open_Lobby"
    assert third["is_open"] is True
    assert third["has_saved_profile"] is False


def test_empty_wifi_scan_results(net_env):
    client, mock_runner, _ = net_env
    mock_runner.wlan_networks_output = SAMPLE_WLAN_NETWORKS_EMPTY
    mock_runner.wlan_interfaces_output = SAMPLE_WLAN_INTERFACES_DISCONNECTED

    res = client.get("/api/v1/network/wifi/networks")
    assert res.status_code == 200
    data = res.json()
    assert data["wifi_available"] is True
    assert data["count"] == 0
    assert data["networks"] == []


def test_wifi_connect_with_password_saved_profile_open_and_failure(net_env):
    client, mock_runner, test_db = net_env

    # A) Connect with user-supplied password; verify temp XML is securely deleted
    mock_runner.post_connect_interfaces_output = SAMPLE_WLAN_INTERFACES_CONNECTED.replace(
        "UniNet_SOC_5G", "New_Protected_AP"
    )
    res_pw = client.post(
        "/api/v1/network/wifi/connect",
        json={
            "ssid": "New_Protected_AP",
            "password": "MyStrongPassword2026!",
            "security": "WPA2-Personal",
        },
    )
    assert res_pw.status_code == 200
    payload_pw = res_pw.json()
    assert payload_pw["success"] is True
    assert payload_pw["ssid"] == "New_Protected_AP"
    assert payload_pw["used_saved_profile"] is False
    assert "MyStrongPassword2026!" not in res_pw.text
    assert mock_runner.captured_profile_xml_exists_during_add is True
    assert mock_runner.last_temp_xml_path is not None
    assert not mock_runner.last_temp_xml_path.exists()

    # Verify password was never written anywhere in SQLite
    raw_db_bytes = test_db.read_bytes()
    assert b"MyStrongPassword2026!" not in raw_db_bytes

    # B) Connect using saved Windows profile without supplying password
    mock_runner.calls.clear()
    mock_runner.post_connect_interfaces_output = SAMPLE_WLAN_INTERFACES_CONNECTED.replace(
        "UniNet_SOC_5G", "Saved_Office_WiFi"
    )
    res_saved = client.post(
        "/api/v1/network/wifi/connect",
        json={"ssid": "Saved_Office_WiFi", "use_saved_profile": True},
    )
    assert res_saved.status_code == 200
    assert res_saved.json()["used_saved_profile"] is True
    assert not any(call[:4] == ["netsh", "wlan", "add", "profile"] for call in mock_runner.calls)
    # Also ensure `key=clear` is NEVER called anywhere
    assert not any("key=clear" in " ".join(call).lower() for call in mock_runner.calls)

    # C) Connect to an open network without password
    mock_runner.post_connect_interfaces_output = SAMPLE_WLAN_INTERFACES_CONNECTED.replace(
        "UniNet_SOC_5G", "Guest_Open_Lobby"
    )
    res_open = client.post(
        "/api/v1/network/wifi/connect",
        json={"ssid": "Guest_Open_Lobby", "security": "Open"},
    )
    assert res_open.status_code == 200
    assert res_open.json()["success"] is True

    # D) Connection failure when adapter fails authentication and stays disconnected
    mock_runner.post_connect_interfaces_output = SAMPLE_WLAN_INTERFACES_DISCONNECTED
    res_fail = client.post(
        "/api/v1/network/wifi/connect",
        json={
            "ssid": "BadPass_Network",
            "password": "WrongPassword123!",
            "security": "WPA2-Personal",
        },
    )
    assert res_fail.status_code == 502
    assert "did not complete" in res_fail.json()["detail"]
    assert "WrongPassword123!" not in res_fail.text


def test_wifi_disconnection(net_env):
    client, mock_runner, _ = net_env

    res = client.post("/api/v1/network/wifi/disconnect", json={"interface_name": "Wi-Fi"})
    assert res.status_code == 200
    data = res.json()
    assert data["success"] is True
    assert data["action"] == "disconnect"
    assert data["interface_name"] == "Wi-Fi"
    assert ["netsh", "wlan", "disconnect", "interface=Wi-Fi"] in mock_runner.calls


def test_missing_wireless_adapter_handling(net_env):
    client, mock_runner, _ = net_env
    mock_runner.wlan_interfaces_output = SAMPLE_NO_WLAN_ADAPTER
    mock_runner.wlan_networks_output = SAMPLE_NO_WLAN_ADAPTER

    # Scan gracefully reports wifi_available = False
    scan_res = client.get("/api/v1/network/wifi/networks")
    assert scan_res.status_code == 200
    assert scan_res.json()["wifi_available"] is False
    assert scan_res.json()["warning"] is not None

    # Connect & Disconnect return clear 404 Adapter Not Found
    conn_res = client.post(
        "/api/v1/network/wifi/connect",
        json={"ssid": "AnyNet", "security": "Open"},
    )
    assert conn_res.status_code == 404

    disc_res = client.post("/api/v1/network/wifi/disconnect")
    assert disc_res.status_code == 404


def test_invalid_input_and_unsupported_platform(net_env, tmp_path: Path):
    client, _, _ = net_env

    # Empty SSID -> 422
    assert client.post("/api/v1/network/wifi/connect", json={"ssid": "   "}).status_code == 422

    # Control characters in SSID -> 422
    assert (
        client.post("/api/v1/network/wifi/connect", json={"ssid": "Bad\x07SSID"}).status_code
        == 422
    )

    # SSID exceeding 32 UTF-8 bytes -> 422
    assert (
        client.post("/api/v1/network/wifi/connect", json={"ssid": "A" * 33}).status_code
        == 422
    )

    # Protected unsaved network without password -> 400
    missing_pw_res = client.post(
        "/api/v1/network/wifi/connect",
        json={"ssid": "Unsaved_Protected", "security": "WPA2-Personal"},
    )
    assert missing_pw_res.status_code == 400

    # Unsupported non-Windows platform -> 501
    linux_service = WindowsNetworkManagerService(
        db_path=tmp_path / "linux.db",
        command_runner=MockCommandRouter(),
        platform_name="linux",
    )
    linux_app = create_app(
        settings=Settings(
            UNINET_ENV="testing",
            UNINET_DB_PATH=str(tmp_path / "linux.db"),
            UNINET_SCHEMA_PATH=str(DEFAULT_SCHEMA_PATH),
        ),
        network_service=linux_service,
    )
    with TestClient(linux_app) as linux_client:
        res_linux = linux_client.get("/api/v1/network/current")
        assert res_linux.status_code == 501
        assert "requires Windows" in res_linux.json()["detail"]


def test_credential_redaction_and_windows_permission_errors(net_env):
    client, mock_runner, _ = net_env

    # 1. Unit check on XML keyMaterial and key=value redaction
    xml = build_wlan_profile_xml(
        "SecNet", security="WPA2-Personal", password="TopSecretWifiKey99!"
    )
    scrubbed_xml = redact_credentials(xml, secrets=["TopSecretWifiKey99!"])
    assert "TopSecretWifiKey99!" not in scrubbed_xml
    assert "<keyMaterial>[REDACTED]</keyMaterial>" in scrubbed_xml
    assert "TopSecret" not in redact_credentials("Error: password=TopSecret failed")

    # 2. Validation failure on too-short password must NEVER echo raw password in 422 body
    bad_pw = "TinyKey"
    val_res = client.post(
        "/api/v1/network/wifi/connect",
        json={"ssid": "OfficeNet", "password": bad_pw, "security": "WPA2-Personal"},
    )
    assert val_res.status_code == 422
    assert bad_pw not in val_res.text
    assert "[REDACTED]" in val_res.text

    # 3. Subprocess error echoing secret in stderr is redacted in API error response
    leaked_secret = "UltraSecretPassphrase88!"
    mock_runner.add_profile_result = CommandResult(
        1,
        "",
        f"Profile rejected: invalid keyMaterial {leaked_secret} in profile XML",
    )
    err_res = client.post(
        "/api/v1/network/wifi/connect",
        json={
            "ssid": "NewCorpAP",
            "password": leaked_secret,
            "security": "WPA2-Personal",
        },
    )
    assert err_res.status_code == 502
    assert leaked_secret not in err_res.text
    assert "[REDACTED]" in err_res.json()["detail"]

    # 4. Windows Location Services permission limitation -> clear 403 error
    mock_runner.wlan_networks_output = ""
    original_call = mock_runner.__call__

    def location_blocked_runner(args: list[str]) -> CommandResult:
        if args[:4] == ["netsh", "wlan", "show", "networks"]:
            return CommandResult(
                1,
                "Location services must be enabled to query Wi-Fi networks.",
                "",
            )
        return original_call(args)

    client.app.state.network_service._runner = location_blocked_runner
    perm_res = client.get("/api/v1/network/wifi/networks")
    assert perm_res.status_code == 403
    assert "Location Services" in perm_res.json()["detail"]
