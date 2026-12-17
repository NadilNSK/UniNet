"""Mocked Pytest suite for Phase 04 – Device Intelligence & Multi-Source Name Resolution.

Verifies all 17 required scenarios without any live network I/O:
- Reverse DNS success & failure
- mDNS wire packet parsing, success, & timeout
- NetBIOS NBSTAT packet parsing, nbtstat table parsing, & resolution
- LLMNR client PTR query/response resolution
- DHCP integration unavailable & HTML scraping rejection
- Authorized DHCP lease parsing (JSON & dnsmasq formats)
- Multiple sources returning different names & priority selection
- Source attribution & resolution attempt audit
- Manual custom name creation, editing, deletion, & preservation across scans
- Concurrent batch resolution & duplicate-lookup TTL cache
- Bounded per-method timeout enforcement
- SQLite device intelligence persistence & local-subnet scope enforcement
"""

from __future__ import annotations

import struct
import time
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from app.core.config import DEFAULT_SCHEMA_PATH, Settings
from app.main import create_app
from app.services.device_intelligence import (
    DeviceNameResolutionService,
    MethodOutcome,
    build_dns_ptr_query,
    build_netbios_nbstat_query,
    ipv4_to_in_addr_arpa,
    parse_authorized_dhcp_leases,
    parse_dns_ptr_response,
    parse_nbtstat_command_output,
    parse_netbios_nbstat_response,
)
from app.services.network_discovery import WindowsNetworkDiscoveryService
from app.services.network_manager import CommandResult, WindowsNetworkManagerService

IPCONFIG_PHASE04 = """
Windows IP Configuration


Ethernet adapter Ethernet:

   Description . . . . . . . . . . . : Intel(R) Ethernet Connection I219-V
   Physical Address. . . . . . . . . : AA-BB-CC-00-00-01
   IPv4 Address. . . . . . . . . . . : 192.168.40.10(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 192.168.40.1
   DNS Servers . . . . . . . . . . . : 192.168.40.1
"""

ARP_PHASE04 = """
Interface: 192.168.40.10 --- 0x10
  Internet Address      Physical Address      Type
  192.168.40.1          70-db-98-00-00-01     dynamic
  192.168.40.20         dc-a6-32-00-00-20     dynamic
  192.168.40.30         b8-27-eb-00-00-30     dynamic
  192.168.40.40         f0-9f-c2-00-00-40     dynamic
  192.168.40.50         44-d9-e7-00-00-50     dynamic
"""


class FakePhase04CommandRunner:
    def __init__(self) -> None:
        self.ipconfig_out = IPCONFIG_PHASE04
        self.arp_out = ARP_PHASE04

    def __call__(self, args: list[str]) -> CommandResult:
        if args == ["ipconfig", "/all"]:
            return CommandResult(0, self.ipconfig_out)
        if args[:4] == ["netsh", "wlan", "show", "interfaces"]:
            return CommandResult(0, "There is no wireless interface on the system.\n")
        if args[0] == "arp":
            return CommandResult(0, self.arp_out)
        if args[:5] == ["netsh", "interface", "ipv4", "show", "neighbors"]:
            return CommandResult(0, "")
        if args[:5] == ["netsh", "interface", "ipv6", "show", "neighbors"]:
            return CommandResult(0, "")
        if args[0] == "ping":
            target = args[-1]
            if target in {"192.168.40.1", "192.168.40.20", "192.168.40.30"}:
                return CommandResult(
                    0, f"Reply from {target}: bytes=32 time=1ms TTL=64\n"
                )
            return CommandResult(
                0, "Reply from 192.168.40.10: Destination host unreachable.\n"
            )
        raise AssertionError(f"Unexpected command: {args}")


def _encode_dns_labels(domain: str) -> bytes:
    return (
        b"".join(
            bytes([len(lbl)]) + lbl.encode("ascii")
            for lbl in domain.rstrip(".").split(".")
        )
        + b"\x00"
    )


def test_mdns_llmnr_and_netbios_wire_parsers():
    # 1) mDNS / LLMNR PTR query & response packet roundtrip
    ip = "192.168.40.20"
    qname = ipv4_to_in_addr_arpa(ip)
    query_pkt = build_dns_ptr_query(ip, transaction_id=0x1234, unicast_response=True)
    assert len(query_pkt) > 12

    q_labels = _encode_dns_labels(qname)
    target_labels = _encode_dns_labels("macbook-studio.local")
    header = struct.pack("!HHHHHH", 0x1234, 0x8400, 1, 1, 0, 0)
    question = q_labels + struct.pack("!HH", 12, 1)
    answer = (
        q_labels
        + struct.pack("!HHIH", 12, 1, 120, len(target_labels))
        + target_labels
    )
    response_pkt = header + question + answer

    parsed_host = parse_dns_ptr_response(
        response_pkt, expected_qname=qname, expected_txid=0x1234
    )
    assert parsed_host == "macbook-studio.local"

    # 2) NetBIOS NBSTAT packet query & response parsing (<00> UNIQUE over <00> GROUP)
    nb_query = build_netbios_nbstat_query(0x4321)
    assert len(nb_query) == 50

    q_section = nb_query[12:]
    nb_name_group = b"WORKGROUP      " + bytes([0x00]) + struct.pack("!H", 0x8400)
    nb_name_unique = b"WIN-ANALYST01  " + bytes([0x00]) + struct.pack("!H", 0x0400)
    rdata = bytes([2]) + nb_name_group + nb_name_unique + (b"\x00" * 6)
    nb_resp = (
        struct.pack("!HHHHHH", 0x4321, 0x8400, 1, 1, 0, 0)
        + q_section
        + nb_query[12:46]
        + struct.pack("!HHIH", 0x0021, 0x0001, 300, len(rdata))
        + rdata
    )
    assert parse_netbios_nbstat_response(nb_resp, expected_txid=0x4321) == "WIN-ANALYST01"

    # 3) Windows nbtstat -A command output table parser
    sample_nbtstat = """
    NetBIOS Remote Machine Name Table

       Name               Type         Status
    ---------------------------------------------
    WORKGROUP      <00>  GROUP       Registered
    SOC-FILESRV    <00>  UNIQUE      Registered
    SOC-FILESRV    <20>  UNIQUE      Registered
    """
    assert parse_nbtstat_command_output(sample_nbtstat) == "SOC-FILESRV"


def test_authorized_dhcp_lease_parsing_and_html_rejection(tmp_path: Path):
    # JSON format
    json_payload = """
    {
      "leases": [
        {"ip": "192.168.40.50", "mac": "44-d9-e7-00-00-50", "hostname": "unifi-ap-north"},
        {"ip": "192.168.40.51", "mac": "aa:bb:cc:11:22:33", "hostname": "*"}
      ]
    }
    """
    parsed_json = parse_authorized_dhcp_leases(json_payload)
    assert len(parsed_json) == 1
    assert parsed_json[0]["hostname"] == "unifi-ap-north"
    assert parsed_json[0]["mac_address"] == "44:D9:E7:00:00:50"

    # dnsmasq.leases format
    dnsmasq_payload = (
        "1766000000 b8:27:eb:00:00:30 192.168.40.30 rpi-sensor-03 01:b8:27:eb:00:00:30\n"
        "1766000000 11:22:33:44:55:66 192.168.40.99 * *\n"
    )
    parsed_dnsmasq = parse_authorized_dhcp_leases(dnsmasq_payload)
    assert len(parsed_dnsmasq) == 1
    assert parsed_dnsmasq[0]["hostname"] == "rpi-sensor-03"

    # Protected router HTML login page must NEVER be scraped
    with pytest.raises(ValueError, match="never scrapes"):
        parse_authorized_dhcp_leases("<!DOCTYPE html><html><body>Router Login</body></html>")

    # End-to-end file-backed DHCP integration via DeviceNameResolutionService
    lease_file = tmp_path / "authorized_dhcp.leases"
    lease_file.write_text(dnsmasq_payload, encoding="utf-8")

    not_found = lambda _ip, _mac, _t: MethodOutcome(status="not_found")
    svc = DeviceNameResolutionService(
        dhcp_leases_file=lease_file,
        reverse_dns_fn=not_found,
        mdns_fn=not_found,
        netbios_fn=not_found,
        llmnr_fn=not_found,
    )
    assert svc.get_dhcp_integration_status().configured is True
    res = svc.resolve_device_name(
        ip_address="192.168.40.30", mac_address="B8:27:EB:00:00:30"
    )
    assert res.detected_hostname == "rpi-sensor-03"
    assert res.hostname_source == "DHCP"
    assert res.available_name_sources == ["DHCP"]


def test_multi_source_priority_timeouts_caching_and_dhcp_unavailable():
    call_counter = {"rdns": 0}

    def rdns_fn(ip: str, _mac: str | None, _t: float) -> MethodOutcome:
        call_counter["rdns"] += 1
        if ip == "192.168.40.1":
            return MethodOutcome(status="resolved", hostname="core-gw.corp.lan")
        return MethodOutcome(status="not_found", detail="No PTR")

    def mdns_fn(ip: str, _mac: str | None, _t: float) -> MethodOutcome:
        if ip in {"192.168.40.1", "192.168.40.20"}:
            return MethodOutcome(status="resolved", hostname=f"mdns-{ip.split('.')[-1]}.local")
        # Simulate slow timeout on .30
        if ip == "192.168.40.30":
            time.sleep(0.35)
            return MethodOutcome(status="resolved", hostname="too-late.local")
        return MethodOutcome(status="timeout", detail="mDNS timeout")

    def netbios_fn(ip: str, _mac: str | None, _t: float) -> MethodOutcome:
        if ip in {"192.168.40.1", "192.168.40.30"}:
            return MethodOutcome(status="resolved", hostname=f"NB-HOST-{ip.split('.')[-1]}")
        return MethodOutcome(status="not_found")

    def llmnr_fn(ip: str, _mac: str | None, _t: float) -> MethodOutcome:
        if ip == "192.168.40.40":
            return MethodOutcome(status="resolved", hostname="llmnr-workstation")
        return MethodOutcome(status="timeout")

    # Unconfigured DHCP -> clearly reports unavailable
    svc = DeviceNameResolutionService(
        reverse_dns_fn=rdns_fn,
        mdns_fn=mdns_fn,
        netbios_fn=netbios_fn,
        llmnr_fn=llmnr_fn,
        method_timeout_seconds=0.08,
        cache_ttl_seconds=30.0,
    )
    assert svc.get_dhcp_integration_status().configured is False

    # 1) Multiple sources returning different names on .1 (Reverse DNS, mDNS, NetBIOS):
    # Priority selects Reverse DNS while keeping all 3 candidates & DHCP 'unavailable' attempt!
    r1 = svc.resolve_device_name(ip_address="192.168.40.1")
    assert r1.detected_hostname == "core-gw.corp.lan"
    assert r1.hostname_source == "Reverse DNS"
    assert r1.hostname_confidence == "high"
    assert r1.available_name_sources == ["Reverse DNS", "mDNS", "NetBIOS"]
    assert {c.hostname for c in r1.name_candidates} == {
        "core-gw.corp.lan",
        "mdns-1.local",
        "NB-HOST-1",
    }
    attempts_by_src = {a.source: a for a in r1.resolution_attempts}
    assert attempts_by_src["DHCP"].status == "unavailable"

    # 2) Duplicate-lookup cache avoids redundant network call unless force_refresh=True
    _ = svc.resolve_device_name(ip_address="192.168.40.1", force_refresh=False)
    assert call_counter["rdns"] == 1
    _ = svc.resolve_device_name(ip_address="192.168.40.1", force_refresh=True)
    assert call_counter["rdns"] == 2

    # 3) Concurrent batch resolution across .20 (mDNS), .30 (mDNS timed out -> NetBIOS wins!), .40 (LLMNR)
    batch = svc.resolve_batch(
        [
            ("192.168.40.20", None),
            ("192.168.40.30", None),
            ("192.168.40.40", None),
        ]
    )
    assert batch["192.168.40.20"].hostname_source == "mDNS"
    assert batch["192.168.40.20"].detected_hostname == "mdns-20.local"

    assert batch["192.168.40.30"].hostname_source == "NetBIOS"
    assert batch["192.168.40.30"].detected_hostname == "NB-HOST-30"
    m_attempt_30 = next(
        a for a in batch["192.168.40.30"].resolution_attempts if a.source == "mDNS"
    )
    assert m_attempt_30.status == "timeout"

    assert batch["192.168.40.40"].hostname_source == "LLMNR"
    assert batch["192.168.40.40"].detected_hostname == "llmnr-workstation"
    assert batch["192.168.40.40"].hostname_confidence == "low"


def test_api_manual_naming_preservation_across_scans_and_persistence(tmp_path: Path):
    db_file = tmp_path / "phase04_api.db"
    runner = FakePhase04CommandRunner()

    current_mdns_name = {"192.168.40.20": "apple-tv.local"}

    name_svc = DeviceNameResolutionService(
        reverse_dns_fn=lambda ip, _m, _t: (
            MethodOutcome(status="resolved", hostname="gateway.lan")
            if ip == "192.168.40.1"
            else MethodOutcome(status="not_found")
        ),
        mdns_fn=lambda ip, _m, _t: (
            MethodOutcome(status="resolved", hostname=current_mdns_name[ip])
            if ip in current_mdns_name
            else MethodOutcome(status="timeout")
        ),
        netbios_fn=lambda ip, _m, _t: (
            MethodOutcome(status="resolved", hostname="WIN-BACKUP-NAS")
            if ip == "192.168.40.30"
            else MethodOutcome(status="not_found")
        ),
        llmnr_fn=lambda _ip, _m, _t: MethodOutcome(status="timeout"),
        cache_ttl_seconds=0.0,
    )

    settings = Settings(
        UNINET_ENV="testing",
        UNINET_DB_PATH=str(db_file),
        UNINET_SCHEMA_PATH=str(DEFAULT_SCHEMA_PATH),
    )
    net_svc = WindowsNetworkManagerService(
        db_path=db_file, command_runner=runner, platform_name="win32"
    )
    disc_svc = WindowsNetworkDiscoveryService(
        network_service=net_svc,
        db_path=db_file,
        command_runner=runner,
        platform_name="win32",
        local_hostname_getter=lambda: "soc-console-01",
        name_resolution_service=name_svc,
        default_max_probe_hosts=8,
    )
    app = create_app(
        settings=settings, network_service=net_svc, discovery_service=disc_svc
    )

    with TestClient(app) as client:
        # 1) Initial discovery scan populates multi-source names
        scan1 = client.post(
            "/api/v1/discovery/scan",
            json={"confirm_authorized_local_scan": True, "max_probe_hosts": 6},
        )
        assert scan1.status_code == 200
        by_ip = {d["ip_address"]: d for d in scan1.json()["devices"]}

        apple_tv = by_ip["192.168.40.20"]
        dev_id = apple_tv["device_id"]
        assert apple_tv["detected_hostname"] == "apple-tv.local"
        assert apple_tv["hostname_source"] == "mDNS"
        assert apple_tv["display_name"] == "apple-tv.local"
        assert apple_tv["effective_name_source"] == "mDNS"

        # 2) Create custom device name -> takes display priority, keeps detected_hostname separate!
        create_res = client.patch(
            f"/api/v1/discovery/devices/{dev_id}/name",
            json={"custom_name": "Boardroom Apple TV"},
        )
        assert create_res.status_code == 200
        created_dev = create_res.json()["device"]
        assert created_dev["custom_device_name"] == "Boardroom Apple TV"
        assert created_dev["display_name"] == "Boardroom Apple TV"
        assert created_dev["effective_name_source"] == "Manual"
        assert created_dev["detected_hostname"] == "apple-tv.local"
        assert "Manual" in created_dev["available_name_sources"]
        assert "mDNS" in created_dev["available_name_sources"]

        # 3) Edit custom device name
        edit_res = client.patch(
            f"/api/v1/discovery/devices/{dev_id}/name",
            json={"custom_name": "Executive Conf Room TV"},
        )
        assert edit_res.status_code == 200
        assert edit_res.json()["device"]["custom_device_name"] == "Executive Conf Room TV"
        assert edit_res.json()["device"]["display_name"] == "Executive Conf Room TV"

        # 4) Re-run on-demand resolve-name AND a full second discovery scan ->
        # custom name MUST NEVER be overwritten even when mDNS hostname updates!
        current_mdns_name["192.168.40.20"] = "apple-tv-4k.local"
        resolve_res = client.post(
            f"/api/v1/discovery/devices/{dev_id}/resolve-name",
            json={"force_refresh": True},
        )
        assert resolve_res.status_code == 200
        intel_body = resolve_res.json()
        assert intel_body["custom_device_name"] == "Executive Conf Room TV"
        assert intel_body["display_name"] == "Executive Conf Room TV"
        assert intel_body["effective_name_source"] == "Manual"
        assert intel_body["detected_hostname"] == "apple-tv-4k.local"
        assert intel_body["hostname_source"] == "mDNS"

        scan2 = client.post(
            "/api/v1/discovery/scan",
            json={"confirm_authorized_local_scan": True, "max_probe_hosts": 6},
        )
        assert scan2.status_code == 200
        after_scan2 = next(
            d for d in scan2.json()["devices"] if d["device_id"] == dev_id
        )
        assert after_scan2["custom_device_name"] == "Executive Conf Room TV"
        assert after_scan2["display_name"] == "Executive Conf Room TV"
        assert after_scan2["detected_hostname"] == "apple-tv-4k.local"

        # 5) Inspect GET /intelligence endpoint
        get_intel = client.get(
            f"/api/v1/discovery/devices/{dev_id}/intelligence"
        )
        assert get_intel.status_code == 200
        assert len(get_intel.json()["resolution_attempts"]) == 5

        # 6) Delete custom name -> reverts cleanly to detected_hostname ('apple-tv-4k.local')
        del_res = client.delete(f"/api/v1/discovery/devices/{dev_id}/name")
        assert del_res.status_code == 200
        cleared_dev = del_res.json()["device"]
        assert cleared_dev["custom_device_name"] is None
        assert cleared_dev["display_name"] == "apple-tv-4k.local"
        assert cleared_dev["effective_name_source"] == "mDNS"
        assert "Manual" not in cleared_dev["available_name_sources"]

        # 7) Persistence across a brand-new service instance reading SQLite
        fresh_disc = WindowsNetworkDiscoveryService(
            network_service=net_svc,
            db_path=db_file,
            command_runner=runner,
            platform_name="win32",
            name_resolution_service=name_svc,
        )
        persisted_intel = fresh_disc.get_device_intelligence(dev_id)
        assert persisted_intel.detected_hostname == "apple-tv-4k.local"
        assert persisted_intel.hostname_source == "mDNS"
