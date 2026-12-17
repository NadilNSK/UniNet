"""Windows-first Network Connection Manager service for UniNet Phase 01.

Security & Engineering Guarantees:
- Never executes shell commands (`shell=False` strictly enforced).
- Never retrieves keys from Windows Wi-Fi profiles (`key=clear` is forbidden).
- Never logs, stores, or echoes Wi-Fi passwords in plaintext.
- Overwrites and deletes transient WLAN profile XML files immediately after OS import.
- Clearly surfaces Windows permission/location restrictions and unsupported OS platforms.
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable
from xml.sax.saxutils import escape as xml_escape

from app.db.sqlite import (
    get_latest_network_switch_event,
    record_network_switch_event,
)
from app.schemas.network import (
    AvailableWifiResponse,
    CurrentNetworkResponse,
    NetworkInterfaceItem,
    NetworkInterfacesResponse,
    NetworkSwitchEvent,
    WifiActionResponse,
    WifiNetworkItem,
)

logger = logging.getLogger("uninet.network_manager")

IPV4_PATTERN = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
KEY_MATERIAL_XML_PATTERN = re.compile(
    r"(<keyMaterial>)(.*?)(</keyMaterial>)", re.IGNORECASE | re.DOTALL
)
CREDENTIAL_KV_PATTERN = re.compile(
    r"\b(password|passphrase|key|keyMaterial|secret)\s*([:=])\s*([^\s,;\"']+)",
    re.IGNORECASE,
)

VIRTUAL_ADAPTER_MARKERS = (
    "vethernet",
    "hyper-v",
    "virtualbox",
    "vmware",
    "wi-fi direct virtual",
    "loopback",
    "tap-windows",
    "openvpn",
    "wintun",
    "tailscale",
    "zerotier",
    "bluetooth",
)


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str = ""


CommandRunner = Callable[[list[str]], CommandResult]


class NetworkServiceError(Exception):
    """Base exception for Network Connection Manager failures."""

    status_code: int = 400

    def __init__(self, message: str):
        super().__init__(redact_credentials(message))
        self.message = redact_credentials(message)


class UnsupportedPlatformError(NetworkServiceError):
    status_code = 501


class NetworkPermissionError(NetworkServiceError):
    status_code = 403


class NetworkAdapterNotFoundError(NetworkServiceError):
    status_code = 404


class NetworkValidationError(NetworkServiceError):
    status_code = 400


class NetworkOperationError(NetworkServiceError):
    status_code = 502


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def redact_credentials(text: str | None, secrets: Iterable[str | None] | None = None) -> str:
    """Scrub any credential patterns and explicit secret strings from text."""
    if not text:
        return ""
    scrubbed = text
    if secrets:
        for secret in secrets:
            if secret:
                scrubbed = scrubbed.replace(secret, "[REDACTED]")
    scrubbed = KEY_MATERIAL_XML_PATTERN.sub(r"\1[REDACTED]\3", scrubbed)
    scrubbed = CREDENTIAL_KV_PATTERN.sub(r"\1\2[REDACTED]", scrubbed)
    return scrubbed


def default_command_runner(args: list[str]) -> CommandResult:
    """Execute a Windows networking utility safely without a shell."""
    if not isinstance(args, list) or not args:
        raise ValueError("Command arguments must be a non-empty list.")
    for item in args:
        if not isinstance(item, str) or "\x00" in item:
            raise ValueError("Invalid command argument detected.")

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
    try:
        completed = subprocess.run(
            args,
            shell=False,
            capture_output=True,
            text=True,
            timeout=15,
            encoding="utf-8",
            errors="replace",
            creationflags=creationflags,
        )
        return CommandResult(
            returncode=completed.returncode,
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
        )
    except FileNotFoundError as exc:
        raise NetworkOperationError(
            f"Required Windows networking command '{args[0]}' is unavailable."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise NetworkOperationError(
            f"Windows networking command '{args[0]}' timed out."
        ) from exc


def infer_band_from_channel(channel: int | None) -> str | None:
    if channel is None:
        return None
    if 1 <= channel <= 14:
        return "2.4 GHz"
    if 32 <= channel <= 177:
        return "5 GHz"
    if channel > 177:
        return "6 GHz"
    return None


def _clean_ip_value(raw: str) -> str:
    cleaned = re.sub(r"\(.*?\)", "", raw).strip()
    return cleaned


def _is_virtual_adapter(name: str, description: str | None) -> bool:
    haystack = f"{name} {description or ''}".lower()
    return any(marker in haystack for marker in VIRTUAL_ADAPTER_MARKERS)


def parse_ipconfig_all(output: str) -> list[dict]:
    """Parse `ipconfig /all` output into normalized adapter dictionaries."""
    adapters: list[dict] = []
    current: dict | None = None
    last_field: str | None = None

    for raw_line in output.splitlines():
        line = raw_line.rstrip()
        if not line.strip():
            continue

        # Top-level section header (not indented, ends with ':')
        if not raw_line[0].isspace() and line.endswith(":"):
            header = line[:-1].strip()
            if header.lower() == "windows ip configuration":
                current = None
                last_field = None
                continue

            lower_header = header.lower()
            if lower_header.startswith("ethernet adapter "):
                iface_type = "Ethernet"
                name = header[len("Ethernet adapter ") :].strip()
            elif lower_header.startswith("wireless lan adapter "):
                iface_type = "Wi-Fi"
                name = header[len("Wireless LAN adapter ") :].strip()
            elif " adapter " in lower_header:
                idx = lower_header.find(" adapter ")
                iface_type = "Other"
                name = header[idx + len(" adapter ") :].strip()
            else:
                iface_type = "Other"
                name = header

            current = {
                "name": name,
                "interface_type": iface_type,
                "description": None,
                "mac_address": None,
                "media_disconnected": False,
                "ipv4_address": None,
                "subnet_mask": None,
                "gateways": [],
                "dns_servers": [],
            }
            adapters.append(current)
            last_field = None
            continue

        if current is None:
            continue

        # Key : Value line inside adapter block (indented 1-12 spaces, starts with letter)
        kv_match = re.match(
            r"^\s{1,12}([A-Za-z][A-Za-z0-9\s\-/()*.,]*?)\s*:\s*(.*)$",
            raw_line,
        )
        if kv_match:
            key_clean = kv_match.group(1).replace(".", "").strip().lower()
            val_clean = kv_match.group(2).strip()

            if key_clean == "description":
                current["description"] = val_clean or None
                last_field = "description"
            elif key_clean == "physical address":
                current["mac_address"] = val_clean or None
                last_field = "mac_address"
            elif key_clean == "media state":
                if "disconnected" in val_clean.lower():
                    current["media_disconnected"] = True
                last_field = "media_state"
            elif key_clean in {"ipv4 address", "ip address", "autoconfiguration ipv4 address"}:
                cleaned_ip = _clean_ip_value(val_clean)
                if cleaned_ip and current["ipv4_address"] is None:
                    current["ipv4_address"] = cleaned_ip
                last_field = "ipv4_address"
            elif key_clean == "subnet mask":
                current["subnet_mask"] = val_clean or None
                last_field = "subnet_mask"
            elif key_clean == "default gateway":
                if val_clean:
                    current["gateways"].append(_clean_ip_value(val_clean))
                last_field = "default_gateway"
            elif key_clean == "dns servers":
                if val_clean:
                    current["dns_servers"].append(_clean_ip_value(val_clean))
                last_field = "dns_servers"
            else:
                last_field = None
        else:
            # Indented continuation line (multi-line Default Gateway or DNS Servers)
            cont_val = _clean_ip_value(line.strip())
            if not cont_val:
                continue
            if last_field == "default_gateway":
                if "." in cont_val or ":" in cont_val:
                    current["gateways"].append(cont_val)
            elif last_field == "dns_servers":
                if "." in cont_val or ":" in cont_val:
                    current["dns_servers"].append(cont_val)

    # Post-process gateways & deduplicate DNS servers
    for item in adapters:
        gateways = [g for g in item.pop("gateways", []) if g]
        ipv4_gateways = [g for g in gateways if IPV4_PATTERN.match(g)]
        item["default_gateway"] = (
            ipv4_gateways[0] if ipv4_gateways else (gateways[0] if gateways else None)
        )

        seen_dns: list[str] = []
        for dns in item["dns_servers"]:
            # Strip zone index on IPv6 link-local DNS like fec0:0:0:ffff::1%1
            normalized_dns = dns.split("%")[0].strip()
            if normalized_dns and normalized_dns not in seen_dns:
                seen_dns.append(normalized_dns)
        item["dns_servers"] = seen_dns
        item["is_virtual"] = _is_virtual_adapter(item["name"], item["description"])

    return adapters


def parse_wlan_interfaces(output: str) -> list[dict]:
    """Parse `netsh wlan show interfaces` output."""
    if "there is no wireless interface on the system" in output.lower():
        return []

    interfaces: list[dict] = []
    current: dict | None = None

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue

        key_raw, _, val_raw = line.partition(":")
        key = key_raw.strip().lower()
        value = val_raw.strip()

        if key == "name":
            current = {
                "name": value,
                "description": None,
                "state": "disconnected",
                "ssid": None,
                "bssid": None,
                "band": None,
                "channel": None,
                "radio_type": None,
                "authentication": None,
                "cipher": None,
                "signal_percent": None,
                "profile": None,
            }
            interfaces.append(current)
        elif current is not None:
            if key == "description":
                current["description"] = value or None
            elif key == "state":
                current["state"] = value.lower()
            elif key == "ssid":
                current["ssid"] = value or None
            elif key in {"bssid", "ap bssid"}:
                current["bssid"] = value or None
            elif key == "band":
                current["band"] = value or None
            elif key == "channel":
                try:
                    current["channel"] = int(value)
                except ValueError:
                    current["channel"] = None
            elif key == "radio type":
                current["radio_type"] = value or None
            elif key == "authentication":
                current["authentication"] = value or None
            elif key == "cipher":
                current["cipher"] = value or None
            elif key == "signal":
                match = re.search(r"(\d+)\s*%", value)
                if match:
                    current["signal_percent"] = max(0, min(100, int(match.group(1))))
            elif key == "profile":
                current["profile"] = value or None

    for iface in interfaces:
        if not iface["band"] and iface["channel"]:
            iface["band"] = infer_band_from_channel(iface["channel"])

    return interfaces


def parse_wlan_profiles(output: str) -> set[str]:
    """Extract saved Windows Wi-Fi profile names (never reads profile passwords)."""
    profiles: set[str] = set()
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if "profile" in line.lower() and ":" in line:
            key, _, val = line.partition(":")
            if "user profile" in key.lower():
                profile_name = val.strip()
                if profile_name:
                    profiles.add(profile_name)
    return profiles


def parse_wlan_networks(
    output: str,
    *,
    connected_ssid: str | None = None,
    saved_profiles: set[str] | None = None,
) -> tuple[str | None, list[WifiNetworkItem]]:
    """Parse `netsh wlan show networks mode=bssid` into sorted WifiNetworkItem models."""
    known_profiles = saved_profiles or set()
    interface_name: str | None = None
    raw_networks: list[dict] = []
    current_net: dict | None = None
    current_bssid: dict | None = None

    ssid_header_re = re.compile(r"^SSID\s+\d+\s*:\s*(.*)$", re.IGNORECASE)
    bssid_header_re = re.compile(r"^BSSID\s+\d+\s*:\s*(.*)$", re.IGNORECASE)

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        if line.lower().startswith("interface name") and ":" in line:
            _, _, val = line.partition(":")
            interface_name = val.strip() or None
            continue

        ssid_match = ssid_header_re.match(line)
        if ssid_match:
            current_bssid = None
            ssid_val = ssid_match.group(1).strip()
            current_net = {
                "ssid": ssid_val,
                "authentication": "Unknown",
                "encryption": None,
                "bssids": [],
            }
            raw_networks.append(current_net)
            continue

        if current_net is None:
            continue

        bssid_match = bssid_header_re.match(line)
        if bssid_match:
            current_bssid = {
                "bssid": bssid_match.group(1).strip(),
                "signal_percent": 0,
                "radio_type": None,
                "band": None,
                "channel": None,
            }
            current_net["bssids"].append(current_bssid)
            continue

        if ":" not in line:
            continue

        key_raw, _, val_raw = line.partition(":")
        key = key_raw.strip().lower()
        val = val_raw.strip()

        if current_bssid is not None:
            if key == "signal":
                m = re.search(r"(\d+)\s*%", val)
                if m:
                    current_bssid["signal_percent"] = max(0, min(100, int(m.group(1))))
            elif key == "radio type":
                current_bssid["radio_type"] = val or None
            elif key == "band":
                current_bssid["band"] = val or None
            elif key == "channel":
                try:
                    current_bssid["channel"] = int(val)
                except ValueError:
                    current_bssid["channel"] = None
        else:
            if key == "authentication":
                current_net["authentication"] = val or "Unknown"
            elif key == "encryption":
                current_net["encryption"] = val or None

    items_by_ssid: dict[str, WifiNetworkItem] = {}
    for net in raw_networks:
        ssid = net["ssid"]
        if not ssid:
            # Skip unnamed/hidden broadcast entries
            continue

        bssids = net["bssids"]
        best_bssid = (
            max(bssids, key=lambda b: b.get("signal_percent", 0))
            if bssids
            else {
                "signal_percent": 0,
                "radio_type": None,
                "band": None,
                "channel": None,
            }
        )
        channel = best_bssid.get("channel")
        band = best_bssid.get("band") or infer_band_from_channel(channel)
        security = net["authentication"] or "Unknown"
        encryption = net["encryption"]
        is_open = security.lower() in {"open", "none"} and (
            encryption is None or encryption.lower() in {"none", ""}
        )

        candidate = WifiNetworkItem(
            ssid=ssid,
            signal_percent=best_bssid.get("signal_percent", 0),
            security=security,
            encryption=encryption,
            is_open=is_open,
            band=band,
            channel=channel,
            radio_type=best_bssid.get("radio_type"),
            bssid_count=max(1, len(bssids)),
            is_connected=bool(connected_ssid and ssid == connected_ssid),
            has_saved_profile=ssid in known_profiles,
        )

        existing = items_by_ssid.get(ssid)
        if existing is None or candidate.signal_percent > existing.signal_percent:
            items_by_ssid[ssid] = candidate

    sorted_items = sorted(
        items_by_ssid.values(),
        key=lambda item: (not item.is_connected, -item.signal_percent, item.ssid.lower()),
    )
    return interface_name, sorted_items


def build_wlan_profile_xml(ssid: str, *, security: str | None, password: str | None) -> str:
    """Build a Windows WLANProfile XML document with strict XML and hex escaping."""
    escaped_ssid = xml_escape(ssid)
    hex_ssid = ssid.encode("utf-8").hex().upper()
    sec_lower = (security or "").lower()

    if password is None:
        auth_tag = "open"
        enc_tag = "none"
        key_block = ""
    else:
        if "wpa3" in sec_lower or "sae" in sec_lower:
            auth_tag = "WPA3SAE"
            enc_tag = "AES"
        elif sec_lower.startswith("wpa-"):
            auth_tag = "WPAPSK"
            enc_tag = "AES"
        else:
            auth_tag = "WPA2PSK"
            enc_tag = "AES"

        escaped_password = xml_escape(password)
        key_block = (
            "\n            <sharedKey>"
            "\n                <keyType>passPhrase</keyType>"
            "\n                <protected>false</protected>"
            f"\n                <keyMaterial>{escaped_password}</keyMaterial>"
            "\n            </sharedKey>"
        )

    return (
        '<?xml version="1.0"?>\n'
        '<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">\n'
        f"    <name>{escaped_ssid}</name>\n"
        "    <SSIDConfig>\n"
        "        <SSID>\n"
        f"            <hex>{hex_ssid}</hex>\n"
        f"            <name>{escaped_ssid}</name>\n"
        "        </SSID>\n"
        "    </SSIDConfig>\n"
        "    <connectionType>ESS</connectionType>\n"
        "    <connectionMode>manual</connectionMode>\n"
        "    <MSM>\n"
        "        <security>\n"
        "            <authEncryption>\n"
        f"                <authentication>{auth_tag}</authentication>\n"
        f"                <encryption>{enc_tag}</encryption>\n"
        "                <useOneX>false</useOneX>\n"
        f"            </authEncryption>{key_block}\n"
        "        </security>\n"
        "    </MSM>\n"
        "</WLANProfile>\n"
    )


def _secure_delete_file(path: Path) -> None:
    """Overwrite temporary XML contents with zeros before unlinking."""
    try:
        if path.exists():
            size = path.stat().st_size
            if size > 0:
                with open(path, "r+b") as handle:
                    handle.write(b"\x00" * size)
                    handle.flush()
            path.unlink(missing_ok=True)
    except OSError:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


class WindowsNetworkManagerService:
    """Business logic layer for inspecting and managing Windows network connections."""

    def __init__(
        self,
        *,
        db_path: Path | None = None,
        command_runner: CommandRunner | None = None,
        platform_name: str | None = None,
        verify_attempts: int = 4,
        verify_delay_seconds: float = 0.6,
    ) -> None:
        self._db_path = db_path
        self._runner = command_runner or default_command_runner
        self._platform = platform_name or sys.platform
        self._verify_attempts = max(1, verify_attempts)
        self._verify_delay_seconds = max(0.0, verify_delay_seconds)
        self._lock = threading.Lock()
        self._last_snapshot: dict | None = None

    def _ensure_windows(self) -> None:
        if self._platform != "win32":
            raise UnsupportedPlatformError(
                f"Network Connection Manager requires Windows (win32); current platform '{self._platform}' is not supported."
            )

    @staticmethod
    def _inspect_os_errors(result: CommandResult, secrets: Iterable[str | None] | None = None) -> None:
        combined = f"{result.stdout}\n{result.stderr}".lower()
        if (
            "location services" in combined
            or "location permission" in combined
            or "turn on location" in combined
        ):
            raise NetworkPermissionError(
                "Windows Location Services permission is required by Windows to access Wi-Fi scan details. Enable Location Services in Windows Settings > Privacy & security > Location."
            )
        if (
            "access is denied" in combined
            or "requires elevation" in combined
            or "run as administrator" in combined
        ):
            raise NetworkPermissionError(
                "Windows denied permission for this network action. Check user privileges or Windows WLAN policy restrictions."
            )
        if (
            "there is no wireless interface on the system" in combined
            or "wireless autoconfig service (wlansvc) is not running" in combined
        ):
            raise NetworkAdapterNotFoundError(
                "No active Windows wireless network adapter (WLAN AutoConfig) is available on this system."
            )
        if result.returncode != 0:
            detail = redact_credentials((result.stderr or result.stdout).strip(), secrets=secrets)
            raise NetworkOperationError(
                detail or f"Windows networking command exited with status {result.returncode}."
            )

    def _collect_interfaces_and_wlan(self) -> tuple[list[NetworkInterfaceItem], list[dict]]:
        self._ensure_windows()
        ip_res = self._runner(["ipconfig", "/all"])
        if ip_res.returncode != 0 and not ip_res.stdout.strip():
            self._inspect_os_errors(ip_res)

        wlan_res = self._runner(["netsh", "wlan", "show", "interfaces"])
        wlan_combined = f"{wlan_res.stdout}\n{wlan_res.stderr}".lower()
        if (
            wlan_res.returncode == 0
            and "there is no wireless interface" not in wlan_combined
        ):
            wlan_ifaces = parse_wlan_interfaces(wlan_res.stdout)
        else:
            wlan_ifaces = []

        wlan_by_name = {w["name"].lower(): w for w in wlan_ifaces}
        parsed_adapters = parse_ipconfig_all(ip_res.stdout)

        items: list[NetworkInterfaceItem] = []
        seen_wlan_names: set[str] = set()

        for adapter in parsed_adapters:
            name = adapter["name"]
            wlan_info = wlan_by_name.get(name.lower())
            if wlan_info:
                seen_wlan_names.add(name.lower())

            iface_type = adapter["interface_type"]
            if wlan_info:
                iface_type = "Wi-Fi"

            if wlan_info:
                is_active = wlan_info.get("state") == "connected"
            else:
                is_active = bool(
                    not adapter["media_disconnected"] and adapter["ipv4_address"]
                )

            items.append(
                NetworkInterfaceItem(
                    name=name,
                    description=adapter["description"] or (wlan_info or {}).get("description"),
                    interface_type=iface_type,
                    status="connected" if is_active else "disconnected",
                    is_active=is_active,
                    is_primary=False,
                    is_virtual=adapter["is_virtual"],
                    mac_address=adapter["mac_address"],
                    ipv4_address=adapter["ipv4_address"] if is_active else None,
                    subnet_mask=adapter["subnet_mask"] if is_active else None,
                    default_gateway=adapter["default_gateway"] if is_active else None,
                    dns_servers=adapter["dns_servers"] if is_active else [],
                    ssid=wlan_info.get("ssid") if wlan_info and is_active else None,
                    signal_percent=(
                        wlan_info.get("signal_percent") if wlan_info and is_active else None
                    ),
                )
            )

        # Include any WLAN adapter reported by netsh that wasn't matched in ipconfig
        for wlan in wlan_ifaces:
            if wlan["name"].lower() in seen_wlan_names:
                continue
            is_active = wlan.get("state") == "connected"
            items.append(
                NetworkInterfaceItem(
                    name=wlan["name"],
                    description=wlan.get("description"),
                    interface_type="Wi-Fi",
                    status="connected" if is_active else "disconnected",
                    is_active=is_active,
                    is_primary=False,
                    is_virtual=_is_virtual_adapter(wlan["name"], wlan.get("description")),
                    ssid=wlan.get("ssid") if is_active else None,
                    signal_percent=wlan.get("signal_percent") if is_active else None,
                )
            )

        # Select primary active interface:
        # Priority: active + non-virtual + has default_gateway -> active + has default_gateway
        # -> active + non-virtual (Ethernet/Wi-Fi) -> active
        active_candidates = [
            i for i in items if i.is_active and i.interface_type in {"Ethernet", "Wi-Fi"}
        ]
        if active_candidates:
            active_candidates.sort(
                key=lambda i: (
                    not bool(i.default_gateway),
                    i.is_virtual,
                    0 if i.interface_type == "Ethernet" else 1,
                )
            )
            primary_name = active_candidates[0].name
            for item in items:
                if item.name == primary_name:
                    item.is_primary = True
                    break

        return items, wlan_ifaces

    def _detect_and_record_switch(
        self,
        *,
        connection_type: str,
        interface_name: str | None,
        ssid: str | None,
        ipv4_address: str | None,
        default_gateway: str | None,
        timestamp: str,
    ) -> tuple[str, bool, NetworkSwitchEvent | None]:
        fingerprint = (
            f"{connection_type}|{interface_name or ''}|{ssid or ''}|"
            f"{ipv4_address or ''}|{default_gateway or ''}"
        )
        current_snapshot = {
            "fingerprint": fingerprint,
            "connection_type": connection_type,
            "interface_name": interface_name,
            "ssid": ssid,
            "ipv4_address": ipv4_address,
        }

        with self._lock:
            previous = self._last_snapshot
            if previous is None:
                self._last_snapshot = current_snapshot
                latest_db_event = (
                    get_latest_network_switch_event(self._db_path)
                    if self._db_path
                    else None
                )
                return (
                    fingerprint,
                    False,
                    NetworkSwitchEvent(**latest_db_event) if latest_db_event else None,
                )

            if previous["fingerprint"] == fingerprint:
                latest_db_event = (
                    get_latest_network_switch_event(self._db_path)
                    if self._db_path
                    else None
                )
                return (
                    fingerprint,
                    False,
                    NetworkSwitchEvent(**latest_db_event) if latest_db_event else None,
                )

            # A legitimate network transition occurred!
            self._last_snapshot = current_snapshot
            prev_label = self._format_endpoint_label(previous)
            curr_label = self._format_endpoint_label(current_snapshot)
            summary = f"Active network switched from {prev_label} to {curr_label}."

            stored = None
            if self._db_path:
                stored = record_network_switch_event(
                    self._db_path,
                    previous_connection_type=previous["connection_type"],
                    previous_interface=previous["interface_name"],
                    previous_ssid=previous["ssid"],
                    previous_ipv4=previous["ipv4_address"],
                    current_connection_type=connection_type,
                    current_interface=interface_name,
                    current_ssid=ssid,
                    current_ipv4=ipv4_address,
                    summary=summary,
                    detected_at=timestamp,
                )

            event_payload = stored or {
                "id": None,
                "previous_connection_type": previous["connection_type"],
                "previous_interface": previous["interface_name"],
                "previous_ssid": previous["ssid"],
                "previous_ipv4": previous["ipv4_address"],
                "current_connection_type": connection_type,
                "current_interface": interface_name,
                "current_ssid": ssid,
                "current_ipv4": ipv4_address,
                "summary": summary,
                "detected_at": timestamp,
            }
            logger.info(redact_credentials(summary))
            return fingerprint, True, NetworkSwitchEvent(**event_payload)

    @staticmethod
    def _format_endpoint_label(snapshot: dict) -> str:
        conn_type = snapshot["connection_type"]
        if conn_type == "None":
            return "Disconnected"
        details = [
            part
            for part in (
                snapshot.get("ssid") or snapshot.get("interface_name"),
                snapshot.get("ipv4_address"),
            )
            if part
        ]
        if details:
            return f"{conn_type} ({', '.join(details)})"
        return conn_type

    def get_current_network(self) -> CurrentNetworkResponse:
        """Inspect active Windows network connection and detect switching events."""
        interfaces, wlan_ifaces = self._collect_interfaces_and_wlan()
        primary = next((item for item in interfaces if item.is_primary), None)
        timestamp = utc_now_iso()

        if primary is None:
            fingerprint, switched, latest_event = self._detect_and_record_switch(
                connection_type="None",
                interface_name=None,
                ssid=None,
                ipv4_address=None,
                default_gateway=None,
                timestamp=timestamp,
            )
            return CurrentNetworkResponse(
                connected=False,
                status="disconnected",
                connection_type="None",
                fingerprint=fingerprint,
                network_switched=switched,
                latest_switch_event=latest_event,
                timestamp=timestamp,
            )

        wlan_detail = None
        if primary.interface_type == "Wi-Fi":
            wlan_detail = next(
                (w for w in wlan_ifaces if w["name"].lower() == primary.name.lower()),
                wlan_ifaces[0] if wlan_ifaces else None,
            )

        conn_type = "Wi-Fi" if primary.interface_type == "Wi-Fi" else "Ethernet"
        ssid = (wlan_detail or {}).get("ssid") or primary.ssid

        fingerprint, switched, latest_event = self._detect_and_record_switch(
            connection_type=conn_type,
            interface_name=primary.name,
            ssid=ssid,
            ipv4_address=primary.ipv4_address,
            default_gateway=primary.default_gateway,
            timestamp=timestamp,
        )

        return CurrentNetworkResponse(
            connected=True,
            status="connected",
            connection_type=conn_type,
            interface_name=primary.name,
            adapter_description=primary.description,
            ssid=ssid,
            ipv4_address=primary.ipv4_address,
            subnet_mask=primary.subnet_mask,
            default_gateway=primary.default_gateway,
            dns_servers=primary.dns_servers,
            signal_percent=(wlan_detail or {}).get("signal_percent") or primary.signal_percent,
            security=(wlan_detail or {}).get("authentication"),
            band=(wlan_detail or {}).get("band"),
            channel=(wlan_detail or {}).get("channel"),
            profile_name=(wlan_detail or {}).get("profile"),
            fingerprint=fingerprint,
            network_switched=switched,
            latest_switch_event=latest_event,
            timestamp=timestamp,
        )

    def get_network_interfaces(self) -> NetworkInterfacesResponse:
        """Return all Ethernet and Wi-Fi adapters with active Ethernet detection."""
        interfaces, _ = self._collect_interfaces_and_wlan()
        # Filter out disconnected auxiliary "Other" pseudo-adapters while keeping Ethernet & Wi-Fi
        relevant = [
            iface
            for iface in interfaces
            if iface.interface_type in {"Ethernet", "Wi-Fi"} or iface.is_active
        ]
        # Sort primary first, then Ethernet/Wi-Fi active, then by name
        relevant.sort(
            key=lambda i: (not i.is_primary, not i.is_active, i.is_virtual, i.name.lower())
        )
        active_ethernet = [
            i for i in relevant if i.interface_type == "Ethernet" and i.is_active
        ]
        return NetworkInterfacesResponse(
            total_count=len(relevant),
            active_ethernet_count=len(active_ethernet),
            ethernet_connected=len(active_ethernet) > 0,
            interfaces=relevant,
            timestamp=utc_now_iso(),
        )

    def get_available_wifi_networks(self) -> AvailableWifiResponse:
        """Scan and parse visible Wi-Fi networks, signal strength, security, and bands."""
        self._ensure_windows()
        timestamp = utc_now_iso()

        iface_res = self._runner(["netsh", "wlan", "show", "interfaces"])
        iface_combined = f"{iface_res.stdout}\n{iface_res.stderr}".lower()
        if (
            "there is no wireless interface on the system" in iface_combined
            or "wireless autoconfig service (wlansvc) is not running" in iface_combined
        ):
            return AvailableWifiResponse(
                wifi_available=False,
                interface_name=None,
                connected_ssid=None,
                count=0,
                networks=[],
                warning="No active wireless network adapter detected on this computer.",
                timestamp=timestamp,
            )

        if iface_res.returncode != 0:
            self._inspect_os_errors(iface_res)

        wlan_ifaces = parse_wlan_interfaces(iface_res.stdout)
        primary_wlan = wlan_ifaces[0] if wlan_ifaces else None
        connected_ssid = (
            primary_wlan["ssid"]
            if primary_wlan and primary_wlan.get("state") == "connected"
            else None
        )

        profiles_res = self._runner(["netsh", "wlan", "show", "profiles"])
        saved_profiles = (
            parse_wlan_profiles(profiles_res.stdout)
            if profiles_res.returncode == 0
            else set()
        )

        scan_res = self._runner(["netsh", "wlan", "show", "networks", "mode=bssid"])
        scan_combined = f"{scan_res.stdout}\n{scan_res.stderr}".lower()
        if (
            "there is no wireless interface on the system" in scan_combined
            or "wireless autoconfig service (wlansvc) is not running" in scan_combined
        ):
            return AvailableWifiResponse(
                wifi_available=False,
                interface_name=None,
                connected_ssid=None,
                count=0,
                networks=[],
                warning="No active wireless network adapter detected on this computer.",
                timestamp=timestamp,
            )

        if scan_res.returncode != 0:
            self._inspect_os_errors(scan_res)

        scan_iface, networks = parse_wlan_networks(
            scan_res.stdout,
            connected_ssid=connected_ssid,
            saved_profiles=saved_profiles,
        )

        return AvailableWifiResponse(
            wifi_available=True,
            interface_name=scan_iface or (primary_wlan["name"] if primary_wlan else None),
            connected_ssid=connected_ssid,
            count=len(networks),
            networks=networks,
            warning=None,
            timestamp=timestamp,
        )

    def connect_wifi(
        self,
        *,
        ssid: str,
        password: str | None = None,
        security: str | None = None,
        use_saved_profile: bool = False,
        interface_name: str | None = None,
    ) -> WifiActionResponse:
        """Connect to an open, saved-profile, or password-protected Wi-Fi network."""
        self._ensure_windows()
        secrets_to_redact = [password] if password else []

        iface_res = self._runner(["netsh", "wlan", "show", "interfaces"])
        self._inspect_os_errors(iface_res, secrets=secrets_to_redact)
        wlan_ifaces = parse_wlan_interfaces(iface_res.stdout)
        if not wlan_ifaces:
            raise NetworkAdapterNotFoundError(
                "No wireless network adapter found on this computer."
            )

        target_iface = interface_name or wlan_ifaces[0]["name"]
        if interface_name and not any(
            w["name"].lower() == interface_name.lower() for w in wlan_ifaces
        ):
            raise NetworkAdapterNotFoundError(
                f"Wireless adapter '{interface_name}' was not found."
            )

        profiles_res = self._runner(["netsh", "wlan", "show", "profiles"])
        saved_profiles = (
            parse_wlan_profiles(profiles_res.stdout)
            if profiles_res.returncode == 0
            else set()
        )
        has_saved = ssid in saved_profiles

        # Discover network security from live scan if not supplied by caller
        detected_security = security
        if not detected_security:
            scan_res = self._runner(["netsh", "wlan", "show", "networks", "mode=bssid"])
            if scan_res.returncode == 0:
                _, scanned_nets = parse_wlan_networks(
                    scan_res.stdout, saved_profiles=saved_profiles
                )
                matched = next((n for n in scanned_nets if n.ssid == ssid), None)
                if matched:
                    detected_security = matched.security

        sec_lower = (detected_security or "").lower()
        is_enterprise = "enterprise" in sec_lower or "802.1x" in sec_lower
        is_open_network = sec_lower in {"open", "none"}

        used_saved_profile = False

        if use_saved_profile or (password is None and has_saved):
            if not has_saved:
                raise NetworkValidationError(
                    f"No saved Windows Wi-Fi profile exists for '{ssid}'. Enter a password to connect."
                )
            used_saved_profile = True
        elif password is None:
            if not is_open_network:
                raise NetworkValidationError(
                    f"Wi-Fi network '{ssid}' requires authentication. Please provide a password."
                )
            # Open network without an existing profile -> register open profile XML
            self._register_transient_wlan_profile(
                ssid=ssid,
                security="Open",
                password=None,
                interface_name=target_iface,
            )
        else:
            if is_enterprise:
                raise NetworkValidationError(
                    f"Network '{ssid}' uses 802.1X Enterprise authentication. Configure its EAP/certificate profile in Windows Settings first, then connect using Saved Profile mode."
                )
            self._register_transient_wlan_profile(
                ssid=ssid,
                security=detected_security or "WPA2-Personal",
                password=password,
                interface_name=target_iface,
            )

        connect_cmd = [
            "netsh",
            "wlan",
            "connect",
            f"name={ssid}",
            f"ssid={ssid}",
            f"interface={target_iface}",
        ]
        connect_res = self._runner(connect_cmd)
        if connect_res.returncode != 0:
            self._inspect_os_errors(connect_res, secrets=secrets_to_redact)

        # Verify adapter association state
        connected_ok = False
        last_state = "unknown"
        for attempt in range(self._verify_attempts):
            if attempt > 0 and self._verify_delay_seconds > 0:
                time.sleep(self._verify_delay_seconds)
            verify_res = self._runner(["netsh", "wlan", "show", "interfaces"])
            if verify_res.returncode != 0:
                continue
            current_ifaces = parse_wlan_interfaces(verify_res.stdout)
            matched_iface = next(
                (w for w in current_ifaces if w["name"].lower() == target_iface.lower()),
                current_ifaces[0] if current_ifaces else None,
            )
            if matched_iface:
                last_state = matched_iface.get("state", "unknown")
                if (
                    last_state == "connected"
                    and matched_iface.get("ssid") == ssid
                ):
                    connected_ok = True
                    break

        if not connected_ok:
            raise NetworkOperationError(
                f"Connection to '{ssid}' did not complete (adapter state: {last_state}). Verify the password and signal range."
            )

        return WifiActionResponse(
            success=True,
            action="connect",
            ssid=ssid,
            interface_name=target_iface,
            used_saved_profile=used_saved_profile,
            message=f"Connected to Wi-Fi network '{ssid}' on interface '{target_iface}'.",
            timestamp=utc_now_iso(),
        )

    def _register_transient_wlan_profile(
        self,
        *,
        ssid: str,
        security: str,
        password: str | None,
        interface_name: str,
    ) -> None:
        """Import a WLAN profile into Windows DPAPI storage and securely shred temp XML."""
        secrets = [password] if password else []
        xml_payload = build_wlan_profile_xml(ssid, security=security, password=password)
        fd, raw_path = tempfile.mkstemp(prefix="uninet_wlan_", suffix=".xml")
        temp_path = Path(raw_path)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(xml_payload)
                handle.flush()

            add_cmd = [
                "netsh",
                "wlan",
                "add",
                "profile",
                f"filename={temp_path}",
                f"interface={interface_name}",
                "user=current",
            ]
            add_res = self._runner(add_cmd)
            if add_res.returncode != 0:
                self._inspect_os_errors(add_res, secrets=secrets)
        finally:
            _secure_delete_file(temp_path)

    def disconnect_wifi(self, *, interface_name: str | None = None) -> WifiActionResponse:
        """Disconnect from the active Wi-Fi network."""
        self._ensure_windows()
        iface_res = self._runner(["netsh", "wlan", "show", "interfaces"])
        self._inspect_os_errors(iface_res)
        wlan_ifaces = parse_wlan_interfaces(iface_res.stdout)
        if not wlan_ifaces:
            raise NetworkAdapterNotFoundError(
                "No wireless network adapter found on this computer."
            )

        target_iface = interface_name or wlan_ifaces[0]["name"]
        if interface_name and not any(
            w["name"].lower() == interface_name.lower() for w in wlan_ifaces
        ):
            raise NetworkAdapterNotFoundError(
                f"Wireless adapter '{interface_name}' was not found."
            )

        disc_cmd = ["netsh", "wlan", "disconnect", f"interface={target_iface}"]
        disc_res = self._runner(disc_cmd)
        if disc_res.returncode != 0:
            self._inspect_os_errors(disc_res)

        return WifiActionResponse(
            success=True,
            action="disconnect",
            ssid=None,
            interface_name=target_iface,
            used_saved_profile=False,
            message=f"Disconnected Wi-Fi interface '{target_iface}'.",
            timestamp=utc_now_iso(),
        )
