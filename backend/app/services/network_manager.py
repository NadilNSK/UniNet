"""Windows-first Network Connection Manager service for UniNet Phase 01.

Security & Engineering Guarantees:
- Never executes shell commands (`shell=False` strictly enforced).
- Never retrieves keys from Windows Wi-Fi profiles (`key=clear` is forbidden).
- Never logs, stores, or echoes Wi-Fi passwords in plaintext.
- Overwrites and deletes transient WLAN profile XML files immediately after OS import.
- Clearly surfaces Windows permission/location restrictions and unsupported OS platforms.
"""

from __future__ import annotations

import hashlib
import ipaddress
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
    get_network_profile,
    list_network_profiles,
    record_network_switch_event,
    update_network_profile_label,
    upsert_network_profile,
)
from app.schemas.network import (
    ALLOWED_USER_LABELS,
    SUPPORTED_NETWORK_TYPES,
    AvailableWifiResponse,
    CurrentNetworkResponse,
    DetectionConfidence,
    DetectionSource,
    InterfacesCountSummary,
    NetworkChangeSummary,
    NetworkEnvironmentProfile,
    NetworkInterfaceItem,
    NetworkInterfacesResponse,
    NetworkProfileLabelResponse,
    NetworkProfilesListResponse,
    NetworkSwitchEvent,
    UniversalNetworkDetectionResponse,
    VpnStatusSummary,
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
    "wireguard",
    "tailscale",
    "zerotier",
    "bluetooth",
)

VPN_ADAPTER_MARKERS = (
    "openvpn",
    "tap-windows",
    "wintun",
    "wireguard",
    "tailscale",
    "zerotier",
    "anyconnect",
    "cisco secure client",
    "globalprotect",
    "pangp",
    "fortinet",
    "fortissl",
    "pulse secure",
    "juniper",
    "protonvpn",
    "nordlynx",
    "mullvad",
    "cloudflare warp",
    "wan miniport (ikev2)",
    "wan miniport (l2tp)",
    "wan miniport (pptp)",
    "wan miniport (sstp)",
    "ppp adapter",
    "vpn",
)

HOTSPOT_ADAPTER_MARKERS = (
    "remote ndis based internet sharing",
    "rndis",
    "apple mobile device ethernet",
    "bluetooth device (personal area network)",
)

HOTSPOT_GATEWAY_HINTS = {
    "172.20.10.1",
    "192.168.43.1",
    "192.168.49.1",
    "192.168.137.1",
}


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


class NetworkProfileNotFoundError(NetworkServiceError):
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


def _normalize_ipv6_value(raw: str) -> str | None:
    cleaned = _clean_ip_value(raw)
    if not cleaned:
        return None
    # Strip Windows interface zone index (e.g. fe80::1%19 -> fe80::1)
    without_zone = cleaned.split("%")[0].strip()
    try:
        addr = ipaddress.ip_address(without_zone)
        if addr.version == 6:
            return str(addr)
    except ValueError:
        return None
    return None


def _has_non_link_local_ipv6(ipv6_list: list[str]) -> bool:
    for raw in ipv6_list:
        try:
            addr = ipaddress.ip_address(raw)
            if addr.version == 6 and not addr.is_link_local and not addr.is_loopback:
                return True
        except ValueError:
            continue
    return False


def _is_private_routable_ip(ip_str: str | None) -> bool:
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
        return bool(addr.is_private and not addr.is_link_local and not addr.is_loopback)
    except ValueError:
        return False


def _is_virtual_adapter(name: str, description: str | None) -> bool:
    haystack = f"{name} {description or ''}".lower()
    return any(marker in haystack for marker in VIRTUAL_ADAPTER_MARKERS)


def _is_vpn_adapter(
    name: str, description: str | None, raw_header: str | None = None
) -> bool:
    haystack = f"{raw_header or ''} {name} {description or ''}".lower()
    return any(marker in haystack for marker in VPN_ADAPTER_MARKERS)


def _detect_mobile_hotspot_indicator(
    *,
    name: str,
    description: str | None,
    default_gateway: str | None,
) -> tuple[bool, DetectionSource | None, str | None]:
    haystack = f"{name} {description or ''}".lower()
    if any(marker in haystack for marker in HOTSPOT_ADAPTER_MARKERS):
        return (
            True,
            "detected",
            "Mobile tethering adapter driver reported directly by OS interface metadata.",
        )
    if default_gateway and default_gateway in HOTSPOT_GATEWAY_HINTS:
        return (
            True,
            "inferred",
            f"Gateway {default_gateway} matches a standard mobile hotspot tethering subnet (heuristic inference, not guaranteed).",
        )
    return False, None, None


def classify_interface_environment(
    *,
    interface_type: str,
    is_vpn: bool,
    is_virtual: bool,
    is_active: bool,
    name: str,
    description: str | None,
    ipv4_address: str | None,
    ipv6_addresses: list[str],
    default_gateway: str | None,
    dns_servers: list[str],
) -> tuple[str, str, DetectionSource, DetectionConfidence, bool, list[str]]:
    """Classify an interface using strictly OS-evidenced facts or transparent heuristics.

    Never infers organizational ownership (University, Home, Office, Public) from an SSID.
    Returns:
      (connection_type, detected_category, source, confidence, is_hotspot, notes)
    """
    notes: list[str] = []

    if is_vpn:
        conn_type = "VPN"
        detected_cat = "VPN"
        source: DetectionSource = "detected"
        confidence: DetectionConfidence = "high"
        is_hotspot = False
        notes.append("VPN/tunnel interface identified from OS adapter driver metadata.")
    else:
        is_hotspot, hs_source, hs_note = _detect_mobile_hotspot_indicator(
            name=name,
            description=description,
            default_gateway=default_gateway,
        )
        if is_hotspot and hs_source:
            conn_type = "Wi-Fi" if interface_type == "Wi-Fi" else "Ethernet"
            detected_cat = "Mobile Hotspot"
            source = hs_source
            confidence = "high" if hs_source == "detected" else "medium"
            if hs_note:
                notes.append(hs_note)
        elif interface_type == "Wi-Fi":
            conn_type = "Wi-Fi"
            detected_cat = "Wi-Fi"
            source = "detected"
            confidence = "high"
            notes.append(
                "Wireless 802.11 interface detected via Windows WLAN subsystem."
            )
            notes.append(
                "An SSID alone does not prove whether a network is Home, University, Office, or Public."
            )
        elif interface_type == "Ethernet":
            conn_type = "Ethernet"
            if is_virtual:
                detected_cat = "Other private networks"
                source = "inferred"
                confidence = "medium"
                notes.append(
                    "Virtual/hypervisor Ethernet bridge classified as a local private network segment."
                )
            else:
                detected_cat = "Ethernet"
                source = "detected"
                confidence = "high"
                notes.append("Physical wired Ethernet transport reported by OS adapter metadata.")
        else:
            conn_type = "Other"
            if _is_private_routable_ip(ipv4_address) or _has_non_link_local_ipv6(
                ipv6_addresses
            ):
                detected_cat = "Other private networks"
                source = "inferred"
                confidence = "low"
                notes.append(
                    "Unrecognized adapter carrying private addressing inferred as Other private networks."
                )
            else:
                detected_cat = "Unknown"
                source = "unavailable"
                confidence = "low"
                notes.append(
                    "Network type could not be determined from available OS adapter telemetry."
                )

    if is_active:
        if not default_gateway:
            notes.append("Default gateway is unavailable on this interface.")
        if not dns_servers:
            notes.append("DNS server information is unavailable on this interface.")

    return conn_type, detected_cat, source, confidence, is_hotspot, notes


def resolve_effective_network_category(
    *,
    detected_category: str,
    connection_type: str,
    user_label: str | None,
    base_source: DetectionSource,
    base_confidence: DetectionConfidence,
) -> tuple[str, DetectionSource, DetectionConfidence]:
    """Combine raw OS/heuristic classification with an optional manual user label."""
    if not user_label:
        return detected_category, base_source, base_confidence

    label_norm = user_label.strip().lower()
    is_wifi = connection_type == "Wi-Fi"

    if label_norm == "university":
        category = "University Wi-Fi" if is_wifi else "Corporate LAN"
    elif label_norm == "home":
        category = "Home Wi-Fi" if is_wifi else "Other private networks"
    elif label_norm == "office":
        category = "Office Wi-Fi" if is_wifi else "Corporate LAN"
    elif label_norm == "public":
        category = "Public Wi-Fi" if is_wifi else "Other private networks"
    elif label_norm == "corporate":
        category = "Corporate LAN"
    else:
        category = detected_category

    return category, "user-labelled", "user-defined"


def compute_network_id(
    *,
    connection_type: str,
    interface_name: str,
    ssid: str | None,
) -> str:
    """Compute a deterministic identifier for an observed network environment."""
    if connection_type == "Wi-Fi" and ssid:
        digest = hashlib.sha256(f"wifi|{ssid}".encode("utf-8")).hexdigest()[:12]
        return f"wifi-{digest}"
    if connection_type == "VPN":
        digest = hashlib.sha256(
            f"vpn|{interface_name.strip().lower()}".encode("utf-8")
        ).hexdigest()[:12]
        return f"vpn-{digest}"
    digest = hashlib.sha256(
        f"{connection_type.strip().lower()}|{interface_name.strip().lower()}".encode(
            "utf-8"
        )
    ).hexdigest()[:12]
    return f"net-{digest}"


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
                "raw_header": header,
                "name": name,
                "interface_type": iface_type,
                "description": None,
                "mac_address": None,
                "media_disconnected": False,
                "ipv4_address": None,
                "ipv6_addresses": [],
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
            elif key_clean in {
                "ipv6 address",
                "temporary ipv6 address",
                "link-local ipv6 address",
            }:
                v6 = _normalize_ipv6_value(val_clean)
                if v6 and v6 not in current["ipv6_addresses"]:
                    current["ipv6_addresses"].append(v6)
                last_field = "ipv6_addresses"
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
            # Indented continuation line (multi-line Default Gateway, DNS Servers, or IPv6)
            cont_val = _clean_ip_value(line.strip())
            if not cont_val:
                continue
            if last_field == "default_gateway":
                if "." in cont_val or ":" in cont_val:
                    current["gateways"].append(cont_val)
            elif last_field == "dns_servers":
                if "." in cont_val or ":" in cont_val:
                    current["dns_servers"].append(cont_val)
            elif last_field == "ipv6_addresses":
                v6 = _normalize_ipv6_value(cont_val)
                if v6 and v6 not in current["ipv6_addresses"]:
                    current["ipv6_addresses"].append(v6)

    # Post-process gateways, IPv6 ordering, & deduplicate DNS servers
    for item in adapters:
        gateways = [g for g in item.pop("gateways", []) if g]
        ipv4_gateways = [g for g in gateways if IPV4_PATTERN.match(g)]
        raw_gw = (
            ipv4_gateways[0] if ipv4_gateways else (gateways[0] if gateways else None)
        )
        item["default_gateway"] = raw_gw.split("%")[0].strip() if raw_gw else None

        # Order non-link-local IPv6 addresses ahead of link-local fe80:: addresses
        v6_all: list[str] = item["ipv6_addresses"]
        v6_global = [
            addr for addr in v6_all if not ipaddress.ip_address(addr).is_link_local
        ]
        v6_link = [
            addr for addr in v6_all if ipaddress.ip_address(addr).is_link_local
        ]
        ordered_v6 = v6_global + v6_link
        item["ipv6_addresses"] = ordered_v6
        item["ipv6_address"] = ordered_v6[0] if ordered_v6 else None

        seen_dns: list[str] = []
        for dns in item["dns_servers"]:
            normalized_dns = dns.split("%")[0].strip()
            if normalized_dns and normalized_dns not in seen_dns:
                seen_dns.append(normalized_dns)
        item["dns_servers"] = seen_dns
        item["is_vpn"] = _is_vpn_adapter(
            item["name"], item["description"], item.get("raw_header")
        )
        item["is_virtual"] = (
            item["is_vpn"] or _is_virtual_adapter(item["name"], item["description"])
        )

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
        self._last_detection_state: dict | None = None
        self._last_detection_change_at: str | None = None
        self._memory_profiles: dict[str, dict] = {}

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
                has_routable_v6 = _has_non_link_local_ipv6(adapter["ipv6_addresses"])
                is_active = bool(
                    not adapter["media_disconnected"]
                    and (adapter["ipv4_address"] or has_routable_v6)
                )

            desc = adapter["description"] or (wlan_info or {}).get("description")
            is_vpn = bool(adapter.get("is_vpn")) and iface_type != "Wi-Fi"
            is_virtual = bool(adapter["is_virtual"])
            active_v4 = adapter["ipv4_address"] if is_active else None
            active_v6_list = adapter["ipv6_addresses"] if is_active else []
            active_v6 = active_v6_list[0] if active_v6_list else None
            active_gw = adapter["default_gateway"] if is_active else None
            active_dns = adapter["dns_servers"] if is_active else []

            (
                _conn_type,
                detected_cat,
                det_source,
                _det_conf,
                is_hotspot,
                _notes,
            ) = classify_interface_environment(
                interface_type=iface_type,
                is_vpn=is_vpn,
                is_virtual=is_virtual,
                is_active=is_active,
                name=name,
                description=desc,
                ipv4_address=active_v4,
                ipv6_addresses=active_v6_list,
                default_gateway=active_gw,
                dns_servers=active_dns,
            )

            items.append(
                NetworkInterfaceItem(
                    name=name,
                    description=desc,
                    interface_type=iface_type,
                    status="connected" if is_active else "disconnected",
                    is_active=is_active,
                    is_primary=False,
                    is_virtual=is_virtual,
                    is_vpn=is_vpn,
                    is_mobile_hotspot=is_hotspot,
                    mac_address=adapter["mac_address"],
                    ipv4_address=active_v4,
                    ipv6_address=active_v6,
                    ipv6_addresses=active_v6_list,
                    subnet_mask=adapter["subnet_mask"] if is_active else None,
                    default_gateway=active_gw,
                    dns_servers=active_dns,
                    ssid=wlan_info.get("ssid") if wlan_info and is_active else None,
                    signal_percent=(
                        wlan_info.get("signal_percent") if wlan_info and is_active else None
                    ),
                    detected_network_type=detected_cat,
                    detection_source=det_source,
                )
            )

        # Include any WLAN adapter reported by netsh that wasn't matched in ipconfig
        for wlan in wlan_ifaces:
            if wlan["name"].lower() in seen_wlan_names:
                continue
            is_active = wlan.get("state") == "connected"
            is_virt = _is_virtual_adapter(wlan["name"], wlan.get("description"))
            items.append(
                NetworkInterfaceItem(
                    name=wlan["name"],
                    description=wlan.get("description"),
                    interface_type="Wi-Fi",
                    status="connected" if is_active else "disconnected",
                    is_active=is_active,
                    is_primary=False,
                    is_virtual=is_virt,
                    is_vpn=False,
                    is_mobile_hotspot=False,
                    ssid=wlan.get("ssid") if is_active else None,
                    signal_percent=wlan.get("signal_percent") if is_active else None,
                    detected_network_type="Wi-Fi",
                    detection_source="detected",
                )
            )

        # Select primary active physical/underlay interface:
        # Priority: active + non-virtual + has default_gateway -> active + has default_gateway
        # -> active + non-virtual (Ethernet/Wi-Fi) -> active
        active_candidates = [
            i
            for i in items
            if i.is_active
            and not i.is_vpn
            and i.interface_type in {"Ethernet", "Wi-Fi"}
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
        """Return all Ethernet, Wi-Fi, VPN, and active adapters with status summaries."""
        interfaces, _ = self._collect_interfaces_and_wlan()
        # Keep Ethernet, Wi-Fi, VPN (active or inactive), plus any active "Other" adapter
        relevant = [
            iface
            for iface in interfaces
            if iface.interface_type in {"Ethernet", "Wi-Fi"}
            or iface.is_vpn
            or iface.is_active
        ]
        # Sort primary first, then active, then physical ahead of virtual, then alphabetical
        relevant.sort(
            key=lambda i: (not i.is_primary, not i.is_active, i.is_virtual, i.name.lower())
        )
        active_ethernet = [
            i
            for i in relevant
            if i.interface_type == "Ethernet" and not i.is_vpn and i.is_active
        ]
        active_all = [i for i in relevant if i.is_active]
        active_vpns = [i for i in relevant if i.is_vpn and i.is_active]
        return NetworkInterfacesResponse(
            total_count=len(relevant),
            active_count=len(active_all),
            inactive_count=len(relevant) - len(active_all),
            active_ethernet_count=len(active_ethernet),
            ethernet_connected=len(active_ethernet) > 0,
            vpn_connected=len(active_vpns) > 0,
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

    # -------------------------------------------------------------------------
    # Phase 02 – Universal Network Detection & Environment Profiles
    # -------------------------------------------------------------------------

    def _build_and_persist_profile(
        self,
        iface: NetworkInterfaceItem,
        *,
        observed_at: str,
    ) -> NetworkEnvironmentProfile:
        """Classify an active interface and upsert its NetworkEnvironmentProfile."""
        (
            conn_type,
            detected_cat,
            base_source,
            base_conf,
            _is_hotspot,
            notes,
        ) = classify_interface_environment(
            interface_type=iface.interface_type,
            is_vpn=iface.is_vpn,
            is_virtual=iface.is_virtual,
            is_active=iface.is_active,
            name=iface.name,
            description=iface.description,
            ipv4_address=iface.ipv4_address,
            ipv6_addresses=iface.ipv6_addresses,
            default_gateway=iface.default_gateway,
            dns_servers=iface.dns_servers,
        )

        network_id = compute_network_id(
            connection_type=conn_type,
            interface_name=iface.name,
            ssid=iface.ssid,
        )

        existing = (
            get_network_profile(self._db_path, network_id)
            if self._db_path
            else self._memory_profiles.get(network_id)
        )
        existing_user_label = existing.get("user_label") if existing else None

        effective_cat, eff_source, eff_conf = resolve_effective_network_category(
            detected_category=detected_cat,
            connection_type=conn_type,
            user_label=existing_user_label,
            base_source=base_source,
            base_confidence=base_conf,
        )

        profile_notes = list(notes)
        if existing_user_label:
            profile_notes.append(
                f"User manually labelled this network '{existing_user_label}' (OS detected category: {detected_cat})."
            )

        local_ip = iface.ipv4_address or iface.ipv6_address

        stored = None
        if self._db_path:
            stored = upsert_network_profile(
                self._db_path,
                network_id=network_id,
                ssid=iface.ssid,
                interface_name=iface.name,
                connection_type=conn_type,
                detected_category=detected_cat,
                network_category=effective_cat,
                gateway_address=iface.default_gateway,
                local_ip=local_ip,
                ipv6_address=iface.ipv6_address,
                subnet_mask=iface.subnet_mask,
                dns_servers=iface.dns_servers,
                detection_source=eff_source,
                detection_confidence=eff_conf,
                observed_at=observed_at,
            )

        if stored is None:
            first_seen = (
                existing["first_detected_at"] if existing else observed_at
            )
            stored = {
                "network_id": network_id,
                "ssid": iface.ssid,
                "interface_name": iface.name,
                "connection_type": conn_type,
                "detected_category": detected_cat,
                "user_label": existing_user_label,
                "network_category": effective_cat,
                "gateway_address": iface.default_gateway,
                "local_ip": local_ip,
                "ipv6_address": iface.ipv6_address,
                "subnet_mask": iface.subnet_mask,
                "dns_servers": list(iface.dns_servers),
                "detection_source": eff_source,
                "detection_confidence": eff_conf,
                "first_detected_at": first_seen,
                "last_detected_at": observed_at,
            }
            self._memory_profiles[network_id] = stored

        return NetworkEnvironmentProfile(
            **stored,
            classification_notes=profile_notes,
            is_active=True,
        )

    def _detect_environment_changes(
        self,
        *,
        primary_iface: NetworkInterfaceItem | None,
        active_interfaces: list[NetworkInterfaceItem],
        timestamp: str,
    ) -> NetworkChangeSummary:
        """Detect changes across active interfaces, IPv4/IPv6 addresses, gateways, and VPN tunnels."""
        current_state = {
            "primary_name": primary_iface.name if primary_iface else None,
            "primary_ssid": primary_iface.ssid if primary_iface else None,
            "interfaces": {
                iface.name: {
                    "ipv4": iface.ipv4_address,
                    "ipv6": iface.ipv6_address,
                    "gateway": iface.default_gateway,
                    "ssid": iface.ssid,
                    "is_vpn": iface.is_vpn,
                }
                for iface in active_interfaces
            },
        }

        with self._lock:
            prev = self._last_detection_state
            if prev is None:
                self._last_detection_state = current_state
                return NetworkChangeSummary(
                    changed=False,
                    changes=[],
                    last_change_at=self._last_detection_change_at,
                )

            changes: list[str] = []

            if prev["primary_name"] != current_state["primary_name"]:
                prev_p = prev["primary_name"] or "Disconnected"
                curr_p = current_state["primary_name"] or "Disconnected"
                changes.append(
                    f"Primary active interface changed from '{prev_p}' to '{curr_p}'."
                )
            elif (
                current_state["primary_name"]
                and prev["primary_ssid"] != current_state["primary_ssid"]
            ):
                changes.append(
                    f"Connected Wi-Fi SSID on '{current_state['primary_name']}' changed from "
                    f"'{prev['primary_ssid'] or 'None'}' to '{current_state['primary_ssid'] or 'None'}'."
                )

            prev_ifaces: dict[str, dict] = prev["interfaces"]
            curr_ifaces: dict[str, dict] = current_state["interfaces"]

            # Newly activated interfaces (including VPN connections)
            for name, info in curr_ifaces.items():
                if name not in prev_ifaces:
                    if info["is_vpn"]:
                        ip_note = f" ({info['ipv4']})" if info["ipv4"] else ""
                        changes.append(f"VPN interface '{name}' connected{ip_note}.")
                    elif name != current_state["primary_name"] or prev["primary_name"] == name:
                        changes.append(f"Interface '{name}' became active.")

            # Deactivated interfaces (including VPN disconnections)
            for name, info in prev_ifaces.items():
                if name not in curr_ifaces:
                    if info["is_vpn"]:
                        changes.append(f"VPN interface '{name}' disconnected.")
                    elif name != prev["primary_name"] or current_state["primary_name"] == name:
                        changes.append(f"Interface '{name}' disconnected.")

            # IP and Gateway changes on continuously active interfaces
            for name in set(prev_ifaces.keys()) & set(curr_ifaces.keys()):
                old_info = prev_ifaces[name]
                new_info = curr_ifaces[name]
                if old_info["ipv4"] != new_info["ipv4"]:
                    changes.append(
                        f"IPv4 address on '{name}' changed from "
                        f"'{old_info['ipv4'] or 'Unavailable'}' to '{new_info['ipv4'] or 'Unavailable'}'."
                    )
                if old_info["ipv6"] != new_info["ipv6"]:
                    changes.append(
                        f"IPv6 address on '{name}' changed from "
                        f"'{old_info['ipv6'] or 'Unavailable'}' to '{new_info['ipv6'] or 'Unavailable'}'."
                    )
                if old_info["gateway"] != new_info["gateway"]:
                    changes.append(
                        f"Default gateway on '{name}' changed from "
                        f"'{old_info['gateway'] or 'Unavailable'}' to '{new_info['gateway'] or 'Unavailable'}'."
                    )

            self._last_detection_state = current_state
            if changes:
                self._last_detection_change_at = timestamp
                return NetworkChangeSummary(
                    changed=True,
                    changes=changes,
                    last_change_at=timestamp,
                )

            return NetworkChangeSummary(
                changed=False,
                changes=[],
                last_change_at=self._last_detection_change_at,
            )

    def get_universal_network_detection(self) -> UniversalNetworkDetectionResponse:
        """Perform universal network detection, classification, VPN check, and profile sync."""
        ifaces_response = self.get_network_interfaces()
        interfaces = ifaces_response.interfaces
        timestamp = ifaces_response.timestamp

        active_interfaces = [i for i in interfaces if i.is_active]
        vpn_interfaces = [i for i in interfaces if i.is_vpn]
        active_vpn_interfaces = [i for i in vpn_interfaces if i.is_active]

        # Select primary active network:
        # 1) Primary physical Ethernet/Wi-Fi, 2) Active VPN tunnel, 3) Any other active interface
        primary_iface = next((i for i in active_interfaces if i.is_primary), None)
        if primary_iface is None and active_vpn_interfaces:
            primary_iface = active_vpn_interfaces[0]
        if primary_iface is None and active_interfaces:
            primary_iface = active_interfaces[0]

        # Build & persist profiles for every active interface
        active_profiles_map: dict[str, NetworkEnvironmentProfile] = {}
        primary_profile: NetworkEnvironmentProfile | None = None

        for iface in active_interfaces:
            prof = self._build_and_persist_profile(iface, observed_at=timestamp)
            active_profiles_map[prof.network_id] = prof
            if primary_iface and iface.name == primary_iface.name:
                primary_profile = prof

                # Reflect user-labelled category on the interface item if present
                if prof.user_label:
                    iface.detected_network_type = prof.network_category
                    iface.detection_source = "user-labelled"

        change_summary = self._detect_environment_changes(
            primary_iface=primary_iface,
            active_interfaces=active_interfaces,
            timestamp=timestamp,
        )

        vpn_status = VpnStatusSummary(
            vpn_detected=len(vpn_interfaces) > 0,
            vpn_connected=len(active_vpn_interfaces) > 0,
            active_vpn_interfaces=[v.name for v in active_vpn_interfaces],
            vpn_interfaces=vpn_interfaces,
            detection_source="detected",
        )

        counts = InterfacesCountSummary(
            total_count=ifaces_response.total_count,
            active_count=ifaces_response.active_count,
            inactive_count=ifaces_response.inactive_count,
        )

        if primary_profile is None:
            return UniversalNetworkDetectionResponse(
                connected=False,
                active_network=None,
                detected_network_type="Disconnected",
                raw_detected_category="Disconnected",
                user_label=None,
                detection_source="detected",
                detection_confidence="high",
                vpn_status=vpn_status,
                interfaces_summary=counts,
                interfaces=interfaces,
                active_profiles=[],
                change_detection=change_summary,
                last_updated=timestamp,
            )

        return UniversalNetworkDetectionResponse(
            connected=True,
            active_network=primary_profile,
            detected_network_type=primary_profile.network_category,
            raw_detected_category=primary_profile.detected_category,
            user_label=primary_profile.user_label,
            detection_source=primary_profile.detection_source,
            detection_confidence=primary_profile.detection_confidence,
            vpn_status=vpn_status,
            interfaces_summary=counts,
            interfaces=interfaces,
            active_profiles=list(active_profiles_map.values()),
            change_detection=change_summary,
            last_updated=timestamp,
        )

    def get_network_profiles(self) -> NetworkProfilesListResponse:
        """Sync active interfaces and return all observed network environment profiles."""
        detection = self.get_universal_network_detection()
        active_by_id = {p.network_id: p for p in detection.active_profiles}

        stored_rows = (
            list_network_profiles(self._db_path)
            if self._db_path
            else list(self._memory_profiles.values())
        )

        profiles: list[NetworkEnvironmentProfile] = []
        seen_ids: set[str] = set()

        # Put currently active profiles first (includes live classification_notes)
        for active_prof in detection.active_profiles:
            profiles.append(active_prof)
            seen_ids.add(active_prof.network_id)

        # Append historical inactive profiles from SQLite
        for row in stored_rows:
            net_id = row["network_id"]
            if net_id in seen_ids:
                continue
            notes = [
                f"Historical profile stored on interface '{row['interface_name']}' (currently inactive)."
            ]
            if row.get("user_label"):
                notes.append(
                    f"User manually labelled this network '{row['user_label']}' (OS detected category: {row['detected_category']})."
                )
            profiles.append(
                NetworkEnvironmentProfile(
                    **row,
                    classification_notes=notes,
                    is_active=net_id in active_by_id,
                )
            )

        return NetworkProfilesListResponse(
            count=len(profiles),
            profiles=profiles,
            allowed_user_labels=list(ALLOWED_USER_LABELS),
            timestamp=detection.last_updated,
        )

    def label_network_profile(
        self,
        *,
        network_id: str,
        label: str | None,
    ) -> NetworkProfileLabelResponse:
        """Assign or clear a manual user classification label on a network profile."""
        self._ensure_windows()
        existing = (
            get_network_profile(self._db_path, network_id)
            if self._db_path
            else self._memory_profiles.get(network_id)
        )
        if existing is None:
            raise NetworkProfileNotFoundError(
                f"Network profile '{network_id}' was not found."
            )

        detected_cat = existing["detected_category"]
        conn_type = existing["connection_type"]

        # Recompute base source/confidence when clearing a manual label
        if detected_cat in {"Wi-Fi", "Ethernet", "VPN"}:
            base_source: DetectionSource = "detected"
            base_conf: DetectionConfidence = "high"
        elif detected_cat in {"Mobile Hotspot", "Other private networks"}:
            base_source = "inferred"
            base_conf = "medium"
        else:
            base_source = "unavailable"
            base_conf = "low"

        effective_cat, eff_source, eff_conf = resolve_effective_network_category(
            detected_category=detected_cat,
            connection_type=conn_type,
            user_label=label,
            base_source=base_source,
            base_confidence=base_conf,
        )

        updated = None
        if self._db_path:
            updated = update_network_profile_label(
                self._db_path,
                network_id=network_id,
                user_label=label,
                network_category=effective_cat,
                detection_source=eff_source,
                detection_confidence=eff_conf,
            )
        else:
            existing["user_label"] = label
            existing["network_category"] = effective_cat
            existing["detection_source"] = eff_source
            existing["detection_confidence"] = eff_conf
            updated = dict(existing)

        if updated is None:
            raise NetworkProfileNotFoundError(
                f"Network profile '{network_id}' could not be updated."
            )

        notes = []
        if label:
            notes.append(
                f"User manually labelled this network '{label}' (OS detected category: {detected_cat})."
            )
            msg = f"Applied user label '{label}' ({effective_cat}) to profile '{network_id}'."
        else:
            notes.append(
                f"Manual label cleared; reverted to OS classification '{detected_cat}'."
            )
            msg = f"Cleared manual label on profile '{network_id}'; reverted to '{detected_cat}'."

        # Check whether this profile is currently active
        current_ifaces = self.get_network_interfaces().interfaces
        is_currently_active = any(
            i.is_active
            and compute_network_id(
                connection_type=(
                    "VPN"
                    if i.is_vpn
                    else ("Wi-Fi" if i.interface_type == "Wi-Fi" else i.interface_type)
                ),
                interface_name=i.name,
                ssid=i.ssid,
            )
            == network_id
            for i in current_ifaces
        )

        return NetworkProfileLabelResponse(
            success=True,
            message=msg,
            profile=NetworkEnvironmentProfile(
                **updated,
                classification_notes=notes,
                is_active=is_currently_active,
            ),
            timestamp=utc_now_iso(),
        )
