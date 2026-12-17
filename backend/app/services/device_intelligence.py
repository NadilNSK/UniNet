"""Phase 04 – Device Intelligence & Multi-Source Device Name Resolution Engine.

Implements six safe, local-scope name resolution mechanisms:
1. Reverse DNS (unicast PTR via OS resolver)
2. mDNS (RFC 6762 read-only PTR query for <reversed-ip>.in-addr.arpa; no service enumeration)
3. NetBIOS (RFC 1002 read-only UDP/137 Node Status NBSTAT + nbtstat table parser; no auth)
4. LLMNR (RFC 4795 read-only client PTR query; never listens on 5355, never spoofs/poisons)
5. Authorized DHCP Lease Information (configured file or documented JSON API only; never scrapes/guesses)
6. Manual Device Naming (persisted separately in SQLite; takes display priority and is never overwritten)
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import random
import re
import socket
import struct
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import httpx

from app.schemas.discovery import (
    NAME_RESOLUTION_PRIORITY,
    AutoNameSourceLiteral,
    DhcpIntegrationStatus,
    HostnameConfidenceLiteral,
    NameCandidateRecord,
    NameResolutionAttemptRecord,
    ResolutionAttemptStatusLiteral,
)
from app.services.network_manager import redact_credentials, utc_now_iso

MDNS_MULTICAST_ADDR = "224.0.0.251"
MDNS_PORT = 5353
LLMNR_MULTICAST_ADDR = "224.0.0.252"
LLMNR_PORT = 5355
NETBIOS_NS_PORT = 137

DEFAULT_METHOD_TIMEOUT_SECONDS = 0.55
DEFAULT_DHCP_TIMEOUT_SECONDS = 1.5
DEFAULT_CACHE_TTL_SECONDS = 30.0
MAX_DEVICE_RESOLUTION_WORKERS = 6

SAFE_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,252}$")
NBTSTAT_ROW_RE = re.compile(
    r"^\s*([A-Za-z0-9\-_.]{1,15})\s+<([0-9A-Fa-f]{2})>\s+(UNIQUE|GROUP)\s+Registered",
    re.IGNORECASE,
)

SOURCE_CONFIDENCE_MAP: dict[AutoNameSourceLiteral, HostnameConfidenceLiteral] = {
    "Reverse DNS": "high",
    "mDNS": "medium",
    "NetBIOS": "medium",
    "LLMNR": "low",
    "DHCP": "high",
}


@dataclass(frozen=True)
class MethodOutcome:
    status: ResolutionAttemptStatusLiteral
    hostname: str | None = None
    detail: str | None = None


@dataclass(frozen=True)
class MultiSourceResolutionResult:
    detected_hostname: str | None
    hostname_source: AutoNameSourceLiteral | None
    hostname_confidence: HostnameConfidenceLiteral
    available_name_sources: list[AutoNameSourceLiteral]
    name_candidates: list[NameCandidateRecord]
    resolution_attempts: list[NameResolutionAttemptRecord]
    resolved_at: str


ResolverCallable = Callable[[str, str | None, float], MethodOutcome]


def sanitize_resolved_hostname(raw: str | None, target_ip: str | None = None) -> str | None:
    """Validate and clean a candidate hostname; returns None if empty, raw IP, or unsafe."""
    if not raw:
        return None
    cleaned = raw.strip().rstrip(".")
    if not cleaned or cleaned == "*":
        return None
    if target_ip and cleaned == target_ip:
        return None
    try:
        ipaddress.ip_address(cleaned)
        return None
    except ValueError:
        pass
    if not SAFE_HOSTNAME_RE.match(cleaned):
        return None
    return cleaned


def ipv4_to_in_addr_arpa(ip_str: str) -> str:
    addr = ipaddress.IPv4Address(ip_str)
    reversed_octets = ".".join(reversed(str(addr).split(".")))
    return f"{reversed_octets}.in-addr.arpa"


def build_dns_ptr_query(
    ip_str: str,
    *,
    transaction_id: int,
    unicast_response: bool = False,
) -> bytes:
    """Build a minimal read-only DNS/mDNS/LLMNR PTR query for `<rev-ip>.in-addr.arpa`."""
    qname = ipv4_to_in_addr_arpa(ip_str)
    header = struct.pack("!HHHHHH", transaction_id & 0xFFFF, 0x0000, 1, 0, 0, 0)
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii") for part in qname.split(".")
    ) + b"\x00"
    qtype = 12  # PTR
    qclass = 0x8001 if unicast_response else 0x0001
    question = labels + struct.pack("!HH", qtype, qclass)
    return header + question


def _decode_dns_name(packet: bytes, offset: int, max_jumps: int = 16) -> tuple[str, int]:
    """Decode an RFC 1035 domain name with pointer-loop and bounds protection."""
    labels: list[str] = []
    pos = offset
    next_offset: int | None = None
    jumps = 0
    length = len(packet)

    while pos < length:
        label_len = packet[pos]
        if label_len == 0:
            pos += 1
            break
        # Compression pointer (top 2 bits == 11)
        if (label_len & 0xC0) == 0xC0:
            if pos + 1 >= length:
                raise ValueError("Truncated DNS compression pointer.")
            pointer = ((label_len & 0x3F) << 8) | packet[pos + 1]
            if pointer >= length:
                raise ValueError("Out-of-bounds DNS compression pointer.")
            if next_offset is None:
                next_offset = pos + 2
            pos = pointer
            jumps += 1
            if jumps > max_jumps:
                raise ValueError("DNS compression pointer loop detected.")
            continue

        if (label_len & 0xC0) != 0:
            raise ValueError("Unsupported DNS label flag.")
        pos += 1
        if pos + label_len > length:
            raise ValueError("Truncated DNS label.")
        labels.append(packet[pos : pos + label_len].decode("utf-8", errors="replace"))
        pos += label_len
    else:
        raise ValueError("Unterminated DNS name.")

    final_offset = next_offset if next_offset is not None else pos
    return ".".join(labels), final_offset


def parse_dns_ptr_response(
    packet: bytes,
    *,
    expected_qname: str,
    expected_txid: int | None = None,
) -> str | None:
    """Extract the PTR target hostname from a DNS/mDNS/LLMNR response packet."""
    if len(packet) < 12:
        return None
    txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack(
        "!HHHHHH", packet[:12]
    )
    # QR bit (0x8000) must be 1 (response) and RCODE (low 4 bits) must be 0
    if (flags & 0x8000) == 0 or (flags & 0x000F) != 0:
        return None
    if expected_txid is not None and txid != (expected_txid & 0xFFFF):
        return None
    if ancount == 0:
        return None

    offset = 12
    expected_lower = expected_qname.lower().rstrip(".")

    try:
        for _ in range(qdcount):
            _qname, offset = _decode_dns_name(packet, offset)
            if offset + 4 > len(packet):
                return None
            offset += 4

        for _ in range(ancount):
            rr_name, offset = _decode_dns_name(packet, offset)
            if offset + 10 > len(packet):
                return None
            rtype, _rclass, _ttl, rdlength = struct.unpack(
                "!HHIH", packet[offset : offset + 10]
            )
            offset += 10
            if offset + rdlength > len(packet):
                return None
            rdata_offset = offset
            offset += rdlength

            if rtype == 12 and rr_name.lower().rstrip(".") == expected_lower:
                ptr_target, _ = _decode_dns_name(packet, rdata_offset)
                return ptr_target
    except ValueError:
        return None

    return None


def build_netbios_nbstat_query(transaction_id: int) -> bytes:
    """Build a read-only 50-byte RFC 1002 NetBIOS Node Status (`NBSTAT`) request for `*`."""
    header = struct.pack("!HHHHHH", transaction_id & 0xFFFF, 0x0000, 1, 0, 0, 0)
    # NetBIOS first-level encoding of '*' (0x2A -> 'CK') padded with 15 NUL bytes ('AA' * 15)
    encoded_wildcard = b"\x20CK" + (b"AA" * 15) + b"\x00"
    question = encoded_wildcard + struct.pack("!HH", 0x0021, 0x0001)  # NBSTAT, IN
    return header + question


def parse_netbios_nbstat_response(
    packet: bytes, *, expected_txid: int | None = None
) -> str | None:
    """Parse an RFC 1002 NBSTAT response and return the `<00> UNIQUE` workstation name."""
    if len(packet) < 57:
        return None
    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if (flags & 0x8000) == 0 or ancount == 0:
        return None
    if expected_txid is not None and txid != (expected_txid & 0xFFFF):
        return None

    offset = 12
    try:
        for _ in range(qdcount):
            _, offset = _decode_dns_name(packet, offset)
            offset += 4
        rr_name, offset = _decode_dns_name(packet, offset)
        _ = rr_name
        if offset + 10 > len(packet):
            return None
        rtype, _rclass, _ttl, rdlength = struct.unpack(
            "!HHIH", packet[offset : offset + 10]
        )
        offset += 10
        if rtype != 0x0021 or rdlength < 1 or offset + rdlength > len(packet):
            return None

        num_names = packet[offset]
        cursor = offset + 1
        end_rdata = offset + rdlength
        fallback_server_name: str | None = None

        for _ in range(num_names):
            if cursor + 18 > end_rdata:
                break
            raw_name = packet[cursor : cursor + 15].decode("ascii", errors="ignore").strip()
            suffix = packet[cursor + 15]
            nb_flags = struct.unpack("!H", packet[cursor + 16 : cursor + 18])[0]
            cursor += 18

            is_group = (nb_flags & 0x8000) != 0
            if is_group or not raw_name:
                continue

            cleaned = sanitize_resolved_hostname(raw_name)
            if not cleaned:
                continue

            if suffix == 0x00:
                return cleaned
            if suffix == 0x20 and fallback_server_name is None:
                fallback_server_name = cleaned

        return fallback_server_name
    except ValueError:
        return None


def parse_nbtstat_command_output(output: str) -> str | None:
    """Parse Windows `nbtstat -A <ip>` table output for `<00> UNIQUE Registered` workstation name."""
    fallback_20: str | None = None
    for line in output.splitlines():
        match = NBTSTAT_ROW_RE.match(line)
        if not match:
            continue
        name_raw, hex_code, group_kind = match.groups()
        if group_kind.upper() != "UNIQUE":
            continue
        cleaned = sanitize_resolved_hostname(name_raw)
        if not cleaned:
            continue
        code = hex_code.upper()
        if code == "00":
            return cleaned
        if code == "20" and fallback_20 is None:
            fallback_20 = cleaned
    return fallback_20


def parse_authorized_dhcp_leases(raw_content: str) -> list[dict]:
    """Parse authorized DHCP leases from documented JSON payloads or dnsmasq lease files.

    Rejects HTML pages so protected router web interfaces are never scraped.
    """
    stripped = raw_content.strip()
    if not stripped:
        return []

    lower_head = stripped[:120].lower()
    if lower_head.startswith("<!doctype html") or lower_head.startswith("<html"):
        raise ValueError(
            "HTML response rejected; UniNet never scrapes router web administration pages."
        )

    leases: list[dict] = []

    if stripped[0] in {"[", "{"}:
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            records = (
                parsed.get("leases")
                or parsed.get("data")
                or parsed.get("clients")
                or []
            )
        elif isinstance(parsed, list):
            records = parsed
        else:
            records = []

        for item in records:
            if not isinstance(item, dict):
                continue
            ip_val = (
                item.get("ip")
                or item.get("ip_address")
                or item.get("ipv4")
                or ""
            ).strip()
            mac_val = (
                item.get("mac")
                or item.get("mac_address")
                or item.get("hwaddr")
                or ""
            ).strip()
            host_val = sanitize_resolved_hostname(
                item.get("hostname")
                or item.get("name")
                or item.get("client_hostname"),
                target_ip=ip_val or None,
            )
            if ip_val and host_val:
                leases.append(
                    {
                        "ip_address": ip_val,
                        "mac_address": mac_val.upper().replace("-", ":") if mac_val else None,
                        "hostname": host_val,
                    }
                )
        return leases

    # Plaintext dnsmasq.leases format: <epoch> <mac> <ip> <hostname> <client_id>
    for line in stripped.splitlines():
        row = line.strip()
        if not row or row.startswith("#"):
            continue
        parts = row.split()
        if len(parts) < 4:
            continue
        _ts, mac_raw, ip_raw, host_raw = parts[0], parts[1], parts[2], parts[3]
        try:
            ipaddress.IPv4Address(ip_raw)
        except ipaddress.AddressValueError:
            continue
        host_clean = sanitize_resolved_hostname(host_raw, target_ip=ip_raw)
        if host_clean:
            leases.append(
                {
                    "ip_address": ip_raw,
                    "mac_address": mac_raw.upper().replace("-", ":") if mac_raw != "*" else None,
                    "hostname": host_clean,
                }
            )
    return leases


def default_reverse_dns_method(
    ip_str: str, _mac: str | None, timeout_seconds: float
) -> MethodOutcome:
    """Method A: Unicast Reverse DNS (PTR) resolution."""
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    future = pool.submit(socket.gethostbyaddr, ip_str)
    try:
        host, _, _ = future.result(timeout=max(0.05, timeout_seconds))
        cleaned = sanitize_resolved_hostname(host, target_ip=ip_str)
        if cleaned:
            return MethodOutcome(
                status="resolved",
                hostname=cleaned,
                detail="PTR record resolved via OS DNS resolver.",
            )
        return MethodOutcome(
            status="not_found",
            detail="DNS resolver returned no usable PTR hostname.",
        )
    except (concurrent.futures.TimeoutError, TimeoutError):
        return MethodOutcome(
            status="timeout",
            detail=f"Reverse DNS PTR query timed out after {timeout_seconds:.2f}s.",
        )
    except socket.herror:
        return MethodOutcome(
            status="not_found",
            detail="No PTR record exists for this IPv4 address.",
        )
    except (socket.gaierror, OSError) as exc:
        return MethodOutcome(
            status="error",
            detail=f"Reverse DNS lookup failed ({type(exc).__name__}).",
        )
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def default_mdns_method(
    ip_str: str,
    _mac: str | None,
    timeout_seconds: float,
    *,
    local_interface_ip: str | None = None,
) -> MethodOutcome:
    """Method B: Read-only RFC 6762 mDNS PTR query (no service enumeration)."""
    txid = random.randint(1, 0xFFFE)
    expected_qname = ipv4_to_in_addr_arpa(ip_str)
    query = build_dns_ptr_query(ip_str, transaction_id=txid, unicast_response=True)
    deadline = time.monotonic() + max(0.05, timeout_seconds)

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as sock:
            sock.setsockopt(
                socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, struct.pack("b", 1)
            )
            if local_interface_ip:
                sock.bind((local_interface_ip, 0))
                sock.setsockopt(
                    socket.IPPROTO_IP,
                    socket.IP_MULTICAST_IF,
                    socket.inet_aton(local_interface_ip),
                )
            else:
                sock.bind(("0.0.0.0", 0))

            sock.sendto(query, (MDNS_MULTICAST_ADDR, MDNS_PORT))

            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return MethodOutcome(
                        status="timeout",
                        detail="No mDNS PTR response received within local timeout.",
                    )
                sock.settimeout(remaining)
                packet, _addr = sock.recvfrom(1500)
                # mDNS replies may carry txid 0 or our txid; verify exact PTR qname
                parsed = parse_dns_ptr_response(
                    packet, expected_qname=expected_qname, expected_txid=None
                )
                cleaned = sanitize_resolved_hostname(parsed, target_ip=ip_str)
                if cleaned:
                    return MethodOutcome(
                        status="resolved",
                        hostname=cleaned,
                        detail="Resolved via local mDNS PTR response.",
                    )
    except socket.timeout:
        return MethodOutcome(
            status="timeout",
            detail="No mDNS PTR response received within local timeout.",
        )
    except PermissionError:
        return MethodOutcome(
            status="unavailable",
            detail="mDNS multicast socket blocked by local OS/firewall policy.",
        )
    except OSError as exc:
        return MethodOutcome(
            status="error",
            detail=f"mDNS query unavailable ({type(exc).__name__}).",
        )


def default_netbios_method(
    ip_str: str,
    _mac: str | None,
    timeout_seconds: float,
    *,
    local_interface_ip: str | None = None,
) -> MethodOutcome:
    """Method C: Read-only RFC 1002 NetBIOS Node Status UDP/137 query (no authentication)."""
    txid = random.randint(1, 0xFFFE)
    query = build_netbios_nbstat_query(txid)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as sock:
            if local_interface_ip:
                sock.bind((local_interface_ip, 0))
            sock.settimeout(max(0.05, timeout_seconds))
            sock.sendto(query, (ip_str, NETBIOS_NS_PORT))
            packet, _ = sock.recvfrom(1500)
            parsed = parse_netbios_nbstat_response(packet, expected_txid=txid)
            cleaned = sanitize_resolved_hostname(parsed, target_ip=ip_str)
            if cleaned:
                return MethodOutcome(
                    status="resolved",
                    hostname=cleaned,
                    detail="Resolved via read-only Windows NetBIOS Node Status (UDP/137).",
                )
            return MethodOutcome(
                status="not_found",
                detail="NetBIOS response contained no unique workstation name.",
            )
    except socket.timeout:
        return MethodOutcome(
            status="timeout",
            detail="No NetBIOS Node Status reply within timeout (NetBIOS disabled or filtered).",
        )
    except PermissionError:
        return MethodOutcome(
            status="unavailable",
            detail="NetBIOS UDP/137 query restricted by Windows firewall policy.",
        )
    except OSError as exc:
        return MethodOutcome(
            status="error",
            detail=f"NetBIOS lookup unavailable ({type(exc).__name__}).",
        )


def default_llmnr_method(
    ip_str: str,
    _mac: str | None,
    timeout_seconds: float,
    *,
    local_interface_ip: str | None = None,
) -> MethodOutcome:
    """Method D: Controlled client-only RFC 4795 LLMNR PTR query.

    Never binds port 5355, never listens to peer queries, and never spoofs responses.
    """
    txid = random.randint(1, 0xFFFE)
    expected_qname = ipv4_to_in_addr_arpa(ip_str)
    query = build_dns_ptr_query(ip_str, transaction_id=txid, unicast_response=False)
    deadline = time.monotonic() + max(0.05, timeout_seconds)

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as sock:
            sock.setsockopt(
                socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, struct.pack("b", 1)
            )
            if local_interface_ip:
                sock.bind((local_interface_ip, 0))
                sock.setsockopt(
                    socket.IPPROTO_IP,
                    socket.IP_MULTICAST_IF,
                    socket.inet_aton(local_interface_ip),
                )
            else:
                sock.bind(("0.0.0.0", 0))

            sock.sendto(query, (LLMNR_MULTICAST_ADDR, LLMNR_PORT))

            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return MethodOutcome(
                        status="timeout",
                        detail="No LLMNR PTR reply within timeout (or disabled by OS/network policy).",
                    )
                sock.settimeout(remaining)
                packet, _ = sock.recvfrom(1500)
                parsed = parse_dns_ptr_response(
                    packet, expected_qname=expected_qname, expected_txid=txid
                )
                cleaned = sanitize_resolved_hostname(parsed, target_ip=ip_str)
                if cleaned:
                    return MethodOutcome(
                        status="resolved",
                        hostname=cleaned,
                        detail="Resolved via client LLMNR PTR query.",
                    )
    except socket.timeout:
        return MethodOutcome(
            status="timeout",
            detail="No LLMNR PTR reply within timeout (or disabled by OS/network policy).",
        )
    except PermissionError:
        return MethodOutcome(
            status="unavailable",
            detail="LLMNR multicast restricted by local OS/Group Policy.",
        )
    except OSError as exc:
        return MethodOutcome(
            status="error",
            detail=f"LLMNR query unavailable ({type(exc).__name__}).",
        )


class DeviceNameResolutionService:
    """Modular Multi-Source Device Name Resolution Engine for Phase 04."""

    def __init__(
        self,
        *,
        dhcp_leases_file: str | Path | None = None,
        dhcp_api_url: str | None = None,
        dhcp_api_token: str | None = None,
        reverse_dns_fn: ResolverCallable | None = None,
        mdns_fn: ResolverCallable | None = None,
        netbios_fn: ResolverCallable | None = None,
        llmnr_fn: ResolverCallable | None = None,
        dhcp_fn: ResolverCallable | None = None,
        method_timeout_seconds: float = DEFAULT_METHOD_TIMEOUT_SECONDS,
        cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
    ) -> None:
        self._dhcp_leases_file = (
            Path(dhcp_leases_file) if dhcp_leases_file else None
        )
        self._dhcp_api_url = (dhcp_api_url or "").strip() or None
        self._dhcp_api_token = (dhcp_api_token or "").strip() or None

        self._reverse_dns_fn = reverse_dns_fn
        self._mdns_fn = mdns_fn
        self._netbios_fn = netbios_fn
        self._llmnr_fn = llmnr_fn
        self._dhcp_fn = dhcp_fn

        self._method_timeout = max(0.05, min(3.0, method_timeout_seconds))
        self._cache_ttl = max(0.0, cache_ttl_seconds)
        self._cache_lock = threading.Lock()
        self._cache: dict[tuple[str, str], tuple[float, MultiSourceResolutionResult]] = {}

    def get_dhcp_integration_status(self) -> DhcpIntegrationStatus:
        """Report whether an authorized DHCP lease source is explicitly configured."""
        if self._dhcp_fn is not None or self._dhcp_api_url:
            return DhcpIntegrationStatus(
                configured=True,
                mode="api",
                detail="Authorized DHCP lease API integration is configured.",
            )
        if self._dhcp_leases_file:
            return DhcpIntegrationStatus(
                configured=True,
                mode="leases_file",
                detail="Authorized DHCP lease export file integration is configured.",
            )
        return DhcpIntegrationStatus(
            configured=False,
            mode="unconfigured",
            detail=(
                "Router DHCP lease integration is unavailable (no authorized "
                "UNINET_DHCP_API_URL or UNINET_DHCP_LEASES_FILE configured; "
                "UniNet never guesses router credentials or scrapes admin UIs)."
            ),
        )

    def _resolve_dhcp_lease(
        self, ip_str: str, mac_address: str | None, timeout_seconds: float
    ) -> MethodOutcome:
        """Method E: Authorized DHCP lease lookup from configured API or file."""
        if self._dhcp_fn is not None:
            return self._dhcp_fn(ip_str, mac_address, timeout_seconds)

        if not self._dhcp_api_url and not self._dhcp_leases_file:
            return MethodOutcome(
                status="unavailable",
                detail="Authorized router DHCP integration is not configured on this host.",
            )

        secrets = [self._dhcp_api_token] if self._dhcp_api_token else []
        try:
            raw_content = ""
            if self._dhcp_leases_file:
                if not self._dhcp_leases_file.exists():
                    return MethodOutcome(
                        status="unavailable",
                        detail="Configured DHCP leases file does not exist.",
                    )
                raw_content = self._dhcp_leases_file.read_text(encoding="utf-8")
            elif self._dhcp_api_url:
                headers = {"Accept": "application/json"}
                if self._dhcp_api_token:
                    headers["Authorization"] = f"Bearer {self._dhcp_api_token}"
                resp = httpx.get(
                    self._dhcp_api_url,
                    headers=headers,
                    timeout=max(0.1, min(DEFAULT_DHCP_TIMEOUT_SECONDS, timeout_seconds * 2)),
                    follow_redirects=False,
                )
                if resp.status_code in {401, 403}:
                    return MethodOutcome(
                        status="unavailable",
                        detail="Configured DHCP API returned unauthorized (401/403); authentication bypass is never attempted.",
                    )
                if resp.status_code != 200:
                    return MethodOutcome(
                        status="error",
                        detail=f"Configured DHCP API returned HTTP {resp.status_code}.",
                    )
                content_type = resp.headers.get("content-type", "").lower()
                if "text/html" in content_type:
                    return MethodOutcome(
                        status="unavailable",
                        detail="HTML router response ignored; protected web interfaces are never scraped.",
                    )
                raw_content = resp.text

            leases = parse_authorized_dhcp_leases(raw_content)
            norm_mac = mac_address.upper().replace("-", ":") if mac_address else None

            # Match by MAC first when available to avoid stale IP lease misattribution
            if norm_mac:
                mac_match = next(
                    (
                        entry
                        for entry in leases
                        if entry.get("mac_address") == norm_mac
                    ),
                    None,
                )
                if mac_match:
                    return MethodOutcome(
                        status="resolved",
                        hostname=mac_match["hostname"],
                        detail="Matched authorized DHCP lease by MAC address.",
                    )

            ip_match = next(
                (
                    entry
                    for entry in leases
                    if entry.get("ip_address") == ip_str
                    and (
                        not norm_mac
                        or not entry.get("mac_address")
                        or entry.get("mac_address") == norm_mac
                    )
                ),
                None,
            )
            if ip_match:
                return MethodOutcome(
                    status="resolved",
                    hostname=ip_match["hostname"],
                    detail="Matched authorized DHCP lease by local IPv4 address.",
                )

            return MethodOutcome(
                status="not_found",
                detail="Device not present in authorized DHCP lease records.",
            )
        except httpx.TimeoutException:
            return MethodOutcome(
                status="timeout",
                detail="Authorized DHCP API request timed out.",
            )
        except Exception as exc:
            safe_err = redact_credentials(str(exc), secrets=secrets)
            return MethodOutcome(
                status="error",
                detail=f"DHCP lease lookup failed: {safe_err}",
            )

    def _run_single_method(
        self,
        source: AutoNameSourceLiteral,
        fn: ResolverCallable,
        ip_address: str,
        mac_address: str | None,
    ) -> NameResolutionAttemptRecord:
        started_at = utc_now_iso()
        t0 = time.monotonic()
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        future = pool.submit(fn, ip_address, mac_address, self._method_timeout)
        try:
            outcome = future.result(timeout=self._method_timeout + 0.25)
        except (concurrent.futures.TimeoutError, TimeoutError):
            outcome = MethodOutcome(
                status="timeout",
                detail=f"{source} lookup exceeded bounded timeout ({self._method_timeout:.2f}s).",
            )
        except Exception as exc:
            outcome = MethodOutcome(
                status="error",
                detail=f"{source} failed ({type(exc).__name__}).",
            )
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

        duration_ms = max(0, int(round((time.monotonic() - t0) * 1000)))
        clean_host = (
            sanitize_resolved_hostname(outcome.hostname, target_ip=ip_address)
            if outcome.status == "resolved"
            else None
        )
        final_status: ResolutionAttemptStatusLiteral = (
            "resolved"
            if clean_host
            else (
                "not_found"
                if outcome.status == "resolved"
                else outcome.status
            )
        )
        conf: HostnameConfidenceLiteral = (
            SOURCE_CONFIDENCE_MAP[source] if clean_host else "none"
        )

        return NameResolutionAttemptRecord(
            source=source,
            status=final_status,
            hostname=clean_host,
            confidence=conf,
            duration_ms=duration_ms,
            detail=outcome.detail,
            attempted_at=started_at,
        )

    def resolve_device_name(
        self,
        *,
        ip_address: str,
        mac_address: str | None = None,
        local_interface_ip: str | None = None,
        force_refresh: bool = False,
    ) -> MultiSourceResolutionResult:
        """Query all configured local name sources concurrently with priority attribution."""
        cache_key = (ip_address, (mac_address or "").upper())
        now_mono = time.monotonic()

        if not force_refresh and self._cache_ttl > 0:
            with self._cache_lock:
                cached = self._cache.get(cache_key)
                if cached and (now_mono - cached[0]) <= self._cache_ttl:
                    return cached[1]

        rdns_callable = self._reverse_dns_fn or default_reverse_dns_method
        mdns_callable = self._mdns_fn or (
            lambda ip, mac, t: default_mdns_method(
                ip, mac, t, local_interface_ip=local_interface_ip
            )
        )
        netbios_callable = self._netbios_fn or (
            lambda ip, mac, t: default_netbios_method(
                ip, mac, t, local_interface_ip=local_interface_ip
            )
        )
        llmnr_callable = self._llmnr_fn or (
            lambda ip, mac, t: default_llmnr_method(
                ip, mac, t, local_interface_ip=local_interface_ip
            )
        )

        method_table: list[tuple[AutoNameSourceLiteral, ResolverCallable]] = [
            ("Reverse DNS", rdns_callable),
            ("mDNS", mdns_callable),
            ("NetBIOS", netbios_callable),
            ("LLMNR", llmnr_callable),
            ("DHCP", self._resolve_dhcp_lease),
        ]

        attempts_by_source: dict[AutoNameSourceLiteral, NameResolutionAttemptRecord] = {}
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=len(method_table))
        try:
            fut_map = {
                pool.submit(
                    self._run_single_method, src, fn, ip_address, mac_address
                ): src
                for src, fn in method_table
            }
            for fut, src in fut_map.items():
                try:
                    attempts_by_source[src] = fut.result(
                        timeout=self._method_timeout + 0.5
                    )
                except Exception:
                    attempts_by_source[src] = NameResolutionAttemptRecord(
                        source=src,
                        status="timeout",
                        hostname=None,
                        confidence="none",
                        duration_ms=int(self._method_timeout * 1000),
                        detail=f"{src} timed out.",
                        attempted_at=utc_now_iso(),
                    )
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

        ordered_attempts: list[NameResolutionAttemptRecord] = []
        candidates: list[NameCandidateRecord] = []
        available_sources: list[AutoNameSourceLiteral] = []

        winning_hostname: str | None = None
        winning_source: AutoNameSourceLiteral | None = None
        winning_confidence: HostnameConfidenceLiteral = "none"

        for src in NAME_RESOLUTION_PRIORITY:
            attempt = attempts_by_source[src]
            ordered_attempts.append(attempt)
            if attempt.status == "resolved" and attempt.hostname:
                available_sources.append(src)
                candidates.append(
                    NameCandidateRecord(
                        source=src,
                        hostname=attempt.hostname,
                        confidence=attempt.confidence,
                    )
                )
                if winning_hostname is None:
                    winning_hostname = attempt.hostname
                    winning_source = src
                    winning_confidence = attempt.confidence

        result = MultiSourceResolutionResult(
            detected_hostname=winning_hostname,
            hostname_source=winning_source,
            hostname_confidence=winning_confidence,
            available_name_sources=available_sources,
            name_candidates=candidates,
            resolution_attempts=ordered_attempts,
            resolved_at=utc_now_iso(),
        )

        if self._cache_ttl > 0:
            with self._cache_lock:
                self._cache[cache_key] = (time.monotonic(), result)

        return result

    def resolve_batch(
        self,
        targets: list[tuple[str, str | None]],
        *,
        local_interface_ip: str | None = None,
        total_budget_seconds: float = 4.0,
    ) -> dict[str, MultiSourceResolutionResult]:
        """Resolve multiple local devices concurrently without blocking discovery scans."""
        if not targets:
            return {}

        dedup_targets: dict[str, str | None] = {}
        for ip_str, mac in targets:
            if ip_str not in dedup_targets:
                dedup_targets[ip_str] = mac

        results: dict[str, MultiSourceResolutionResult] = {}
        pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=min(MAX_DEVICE_RESOLUTION_WORKERS, len(dedup_targets))
        )
        try:
            fut_to_ip = {
                pool.submit(
                    self.resolve_device_name,
                    ip_address=ip_str,
                    mac_address=mac,
                    local_interface_ip=local_interface_ip,
                    force_refresh=False,
                ): ip_str
                for ip_str, mac in dedup_targets.items()
            }
            done, not_done = concurrent.futures.wait(
                fut_to_ip.keys(), timeout=max(0.1, total_budget_seconds)
            )
            for pending in not_done:
                pending.cancel()
            for fut in done:
                ip_key = fut_to_ip[fut]
                try:
                    results[ip_key] = fut.result()
                except Exception:
                    continue
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

        return results
