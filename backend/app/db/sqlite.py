"""SQLite connection helper and schema persistence utilities."""

import hashlib
import json
import sqlite3
from pathlib import Path


def init_database(db_path: Path, schema_path: Path) -> None:
    """Ensure the SQLite database directory exists and apply baseline schema."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as connection:
        if schema_path.exists():
            schema_sql = schema_path.read_text(encoding="utf-8")
            connection.executescript(schema_sql)
        else:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS system_metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
                );
                CREATE TABLE IF NOT EXISTS network_switch_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    previous_connection_type TEXT NOT NULL,
                    previous_interface TEXT,
                    previous_ssid TEXT,
                    previous_ipv4 TEXT,
                    current_connection_type TEXT NOT NULL,
                    current_interface TEXT,
                    current_ssid TEXT,
                    current_ipv4 TEXT,
                    summary TEXT NOT NULL,
                    detected_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
                );
                CREATE TABLE IF NOT EXISTS network_profiles (
                    network_id TEXT PRIMARY KEY,
                    ssid TEXT,
                    interface_name TEXT NOT NULL,
                    connection_type TEXT NOT NULL,
                    detected_category TEXT NOT NULL,
                    user_label TEXT,
                    network_category TEXT NOT NULL,
                    gateway_address TEXT,
                    local_ip TEXT,
                    ipv6_address TEXT,
                    subnet_mask TEXT,
                    dns_servers_json TEXT NOT NULL DEFAULT '[]',
                    detection_source TEXT NOT NULL,
                    detection_confidence TEXT NOT NULL,
                    first_detected_at TEXT NOT NULL,
                    last_detected_at TEXT NOT NULL
                );
                """
            )
        # Ensure network_profiles and Phase 03 discovery tables exist on pre-existing DBs
        _ensure_profiles_table(connection)
        _ensure_discovery_tables(connection)
        connection.commit()


def record_network_switch_event(
    db_path: Path,
    *,
    previous_connection_type: str,
    previous_interface: str | None,
    previous_ssid: str | None,
    previous_ipv4: str | None,
    current_connection_type: str,
    current_interface: str | None,
    current_ssid: str | None,
    current_ipv4: str | None,
    summary: str,
    detected_at: str,
) -> dict | None:
    """Persist a non-sensitive network switch transition in SQLite."""
    if not db_path.exists():
        return None
    try:
        with sqlite3.connect(db_path) as connection:
            cursor = connection.cursor()
            cursor.execute(
                """
                INSERT INTO network_switch_events (
                    previous_connection_type,
                    previous_interface,
                    previous_ssid,
                    previous_ipv4,
                    current_connection_type,
                    current_interface,
                    current_ssid,
                    current_ipv4,
                    summary,
                    detected_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    previous_connection_type,
                    previous_interface,
                    previous_ssid,
                    previous_ipv4,
                    current_connection_type,
                    current_interface,
                    current_ssid,
                    current_ipv4,
                    summary,
                    detected_at,
                ),
            )
            event_id = cursor.lastrowid
            connection.commit()
            return {
                "id": event_id,
                "previous_connection_type": previous_connection_type,
                "previous_interface": previous_interface,
                "previous_ssid": previous_ssid,
                "previous_ipv4": previous_ipv4,
                "current_connection_type": current_connection_type,
                "current_interface": current_interface,
                "current_ssid": current_ssid,
                "current_ipv4": current_ipv4,
                "summary": summary,
                "detected_at": detected_at,
            }
    except sqlite3.Error:
        return None


def get_latest_network_switch_event(db_path: Path) -> dict | None:
    """Read the most recent network switch event from SQLite, if any."""
    if not db_path.exists():
        return None
    try:
        with sqlite3.connect(db_path) as connection:
            connection.row_factory = sqlite3.Row
            cursor = connection.cursor()
            cursor.execute(
                """
                SELECT
                    id,
                    previous_connection_type,
                    previous_interface,
                    previous_ssid,
                    previous_ipv4,
                    current_connection_type,
                    current_interface,
                    current_ssid,
                    current_ipv4,
                    summary,
                    detected_at
                FROM network_switch_events
                ORDER BY id DESC
                LIMIT 1;
                """
            )
            row = cursor.fetchone()
            return dict(row) if row else None
    except sqlite3.Error:
        return None


def _ensure_profiles_table(connection: sqlite3.Connection) -> None:
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS network_profiles (
            network_id TEXT PRIMARY KEY,
            ssid TEXT,
            interface_name TEXT NOT NULL,
            connection_type TEXT NOT NULL,
            detected_category TEXT NOT NULL,
            user_label TEXT,
            network_category TEXT NOT NULL,
            gateway_address TEXT,
            local_ip TEXT,
            ipv6_address TEXT,
            subnet_mask TEXT,
            dns_servers_json TEXT NOT NULL DEFAULT '[]',
            detection_source TEXT NOT NULL,
            detection_confidence TEXT NOT NULL,
            first_detected_at TEXT NOT NULL,
            last_detected_at TEXT NOT NULL
        );
        """
    )


def _deserialize_profile_row(row: sqlite3.Row) -> dict:
    data = dict(row)
    raw_dns = data.pop("dns_servers_json", "[]")
    try:
        parsed_dns = json.loads(raw_dns)
        data["dns_servers"] = parsed_dns if isinstance(parsed_dns, list) else []
    except (json.JSONDecodeError, TypeError):
        data["dns_servers"] = []
    return data


def get_network_profile(db_path: Path, network_id: str) -> dict | None:
    """Fetch a stored network profile by its deterministic network_id."""
    if not db_path.exists():
        return None
    try:
        with sqlite3.connect(db_path) as connection:
            connection.row_factory = sqlite3.Row
            _ensure_profiles_table(connection)
            cursor = connection.execute(
                "SELECT * FROM network_profiles WHERE network_id = ?;",
                (network_id,),
            )
            row = cursor.fetchone()
            return _deserialize_profile_row(row) if row else None
    except sqlite3.Error:
        return None


def upsert_network_profile(
    db_path: Path,
    *,
    network_id: str,
    ssid: str | None,
    interface_name: str,
    connection_type: str,
    detected_category: str,
    network_category: str,
    gateway_address: str | None,
    local_ip: str | None,
    ipv6_address: str | None,
    subnet_mask: str | None,
    dns_servers: list[str],
    detection_source: str,
    detection_confidence: str,
    observed_at: str,
) -> dict | None:
    """Insert or refresh an observed network profile while preserving first_detected_at and user_label."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with sqlite3.connect(db_path) as connection:
            connection.row_factory = sqlite3.Row
            _ensure_profiles_table(connection)
            existing_row = connection.execute(
                "SELECT * FROM network_profiles WHERE network_id = ?;",
                (network_id,),
            ).fetchone()

            dns_json = json.dumps(dns_servers)

            if existing_row is None:
                connection.execute(
                    """
                    INSERT INTO network_profiles (
                        network_id,
                        ssid,
                        interface_name,
                        connection_type,
                        detected_category,
                        user_label,
                        network_category,
                        gateway_address,
                        local_ip,
                        ipv6_address,
                        subnet_mask,
                        dns_servers_json,
                        detection_source,
                        detection_confidence,
                        first_detected_at,
                        last_detected_at
                    ) VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        network_id,
                        ssid,
                        interface_name,
                        connection_type,
                        detected_category,
                        network_category,
                        gateway_address,
                        local_ip,
                        ipv6_address,
                        subnet_mask,
                        dns_json,
                        detection_source,
                        detection_confidence,
                        observed_at,
                        observed_at,
                    ),
                )
            else:
                connection.execute(
                    """
                    UPDATE network_profiles
                    SET
                        ssid = ?,
                        interface_name = ?,
                        connection_type = ?,
                        detected_category = ?,
                        network_category = ?,
                        gateway_address = ?,
                        local_ip = ?,
                        ipv6_address = ?,
                        subnet_mask = ?,
                        dns_servers_json = ?,
                        detection_source = ?,
                        detection_confidence = ?,
                        last_detected_at = ?
                    WHERE network_id = ?;
                    """,
                    (
                        ssid,
                        interface_name,
                        connection_type,
                        detected_category,
                        network_category,
                        gateway_address,
                        local_ip,
                        ipv6_address,
                        subnet_mask,
                        dns_json,
                        detection_source,
                        detection_confidence,
                        observed_at,
                        network_id,
                    ),
                )

            connection.commit()
            updated = connection.execute(
                "SELECT * FROM network_profiles WHERE network_id = ?;",
                (network_id,),
            ).fetchone()
            return _deserialize_profile_row(updated) if updated else None
    except sqlite3.Error:
        return None


def update_network_profile_label(
    db_path: Path,
    *,
    network_id: str,
    user_label: str | None,
    network_category: str,
    detection_source: str,
    detection_confidence: str,
) -> dict | None:
    """Update or clear a user-provided manual label on an existing network profile."""
    if not db_path.exists():
        return None
    try:
        with sqlite3.connect(db_path) as connection:
            connection.row_factory = sqlite3.Row
            _ensure_profiles_table(connection)
            cursor = connection.execute(
                """
                UPDATE network_profiles
                SET
                    user_label = ?,
                    network_category = ?,
                    detection_source = ?,
                    detection_confidence = ?
                WHERE network_id = ?;
                """,
                (
                    user_label,
                    network_category,
                    detection_source,
                    detection_confidence,
                    network_id,
                ),
            )
            if cursor.rowcount == 0:
                return None
            connection.commit()
            row = connection.execute(
                "SELECT * FROM network_profiles WHERE network_id = ?;",
                (network_id,),
            ).fetchone()
            return _deserialize_profile_row(row) if row else None
    except sqlite3.Error:
        return None


def list_network_profiles(db_path: Path) -> list[dict]:
    """Return all recorded network environment profiles ordered by recency."""
    if not db_path.exists():
        return []
    try:
        with sqlite3.connect(db_path) as connection:
            connection.row_factory = sqlite3.Row
            _ensure_profiles_table(connection)
            rows = connection.execute(
                "SELECT * FROM network_profiles ORDER BY last_detected_at DESC, network_id ASC;"
            ).fetchall()
            return [_deserialize_profile_row(r) for r in rows]
    except sqlite3.Error:
        return []


def _ensure_discovery_tables(connection: sqlite3.Connection) -> None:
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS discovered_devices (
            device_id TEXT PRIMARY KEY,
            network_profile_id TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            previous_ip TEXT,
            mac_address TEXT,
            is_randomized_mac INTEGER NOT NULL DEFAULT 0,
            hostname TEXT,
            detected_hostname TEXT,
            hostname_source TEXT,
            custom_device_name TEXT,
            hostname_confidence TEXT NOT NULL DEFAULT 'none',
            last_hostname_resolution_at TEXT,
            available_name_sources_json TEXT NOT NULL DEFAULT '[]',
            name_candidates_json TEXT NOT NULL DEFAULT '[]',
            resolution_attempts_json TEXT NOT NULL DEFAULT '[]',
            interface_name TEXT NOT NULL,
            is_gateway INTEGER NOT NULL DEFAULT 0,
            is_local_host INTEGER NOT NULL DEFAULT 0,
            gateway_detection_source TEXT,
            discovery_source TEXT NOT NULL,
            discovery_sources_json TEXT NOT NULL DEFAULT '[]',
            status TEXT NOT NULL,
            first_seen_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            last_availability_check_at TEXT,
            last_successful_check_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_discovered_devices_profile
            ON discovered_devices (network_profile_id);
        CREATE INDEX IF NOT EXISTS idx_discovered_devices_profile_mac
            ON discovered_devices (network_profile_id, mac_address);
        CREATE TABLE IF NOT EXISTS discovery_scans (
            scan_id TEXT PRIMARY KEY,
            network_profile_id TEXT NOT NULL,
            interface_name TEXT NOT NULL,
            local_ip TEXT NOT NULL,
            subnet_cidr TEXT NOT NULL,
            gateway_ip TEXT,
            status TEXT NOT NULL,
            started_at TEXT NOT NULL,
            completed_at TEXT,
            duration_ms INTEGER,
            probed_count INTEGER NOT NULL DEFAULT 0,
            discovered_count INTEGER NOT NULL DEFAULT 0,
            online_count INTEGER NOT NULL DEFAULT 0,
            offline_count INTEGER NOT NULL DEFAULT 0,
            unknown_count INTEGER NOT NULL DEFAULT 0,
            warnings_json TEXT NOT NULL DEFAULT '[]'
        );
        """
    )

    # Idempotent Phase 04 migration preserving pre-existing Phase 03 device records
    existing_cols = {
        row[1]
        for row in connection.execute(
            "PRAGMA table_info(discovered_devices);"
        ).fetchall()
    }
    phase04_migrations = [
        ("detected_hostname", "TEXT"),
        ("hostname_source", "TEXT"),
        ("custom_device_name", "TEXT"),
        ("hostname_confidence", "TEXT NOT NULL DEFAULT 'none'"),
        ("last_hostname_resolution_at", "TEXT"),
        ("available_name_sources_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("name_candidates_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("resolution_attempts_json", "TEXT NOT NULL DEFAULT '[]'"),
    ]
    migrated = False
    for col_name, col_def in phase04_migrations:
        if col_name not in existing_cols:
            connection.execute(
                f"ALTER TABLE discovered_devices ADD COLUMN {col_name} {col_def};"
            )
            migrated = True

    if migrated:
        connection.execute(
            """
            UPDATE discovered_devices
            SET
                detected_hostname = hostname,
                hostname_source = CASE
                    WHEN is_local_host = 1 AND hostname IS NOT NULL THEN 'Reverse DNS'
                    WHEN hostname IS NOT NULL THEN 'Reverse DNS'
                    ELSE NULL
                END,
                hostname_confidence = CASE
                    WHEN hostname IS NOT NULL THEN 'high'
                    ELSE 'none'
                END
            WHERE detected_hostname IS NULL AND hostname IS NOT NULL;
            """
        )


def _safe_json_list(raw_val: str | None) -> list:
    if not raw_val:
        return []
    try:
        parsed = json.loads(raw_val)
        return parsed if isinstance(parsed, list) else []
    except (json.JSONDecodeError, TypeError):
        return []


def _deserialize_device_row(row: sqlite3.Row) -> dict:
    data = dict(row)
    data["discovery_sources"] = _safe_json_list(
        data.pop("discovery_sources_json", "[]")
    )
    raw_name_sources = _safe_json_list(
        data.pop("available_name_sources_json", "[]")
    )
    data["name_candidates"] = _safe_json_list(
        data.pop("name_candidates_json", "[]")
    )
    data["resolution_attempts"] = _safe_json_list(
        data.pop("resolution_attempts_json", "[]")
    )

    detected_host = data.get("detected_hostname") or data.get("hostname")
    data["detected_hostname"] = detected_host
    data["hostname"] = detected_host
    if detected_host and not data.get("hostname_source"):
        data["hostname_source"] = "Reverse DNS"
    if not data.get("hostname_confidence"):
        data["hostname_confidence"] = "high" if detected_host else "none"

    custom_name = data.get("custom_device_name")
    normalized_sources = [s for s in raw_name_sources if s and s != "Manual"]
    if data.get("hostname_source") and data["hostname_source"] not in normalized_sources:
        normalized_sources.insert(0, data["hostname_source"])
    if custom_name:
        normalized_sources = ["Manual"] + normalized_sources
    data["available_name_sources"] = normalized_sources

    data["is_randomized_mac"] = bool(data.get("is_randomized_mac"))
    data["is_gateway"] = bool(data.get("is_gateway"))
    data["is_local_host"] = bool(data.get("is_local_host"))
    return data


def _deserialize_scan_row(row: sqlite3.Row) -> dict:
    data = dict(row)
    raw_warnings = data.pop("warnings_json", "[]")
    try:
        parsed = json.loads(raw_warnings)
        data["warnings"] = parsed if isinstance(parsed, list) else []
    except (json.JSONDecodeError, TypeError):
        data["warnings"] = []
    return data


def sync_discovered_devices_batch(
    db_path: Path,
    *,
    network_profile_id: str,
    interface_name: str,
    gateway_ip: str | None,
    observations: list[dict],
    scan_timestamp: str,
) -> list[dict]:
    """Synchronize observed devices into SQLite without merging distinct devices by IP alone.

    Identity rules:
    - Devices with an observable MAC address are keyed strictly by `(network_profile_id, mac_address)`.
      If a known MAC moves to a new IPv4 address, its `ip_address` updates and `previous_ip` is recorded.
      If a different MAC (or randomized MAC) appears at an IP previously used by another device,
      it creates a distinct device record rather than merging by IP.
    - Devices whose MAC address is unavailable (`None`) match only an existing MAC-less record for
      `(network_profile_id, ip_address)` and never merge with MAC-identified devices.
    """
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as connection:
        connection.row_factory = sqlite3.Row
        _ensure_discovery_tables(connection)

        existing_rows = connection.execute(
            "SELECT * FROM discovered_devices WHERE network_profile_id = ?;",
            (network_profile_id,),
        ).fetchall()

        existing_by_mac: dict[str, dict] = {}
        existing_by_ip_nomac: dict[str, dict] = {}
        existing_all: dict[str, dict] = {}

        for r in existing_rows:
            d = _deserialize_device_row(r)
            existing_all[d["device_id"]] = d
            if d["mac_address"]:
                existing_by_mac[d["mac_address"].upper()] = d
            else:
                existing_by_ip_nomac[d["ip_address"]] = d

        seen_device_ids: set[str] = set()

        for obs in observations:
            obs_ip: str = obs["ip_address"]
            obs_mac: str | None = (
                obs["mac_address"].upper() if obs.get("mac_address") else None
            )

            if obs_mac:
                matched = existing_by_mac.get(obs_mac)
                if matched:
                    device_id = matched["device_id"]
                else:
                    digest = hashlib.sha256(
                        f"{network_profile_id}|mac|{obs_mac}".encode("utf-8")
                    ).hexdigest()[:12]
                    device_id = f"dev-{digest}"
            else:
                matched = existing_by_ip_nomac.get(obs_ip)
                if matched:
                    device_id = matched["device_id"]
                else:
                    digest = hashlib.sha256(
                        f"{network_profile_id}|nomac|{obs_ip}".encode("utf-8")
                    ).hexdigest()[:12]
                    device_id = f"dev-{digest}"

            seen_device_ids.add(device_id)

            if matched:
                first_seen = matched["first_seen_at"]
                prev_ip = (
                    matched["ip_address"]
                    if matched["ip_address"] != obs_ip
                    else matched.get("previous_ip")
                )
                obs_det_host = obs.get("detected_hostname") or obs.get("hostname")
                detected_hostname = obs_det_host or matched.get("detected_hostname") or matched.get("hostname")
                hostname_source = (
                    obs.get("hostname_source")
                    if obs_det_host
                    else matched.get("hostname_source")
                )
                hostname_confidence = (
                    obs.get("hostname_confidence")
                    if obs_det_host
                    else (matched.get("hostname_confidence") or "none")
                )
                last_res_at = obs.get("last_hostname_resolution_at") or matched.get(
                    "last_hostname_resolution_at"
                )
                # NEVER overwrite custom_device_name during automatic discovery scans
                custom_device_name = matched.get("custom_device_name")

                avail_name_sources: list[str] = []
                for ns in list(obs.get("available_name_sources", [])) + [
                    s for s in matched.get("available_name_sources", []) if s != "Manual"
                ]:
                    if ns and ns != "Manual" and ns not in avail_name_sources:
                        avail_name_sources.append(ns)
                if hostname_source and hostname_source not in avail_name_sources:
                    avail_name_sources.insert(0, hostname_source)

                name_candidates = (
                    obs.get("name_candidates")
                    if obs.get("name_candidates")
                    else matched.get("name_candidates", [])
                )
                resolution_attempts = (
                    obs.get("resolution_attempts")
                    if obs.get("resolution_attempts")
                    else matched.get("resolution_attempts", [])
                )

                merged_sources: list[str] = []
                for src in list(obs.get("discovery_sources", [])) + list(
                    matched.get("discovery_sources", [])
                ):
                    if src and src not in merged_sources:
                        merged_sources.append(src)
                last_check = obs.get("last_availability_check_at") or matched.get(
                    "last_availability_check_at"
                )
                last_ok = obs.get("last_successful_check_at") or matched.get(
                    "last_successful_check_at"
                )
            else:
                first_seen = scan_timestamp
                prev_ip = None
                detected_hostname = obs.get("detected_hostname") or obs.get("hostname")
                hostname_source = (
                    obs.get("hostname_source")
                    or ("Reverse DNS" if detected_hostname else None)
                )
                hostname_confidence = (
                    obs.get("hostname_confidence")
                    or ("high" if detected_hostname else "none")
                )
                last_res_at = obs.get("last_hostname_resolution_at")
                custom_device_name = None
                avail_name_sources = [
                    s
                    for s in obs.get("available_name_sources", [])
                    if s and s != "Manual"
                ]
                if hostname_source and hostname_source not in avail_name_sources:
                    avail_name_sources.insert(0, hostname_source)
                name_candidates = list(obs.get("name_candidates", []))
                resolution_attempts = list(obs.get("resolution_attempts", []))
                merged_sources = list(obs.get("discovery_sources", []))
                last_check = obs.get("last_availability_check_at")
                last_ok = obs.get("last_successful_check_at")

            primary_source = obs["discovery_source"]
            if primary_source not in merged_sources:
                merged_sources.insert(0, primary_source)

            connection.execute(
                """
                INSERT INTO discovered_devices (
                    device_id,
                    network_profile_id,
                    ip_address,
                    previous_ip,
                    mac_address,
                    is_randomized_mac,
                    hostname,
                    detected_hostname,
                    hostname_source,
                    custom_device_name,
                    hostname_confidence,
                    last_hostname_resolution_at,
                    available_name_sources_json,
                    name_candidates_json,
                    resolution_attempts_json,
                    interface_name,
                    is_gateway,
                    is_local_host,
                    gateway_detection_source,
                    discovery_source,
                    discovery_sources_json,
                    status,
                    first_seen_at,
                    last_seen_at,
                    last_availability_check_at,
                    last_successful_check_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(device_id) DO UPDATE SET
                    ip_address = excluded.ip_address,
                    previous_ip = excluded.previous_ip,
                    mac_address = COALESCE(excluded.mac_address, discovered_devices.mac_address),
                    is_randomized_mac = excluded.is_randomized_mac,
                    hostname = excluded.hostname,
                    detected_hostname = excluded.detected_hostname,
                    hostname_source = excluded.hostname_source,
                    custom_device_name = discovered_devices.custom_device_name,
                    hostname_confidence = excluded.hostname_confidence,
                    last_hostname_resolution_at = excluded.last_hostname_resolution_at,
                    available_name_sources_json = excluded.available_name_sources_json,
                    name_candidates_json = excluded.name_candidates_json,
                    resolution_attempts_json = excluded.resolution_attempts_json,
                    interface_name = excluded.interface_name,
                    is_gateway = excluded.is_gateway,
                    is_local_host = excluded.is_local_host,
                    gateway_detection_source = excluded.gateway_detection_source,
                    discovery_source = excluded.discovery_source,
                    discovery_sources_json = excluded.discovery_sources_json,
                    status = excluded.status,
                    last_seen_at = excluded.last_seen_at,
                    last_availability_check_at = excluded.last_availability_check_at,
                    last_successful_check_at = excluded.last_successful_check_at;
                """,
                (
                    device_id,
                    network_profile_id,
                    obs_ip,
                    prev_ip,
                    obs_mac,
                    1 if obs.get("is_randomized_mac") else 0,
                    detected_hostname,
                    detected_hostname,
                    hostname_source,
                    custom_device_name,
                    hostname_confidence or "none",
                    last_res_at,
                    json.dumps(avail_name_sources),
                    json.dumps(name_candidates),
                    json.dumps(resolution_attempts),
                    interface_name,
                    1 if obs.get("is_gateway") else 0,
                    1 if obs.get("is_local_host") else 0,
                    obs.get("gateway_detection_source"),
                    primary_source,
                    json.dumps(merged_sources),
                    obs["status"],
                    first_seen,
                    scan_timestamp,
                    last_check,
                    last_ok,
                ),
            )

        # Mark previously seen devices on this profile that were absent in this scan as offline
        for dev_id, prev_row in existing_all.items():
            if dev_id not in seen_device_ids:
                still_gw = 1 if (gateway_ip and prev_row["ip_address"] == gateway_ip) else 0
                connection.execute(
                    """
                    UPDATE discovered_devices
                    SET
                        status = 'offline',
                        is_gateway = ?,
                        is_local_host = 0,
                        last_availability_check_at = ?
                    WHERE device_id = ?;
                    """,
                    (still_gw, scan_timestamp, dev_id),
                )

        connection.commit()
        final_rows = connection.execute(
            "SELECT * FROM discovered_devices WHERE network_profile_id = ?;",
            (network_profile_id,),
        ).fetchall()
        return [_deserialize_device_row(r) for r in final_rows]


def list_discovered_devices(
    db_path: Path,
    *,
    network_profile_id: str | None = None,
) -> list[dict]:
    """List persisted discovered devices, optionally scoped to a network profile."""
    if not db_path.exists():
        return []
    try:
        with sqlite3.connect(db_path) as connection:
            connection.row_factory = sqlite3.Row
            _ensure_discovery_tables(connection)
            if network_profile_id:
                rows = connection.execute(
                    "SELECT * FROM discovered_devices WHERE network_profile_id = ?;",
                    (network_profile_id,),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM discovered_devices;"
                ).fetchall()
            return [_deserialize_device_row(r) for r in rows]
    except sqlite3.Error:
        return []


def get_discovered_device(db_path: Path, device_id: str) -> dict | None:
    """Retrieve a single discovered device by its stable device_id."""
    if not db_path.exists():
        return None
    try:
        with sqlite3.connect(db_path) as connection:
            connection.row_factory = sqlite3.Row
            _ensure_discovery_tables(connection)
            row = connection.execute(
                "SELECT * FROM discovered_devices WHERE device_id = ?;",
                (device_id,),
            ).fetchone()
            return _deserialize_device_row(row) if row else None
    except sqlite3.Error:
        return None


def update_device_custom_name(
    db_path: Path,
    *,
    device_id: str,
    custom_device_name: str | None,
) -> dict | None:
    """Set, edit, or clear a user-assigned custom device name without altering detected_hostname."""
    if not db_path.exists():
        return None
    try:
        with sqlite3.connect(db_path) as connection:
            connection.row_factory = sqlite3.Row
            _ensure_discovery_tables(connection)
            cursor = connection.execute(
                """
                UPDATE discovered_devices
                SET custom_device_name = ?
                WHERE device_id = ?;
                """,
                (custom_device_name, device_id),
            )
            if cursor.rowcount == 0:
                return None
            connection.commit()
            row = connection.execute(
                "SELECT * FROM discovered_devices WHERE device_id = ?;",
                (device_id,),
            ).fetchone()
            return _deserialize_device_row(row) if row else None
    except sqlite3.Error:
        return None


def update_device_name_intelligence(
    db_path: Path,
    *,
    device_id: str,
    detected_hostname: str | None,
    hostname_source: str | None,
    hostname_confidence: str,
    last_hostname_resolution_at: str,
    available_name_sources: list[str],
    name_candidates: list[dict],
    resolution_attempts: list[dict],
) -> dict | None:
    """Persist multi-source automatic name resolution telemetry without altering custom_device_name."""
    if not db_path.exists():
        return None
    clean_sources = [s for s in available_name_sources if s and s != "Manual"]
    try:
        with sqlite3.connect(db_path) as connection:
            connection.row_factory = sqlite3.Row
            _ensure_discovery_tables(connection)
            cursor = connection.execute(
                """
                UPDATE discovered_devices
                SET
                    hostname = COALESCE(?, hostname),
                    detected_hostname = COALESCE(?, detected_hostname),
                    hostname_source = COALESCE(?, hostname_source),
                    hostname_confidence = CASE
                        WHEN ? IS NOT NULL THEN ?
                        WHEN detected_hostname IS NOT NULL THEN hostname_confidence
                        ELSE 'none'
                    END,
                    last_hostname_resolution_at = ?,
                    available_name_sources_json = ?,
                    name_candidates_json = ?,
                    resolution_attempts_json = ?
                WHERE device_id = ?;
                """,
                (
                    detected_hostname,
                    detected_hostname,
                    hostname_source,
                    detected_hostname,
                    hostname_confidence,
                    last_hostname_resolution_at,
                    json.dumps(clean_sources),
                    json.dumps(name_candidates),
                    json.dumps(resolution_attempts),
                    device_id,
                ),
            )
            if cursor.rowcount == 0:
                return None
            connection.commit()
            row = connection.execute(
                "SELECT * FROM discovered_devices WHERE device_id = ?;",
                (device_id,),
            ).fetchone()
            return _deserialize_device_row(row) if row else None
    except sqlite3.Error:
        return None


def record_discovery_scan(
    db_path: Path,
    *,
    scan_id: str,
    network_profile_id: str,
    interface_name: str,
    local_ip: str,
    subnet_cidr: str,
    gateway_ip: str | None,
    status: str,
    started_at: str,
    completed_at: str | None,
    duration_ms: int | None,
    probed_count: int,
    discovered_count: int,
    online_count: int,
    offline_count: int,
    unknown_count: int,
    warnings: list[str],
) -> dict | None:
    """Insert or update a discovery scan execution record."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with sqlite3.connect(db_path) as connection:
            connection.row_factory = sqlite3.Row
            _ensure_discovery_tables(connection)
            connection.execute(
                """
                INSERT INTO discovery_scans (
                    scan_id,
                    network_profile_id,
                    interface_name,
                    local_ip,
                    subnet_cidr,
                    gateway_ip,
                    status,
                    started_at,
                    completed_at,
                    duration_ms,
                    probed_count,
                    discovered_count,
                    online_count,
                    offline_count,
                    unknown_count,
                    warnings_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id) DO UPDATE SET
                    status = excluded.status,
                    completed_at = excluded.completed_at,
                    duration_ms = excluded.duration_ms,
                    probed_count = excluded.probed_count,
                    discovered_count = excluded.discovered_count,
                    online_count = excluded.online_count,
                    offline_count = excluded.offline_count,
                    unknown_count = excluded.unknown_count,
                    warnings_json = excluded.warnings_json;
                """,
                (
                    scan_id,
                    network_profile_id,
                    interface_name,
                    local_ip,
                    subnet_cidr,
                    gateway_ip,
                    status,
                    started_at,
                    completed_at,
                    duration_ms,
                    probed_count,
                    discovered_count,
                    online_count,
                    offline_count,
                    unknown_count,
                    json.dumps(warnings),
                ),
            )
            connection.commit()
            row = connection.execute(
                "SELECT * FROM discovery_scans WHERE scan_id = ?;",
                (scan_id,),
            ).fetchone()
            return _deserialize_scan_row(row) if row else None
    except sqlite3.Error:
        return None


def list_discovery_scans(
    db_path: Path,
    *,
    network_profile_id: str | None = None,
    limit: int = 20,
) -> list[dict]:
    """List recent discovery scan executions ordered newest first."""
    if not db_path.exists():
        return []
    safe_limit = max(1, min(100, limit))
    try:
        with sqlite3.connect(db_path) as connection:
            connection.row_factory = sqlite3.Row
            _ensure_discovery_tables(connection)
            if network_profile_id:
                rows = connection.execute(
                    """
                    SELECT * FROM discovery_scans
                    WHERE network_profile_id = ?
                    ORDER BY started_at DESC, rowid DESC
                    LIMIT ?;
                    """,
                    (network_profile_id, safe_limit),
                ).fetchall()
            else:
                rows = connection.execute(
                    """
                    SELECT * FROM discovery_scans
                    ORDER BY started_at DESC, rowid DESC
                    LIMIT ?;
                    """,
                    (safe_limit,),
                ).fetchall()
            return [_deserialize_scan_row(r) for r in rows]
    except sqlite3.Error:
        return []


def check_database_health(db_path: Path) -> dict[str, str | bool]:
    """Verify SQLite connectivity and read baseline metadata."""
    try:
        if not db_path.exists():
            return {
                "connected": False,
                "engine": "SQLite",
                "status": "uninitialized",
                "schema_version": "unknown",
            }
        with sqlite3.connect(db_path) as connection:
            cursor = connection.cursor()
            cursor.execute("SELECT 1;")
            cursor.fetchone()

            cursor.execute(
                "SELECT value FROM system_metadata WHERE key = 'schema_version';"
            )
            row = cursor.fetchone()
            schema_version = row[0] if row else "0.1.0"

        return {
            "connected": True,
            "engine": "SQLite",
            "status": "operational",
            "schema_version": schema_version,
        }
    except sqlite3.Error:
        return {
            "connected": False,
            "engine": "SQLite",
            "status": "error",
            "schema_version": "unknown",
        }
