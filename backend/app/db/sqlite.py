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
            ipv6_address TEXT,
            historical_ips_json TEXT NOT NULL DEFAULT '[]',
            mac_address TEXT,
            is_randomized_mac INTEGER NOT NULL DEFAULT 0,
            manufacturer TEXT,
            manufacturer_origin TEXT NOT NULL DEFAULT 'unavailable',
            device_type TEXT,
            device_type_origin TEXT NOT NULL DEFAULT 'unavailable',
            operating_system TEXT,
            os_origin TEXT NOT NULL DEFAULT 'unavailable',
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
            detection_classification TEXT NOT NULL DEFAULT 'HISTORICAL',
            source_classifications_json TEXT NOT NULL DEFAULT '[]',
            confidence TEXT NOT NULL DEFAULT 'medium',
            is_newly_discovered INTEGER NOT NULL DEFAULT 0,
            router_metadata_json TEXT NOT NULL DEFAULT '{}',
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
        CREATE TABLE IF NOT EXISTS router_integration_settings (
            config_id TEXT PRIMARY KEY,
            enabled INTEGER NOT NULL DEFAULT 0,
            adapter_type TEXT NOT NULL DEFAULT 'rest_json',
            display_name TEXT,
            api_url TEXT,
            leases_file_path TEXT,
            verify_tls INTEGER NOT NULL DEFAULT 1,
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        );
        """
    )

    # Idempotent Phase 04 + Phase 03.1 migrations preserving all historical device records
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
    migrated_phase04 = False
    for col_name, col_def in phase04_migrations:
        if col_name not in existing_cols:
            connection.execute(
                f"ALTER TABLE discovered_devices ADD COLUMN {col_name} {col_def};"
            )
            existing_cols.add(col_name)
            migrated_phase04 = True

    if migrated_phase04:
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

    phase03_1_migrations = [
        ("ipv6_address", "TEXT"),
        ("historical_ips_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("manufacturer", "TEXT"),
        ("manufacturer_origin", "TEXT NOT NULL DEFAULT 'unavailable'"),
        ("device_type", "TEXT"),
        ("device_type_origin", "TEXT NOT NULL DEFAULT 'unavailable'"),
        ("operating_system", "TEXT"),
        ("os_origin", "TEXT NOT NULL DEFAULT 'unavailable'"),
        ("detection_classification", "TEXT NOT NULL DEFAULT 'HISTORICAL'"),
        ("source_classifications_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("confidence", "TEXT NOT NULL DEFAULT 'medium'"),
        ("is_newly_discovered", "INTEGER NOT NULL DEFAULT 0"),
        ("router_metadata_json", "TEXT NOT NULL DEFAULT '{}'"),
    ]
    migrated_phase03_1 = False
    for col_name, col_def in phase03_1_migrations:
        if col_name not in existing_cols:
            connection.execute(
                f"ALTER TABLE discovered_devices ADD COLUMN {col_name} {col_def};"
            )
            existing_cols.add(col_name)
            migrated_phase03_1 = True

    if migrated_phase03_1:
        legacy_rows = connection.execute(
            """
            SELECT
                device_id,
                ip_address,
                previous_ip,
                custom_device_name,
                is_gateway,
                is_local_host,
                discovery_source,
                status
            FROM discovered_devices;
            """
        ).fetchall()
        for lr in legacy_rows:
            dev_id = lr[0]
            curr_ip = lr[1]
            prev_ip = lr[2]
            cust_name = lr[3]
            is_gw = bool(lr[4])
            is_local = bool(lr[5])
            disc_src = lr[6] or ""
            st = lr[7] or "unknown"

            hist_ips = [prev_ip] if (prev_ip and prev_ip != curr_ip) else []
            if st == "offline":
                det_class = "HISTORICAL"
                classes = ["HISTORICAL"]
                conf = "low"
            elif st == "online":
                if "ICMP" in disc_src or "+ICMP" in disc_src:
                    det_class = "ICMP_VERIFIED"
                    classes = ["ICMP_VERIFIED", "LIVE_OBSERVED"]
                else:
                    det_class = "LIVE_OBSERVED"
                    classes = ["LIVE_OBSERVED"]
                conf = "high"
            else:
                det_class = "CACHE_ONLY"
                classes = ["CACHE_ONLY"]
                conf = "medium"

            if cust_name and "MANUALLY_IDENTIFIED" not in classes:
                classes.append("MANUALLY_IDENTIFIED")

            dev_type = None
            dev_type_origin = "unavailable"
            if is_gw:
                dev_type = "Router / Gateway"
                dev_type_origin = "detected"
            elif is_local:
                dev_type = "Local Host Computer"
                dev_type_origin = "detected"

            connection.execute(
                """
                UPDATE discovered_devices
                SET
                    historical_ips_json = ?,
                    detection_classification = ?,
                    source_classifications_json = ?,
                    confidence = ?,
                    device_type = COALESCE(device_type, ?),
                    device_type_origin = CASE
                        WHEN device_type IS NOT NULL THEN device_type_origin
                        ELSE ?
                    END
                WHERE device_id = ?;
                """,
                (
                    json.dumps(hist_ips),
                    det_class,
                    json.dumps(classes),
                    conf,
                    dev_type,
                    dev_type_origin,
                    dev_id,
                ),
            )
        connection.commit()


def _safe_json_list(raw_val: str | None) -> list:
    if not raw_val:
        return []
    try:
        parsed = json.loads(raw_val)
        return parsed if isinstance(parsed, list) else []
    except (json.JSONDecodeError, TypeError):
        return []


def _safe_json_dict(raw_val: str | None) -> dict:
    if not raw_val:
        return {}
    try:
        parsed = json.loads(raw_val)
        return parsed if isinstance(parsed, dict) else {}
    except (json.JSONDecodeError, TypeError):
        return {}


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
    hist_ips = [
        str(ip)
        for ip in _safe_json_list(data.pop("historical_ips_json", "[]"))
        if ip and str(ip) != data.get("ip_address")
    ]
    if (
        data.get("previous_ip")
        and data["previous_ip"] != data.get("ip_address")
        and data["previous_ip"] not in hist_ips
    ):
        hist_ips.insert(0, data["previous_ip"])
    data["historical_ips"] = hist_ips

    raw_classifications = [
        str(c)
        for c in _safe_json_list(data.pop("source_classifications_json", "[]"))
        if c
    ]
    data["router_metadata"] = _safe_json_dict(
        data.pop("router_metadata_json", "{}")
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
    data["is_newly_discovered"] = bool(data.get("is_newly_discovered"))

    status = data.get("status") or "unknown"
    det_class = data.get("detection_classification") or ""
    if status == "offline":
        det_class = "HISTORICAL"
    elif not det_class:
        det_class = "ICMP_VERIFIED" if status == "online" else "CACHE_ONLY"

    # Historical means not observed in the current scan, not known offline.
    if det_class == "HISTORICAL":
        status = "unknown"
        data["status"] = "unknown"

    data["detection_classification"] = det_class
    data["is_historical"] = det_class == "HISTORICAL"

    if det_class not in raw_classifications:
        raw_classifications.insert(0, det_class)
    if det_class == "HISTORICAL":
        raw_classifications = [
            c
            for c in raw_classifications
            if c not in {"LIVE_OBSERVED", "ICMP_VERIFIED"}
        ]
        if "HISTORICAL" not in raw_classifications:
            raw_classifications.insert(0, "HISTORICAL")

    if custom_name:
        if "MANUALLY_IDENTIFIED" not in raw_classifications:
            raw_classifications.append("MANUALLY_IDENTIFIED")
    else:
        raw_classifications = [
            c for c in raw_classifications if c != "MANUALLY_IDENTIFIED"
        ]
        if not raw_classifications:
            raw_classifications = [det_class]

    data["source_classifications"] = raw_classifications
    data["manufacturer_origin"] = data.get("manufacturer_origin") or "unavailable"
    data["device_type_origin"] = data.get("device_type_origin") or "unavailable"
    data["os_origin"] = data.get("os_origin") or "unavailable"
    data["confidence"] = data.get("confidence") or (
        "high" if status == "online" else ("medium" if status == "unknown" else "low")
    )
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


def _upsert_device_observation(
    connection: sqlite3.Connection,
    *,
    network_profile_id: str,
    interface_name: str,
    obs: dict,
    matched: dict | None,
    scan_timestamp: str,
) -> str:
    obs_ip: str = obs["ip_address"]
    obs_mac: str | None = (
        obs["mac_address"].upper() if obs.get("mac_address") else None
    )

    if obs_mac:
        if matched:
            device_id = matched["device_id"]
        else:
            digest = hashlib.sha256(
                f"{network_profile_id}|mac|{obs_mac}".encode("utf-8")
            ).hexdigest()[:12]
            device_id = f"dev-{digest}"
    else:
        if matched:
            device_id = matched["device_id"]
        else:
            digest = hashlib.sha256(
                f"{network_profile_id}|nomac|{obs_ip}".encode("utf-8")
            ).hexdigest()[:12]
            device_id = f"dev-{digest}"

    if matched:
        first_seen = matched["first_seen_at"]
        prev_ip = (
            matched["ip_address"]
            if matched["ip_address"] != obs_ip
            else matched.get("previous_ip")
        )
        historical_ips = [
            ip for ip in matched.get("historical_ips", []) if ip and ip != obs_ip
        ]
        if matched["ip_address"] != obs_ip:
            if matched["ip_address"] in historical_ips:
                historical_ips.remove(matched["ip_address"])
            historical_ips.insert(0, matched["ip_address"])

        ipv6_address = obs.get("ipv6_address") or matched.get("ipv6_address")
        manufacturer = obs.get("manufacturer") or matched.get("manufacturer")
        manufacturer_origin = (
            obs.get("manufacturer_origin")
            if obs.get("manufacturer")
            else (
                matched.get("manufacturer_origin", "unavailable")
                if matched.get("manufacturer")
                else "unavailable"
            )
        )
        device_type = obs.get("device_type") or matched.get("device_type")
        device_type_origin = (
            obs.get("device_type_origin")
            if obs.get("device_type")
            else (
                matched.get("device_type_origin", "unavailable")
                if matched.get("device_type")
                else "unavailable"
            )
        )
        operating_system = obs.get("operating_system") or matched.get("operating_system")
        os_origin = (
            obs.get("os_origin")
            if obs.get("operating_system")
            else (
                matched.get("os_origin", "unavailable")
                if matched.get("operating_system")
                else "unavailable"
            )
        )
        router_metadata = (
            obs.get("router_metadata")
            if obs.get("router_metadata")
            else matched.get("router_metadata", {})
        )
        is_newly_discovered = 0

        obs_det_host = obs.get("detected_hostname") or obs.get("hostname")
        detected_hostname = (
            obs_det_host
            or matched.get("detected_hostname")
            or matched.get("hostname")
        )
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
        historical_ips = [
            ip for ip in obs.get("historical_ips", []) if ip and ip != obs_ip
        ]
        ipv6_address = obs.get("ipv6_address")
        manufacturer = obs.get("manufacturer")
        manufacturer_origin = (
            obs.get("manufacturer_origin") or "inferred"
            if manufacturer
            else "unavailable"
        )
        device_type = obs.get("device_type")
        device_type_origin = (
            obs.get("device_type_origin") or "inferred"
            if device_type
            else "unavailable"
        )
        operating_system = obs.get("operating_system")
        os_origin = (
            obs.get("os_origin") or "detected"
            if operating_system
            else "unavailable"
        )
        router_metadata = obs.get("router_metadata") or {}
        is_newly_discovered = 1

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

    status = obs["status"]
    det_class = obs.get("detection_classification")
    if not det_class:
        if status == "offline":
            det_class = "HISTORICAL"
        elif status == "online":
            det_class = (
                "ICMP_VERIFIED"
                if (
                    "ICMP" in primary_source
                    or any("ICMP" in s for s in obs.get("discovery_sources", []))
                )
                else "LIVE_OBSERVED"
            )
        else:
            det_class = "CACHE_ONLY"

    if det_class == "HISTORICAL":
        status = "unknown"

    source_classifications: list[str] = []
    for cls_item in [det_class] + list(obs.get("source_classifications", [])):
        if cls_item and cls_item not in source_classifications:
            source_classifications.append(cls_item)
    if custom_device_name and "MANUALLY_IDENTIFIED" not in source_classifications:
        source_classifications.append("MANUALLY_IDENTIFIED")

    confidence = obs.get("confidence") or (
        "high" if status == "online" else ("medium" if status == "unknown" else "low")
    )

    connection.execute(
        """
        INSERT INTO discovered_devices (
            device_id,
            network_profile_id,
            ip_address,
            previous_ip,
            ipv6_address,
            historical_ips_json,
            mac_address,
            is_randomized_mac,
            manufacturer,
            manufacturer_origin,
            device_type,
            device_type_origin,
            operating_system,
            os_origin,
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
            detection_classification,
            source_classifications_json,
            confidence,
            is_newly_discovered,
            router_metadata_json,
            status,
            first_seen_at,
            last_seen_at,
            last_availability_check_at,
            last_successful_check_at
        ) VALUES (
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
        )
        ON CONFLICT(device_id) DO UPDATE SET
            ip_address = excluded.ip_address,
            previous_ip = excluded.previous_ip,
            ipv6_address = COALESCE(excluded.ipv6_address, discovered_devices.ipv6_address),
            historical_ips_json = excluded.historical_ips_json,
            mac_address = COALESCE(excluded.mac_address, discovered_devices.mac_address),
            is_randomized_mac = excluded.is_randomized_mac,
            manufacturer = COALESCE(excluded.manufacturer, discovered_devices.manufacturer),
            manufacturer_origin = CASE
                WHEN excluded.manufacturer IS NOT NULL THEN excluded.manufacturer_origin
                ELSE discovered_devices.manufacturer_origin
            END,
            device_type = COALESCE(excluded.device_type, discovered_devices.device_type),
            device_type_origin = CASE
                WHEN excluded.device_type IS NOT NULL THEN excluded.device_type_origin
                ELSE discovered_devices.device_type_origin
            END,
            operating_system = COALESCE(excluded.operating_system, discovered_devices.operating_system),
            os_origin = CASE
                WHEN excluded.operating_system IS NOT NULL THEN excluded.os_origin
                ELSE discovered_devices.os_origin
            END,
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
            detection_classification = excluded.detection_classification,
            source_classifications_json = excluded.source_classifications_json,
            confidence = excluded.confidence,
            is_newly_discovered = excluded.is_newly_discovered,
            router_metadata_json = excluded.router_metadata_json,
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
            ipv6_address,
            json.dumps(historical_ips),
            obs_mac,
            1 if obs.get("is_randomized_mac") else 0,
            manufacturer,
            manufacturer_origin or "unavailable",
            device_type,
            device_type_origin or "unavailable",
            operating_system,
            os_origin or "unavailable",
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
            det_class,
            json.dumps(source_classifications),
            confidence,
            is_newly_discovered,
            json.dumps(router_metadata),
            status,
            first_seen,
            scan_timestamp,
            last_check,
            last_ok,
        ),
    )
    return device_id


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
            matched = (
                existing_by_mac.get(obs_mac)
                if obs_mac
                else existing_by_ip_nomac.get(obs_ip)
            )
            device_id = _upsert_device_observation(
                connection,
                network_profile_id=network_profile_id,
                interface_name=interface_name,
                obs=obs,
                matched=matched,
                scan_timestamp=scan_timestamp,
            )
            seen_device_ids.add(device_id)

        # Absence is not proof of offline status. Preserve the record as historical/unknown.
        for dev_id, prev_row in existing_all.items():
            if dev_id not in seen_device_ids:
                still_gw = 1 if (gateway_ip and prev_row["ip_address"] == gateway_ip) else 0
                hist_classes = ["HISTORICAL"]
                if prev_row.get("custom_device_name"):
                    hist_classes.append("MANUALLY_IDENTIFIED")
                connection.execute(
                    """
                    UPDATE discovered_devices
                    SET
                        status = 'unknown',
                        detection_classification = 'HISTORICAL',
                        source_classifications_json = ?,
                        confidence = 'low',
                        is_newly_discovered = 0,
                        is_gateway = ?,
                        is_local_host = 0
                    WHERE device_id = ?;
                    """,
                    (json.dumps(hist_classes), still_gw, dev_id),
                )

        connection.commit()
        final_rows = connection.execute(
            "SELECT * FROM discovered_devices WHERE network_profile_id = ?;",
            (network_profile_id,),
        ).fetchall()
        return [_deserialize_device_row(r) for r in final_rows]


def upsert_single_discovered_device(
    db_path: Path,
    *,
    network_profile_id: str,
    interface_name: str,
    observation: dict,
    observed_at: str,
) -> dict | None:
    """Upsert a single observed device (e.g. from Targeted IP Investigation) without affecting other devices."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with sqlite3.connect(db_path) as connection:
            connection.row_factory = sqlite3.Row
            _ensure_discovery_tables(connection)

            existing_rows = connection.execute(
                "SELECT * FROM discovered_devices WHERE network_profile_id = ?;",
                (network_profile_id,),
            ).fetchall()

            existing_by_mac: dict[str, dict] = {}
            existing_by_ip_nomac: dict[str, dict] = {}
            for r in existing_rows:
                d = _deserialize_device_row(r)
                if d["mac_address"]:
                    existing_by_mac[d["mac_address"].upper()] = d
                else:
                    existing_by_ip_nomac[d["ip_address"]] = d

            obs_mac = (
                observation["mac_address"].upper()
                if observation.get("mac_address")
                else None
            )
            matched = (
                existing_by_mac.get(obs_mac)
                if obs_mac
                else existing_by_ip_nomac.get(observation["ip_address"])
            )
            device_id = _upsert_device_observation(
                connection,
                network_profile_id=network_profile_id,
                interface_name=interface_name,
                obs=observation,
                matched=matched,
                scan_timestamp=observed_at,
            )
            connection.commit()
            row = connection.execute(
                "SELECT * FROM discovered_devices WHERE device_id = ?;",
                (device_id,),
            ).fetchone()
            return _deserialize_device_row(row) if row else None
    except sqlite3.Error:
        return None


def get_router_integration_settings(db_path: Path) -> dict | None:
    """Read persisted non-secret router integration configuration."""
    if not db_path.exists():
        return None
    try:
        with sqlite3.connect(db_path) as connection:
            connection.row_factory = sqlite3.Row
            _ensure_discovery_tables(connection)
            row = connection.execute(
                "SELECT * FROM router_integration_settings WHERE config_id = 'default';"
            ).fetchone()
            if not row:
                return None
            data = dict(row)
            data["enabled"] = bool(data.get("enabled"))
            data["verify_tls"] = bool(data.get("verify_tls", 1))
            return data
    except sqlite3.Error:
        return None


def save_router_integration_settings(
    db_path: Path,
    *,
    enabled: bool,
    adapter_type: str,
    display_name: str | None,
    api_url: str | None,
    leases_file_path: str | None,
    verify_tls: bool,
    updated_at: str,
) -> dict | None:
    """Persist non-secret router integration settings. Credentials/tokens are NEVER written here."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with sqlite3.connect(db_path) as connection:
            connection.row_factory = sqlite3.Row
            _ensure_discovery_tables(connection)
            connection.execute(
                """
                INSERT INTO router_integration_settings (
                    config_id,
                    enabled,
                    adapter_type,
                    display_name,
                    api_url,
                    leases_file_path,
                    verify_tls,
                    updated_at
                ) VALUES ('default', ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(config_id) DO UPDATE SET
                    enabled = excluded.enabled,
                    adapter_type = excluded.adapter_type,
                    display_name = excluded.display_name,
                    api_url = excluded.api_url,
                    leases_file_path = excluded.leases_file_path,
                    verify_tls = excluded.verify_tls,
                    updated_at = excluded.updated_at;
                """,
                (
                    1 if enabled else 0,
                    adapter_type,
                    display_name,
                    api_url,
                    leases_file_path,
                    1 if verify_tls else 0,
                    updated_at,
                ),
            )
            connection.commit()
        return get_router_integration_settings(db_path)
    except sqlite3.Error:
        return None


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
