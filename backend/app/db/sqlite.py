"""SQLite connection helper and schema persistence utilities."""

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
        # Ensure network_profiles table always exists even on pre-existing Phase 00/01 DBs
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
