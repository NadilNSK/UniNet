"""SQLite connection helper and Phase 00 schema bootstrapper."""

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
