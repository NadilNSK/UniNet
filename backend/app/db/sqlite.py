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
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS system_metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
                );
                """
            )
        connection.commit()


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
