"""Pytest unit tests for SQLite initialization and degraded health detection."""

from pathlib import Path

from app.core.config import DEFAULT_SCHEMA_PATH
from app.db.sqlite import check_database_health, init_database


def test_init_database_creates_file_and_metadata(tmp_path: Path):
    db_file = tmp_path / "uninet_init.db"
    assert not db_file.exists()

    init_database(db_path=db_file, schema_path=DEFAULT_SCHEMA_PATH)
    assert db_file.exists()

    health = check_database_health(db_file)
    assert health["connected"] is True
    assert health["status"] == "operational"
    assert health["schema_version"] == "0.1.0"


def test_check_database_health_handles_missing_db(tmp_path: Path):
    missing_db = tmp_path / "nonexistent.db"
    health = check_database_health(missing_db)
    assert health["connected"] is False
    assert health["status"] == "uninitialized"
