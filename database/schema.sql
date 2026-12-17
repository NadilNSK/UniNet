-- =============================================================================
-- UniNet Phase 00 – Baseline SQLite Initialization Schema
-- Only system metadata is initialized in Phase 00.
-- Functional modules (scanning, discovery, security events) are reserved for
-- subsequent phases.
-- =============================================================================

CREATE TABLE IF NOT EXISTS system_metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

INSERT OR IGNORE INTO system_metadata (key, value)
VALUES
    ('platform_name', 'UniNet'),
    ('phase', 'Phase 00 - Project Initialization'),
    ('schema_version', '0.1.0');
