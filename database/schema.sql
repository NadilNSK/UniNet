-- =============================================================================
-- UniNet Baseline SQLite Schema (Phase 00 + Phase 01 Network Connection Manager)
-- SECURITY: Only non-sensitive metadata and network switch events are stored.
-- Wi-Fi passwords or credentials must NEVER be stored in this database.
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

