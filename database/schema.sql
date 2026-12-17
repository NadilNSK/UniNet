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

