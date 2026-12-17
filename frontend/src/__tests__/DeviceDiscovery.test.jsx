import React from 'react';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';

const MOCK_HEALTH = {
  status: 'healthy',
  service: 'UniNet API',
  platform: 'UniNet – Universal Network Intelligence & Security Monitoring Platform',
  phase: 'Phase 00 - Project Initialization',
  version: '0.1.0',
  environment: 'testing',
  timestamp: '2026-12-17T10:30:00Z',
  uptime_seconds: 60.0,
  database: {
    connected: true,
    engine: 'SQLite',
    status: 'operational',
    schema_version: '0.1.0',
  },
};

const MOCK_OVERVIEW = {
  platform: 'UniNet',
  version: '0.1.0',
  current_phase: 'Phase 00 - Project Initialization',
  architecture: {},
  modules: [],
};

const MOCK_SCOPE = {
  eligible: true,
  eligibility_reason: null,
  network_profile_id: 'wifi-112233445566',
  network_category: 'Office Wi-Fi',
  ssid: 'Corp_SOC_LAN',
  interface_name: 'Wi-Fi',
  local_ipv4: '192.168.30.15',
  local_mac: 'D4:E9:8A:31:33:46',
  subnet_mask: '255.255.255.0',
  subnet_cidr: '192.168.30.0/24',
  usable_host_count: 254,
  max_probe_hosts_limit: 24,
  default_gateway: '192.168.30.1',
  gateway_detection_source: 'os_ipconfig_default_gateway',
};

const MOCK_DEVICES = [
  {
    device_id: 'dev-gw0001',
    network_profile_id: 'wifi-112233445566',
    ip_address: '192.168.30.1',
    previous_ip: null,
    mac_address: '70:DB:98:AA:BB:CC',
    mac_origin: 'discovered',
    is_randomized_mac: false,
    randomized_mac_origin: 'inferred',
    hostname: 'edge-router.local',
    hostname_origin: 'discovered',
    interface_name: 'Wi-Fi',
    is_gateway: true,
    is_local_host: false,
    gateway_detection_source: 'os_ipconfig_default_gateway+layer2_or_icmp_verified',
    discovery_source: 'os_gateway_config',
    discovery_sources: ['os_gateway_config', 'arp_cache', 'icmp_probe'],
    status: 'online',
    first_seen_at: '2026-12-17T10:30:00Z',
    last_seen_at: '2026-12-17T10:31:00Z',
    last_availability_check_at: '2026-12-17T10:31:00Z',
    last_successful_check_at: '2026-12-17T10:31:00Z',
    accuracy_notes: ['Default gateway identified via OS route and ARP/ICMP.'],
  },
  {
    device_id: 'dev-peer0002',
    network_profile_id: 'wifi-112233445566',
    ip_address: '192.168.30.42',
    previous_ip: '192.168.30.19',
    mac_address: '02:AA:11:22:33:44',
    mac_origin: 'discovered',
    is_randomized_mac: true,
    randomized_mac_origin: 'inferred',
    hostname: null,
    hostname_origin: 'unavailable',
    interface_name: 'Wi-Fi',
    is_gateway: false,
    is_local_host: false,
    gateway_detection_source: null,
    discovery_source: 'arp_cache',
    discovery_sources: ['arp_cache'],
    status: 'unknown',
    first_seen_at: '2026-12-17T10:30:00Z',
    last_seen_at: '2026-12-17T10:31:00Z',
    last_availability_check_at: '2026-12-17T10:31:00Z',
    last_successful_check_at: null,
    accuracy_notes: ['MAC addresses and hostnames do not prove a person’s identity.'],
  },
];

describe('Phase 03 Device Discovery UI', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('enforces explicit confirmation, runs discovery, displays gateway & inventory, filters, and inspects device details', async () => {
    let scanned = false;

    const fetchMock = vi.fn((url) => {
      const target = String(url);
      if (target.includes('/api/v1/health')) {
        return Promise.resolve({ ok: true, status: 200, json: async () => MOCK_HEALTH });
      }
      if (target.includes('/api/v1/system/overview')) {
        return Promise.resolve({ ok: true, status: 200, json: async () => MOCK_OVERVIEW });
      }
      if (target.includes('/api/v1/discovery/status')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({
            scope: MOCK_SCOPE,
            gateway: {
              gateway_ip: '192.168.30.1',
              present_in_inventory: scanned,
              detection_source: 'os_ipconfig_default_gateway',
            },
            scan_in_progress: false,
            last_scan: null,
            counts: scanned
              ? { total: 2, online: 1, offline: 0, unknown: 1 }
              : { total: 0, online: 0, offline: 0, unknown: 0 },
            timestamp: '2026-12-17T10:30:00Z',
          }),
        });
      }
      if (target.includes('/api/v1/discovery/devices/dev-peer0002')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({
            device: MOCK_DEVICES[1],
            timestamp: '2026-12-17T10:31:05Z',
          }),
        });
      }
      if (target.includes('/api/v1/discovery/devices')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({
            network_profile_id: 'wifi-112233445566',
            gateway: {
              gateway_ip: '192.168.30.1',
              present_in_inventory: scanned,
              detection_source: 'os_ipconfig_default_gateway',
            },
            counts: scanned
              ? { total: 2, online: 1, offline: 0, unknown: 1 }
              : { total: 0, online: 0, offline: 0, unknown: 0 },
            filtered_count: scanned ? 2 : 0,
            devices: scanned ? MOCK_DEVICES : [],
            timestamp: '2026-12-17T10:30:00Z',
          }),
        });
      }
      if (target.includes('/api/v1/discovery/history')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({
            count: scanned ? 1 : 0,
            scans: scanned
              ? [
                  {
                    scan_id: 'scan-0001',
                    network_profile_id: 'wifi-112233445566',
                    interface_name: 'Wi-Fi',
                    local_ip: '192.168.30.15',
                    subnet_cidr: '192.168.30.0/24',
                    gateway_ip: '192.168.30.1',
                    status: 'completed',
                    started_at: '2026-12-17T10:31:00Z',
                    completed_at: '2026-12-17T10:31:01Z',
                    duration_ms: 420,
                    probed_count: 24,
                    discovered_count: 2,
                    online_count: 1,
                    offline_count: 0,
                    unknown_count: 1,
                    warnings: [],
                  },
                ]
              : [],
            timestamp: '2026-12-17T10:31:01Z',
          }),
        });
      }
      if (target.includes('/api/v1/discovery/scan')) {
        scanned = true;
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({
            success: true,
            scan: {
              scan_id: 'scan-0001',
              network_profile_id: 'wifi-112233445566',
              interface_name: 'Wi-Fi',
              local_ip: '192.168.30.15',
              subnet_cidr: '192.168.30.0/24',
              gateway_ip: '192.168.30.1',
              status: 'completed',
              started_at: '2026-12-17T10:31:00Z',
              completed_at: '2026-12-17T10:31:01Z',
              duration_ms: 420,
              probed_count: 24,
              discovered_count: 2,
              online_count: 1,
              offline_count: 0,
              unknown_count: 1,
              warnings: [],
            },
            scope: MOCK_SCOPE,
            gateway: {
              gateway_ip: '192.168.30.1',
              present_in_inventory: true,
              mac_address: '70:DB:98:AA:BB:CC',
              status: 'online',
              detection_source: 'os_ipconfig_default_gateway+layer2_or_icmp_verified',
            },
            counts: { total: 2, online: 1, offline: 0, unknown: 1 },
            devices: MOCK_DEVICES,
            timestamp: '2026-12-17T10:31:01Z',
          }),
        });
      }
      return Promise.reject(new Error(`Unhandled URL: ${target}`));
    });

    vi.stubGlobal('fetch', fetchMock);

    render(<App />);

    // Navigate to Device Discovery
    fireEvent.click(screen.getByRole('button', { name: /device discovery/i }));

    await waitFor(() => {
      expect(screen.getByTestId('discovery-scope-subnet')).toHaveTextContent(
        '192.168.30.0/24'
      );
    });

    // Start Discovery button is disabled before explicit confirmation
    const startBtn = screen.getByTestId('start-discovery-btn');
    expect(startBtn).toBeDisabled();

    fireEvent.click(screen.getByTestId('confirm-scan-checkbox'));
    expect(startBtn).not.toBeDisabled();

    // Start discovery scan
    fireEvent.click(startBtn);

    await waitFor(() => {
      expect(screen.getByTestId('device-row-192.168.30.1')).toBeInTheDocument();
    });

    expect(screen.getByTestId('device-row-192.168.30.1')).toHaveTextContent('GATEWAY');
    expect(screen.getByTestId('device-row-192.168.30.42')).toHaveTextContent(
      'LOCAL / RANDOMIZED (INFERRED)'
    );
    expect(screen.getByTestId('device-row-192.168.30.42')).toHaveTextContent(
      'Prev IP: 192.168.30.19'
    );

    // Search filtering
    const searchBox = screen.getByTestId('device-search-input');
    fireEvent.change(searchBox, { target: { value: '192.168.30.42' } });
    expect(screen.queryByTestId('device-row-192.168.30.1')).not.toBeInTheDocument();
    expect(screen.getByTestId('device-row-192.168.30.42')).toBeInTheDocument();

    // Inspect device details
    const inspectBtn = screen
      .getByTestId('device-row-192.168.30.42')
      .querySelector('button');
    fireEvent.click(inspectBtn);

    await waitFor(() => {
      expect(screen.getByTestId('device-detail-panel')).toHaveTextContent(
        'dev-peer0002'
      );
    });
  });
});
