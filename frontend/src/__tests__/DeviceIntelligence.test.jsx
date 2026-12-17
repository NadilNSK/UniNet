import React from 'react';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';

const MOCK_HEALTH = {
  status: 'healthy',
  service: 'UniNet API',
  platform: 'UniNet',
  phase: 'Phase 00 - Project Initialization',
  version: '0.1.0',
  environment: 'testing',
  timestamp: '2026-12-17T11:45:00Z',
  uptime_seconds: 90.0,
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
  network_profile_id: 'wifi-int0004',
  network_category: 'Office Wi-Fi',
  ssid: 'SOC_Lab_5G',
  interface_name: 'Wi-Fi',
  local_ipv4: '192.168.40.10',
  subnet_mask: '255.255.255.0',
  subnet_cidr: '192.168.40.0/24',
  usable_host_count: 254,
  max_probe_hosts_limit: 24,
  default_gateway: '192.168.40.1',
  gateway_detection_source: 'os_ipconfig_default_gateway',
};

describe('Phase 04 Device Intelligence & Multi-Source Naming UI', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('displays source badges, triggers Resolve Name, creates/edits/clears custom names, and renders Intelligence audit', async () => {
    let deviceState = {
      device_id: 'dev-nas0040',
      network_profile_id: 'wifi-int0004',
      ip_address: '192.168.40.25',
      previous_ip: null,
      mac_address: 'DC:A6:32:11:22:33',
      mac_origin: 'discovered',
      is_randomized_mac: false,
      randomized_mac_origin: 'inferred',
      hostname: null,
      hostname_origin: 'unavailable',
      display_name: null,
      effective_name_source: null,
      detected_hostname: null,
      hostname_source: null,
      custom_device_name: null,
      hostname_confidence: 'none',
      last_hostname_resolution_at: null,
      available_name_sources: [],
      name_candidates: [],
      interface_name: 'Wi-Fi',
      is_gateway: false,
      is_local_host: false,
      discovery_source: 'arp_cache',
      discovery_sources: ['arp_cache'],
      status: 'online',
      first_seen_at: '2026-12-17T11:40:00Z',
      last_seen_at: '2026-12-17T11:45:00Z',
      accuracy_notes: ['MAC addresses and hostnames do not prove a person’s identity.'],
    };

    const buildIntelPayload = () => ({
      device: deviceState,
      display_name: deviceState.display_name,
      effective_name_source: deviceState.effective_name_source,
      detected_hostname: deviceState.detected_hostname,
      hostname_source: deviceState.hostname_source,
      custom_device_name: deviceState.custom_device_name,
      hostname_confidence: deviceState.hostname_confidence,
      last_hostname_resolution_at: deviceState.last_hostname_resolution_at,
      available_name_sources: deviceState.available_name_sources,
      name_candidates: deviceState.name_candidates,
      resolution_attempts: [
        {
          source: 'Reverse DNS',
          status: 'not_found',
          hostname: null,
          confidence: 'none',
          duration_ms: 12,
          detail: 'No PTR record.',
          attempted_at: '2026-12-17T11:46:00Z',
        },
        {
          source: 'mDNS',
          status: 'resolved',
          hostname: 'synology-nas.local',
          confidence: 'medium',
          duration_ms: 34,
          detail: 'Resolved via local mDNS PTR response.',
          attempted_at: '2026-12-17T11:46:00Z',
        },
        {
          source: 'NetBIOS',
          status: 'resolved',
          hostname: 'SYNOLOGY-NAS',
          confidence: 'medium',
          duration_ms: 19,
          detail: 'Resolved via NetBIOS Node Status.',
          attempted_at: '2026-12-17T11:46:00Z',
        },
        {
          source: 'LLMNR',
          status: 'timeout',
          hostname: null,
          confidence: 'none',
          duration_ms: 550,
          detail: 'No LLMNR reply.',
          attempted_at: '2026-12-17T11:46:00Z',
        },
        {
          source: 'DHCP',
          status: 'unavailable',
          hostname: null,
          confidence: 'none',
          duration_ms: 0,
          detail: 'Authorized router DHCP integration is not configured.',
          attempted_at: '2026-12-17T11:46:00Z',
        },
      ],
      resolution_priority: ['Reverse DNS', 'mDNS', 'NetBIOS', 'LLMNR', 'DHCP'],
      dhcp_integration: {
        configured: false,
        mode: 'unconfigured',
        detail: 'Router DHCP lease integration is unavailable.',
      },
      timestamp: '2026-12-17T11:46:00Z',
    });

    const fetchMock = vi.fn((url, options) => {
      const target = String(url);
      const method = (options?.method || 'GET').toUpperCase();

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
              gateway_ip: '192.168.40.1',
              present_in_inventory: false,
              detection_source: 'os_ipconfig_default_gateway',
            },
            scan_in_progress: false,
            last_scan: null,
            counts: { total: 1, online: 1, offline: 0, unknown: 0 },
            timestamp: '2026-12-17T11:45:00Z',
          }),
        });
      }
      if (target.includes('/api/v1/discovery/history')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({ count: 0, scans: [], timestamp: '2026-12-17T11:45:00Z' }),
        });
      }
      if (target.includes('/resolve-name') && method === 'POST') {
        deviceState = {
          ...deviceState,
          hostname: 'synology-nas.local',
          hostname_origin: 'discovered',
          detected_hostname: 'synology-nas.local',
          hostname_source: 'mDNS',
          hostname_confidence: 'medium',
          display_name: deviceState.custom_device_name || 'synology-nas.local',
          effective_name_source: deviceState.custom_device_name ? 'Manual' : 'mDNS',
          last_hostname_resolution_at: '2026-12-17T11:46:00Z',
          available_name_sources: deviceState.custom_device_name
            ? ['Manual', 'mDNS', 'NetBIOS']
            : ['mDNS', 'NetBIOS'],
          name_candidates: [
            { source: 'mDNS', hostname: 'synology-nas.local', confidence: 'medium' },
            { source: 'NetBIOS', hostname: 'SYNOLOGY-NAS', confidence: 'medium' },
          ],
        };
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => buildIntelPayload(),
        });
      }
      if (target.includes('/intelligence') && method === 'GET') {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => buildIntelPayload(),
        });
      }
      if (target.endsWith('/name') && method === 'PATCH') {
        const body = JSON.parse(options.body);
        deviceState = {
          ...deviceState,
          custom_device_name: body.custom_name,
          display_name: body.custom_name,
          effective_name_source: 'Manual',
          available_name_sources: ['Manual', 'mDNS', 'NetBIOS'],
        };
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({
            success: true,
            message: `Saved custom name '${body.custom_name}'.`,
            device: deviceState,
            timestamp: '2026-12-17T11:47:00Z',
          }),
        });
      }
      if (target.endsWith('/name') && method === 'DELETE') {
        deviceState = {
          ...deviceState,
          custom_device_name: null,
          display_name: deviceState.detected_hostname,
          effective_name_source: deviceState.hostname_source,
          available_name_sources: ['mDNS', 'NetBIOS'],
        };
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({
            success: true,
            message: 'Cleared custom name.',
            device: deviceState,
            timestamp: '2026-12-17T11:48:00Z',
          }),
        });
      }
      if (target.includes('/api/v1/discovery/devices')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({
            network_profile_id: 'wifi-int0004',
            gateway: {
              gateway_ip: '192.168.40.1',
              present_in_inventory: false,
              detection_source: 'os_ipconfig_default_gateway',
            },
            counts: { total: 1, online: 1, offline: 0, unknown: 0 },
            filtered_count: 1,
            devices: [deviceState],
            timestamp: '2026-12-17T11:45:00Z',
          }),
        });
      }
      return Promise.reject(new Error(`Unhandled URL: ${target}`));
    });

    vi.stubGlobal('fetch', fetchMock);

    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /device discovery/i }));

    await waitFor(() => {
      expect(screen.getByTestId('device-row-192.168.40.25')).toBeInTheDocument();
    });

    // Initially unnamed
    expect(screen.getByText('Unnamed Device')).toBeInTheDocument();

    // 1) Click RESOLVE NAME -> resolves via mDNS & opens intelligence audit with NetBIOS candidate + DHCP status
    fireEvent.click(screen.getByTestId('resolve-name-btn-dev-nas0040'));
    await waitFor(() => {
      expect(
        screen.getAllByText('synology-nas.local').length
      ).toBeGreaterThanOrEqual(1);
    });
    expect(screen.getAllByTestId('name-source-badge-mDNS').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByTestId('device-detail-panel')).toHaveTextContent('SYNOLOGY-NAS');
    expect(screen.getByTestId('device-detail-panel')).toHaveTextContent(
      'Router DHCP lease integration is unavailable.'
    );

    // 2) Assign a Manual custom name -> takes display priority while keeping detected hostname separate
    fireEvent.click(screen.getByTestId('edit-name-btn-dev-nas0040'));
    const input = screen.getByTestId('custom-name-input-dev-nas0040');
    fireEvent.change(input, { target: { value: 'Primary SOC Vault' } });
    fireEvent.click(screen.getByTestId('save-name-btn-dev-nas0040'));

    await waitFor(() => {
      expect(
        screen.getByTestId('device-row-192.168.40.25')
      ).toHaveTextContent('Primary SOC Vault');
    });
    expect(
      screen.getAllByTestId('name-source-badge-Manual').length
    ).toBeGreaterThanOrEqual(1);
    // Detected hostname remains visible in its separate column!
    expect(
      screen.getByTestId('device-row-192.168.40.25')
    ).toHaveTextContent('synology-nas.local');

    // 3) Clear Manual custom name -> reverts display name back to mDNS detected hostname
    fireEvent.click(screen.getByTestId('clear-name-btn-dev-nas0040'));
    await waitFor(() => {
      expect(
        screen.getByTestId('device-row-192.168.40.25')
      ).not.toHaveTextContent('Primary SOC Vault');
    });
    expect(
      screen.getByTestId('device-row-192.168.40.25')
    ).toHaveTextContent('synology-nas.local');
  });
});
