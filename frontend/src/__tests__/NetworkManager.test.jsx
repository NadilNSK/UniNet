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
  timestamp: '2026-12-17T09:00:00Z',
  uptime_seconds: 25.0,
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

const MOCK_CURRENT_WIFI = {
  connected: true,
  status: 'connected',
  connection_type: 'Wi-Fi',
  interface_name: 'Wi-Fi',
  adapter_description: 'Intel(R) Wi-Fi 6 AX201 160MHz',
  ssid: 'SOC_Command_5G',
  ipv4_address: '192.168.50.14',
  subnet_mask: '255.255.255.0',
  default_gateway: '192.168.50.1',
  dns_servers: ['192.168.50.1', '1.1.1.1'],
  signal_percent: 88,
  security: 'WPA3-Personal',
  band: '5 GHz',
  channel: 36,
  fingerprint: 'Wi-Fi|Wi-Fi|SOC_Command_5G|192.168.50.14|192.168.50.1',
  network_switched: false,
  latest_switch_event: null,
  timestamp: '2026-12-17T10:00:00Z',
};

const MOCK_INTERFACES = {
  total_count: 2,
  active_ethernet_count: 1,
  ethernet_connected: true,
  interfaces: [
    {
      name: 'Wi-Fi',
      description: 'Intel(R) Wi-Fi 6 AX201 160MHz',
      interface_type: 'Wi-Fi',
      status: 'connected',
      is_active: true,
      is_primary: true,
      is_virtual: false,
      ipv4_address: '192.168.50.14',
      default_gateway: '192.168.50.1',
      dns_servers: ['192.168.50.1'],
    },
    {
      name: 'Ethernet 2',
      description: 'Intel(R) I219-V Gigabit',
      interface_type: 'Ethernet',
      status: 'connected',
      is_active: true,
      is_primary: false,
      is_virtual: false,
      ipv4_address: '10.10.0.22',
      default_gateway: null,
      dns_servers: [],
    },
  ],
  timestamp: '2026-12-17T10:00:00Z',
};

const MOCK_WIFI_LIST = {
  wifi_available: true,
  interface_name: 'Wi-Fi',
  connected_ssid: 'SOC_Command_5G',
  count: 3,
  networks: [
    {
      ssid: 'SOC_Command_5G',
      signal_percent: 88,
      security: 'WPA3-Personal',
      is_open: false,
      band: '5 GHz',
      channel: 36,
      bssid_count: 2,
      is_connected: true,
      has_saved_profile: true,
    },
    {
      ssid: 'Protected_Lab_Net',
      signal_percent: 72,
      security: 'WPA2-Personal',
      is_open: false,
      band: '2.4 GHz',
      channel: 6,
      bssid_count: 1,
      is_connected: false,
      has_saved_profile: false,
    },
    {
      ssid: 'Guest_Open_WiFi',
      signal_percent: 48,
      security: 'Open',
      is_open: true,
      band: '2.4 GHz',
      channel: 11,
      bssid_count: 1,
      is_connected: false,
      has_saved_profile: false,
    },
  ],
  warning: null,
  timestamp: '2026-12-17T10:00:00Z',
};

describe('Phase 01 Network Connection Manager UI', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('navigates to Network Manager, displays connection & Ethernet details, connects, disconnects, and notifies on switch', async () => {
    let currentPayload = MOCK_CURRENT_WIFI;

    const fetchMock = vi.fn((url, options) => {
      const target = String(url);
      if (target.includes('/api/v1/health')) {
        return Promise.resolve({ ok: true, status: 200, json: async () => MOCK_HEALTH });
      }
      if (target.includes('/api/v1/system/overview')) {
        return Promise.resolve({ ok: true, status: 200, json: async () => MOCK_OVERVIEW });
      }
      if (target.includes('/api/v1/network/current')) {
        return Promise.resolve({ ok: true, status: 200, json: async () => currentPayload });
      }
      if (target.includes('/api/v1/network/interfaces')) {
        return Promise.resolve({ ok: true, status: 200, json: async () => MOCK_INTERFACES });
      }
      if (target.includes('/api/v1/network/wifi/networks')) {
        return Promise.resolve({ ok: true, status: 200, json: async () => MOCK_WIFI_LIST });
      }
      if (target.includes('/api/v1/network/wifi/connect')) {
        const body = JSON.parse(options.body);
        // Simulate switching to the newly connected network
        currentPayload = {
          ...MOCK_CURRENT_WIFI,
          ssid: body.ssid,
          ipv4_address: '192.168.60.99',
          fingerprint: `Wi-Fi|Wi-Fi|${body.ssid}|192.168.60.99|192.168.60.1`,
          network_switched: true,
          latest_switch_event: {
            previous_connection_type: 'Wi-Fi',
            current_connection_type: 'Wi-Fi',
            summary: `Active network switched from Wi-Fi (SOC_Command_5G) to Wi-Fi (${body.ssid}).`,
            detected_at: '2026-12-17T10:01:00Z',
          },
        };
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({
            success: true,
            action: 'connect',
            ssid: body.ssid,
            interface_name: 'Wi-Fi',
            used_saved_profile: body.use_saved_profile,
            message: `Connected to Wi-Fi network '${body.ssid}'.`,
            timestamp: '2026-12-17T10:01:00Z',
          }),
        });
      }
      if (target.includes('/api/v1/network/wifi/disconnect')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({
            success: true,
            action: 'disconnect',
            interface_name: 'Wi-Fi',
            used_saved_profile: false,
            message: "Disconnected Wi-Fi interface 'Wi-Fi'.",
            timestamp: '2026-12-17T10:02:00Z',
          }),
        });
      }
      return Promise.reject(new Error(`Unhandled URL: ${target}`));
    });

    vi.stubGlobal('fetch', fetchMock);

    render(<App />);

    // Navigate from Sidebar to Network Manager
    const navButton = screen.getByRole('button', { name: /network manager/i });
    fireEvent.click(navButton);

    await waitFor(() => {
      expect(screen.getByTestId('current-connection-card')).toBeInTheDocument();
    });

    // Current connection & Ethernet detection assertions
    expect(screen.getAllByText('SOC_Command_5G').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('192.168.50.14')).toBeInTheDocument();
    expect(screen.getByText('192.168.50.1')).toBeInTheDocument();
    expect(screen.getByText('192.168.50.1, 1.1.1.1')).toBeInTheDocument();
    expect(screen.getByText('Ethernet 2')).toBeInTheDocument();
    expect(screen.getByText('1 ACTIVE')).toBeInTheDocument();
    expect(screen.getByText('OPEN / UNENCRYPTED')).toBeInTheDocument();

    // Refresh available networks
    fireEvent.click(screen.getByTestId('refresh-wifi-btn'));
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining('/api/v1/network/wifi/networks'),
        expect.any(Object)
      );
    });

    // Connect to password-protected network
    const protectedRow = screen.getByTestId('wifi-row-Protected_Lab_Net');
    const connectBtn = protectedRow.querySelector('button');
    fireEvent.click(connectBtn);

    const passInput = screen.getByPlaceholderText(/enter 8-63 character wi-fi key/i);
    fireEvent.change(passInput, { target: { value: 'ValidPassphrase123' } });
    fireEvent.click(screen.getByRole('button', { name: /join network/i }));

    await waitFor(() => {
      expect(screen.getByTestId('network-action-alert')).toHaveTextContent(
        "Connected to Wi-Fi network 'Protected_Lab_Net'."
      );
    });

    // Verify network switch banner surfaced automatically
    expect(screen.getByTestId('network-switch-banner')).toHaveTextContent(
      '[NETWORK SWITCH DETECTED]'
    );

    // Disconnect from current Wi-Fi
    fireEvent.click(screen.getByTestId('current-disconnect-btn'));
    await waitFor(() => {
      expect(screen.getByTestId('network-action-alert')).toHaveTextContent(
        "Disconnected Wi-Fi interface 'Wi-Fi'."
      );
    });
  });

  it('displays empty scan state and clear error notification on failed connection', async () => {
    const fetchMock = vi.fn((url) => {
      const target = String(url);
      if (target.includes('/api/v1/health')) {
        return Promise.resolve({ ok: true, status: 200, json: async () => MOCK_HEALTH });
      }
      if (target.includes('/api/v1/system/overview')) {
        return Promise.resolve({ ok: true, status: 200, json: async () => MOCK_OVERVIEW });
      }
      if (target.includes('/api/v1/network/current')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({
            connected: false,
            status: 'disconnected',
            connection_type: 'None',
            dns_servers: [],
            fingerprint: 'None||||',
            network_switched: false,
            timestamp: '2026-12-17T10:05:00Z',
          }),
        });
      }
      if (target.includes('/api/v1/network/interfaces')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({
            total_count: 0,
            active_ethernet_count: 0,
            ethernet_connected: false,
            interfaces: [],
            timestamp: '2026-12-17T10:05:00Z',
          }),
        });
      }
      if (target.includes('/api/v1/network/wifi/networks')) {
        return Promise.resolve({
          ok: false,
          status: 403,
          json: async () => ({
            detail: 'Windows Location Services permission is required by Windows.',
          }),
        });
      }
      return Promise.reject(new Error(`Unhandled URL: ${target}`));
    });

    vi.stubGlobal('fetch', fetchMock);

    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /network manager/i }));

    await waitFor(() => {
      expect(screen.getByTestId('network-action-alert')).toHaveTextContent(
        'Windows Location Services permission is required by Windows.'
      );
    });

    expect(screen.getByTestId('current-connection-status')).toHaveTextContent(
      'DISCONNECTED'
    );
    expect(
      screen.getByText(/No visible Wi-Fi networks found/i)
    ).toBeInTheDocument();
  });
});
