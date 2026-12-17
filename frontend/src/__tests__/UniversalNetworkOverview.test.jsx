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
  timestamp: '2026-12-17T10:15:00Z',
  uptime_seconds: 40.0,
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

const BASE_PROFILE = {
  network_id: 'wifi-a1b2c3d4e5f6',
  ssid: 'Campus_North_5G',
  interface_name: 'Wi-Fi',
  connection_type: 'Wi-Fi',
  detected_category: 'Wi-Fi',
  user_label: null,
  network_category: 'Wi-Fi',
  gateway_address: '192.168.20.1',
  local_ip: '192.168.20.88',
  ipv6_address: '2001:db8:20::88',
  subnet_mask: '255.255.255.0',
  dns_servers: ['192.168.20.1', '1.1.1.1'],
  first_detected_at: '2026-12-17T10:00:00Z',
  last_detected_at: '2026-12-17T10:15:00Z',
  detection_source: 'detected',
  detection_confidence: 'high',
  classification_notes: [
    'Wireless 802.11 interface detected via Windows WLAN subsystem.',
    'An SSID alone does not prove whether a network is Home, University, Office, or Public.',
  ],
  is_active: true,
};

const MOCK_INTERFACES = [
  {
    name: 'Wi-Fi',
    description: 'Intel(R) Wi-Fi 6 AX201 160MHz',
    interface_type: 'Wi-Fi',
    status: 'connected',
    is_active: true,
    is_primary: true,
    is_virtual: false,
    is_vpn: false,
    ipv4_address: '192.168.20.88',
    ipv6_address: '2001:db8:20::88',
    subnet_mask: '255.255.255.0',
    default_gateway: '192.168.20.1',
    dns_servers: ['192.168.20.1', '1.1.1.1'],
    detected_network_type: 'Wi-Fi',
    detection_source: 'detected',
  },
  {
    name: 'OpenVPN Connect',
    description: 'TAP-Windows Adapter V9 for OpenVPN Connect',
    interface_type: 'Other',
    status: 'connected',
    is_active: true,
    is_primary: false,
    is_virtual: true,
    is_vpn: true,
    ipv4_address: '10.98.0.7',
    ipv6_address: null,
    subnet_mask: '255.255.255.248',
    default_gateway: null,
    dns_servers: [],
    detected_network_type: 'VPN',
    detection_source: 'detected',
  },
  {
    name: 'Ethernet',
    description: 'Intel(R) I219-V Gigabit',
    interface_type: 'Ethernet',
    status: 'disconnected',
    is_active: false,
    is_primary: false,
    is_virtual: false,
    is_vpn: false,
    ipv4_address: null,
    ipv6_address: null,
    subnet_mask: null,
    default_gateway: null,
    dns_servers: [],
    detected_network_type: 'Ethernet',
    detection_source: 'detected',
  },
];

describe('Phase 02 Universal Network Overview UI', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('displays active network, VPN status, active/inactive interfaces, unavailable fields, manual labelling, and change alerts', async () => {
    let currentProfile = { ...BASE_PROFILE };
    let changePayload = { changed: false, changes: [], last_change_at: null };

    const fetchMock = vi.fn((url, options) => {
      const target = String(url);
      if (target.includes('/api/v1/health')) {
        return Promise.resolve({ ok: true, status: 200, json: async () => MOCK_HEALTH });
      }
      if (target.includes('/api/v1/system/overview')) {
        return Promise.resolve({ ok: true, status: 200, json: async () => MOCK_OVERVIEW });
      }
      if (target.includes('/api/v1/network/detection')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({
            connected: true,
            active_network: currentProfile,
            detected_network_type: currentProfile.network_category,
            raw_detected_category: currentProfile.detected_category,
            user_label: currentProfile.user_label,
            detection_source: currentProfile.detection_source,
            detection_confidence: currentProfile.detection_confidence,
            vpn_status: {
              vpn_detected: true,
              vpn_connected: true,
              active_vpn_interfaces: ['OpenVPN Connect'],
              vpn_interfaces: [MOCK_INTERFACES[1]],
              detection_source: 'detected',
            },
            interfaces_summary: {
              total_count: 3,
              active_count: 2,
              inactive_count: 1,
            },
            interfaces: MOCK_INTERFACES,
            active_profiles: [currentProfile],
            change_detection: changePayload,
            allowed_user_labels: ['Home', 'University', 'Office', 'Public', 'Corporate'],
            last_updated: '2026-12-17T10:15:00Z',
          }),
        });
      }
      if (target.includes('/api/v1/network/profiles/label')) {
        const body = JSON.parse(options.body);
        currentProfile = {
          ...currentProfile,
          user_label: body.label,
          network_category: body.label === 'University' ? 'University Wi-Fi' : 'Wi-Fi',
          detection_source: body.label ? 'user-labelled' : 'detected',
          detection_confidence: body.label ? 'user-defined' : 'high',
        };
        changePayload = {
          changed: true,
          changes: ["IPv4 address on 'Wi-Fi' changed from '192.168.20.88' to '192.168.20.95'."],
          last_change_at: '2026-12-17T10:16:00Z',
        };
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({
            success: true,
            message: body.label
              ? `Applied user label '${body.label}' (University Wi-Fi) to profile '${body.network_id}'.`
              : `Cleared manual label on profile '${body.network_id}'.`,
            profile: currentProfile,
            timestamp: '2026-12-17T10:16:00Z',
          }),
        });
      }
      if (target.includes('/api/v1/network/profiles')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({
            count: 1,
            profiles: [currentProfile],
            allowed_user_labels: ['Home', 'University', 'Office', 'Public', 'Corporate'],
            timestamp: '2026-12-17T10:15:00Z',
          }),
        });
      }
      return Promise.reject(new Error(`Unhandled URL: ${target}`));
    });

    vi.stubGlobal('fetch', fetchMock);

    render(<App />);

    // Open Universal Overview from Sidebar
    fireEvent.click(screen.getByRole('button', { name: /universal overview/i }));

    await waitFor(() => {
      expect(screen.getByTestId('overview-active-network')).toHaveTextContent(
        'Campus_North_5G'
      );
    });

    // Summary tiles & VPN Status
    expect(screen.getByTestId('overview-network-type')).toHaveTextContent('Wi-Fi');
    expect(screen.getByTestId('overview-detection-source')).toHaveTextContent(
      'OS DETECTED'
    );
    expect(screen.getByTestId('overview-vpn-status')).toHaveTextContent('VPN Active');
    expect(screen.getByTestId('overview-vpn-status')).toHaveTextContent(
      'OpenVPN Connect'
    );
    expect(screen.getByTestId('detection-last-updated')).toHaveTextContent(
      '2026-12-17T10:15:00Z'
    );

    // Interfaces panel shows active + inactive interfaces & 'Unavailable' for missing values
    expect(screen.getByTestId('universal-interfaces-panel')).toHaveTextContent(
      '2 ACTIVE'
    );
    expect(screen.getByTestId('universal-interfaces-panel')).toHaveTextContent(
      '1 INACTIVE'
    );
    expect(screen.getAllByText('2001:db8:20::88').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('Unavailable').length).toBeGreaterThanOrEqual(1);

    // Apply manual label 'University' and verify distinction from OS-detected 'Wi-Fi'
    const profileCard = screen.getByTestId('profile-card-wifi-a1b2c3d4e5f6');
    const uniBtn = Array.from(profileCard.querySelectorAll('button')).find(
      (b) => b.textContent === 'University'
    );
    fireEvent.click(uniBtn);

    await waitFor(() => {
      expect(screen.getByTestId('overview-network-type')).toHaveTextContent(
        'University Wi-Fi'
      );
    });

    expect(screen.getByTestId('overview-network-type')).toHaveTextContent(
      'User Label: University (OS Detected: Wi-Fi)'
    );
    expect(screen.getByTestId('overview-detection-source')).toHaveTextContent(
      'USER LABELLED'
    );
    expect(screen.getByTestId('environment-change-banner')).toHaveTextContent(
      '[NETWORK ENVIRONMENT CHANGE DETECTED]'
    );
  });
});
