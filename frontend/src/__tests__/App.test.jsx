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
  uptime_seconds: 12.4,
  database: {
    connected: true,
    engine: 'SQLite',
    status: 'operational',
    schema_version: '0.1.0',
  },
};

const MOCK_OVERVIEW = {
  platform: 'UniNet – Universal Network Intelligence & Security Monitoring Platform',
  version: '0.1.0',
  current_phase: 'Phase 00 - Project Initialization',
  architecture: {
    frontend: 'React + Vite + Tailwind CSS + Recharts',
    backend: 'Python + FastAPI + Pydantic',
  },
  modules: [
    {
      id: 'network-scanning',
      name: 'Network Topology & Scanning Engine',
      phase_target: 'Future Phase',
      status: 'not_initialized',
    },
    {
      id: 'security-monitoring',
      name: 'SOC Security Telemetry & Threat Monitor',
      phase_target: 'Future Phase',
      status: 'not_initialized',
    },
  ],
};

describe('UniNet Phase 00 Dashboard', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('renders NOC/SOC dashboard and connects to FastAPI health endpoint', async () => {
    const fetchMock = vi.fn((url) => {
      if (String(url).includes('/api/v1/health')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => MOCK_HEALTH,
        });
      }
      return Promise.resolve({
        ok: true,
        status: 200,
        json: async () => MOCK_OVERVIEW,
      });
    });

    vi.stubGlobal('fetch', fetchMock);

    render(<App />);

    expect(screen.getByText('UniNet')).toBeInTheDocument();
    expect(
      screen.getByText(/Universal Network Intelligence & Security Monitoring Platform/i)
    ).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByTestId('connection-badge')).toHaveTextContent('API LINK ONLINE');
    });

    expect(screen.getByText('HEALTHY')).toBeInTheDocument();
    expect(screen.getAllByText('SQLite').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('Schema v0.1.0 initialized')).toBeInTheDocument();
    expect(screen.getByTestId('heartbeat-chart-container')).toBeInTheDocument();
    expect(
      screen.getByText('Network Topology & Scanning Engine')
    ).toBeInTheDocument();
  });

  it('operates independently in standalone mode when backend is unreachable', async () => {
    const fetchMock = vi.fn(() => Promise.reject(new Error('Connection refused')));
    vi.stubGlobal('fetch', fetchMock);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId('connection-badge')).toHaveTextContent(
        'BACKEND OFFLINE (STANDALONE)'
      );
    });

    expect(screen.getByRole('alert')).toHaveTextContent('[STANDALONE MODE]');

    const probeBtn = screen.getByRole('button', { name: /probe health/i });
    fireEvent.click(probeBtn);
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalled();
    });
  });

  it('opens the Network Topology page from primary navigation and loads the relationships API', async () => {
    const fetchMock = vi.fn((url) => {
      const target = String(url);
      if (target.includes('/api/v1/health')) {
        return Promise.resolve({ ok: true, status: 200, json: async () => MOCK_HEALTH });
      }
      if (target.includes('/api/v1/discovery/relationships')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({
            network_profile_id: 'wifi-office', subnet_cidr: '192.168.30.0/24',
            scope: { ssid: 'Office LAN', interface_name: 'Wi-Fi', network_category: 'Office Wi-Fi' },
            counts: { total: 1, online: 1, offline: 0, unknown: 0 },
            nodes: [{
              node_id: 'dev-topology01', node_type: 'device', label: 'Topology test device',
              display_name: 'Topology test device', network_profile_id: 'wifi-office',
              first_seen_at: '2026-12-17T09:00:00Z', last_seen_at: '2026-12-17T09:01:00Z',
              ip_address: '192.168.30.42', status: 'online', device_type: 'Printer',
              discovery_sources: ['arp_cache'], relationships: [],
            }],
            edges: [],
          }),
        });
      }
      if (target.includes('/api/v1/discovery/devices/dev-topology01/intelligence')) {
        return Promise.resolve({ ok: true, status: 200, json: async () => ({ device: {
          device_id: 'dev-topology01', display_name: 'Topology test device', ip_address: '192.168.30.42',
          network_profile_id: 'wifi-office', interface_name: 'Wi-Fi', status: 'online',
          discovery_sources: ['arp_cache'], relationships: [],
        } }) });
      }
      if (target.includes('/api/v1/discovery/status')) {
        return Promise.resolve({ ok: true, status: 200, json: async () => ({
          scope: { network_profile_id: 'wifi-office', eligible: true, interface_name: 'Wi-Fi', subnet_cidr: '192.168.30.0/24' },
          counts: { total: 1, online: 1, offline: 0, unknown: 0 },
        }) });
      }
      if (target.includes('/api/v1/discovery/devices')) {
        return Promise.resolve({ ok: true, status: 200, json: async () => ({ devices: [], counts: { total: 0, online: 0, offline: 0, unknown: 0 } }) });
      }
      if (target.includes('/api/v1/discovery/history')) {
        return Promise.resolve({ ok: true, status: 200, json: async () => ({ scans: [] }) });
      }
      if (target.includes('/api/v1/discovery/diagnostics') || target.includes('/api/v1/discovery/router/status')) {
        return Promise.resolve({ ok: true, status: 200, json: async () => ({}) });
      }
      return Promise.resolve({ ok: true, status: 200, json: async () => MOCK_OVERVIEW });
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /network topology/i }));

    expect(await screen.findByTestId('topology-graph')).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      expect.stringContaining('/api/v1/discovery/relationships'),
      expect.objectContaining({ method: 'GET' })
    );
    fireEvent.click(screen.getByRole('button', { name: /Topology test device, 192\.168\.30\.42/i }));
    fireEvent.click(screen.getByRole('button', { name: /open device intelligence/i }));
    expect(await screen.findByTestId('device-detail-panel')).toHaveTextContent('dev-topology01');
  });
});
