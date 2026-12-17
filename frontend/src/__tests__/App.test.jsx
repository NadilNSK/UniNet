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
});
