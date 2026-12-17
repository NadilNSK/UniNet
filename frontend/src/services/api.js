/**
 * UniNet Phase 00 API Client
 * Communicates with the FastAPI backend via Vite proxy (/api) or VITE_API_BASE_URL.
 * Designed to fail gracefully so the frontend can run independently when backend is offline.
 */

const RAW_BASE_URL = import.meta.env.VITE_API_BASE_URL || '';
export const API_BASE_URL = RAW_BASE_URL.replace(/\/+$/, '');

export const FALLBACK_MODULES = [
  {
    id: 'network-scanning',
    name: 'Network Topology & Scanning Engine',
    phase_target: 'Future Phase',
    status: 'not_initialized',
  },
  {
    id: 'device-discovery',
    name: 'Asset & Device Discovery',
    phase_target: 'Future Phase',
    status: 'not_initialized',
  },
  {
    id: 'security-monitoring',
    name: 'SOC Security Telemetry & Threat Monitor',
    phase_target: 'Future Phase',
    status: 'not_initialized',
  },
  {
    id: 'alert-correlation',
    name: 'Incident & Alert Correlation',
    phase_target: 'Future Phase',
    status: 'not_initialized',
  },
];

export async function fetchHealthStatus(signal) {
  const start = performance.now();
  const response = await fetch(`${API_BASE_URL}/api/v1/health`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    signal,
  });

  if (!response.ok) {
    throw new Error(`Health check returned HTTP ${response.status}`);
  }

  const data = await response.json();
  const latencyMs = Math.max(1, Math.round(performance.now() - start));

  return {
    ...data,
    latencyMs,
  };
}

export async function fetchSystemOverview(signal) {
  const response = await fetch(`${API_BASE_URL}/api/v1/system/overview`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    signal,
  });

  if (!response.ok) {
    throw new Error(`System overview returned HTTP ${response.status}`);
  }

  return response.json();
}
