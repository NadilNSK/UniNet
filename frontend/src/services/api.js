/**
 * UniNet API Client (Phase 00 Health + Phase 01 Connection Manager + Phase 02 Universal Detection)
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

async function extractApiErrorMessage(response, fallbackLabel) {
  try {
    const payload = await response.json();
    if (typeof payload?.detail === 'string') {
      return payload.detail;
    }
    if (Array.isArray(payload?.detail) && payload.detail.length > 0) {
      return payload.detail
        .map((item) => item?.msg || 'Invalid request input')
        .join('; ');
    }
  } catch {
    // Ignore JSON parse errors on non-JSON error responses
  }
  return `${fallbackLabel} (HTTP ${response.status})`;
}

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

export async function fetchCurrentNetwork(signal) {
  const response = await fetch(`${API_BASE_URL}/api/v1/network/current`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    signal,
  });

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, 'Failed to fetch current network status')
    );
  }

  return response.json();
}

export async function fetchWifiNetworks(signal) {
  const response = await fetch(`${API_BASE_URL}/api/v1/network/wifi/networks`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    signal,
  });

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, 'Failed to scan available Wi-Fi networks')
    );
  }

  return response.json();
}

export async function fetchNetworkInterfaces(signal) {
  const response = await fetch(`${API_BASE_URL}/api/v1/network/interfaces`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    signal,
  });

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, 'Failed to fetch network interfaces')
    );
  }

  return response.json();
}

export async function connectWifiNetwork({
  ssid,
  password = null,
  security = null,
  useSavedProfile = false,
  interfaceName = null,
}) {
  const body = {
    ssid,
    use_saved_profile: Boolean(useSavedProfile),
  };
  if (password) {
    body.password = password;
  }
  if (security) {
    body.security = security;
  }
  if (interfaceName) {
    body.interface_name = interfaceName;
  }

  const response = await fetch(`${API_BASE_URL}/api/v1/network/wifi/connect`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify(body),
  });

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, `Failed to connect to '${ssid}'`)
    );
  }

  return response.json();
}

export async function disconnectWifiNetwork({ interfaceName = null } = {}) {
  const body = {};
  if (interfaceName) {
    body.interface_name = interfaceName;
  }

  const response = await fetch(`${API_BASE_URL}/api/v1/network/wifi/disconnect`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify(body),
  });

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, 'Failed to disconnect Wi-Fi interface')
    );
  }

  return response.json();
}

export async function fetchNetworkDetection(signal) {
  const response = await fetch(`${API_BASE_URL}/api/v1/network/detection`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    signal,
  });

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, 'Failed to fetch universal network detection')
    );
  }

  return response.json();
}

export async function fetchNetworkProfiles(signal) {
  const response = await fetch(`${API_BASE_URL}/api/v1/network/profiles`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    signal,
  });

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, 'Failed to fetch network environment profiles')
    );
  }

  return response.json();
}

export async function updateNetworkProfileLabel({ networkId, label = null }) {
  const response = await fetch(`${API_BASE_URL}/api/v1/network/profiles/label`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify({
      network_id: networkId,
      label: label || null,
    }),
  });

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, 'Failed to update network profile label')
    );
  }

  return response.json();
}

export async function fetchDiscoveryStatus(signal) {
  const response = await fetch(`${API_BASE_URL}/api/v1/discovery/status`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    signal,
  });

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, 'Failed to load discovery scope status')
    );
  }

  return response.json();
}

export async function fetchNetworkVisibilityDiagnostics(signal) {
  const response = await fetch(`${API_BASE_URL}/api/v1/discovery/diagnostics`, {
    method: 'GET', headers: { Accept: 'application/json' }, signal,
  });
  if (!response.ok) throw new Error(await extractApiErrorMessage(response, 'Failed to load network diagnostics'));
  return response.json();
}

export async function fetchNetworkRelationships(signal) {
  const response = await fetch(`${API_BASE_URL}/api/v1/discovery/relationships`, {
    method: 'GET', headers: { Accept: 'application/json' }, signal,
  });
  if (!response.ok) throw new Error(await extractApiErrorMessage(response, 'Failed to load network topology'));
  return response.json();
}

export async function fetchRouterIntegrationStatus(signal) {
  const response = await fetch(`${API_BASE_URL}/api/v1/discovery/router/status`, {
    method: 'GET', headers: { Accept: 'application/json' }, signal,
  });
  if (!response.ok) throw new Error(await extractApiErrorMessage(response, 'Failed to load router integration status'));
  return response.json();
}

export async function configureRouterIntegration(config) {
  const response = await fetch(`${API_BASE_URL}/api/v1/discovery/router/config`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify(config),
  });
  if (!response.ok) throw new Error(await extractApiErrorMessage(response, 'Router integration configuration failed'));
  return response.json();
}

export async function investigateIp({ ipAddress, confirmAuthorizedLocalScan = false, persistObservation = true }) {
  const response = await fetch(`${API_BASE_URL}/api/v1/discovery/investigate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({
      ip_address: ipAddress,
      confirm_authorized_local_scan: Boolean(confirmAuthorizedLocalScan),
      persist_observation: Boolean(persistObservation),
    }),
  });
  if (!response.ok) throw new Error(await extractApiErrorMessage(response, 'IP investigation failed'));
  return response.json();
}

export async function startDiscoveryScan({
  confirmAuthorizedLocalScan = false,
  maxProbeHosts = null,
} = {}) {
  const body = {
    confirm_authorized_local_scan: Boolean(confirmAuthorizedLocalScan),
  };
  if (maxProbeHosts !== null && maxProbeHosts !== undefined) {
    body.max_probe_hosts = Number(maxProbeHosts);
  }

  const response = await fetch(`${API_BASE_URL}/api/v1/discovery/scan`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify(body),
  });

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, 'Local network discovery scan failed')
    );
  }

  return response.json();
}

export async function fetchDiscoveredDevices(
  { networkProfileId = null, status = null, role = null, search = null } = {},
  signal
) {
  const params = new URLSearchParams();
  if (networkProfileId) params.set('network_profile_id', networkProfileId);
  if (status && status !== 'all') params.set('status', status);
  if (role && role !== 'all') params.set('role', role);
  if (search && search.trim()) params.set('search', search.trim());

  const qs = params.toString();
  const url = `${API_BASE_URL}/api/v1/discovery/devices${qs ? `?${qs}` : ''}`;

  const response = await fetch(url, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    signal,
  });

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, 'Failed to load discovered devices')
    );
  }

  return response.json();
}

export async function fetchDiscoveredDeviceDetail(deviceId, signal) {
  const response = await fetch(
    `${API_BASE_URL}/api/v1/discovery/devices/${encodeURIComponent(deviceId)}`,
    {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal,
    }
  );

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, 'Failed to load device details')
    );
  }

  return response.json();
}

export async function fetchDiscoveryHistory(
  { networkProfileId = null, limit = 10 } = {},
  signal
) {
  const params = new URLSearchParams();
  if (networkProfileId) params.set('network_profile_id', networkProfileId);
  if (limit) params.set('limit', String(limit));

  const qs = params.toString();
  const url = `${API_BASE_URL}/api/v1/discovery/history${qs ? `?${qs}` : ''}`;

  const response = await fetch(url, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    signal,
  });

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, 'Failed to load discovery scan history')
    );
  }

  return response.json();
}

export async function fetchDeviceIntelligence(deviceId, signal) {
  const response = await fetch(
    `${API_BASE_URL}/api/v1/discovery/devices/${encodeURIComponent(deviceId)}/intelligence`,
    {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal,
    }
  );

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, 'Failed to load device intelligence details')
    );
  }

  return response.json();
}

export async function resolveDeviceName(deviceId, { forceRefresh = true } = {}) {
  const response = await fetch(
    `${API_BASE_URL}/api/v1/discovery/devices/${encodeURIComponent(deviceId)}/resolve-name`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({ force_refresh: Boolean(forceRefresh) }),
    }
  );

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, 'Failed to resolve device hostname')
    );
  }

  return response.json();
}

export async function saveCustomDeviceName(deviceId, customName) {
  const response = await fetch(
    `${API_BASE_URL}/api/v1/discovery/devices/${encodeURIComponent(deviceId)}/name`,
    {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({ custom_name: customName }),
    }
  );

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, 'Failed to save custom device name')
    );
  }

  return response.json();
}

export async function clearCustomDeviceName(deviceId) {
  const response = await fetch(
    `${API_BASE_URL}/api/v1/discovery/devices/${encodeURIComponent(deviceId)}/name`,
    {
      method: 'DELETE',
      headers: { Accept: 'application/json' },
    }
  );

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, 'Failed to clear custom device name')
    );
  }

  return response.json();
}
