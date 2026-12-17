import React from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import NetworkTopology from '../components/NetworkTopology';

const GRAPH = {
  network_profile_id: 'wifi-office',
  subnet_cidr: '192.168.30.0/24',
  gateway_ip: '192.168.30.1',
  scope: {
    ssid: 'Corp_SOC_LAN',
    interface_name: 'Wi-Fi',
    network_category: 'Office Wi-Fi',
  },
  counts: { total: 3, online: 2, offline: 0, unknown: 1 },
  classification_counts: { router_reported: 0, newly_discovered: 1 },
  nodes: [
    { node_id: 'profile:wifi-office', node_type: 'network_profile', label: 'Office Wi-Fi' },
    { node_id: 'subnet:192.168.30.0/24', node_type: 'subnet', label: '192.168.30.0/24' },
    { node_id: 'interface:stable-wifi', node_type: 'network_interface', label: 'Wi-Fi', interface_name: 'Wi-Fi' },
    {
      node_id: 'dev-router01', node_type: 'gateway', label: 'edge-router.local', display_name: 'Edge router',
      network_profile_id: 'wifi-office', first_seen_at: '2026-12-16T09:00:00Z', last_seen_at: '2026-12-17T09:00:00Z',
      ip_address: '192.168.30.1', mac_address: '70:DB:98:AA:BB:CC', manufacturer: 'Example Networks',
      device_type: 'Router / Gateway', device_type_origin: 'detected', operating_system: null,
      status: 'online', is_gateway: true, is_local_host: false, is_historical: false,
      discovery_sources: ['arp_cache', 'icmp_probe'], source_classifications: ['LIVE_OBSERVED'],
      relationships: [{ relationship_type: 'IS_DEFAULT_GATEWAY', label: 'Default gateway', evidence: 'OS route', origin: 'detected', confidence: 'high' }],
    },
    {
      node_id: 'dev-local001', node_type: 'local_host', label: 'soc-workstation', display_name: 'SOC workstation',
      network_profile_id: 'wifi-office', first_seen_at: '2026-12-16T09:00:00Z', last_seen_at: '2026-12-17T09:00:00Z',
      ip_address: '192.168.30.15', mac_address: 'D4:E9:8A:31:33:46', manufacturer: 'Example Systems',
      device_type: 'Workstation', device_type_origin: 'inferred', operating_system: 'Windows',
      status: 'online', is_gateway: false, is_local_host: true, is_historical: false,
      discovery_sources: ['local_interface'], source_classifications: ['LIVE_OBSERVED'], relationships: [],
    },
    {
      node_id: 'dev-printer42', node_type: 'device', label: 'Office printer', display_name: 'Office printer',
      network_profile_id: 'wifi-office', first_seen_at: '2026-12-17T09:00:00Z', last_seen_at: '2026-12-17T09:01:00Z',
      ip_address: '192.168.30.42', mac_address: '00:11:22:33:44:55', manufacturer: 'Print Co',
      device_type: 'Printer', device_type_origin: 'detected', operating_system: null,
      interface_name: 'Wi-Fi', status: 'unknown', is_gateway: false, is_local_host: false, is_historical: false,
      discovery_sources: ['arp_cache'], source_classifications: ['CACHE_ONLY'],
      relationships: [{ relationship_type: 'SAME_OBSERVED_SUBNET', label: 'Same observed subnet', evidence: 'IP is in 192.168.30.0/24', origin: 'detected', confidence: 'high' }],
    },
  ],
  edges: [
    { source_id: 'profile:wifi-office', target_id: 'subnet:192.168.30.0/24', relationship_type: 'PROFILE_HAS_OBSERVED_SUBNET', evidence: 'Active OS interface reports this subnet.', origin: 'detected', confidence: 'high' },
    { source_id: 'interface:stable-wifi', target_id: 'subnet:192.168.30.0/24', relationship_type: 'INTERFACE_ON_SUBNET', evidence: 'Wi-Fi address and mask.', origin: 'detected', confidence: 'high' },
    { source_id: 'subnet:192.168.30.0/24', target_id: 'dev-router01', relationship_type: 'DEFAULT_GATEWAY_FOR_SUBNET', evidence: 'Windows reports this default gateway.', origin: 'detected', confidence: 'high' },
    { source_id: 'dev-printer42', target_id: 'subnet:192.168.30.0/24', relationship_type: 'SAME_OBSERVED_SUBNET', evidence: 'IP lies in the active subnet.', origin: 'detected', confidence: 'high' },
  ],
  timestamp: '2026-12-17T09:02:00Z',
};

function stubGraph(response = GRAPH) {
  const fetchMock = vi.fn(() => Promise.resolve({ ok: true, status: 200, json: async () => response }));
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

afterEach(() => vi.unstubAllGlobals());

describe('Phase 05 Network Topology', () => {
  it('renders API-backed summary and device details, then opens existing Device Intelligence', async () => {
    const onOpenDeviceIntelligence = vi.fn();
    const fetchMock = stubGraph();
    render(<NetworkTopology onOpenDeviceIntelligence={onOpenDeviceIntelligence} />);

    expect(await screen.findByTestId('topology-graph')).toBeInTheDocument();
    expect(screen.getByText('Corp_SOC_LAN')).toBeInTheDocument();
    expect(screen.getAllByText('192.168.30.0/24').length).toBeGreaterThan(0);
    expect(screen.getAllByText('Office Wi-Fi').length).toBeGreaterThan(0);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole('button', { name: /Office printer, 192\.168\.30\.42, unknown/i }));
    expect(screen.getByTestId('topology-device-details')).toHaveTextContent('00:11:22:33:44:55');
    expect(screen.getByTestId('topology-device-details')).toHaveTextContent('Print Co');
    expect(screen.getByTestId('topology-device-details')).toHaveTextContent('arp_cache');
    expect(screen.getByTestId('topology-device-details')).toHaveTextContent('First seen');
    expect(screen.getByTestId('topology-device-details')).toHaveTextContent('Same observed subnet');

    fireEvent.click(screen.getByRole('button', { name: /open device intelligence/i }));
    expect(onOpenDeviceIntelligence).toHaveBeenCalledWith('dev-printer42');
  });

  it('supports search, device type and status filters, and zoom/fit/reset controls', async () => {
    stubGraph();
    render(<NetworkTopology />);
    const graph = await screen.findByTestId('topology-graph');
    const transform = graph.querySelector('g').getAttribute('transform');

    fireEvent.click(screen.getByRole('button', { name: 'Zoom in' }));
    expect(graph.querySelector('g').getAttribute('transform')).not.toBe(transform);
    fireEvent.click(screen.getByRole('button', { name: /fit to screen/i }));
    fireEvent.click(screen.getByRole('button', { name: /reset layout/i }));

    graph.getBoundingClientRect = () => ({ left: 0, top: 0, width: 1400, height: 800, right: 1400, bottom: 800 });
    const panTransform = graph.querySelector('g').getAttribute('transform');
    fireEvent.pointerDown(graph.querySelector('rect[fill="url(#topology-grid)"]'), { clientX: 100, clientY: 100 });
    fireEvent.pointerMove(graph, { clientX: 145, clientY: 130 });
    fireEvent.pointerUp(graph);
    expect(graph.querySelector('g').getAttribute('transform')).not.toBe(panTransform);

    fireEvent.change(screen.getByLabelText('Filter by device type'), { target: { value: 'Printer' } });
    expect(screen.getByRole('button', { name: /Office printer/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Edge router/i })).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Filter by status'), { target: { value: 'offline' } });
    expect(screen.getByTestId('topology-no-match')).toHaveTextContent('No devices match');
    fireEvent.change(screen.getByLabelText('Filter by status'), { target: { value: 'all' } });
    fireEvent.change(screen.getByLabelText('Search devices'), { target: { value: 'no such endpoint' } });
    expect(screen.getByTestId('topology-no-match')).toBeInTheDocument();
  });

  it('shows clear loading, error, and empty inventory states', async () => {
    const pendingFetch = vi.fn(() => new Promise(() => {}));
    vi.stubGlobal('fetch', pendingFetch);
    const { unmount } = render(<NetworkTopology />);
    expect(screen.getByTestId('topology-loading')).toBeInTheDocument();
    unmount();

    vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new Error('API unavailable'))));
    const { unmount: unmountError } = render(<NetworkTopology />);
    expect(await screen.findByTestId('topology-error')).toHaveTextContent('API unavailable');
    unmountError();

    stubGraph({ ...GRAPH, nodes: [], edges: [] });
    render(<NetworkTopology />);
    expect(await screen.findByTestId('topology-empty')).toHaveTextContent('No device records');
  });
});
