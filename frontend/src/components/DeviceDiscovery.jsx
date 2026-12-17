import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  fetchDiscoveredDeviceDetail,
  fetchDiscoveredDevices,
  fetchDiscoveryHistory,
  fetchDiscoveryStatus,
  startDiscoveryScan,
} from '../services/api';

const SOURCE_LABELS = {
  local_interface: 'LOCAL IFACE',
  os_gateway_config: 'OS GATEWAY',
  arp_cache: 'ARP TABLE',
  neighbor_cache: 'NEIGHBOR CACHE',
  icmp_probe: 'ICMP ECHO',
};

const STATUS_STYLES = {
  online: 'border-noc-green/40 bg-noc-green/10 text-noc-green',
  offline: 'border-noc-red/40 bg-noc-red/10 text-noc-red',
  unknown: 'border-noc-blue/40 bg-noc-blue/10 text-noc-blue',
};

function StatusBadge({ status }) {
  const cls = STATUS_STYLES[status] || STATUS_STYLES.unknown;
  return (
    <span
      className={`inline-flex items-center gap-1.5 font-mono text-[10px] uppercase px-2 py-0.5 rounded border ${cls}`}
    >
      <span
        className={`h-1.5 w-1.5 rounded-full ${
          status === 'online'
            ? 'bg-noc-green'
            : status === 'offline'
              ? 'bg-noc-red'
              : 'bg-noc-blue'
        }`}
      />
      {status || 'unknown'}
    </span>
  );
}

function DiscoverySourceBadge({ source }) {
  const label = SOURCE_LABELS[source] || source;
  return (
    <span className="font-mono text-[10px] uppercase px-1.5 py-0.5 rounded bg-noc-bg border border-noc-muted/25 text-noc-muted">
      {label}
    </span>
  );
}

export default function DeviceDiscovery() {
  const [statusData, setStatusData] = useState(null);
  const [devices, setDevices] = useState([]);
  const [counts, setCounts] = useState({
    total: 0,
    online: 0,
    offline: 0,
    unknown: 0,
  });
  const [history, setHistory] = useState([]);

  const [isLoading, setIsLoading] = useState(true);
  const [isScanning, setIsScanning] = useState(false);
  const [scanStageText, setScanStageText] = useState('');
  const [confirmedAuthorization, setConfirmedAuthorization] = useState(false);

  // Client/API filter controls
  const [statusFilter, setStatusFilter] = useState('all');
  const [roleFilter, setRoleFilter] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');

  // Selected device detail modal/drawer
  const [selectedDevice, setSelectedDevice] = useState(null);
  const [feedback, setFeedback] = useState(null);

  const loadWorkspace = useCallback(async (signal) => {
    try {
      const statusRes = await fetchDiscoveryStatus(signal);
      setStatusData(statusRes);

      const profileId = statusRes?.scope?.network_profile_id || null;
      const [devRes, histRes] = await Promise.all([
        fetchDiscoveredDevices({ networkProfileId: profileId }, signal),
        fetchDiscoveryHistory({ networkProfileId: profileId, limit: 8 }, signal),
      ]);

      setDevices(devRes?.devices || []);
      setCounts(
        devRes?.counts ||
          statusRes?.counts || { total: 0, online: 0, offline: 0, unknown: 0 }
      );
      setHistory(histRes?.scans || []);
    } catch (error) {
      if (error?.name === 'AbortError') {
        return;
      }
      setFeedback({
        type: 'error',
        message: error?.message || 'Unable to load local network discovery workspace.',
      });
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    loadWorkspace(controller.signal);
    return () => controller.abort();
  }, [loadWorkspace]);

  const handleStartDiscovery = async () => {
    if (!confirmedAuthorization) {
      setFeedback({
        type: 'error',
        message:
          'Explicit user authorization confirmation is required before starting a discovery scan.',
      });
      return;
    }

    setIsScanning(true);
    setFeedback(null);
    setScanStageText(
      'Inspecting Windows ARP table, neighbor cache, and bounded local ICMP availability...'
    );

    try {
      const scanRes = await startDiscoveryScan({
        confirmAuthorizedLocalScan: true,
      });

      setDevices(scanRes.devices || []);
      setCounts(
        scanRes.counts || { total: 0, online: 0, offline: 0, unknown: 0 }
      );
      setStatusData((prev) => ({
        ...(prev || {}),
        scope: scanRes.scope,
        gateway: scanRes.gateway,
        last_scan: scanRes.scan,
        counts: scanRes.counts,
      }));

      const histRes = await fetchDiscoveryHistory({
        networkProfileId: scanRes.scope?.network_profile_id || null,
        limit: 8,
      });
      setHistory(histRes?.scans || []);

      setFeedback({
        type: 'success',
        message: `Discovery completed on ${scanRes.scope?.subnet_cidr}: ${scanRes.counts?.total || 0} device(s) in inventory (${scanRes.counts?.online || 0} online).`,
      });
    } catch (error) {
      setFeedback({
        type: 'error',
        message: error?.message || 'Discovery scan failed.',
      });
    } finally {
      setIsScanning(false);
      setScanStageText('');
    }
  };

  const handleInspectDevice = async (deviceId) => {
    try {
      const detail = await fetchDiscoveredDeviceDetail(deviceId);
      setSelectedDevice(detail.device);
    } catch (error) {
      setFeedback({
        type: 'error',
        message: error?.message || 'Unable to load device record details.',
      });
    }
  };

  const filteredDevices = useMemo(() => {
    return devices.filter((dev) => {
      if (statusFilter !== 'all' && dev.status !== statusFilter) {
        return false;
      }
      if (roleFilter === 'gateway' && !dev.is_gateway) {
        return false;
      }
      if (roleFilter === 'peer' && (dev.is_gateway || dev.is_local_host)) {
        return false;
      }
      if (searchQuery.trim()) {
        const q = searchQuery.trim().toLowerCase();
        const matchIp = dev.ip_address?.toLowerCase().includes(q);
        const matchMac = dev.mac_address?.toLowerCase().includes(q);
        const matchHost = dev.hostname?.toLowerCase().includes(q);
        const matchSrc =
          dev.discovery_source?.toLowerCase().includes(q) ||
          (dev.discovery_sources || []).some((s) => s.toLowerCase().includes(q));
        if (!matchIp && !matchMac && !matchHost && !matchSrc) {
          return false;
        }
      }
      return true;
    });
  }, [devices, statusFilter, roleFilter, searchQuery]);

  const scope = statusData?.scope || {};
  const gateway = statusData?.gateway || {};
  const lastScan = statusData?.last_scan || null;

  return (
    <main className="flex-1 p-6 space-y-6 noc-grid-bg overflow-y-auto">
      {/* Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-3">
            <h2 className="font-display text-2xl font-bold uppercase tracking-wider text-noc-white">
              Local Network Device Discovery
            </h2>
            <span className="font-mono text-[11px] uppercase px-2 py-0.5 rounded bg-noc-card border border-noc-blue/30 text-noc-blue">
              Phase 03 // Bounded LAN Inventory
            </span>
          </div>
          <p className="text-xs text-noc-muted mt-0.5">
            Passive ARP/neighbor cache inspection, bounded local subnet ICMP checks, and persistent SQLite asset tracking.
          </p>
        </div>

        <button
          type="button"
          onClick={() => loadWorkspace()}
          disabled={isScanning}
          className="px-3.5 py-2 rounded bg-noc-card hover:bg-noc-card/80 border border-noc-muted/30 hover:border-noc-blue/50 font-mono text-xs text-noc-white transition-colors disabled:opacity-50 cursor-pointer"
        >
          REFRESH INVENTORY
        </button>
      </div>

      {/* Epistemic Visibility & Authorization Notice */}
      <div className="bg-noc-dark/90 border border-noc-muted/20 rounded-lg px-4 py-2.5 text-xs text-noc-muted">
        <strong className="font-mono text-noc-blue mr-1.5">[VISIBILITY &amp; SCOPE]</strong>
        {statusData?.visibility_notice ||
          'Discovery is strictly bounded to the active local IPv4 subnet. VLAN segmentation, Wi-Fi client isolation, and host firewalls can hide devices; MAC addresses or hostnames never prove a person’s identity.'}
      </div>

      {/* Feedback Notification Banner */}
      {feedback && (
        <div
          role="alert"
          data-testid="discovery-feedback-alert"
          className={`bg-noc-dark border rounded-lg px-4 py-3 flex flex-wrap items-center justify-between gap-3 ${
            feedback.type === 'success'
              ? 'border-noc-green/50 shadow-glow-green'
              : 'border-noc-red/50 shadow-glow-red'
          }`}
        >
          <p className="text-xs sm:text-sm text-noc-white">
            <span
              className={`font-mono font-semibold mr-2 ${
                feedback.type === 'success' ? 'text-noc-green' : 'text-noc-red'
              }`}
            >
              {feedback.type === 'success' ? '[DISCOVERY COMPLETE]' : '[ALERT]'}
            </span>
            {feedback.message}
          </p>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            className="font-mono text-xs text-noc-muted hover:text-noc-white cursor-pointer"
          >
            DISMISS
          </button>
        </div>
      )}

      {/* Top 4 Scope, Subnet, Gateway, & Last Scan Cards */}
      <section
        aria-label="Discovery Network Scope"
        className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4"
      >
        {/* 1. Active Network Info */}
        <div
          data-testid="discovery-scope-network"
          className="bg-noc-card/90 border border-noc-muted/20 rounded-lg p-4 flex flex-col justify-between gap-3"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="font-display text-xs font-semibold uppercase tracking-widest text-noc-muted">
              Active Network
            </span>
            <span
              className={`font-mono text-[10px] uppercase px-2 py-0.5 rounded border ${
                scope.eligible
                  ? 'border-noc-green/40 bg-noc-green/10 text-noc-green'
                  : 'border-noc-red/40 bg-noc-red/10 text-noc-red'
              }`}
            >
              {isLoading ? 'CHECKING' : scope.eligible ? 'ELIGIBLE' : 'RESTRICTED'}
            </span>
          </div>
          <div>
            <p className="font-mono text-base font-semibold text-noc-white truncate">
              {scope.ssid || scope.interface_name || 'No Active LAN'}
            </p>
            <p className="font-mono text-xs text-noc-muted mt-1 truncate">
              {scope.network_category || 'Unavailable'} • Host IP:{' '}
              {scope.local_ipv4 || 'Unavailable'}
            </p>
          </div>
        </div>

        {/* 2. Detected Subnet */}
        <div
          data-testid="discovery-scope-subnet"
          className="bg-noc-card/90 border border-noc-muted/20 rounded-lg p-4 flex flex-col justify-between gap-3"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="font-display text-xs font-semibold uppercase tracking-widest text-noc-muted">
              Detected Subnet
            </span>
            <span className="font-mono text-[10px] uppercase px-2 py-0.5 rounded bg-noc-dark text-noc-blue border border-noc-blue/30">
              CAP: {scope.max_probe_hosts_limit || 24} PROBES
            </span>
          </div>
          <div>
            <p className="font-mono text-base font-semibold text-noc-white">
              {scope.subnet_cidr || 'Unavailable'}
            </p>
            <p className="font-mono text-xs text-noc-muted mt-1">
              Mask: {scope.subnet_mask || 'Unavailable'} ({scope.usable_host_count || 0}{' '}
              addresses)
            </p>
          </div>
        </div>

        {/* 3. Gateway Identification */}
        <div
          data-testid="discovery-gateway-card"
          className="bg-noc-card/90 border border-noc-muted/20 rounded-lg p-4 flex flex-col justify-between gap-3"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="font-display text-xs font-semibold uppercase tracking-widest text-noc-muted">
              Default Gateway
            </span>
            {gateway.status ? (
              <StatusBadge status={gateway.status} />
            ) : (
              <span className="font-mono text-[10px] uppercase px-2 py-0.5 rounded bg-noc-dark text-noc-muted">
                {gateway.gateway_ip ? 'DETECTED' : 'UNAVAILABLE'}
              </span>
            )}
          </div>
          <div>
            <p className="font-mono text-base font-semibold text-noc-white">
              {gateway.gateway_ip || 'Unavailable'}
            </p>
            <p className="font-mono text-[11px] text-noc-muted mt-1 truncate">
              Source: {gateway.detection_source || 'unavailable'}
              {gateway.mac_address ? ` • ${gateway.mac_address}` : ''}
            </p>
          </div>
        </div>

        {/* 4. Last Scan Info */}
        <div
          data-testid="discovery-last-scan-card"
          className="bg-noc-card/90 border border-noc-muted/20 rounded-lg p-4 flex flex-col justify-between gap-3"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="font-display text-xs font-semibold uppercase tracking-widest text-noc-muted">
              Last Scan
            </span>
            <span className="font-mono text-[10px] uppercase px-2 py-0.5 rounded bg-noc-dark text-noc-muted border border-noc-muted/20">
              {lastScan ? lastScan.status : 'NONE'}
            </span>
          </div>
          <div>
            <p className="font-mono text-sm font-semibold text-noc-white truncate">
              {lastScan?.completed_at || lastScan?.started_at || 'No scan executed yet'}
            </p>
            <p className="font-mono text-xs text-noc-muted mt-1">
              {lastScan
                ? `Duration: ${lastScan.duration_ms ?? '--'} ms • Probed: ${lastScan.probed_count} hosts`
                : 'Awaiting user-confirmed scan'}
            </p>
          </div>
        </div>
      </section>

      {/* Scan Control & Explicit Confirmation Panel */}
      <section
        data-testid="discovery-control-panel"
        className="bg-noc-card/90 border border-noc-blue/30 rounded-lg p-5 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-4">
          <label className="flex items-start sm:items-center gap-3 cursor-pointer select-none">
            <input
              type="checkbox"
              data-testid="confirm-scan-checkbox"
              checked={confirmedAuthorization}
              onChange={(e) => setConfirmedAuthorization(e.target.checked)}
              disabled={!scope.eligible || isScanning}
              className="mt-0.5 sm:mt-0 h-4 w-4 accent-noc-blue cursor-pointer"
            />
            <span className="text-xs sm:text-sm text-noc-white">
              I confirm I am authorized to run bounded local device discovery on{' '}
              <code className="font-mono text-noc-blue">
                {scope.subnet_cidr || 'active local subnet'}
              </code>{' '}
              via interface{' '}
              <code className="font-mono text-noc-white">
                {scope.interface_name || 'N/A'}
              </code>
              .
            </span>
          </label>

          <button
            type="button"
            data-testid="start-discovery-btn"
            onClick={handleStartDiscovery}
            disabled={!scope.eligible || !confirmedAuthorization || isScanning}
            className="px-5 py-2.5 rounded bg-noc-green/15 hover:bg-noc-green/25 border border-noc-green/50 font-mono text-xs font-semibold text-noc-green shadow-glow-green transition-colors disabled:opacity-40 disabled:shadow-none cursor-pointer"
          >
            {isScanning ? 'SCAN IN PROGRESS...' : 'START DISCOVERY'}
          </button>
        </div>

        {!scope.eligible && scope.eligibility_reason && (
          <p className="font-mono text-xs text-noc-red">
            Scope Restriction: {scope.eligibility_reason}
          </p>
        )}

        {/* Scan Progress Indicator */}
        {isScanning && (
          <div
            data-testid="scan-progress-indicator"
            className="bg-noc-dark border border-noc-blue/40 rounded p-3 space-y-2"
          >
            <div className="flex items-center justify-between font-mono text-xs">
              <span className="text-noc-blue animate-pulse">{scanStageText}</span>
              <span className="text-noc-white">ACTIVE</span>
            </div>
            <div className="w-full h-1.5 bg-noc-bg rounded overflow-hidden">
              <div className="h-full w-2/3 bg-noc-green animate-pulse rounded" />
            </div>
          </div>
        )}

        {lastScan?.warnings?.length > 0 && !isScanning && (
          <div className="text-[11px] font-mono text-noc-muted bg-noc-dark/70 border border-noc-muted/15 rounded px-3 py-2 space-y-1">
            {lastScan.warnings.map((w) => (
              <p key={w}>Note: {w}</p>
            ))}
          </div>
        )}
      </section>

      {/* Summary Counts, Search, & Filter Toolbar */}
      <section className="bg-noc-card/90 border border-noc-muted/20 rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          {/* Status Summary Counters */}
          <div
            data-testid="summary-counts"
            className="flex flex-wrap items-center gap-2 font-mono text-xs"
          >
            <button
              type="button"
              onClick={() => {
                setStatusFilter('all');
                setRoleFilter('all');
              }}
              className={`px-3 py-1.5 rounded border cursor-pointer ${
                statusFilter === 'all' && roleFilter === 'all'
                  ? 'bg-noc-blue/20 border-noc-blue text-noc-white'
                  : 'bg-noc-dark border-noc-muted/25 text-noc-muted hover:text-noc-white'
              }`}
            >
              TOTAL: <strong className="text-noc-white">{counts.total}</strong>
            </button>
            <button
              type="button"
              onClick={() => setStatusFilter('online')}
              className={`px-3 py-1.5 rounded border cursor-pointer ${
                statusFilter === 'online'
                  ? 'bg-noc-green/20 border-noc-green text-noc-green'
                  : 'bg-noc-dark border-noc-muted/25 text-noc-green/80 hover:border-noc-green/50'
              }`}
            >
              ONLINE: <strong>{counts.online}</strong>
            </button>
            <button
              type="button"
              onClick={() => setStatusFilter('offline')}
              className={`px-3 py-1.5 rounded border cursor-pointer ${
                statusFilter === 'offline'
                  ? 'bg-noc-red/20 border-noc-red text-noc-red'
                  : 'bg-noc-dark border-noc-muted/25 text-noc-red/80 hover:border-noc-red/50'
              }`}
            >
              OFFLINE: <strong>{counts.offline}</strong>
            </button>
            <button
              type="button"
              onClick={() => setStatusFilter('unknown')}
              className={`px-3 py-1.5 rounded border cursor-pointer ${
                statusFilter === 'unknown'
                  ? 'bg-noc-blue/20 border-noc-blue text-noc-blue'
                  : 'bg-noc-dark border-noc-muted/25 text-noc-blue/80 hover:border-noc-blue/50'
              }`}
            >
              UNKNOWN: <strong>{counts.unknown}</strong>
            </button>
            <button
              type="button"
              onClick={() =>
                setRoleFilter((prev) => (prev === 'gateway' ? 'all' : 'gateway'))
              }
              className={`px-3 py-1.5 rounded border cursor-pointer ${
                roleFilter === 'gateway'
                  ? 'bg-noc-blue/20 border-noc-blue text-noc-white'
                  : 'bg-noc-dark border-noc-muted/25 text-noc-muted hover:text-noc-white'
              }`}
            >
              GATEWAY ONLY
            </button>
          </div>

          {/* Search Input */}
          <div className="w-full sm:w-72">
            <input
              type="search"
              data-testid="device-search-input"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter IP, MAC, hostname, source..."
              className="w-full px-3 py-1.5 rounded bg-noc-bg border border-noc-muted/30 focus:border-noc-blue focus:outline-none font-mono text-xs text-noc-white"
            />
          </div>
        </div>

        {/* Device Inventory Table */}
        <div className="overflow-x-auto" data-testid="device-inventory-table">
          {filteredDevices.length === 0 ? (
            <div className="py-10 text-center font-mono text-xs text-noc-muted bg-noc-dark/60 rounded border border-noc-muted/15">
              {devices.length === 0
                ? 'No discovered devices recorded for this network profile yet. Confirm authorization above and click START DISCOVERY.'
                : 'No inventoried devices match the active search/filter criteria.'}
            </div>
          ) : (
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-noc-muted/20 font-display text-xs uppercase tracking-wider text-noc-muted">
                  <th className="py-2.5 px-3">Role / IPv4</th>
                  <th className="py-2.5 px-3">MAC Address</th>
                  <th className="py-2.5 px-3">Hostname</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3">Discovery Sources</th>
                  <th className="py-2.5 px-3">First Seen / Last Seen</th>
                  <th className="py-2.5 px-3 text-right">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-noc-muted/15 text-xs">
                {filteredDevices.map((dev) => (
                  <tr
                    key={dev.device_id}
                    data-testid={`device-row-${dev.ip_address}`}
                    className={`hover:bg-noc-dark/70 transition-colors ${
                      dev.is_gateway ? 'bg-noc-blue/5' : ''
                    }`}
                  >
                    <td className="py-3 px-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-mono font-semibold text-noc-white">
                          {dev.ip_address}
                        </span>
                        {dev.is_gateway && (
                          <span className="font-mono text-[10px] uppercase px-1.5 py-0.5 rounded bg-noc-blue/20 border border-noc-blue/50 text-noc-blue">
                            GATEWAY
                          </span>
                        )}
                        {dev.is_local_host && (
                          <span className="font-mono text-[10px] uppercase px-1.5 py-0.5 rounded bg-noc-green/15 border border-noc-green/40 text-noc-green">
                            THIS HOST
                          </span>
                        )}
                      </div>
                      {dev.previous_ip && (
                        <span className="block font-mono text-[10px] text-noc-muted mt-0.5">
                          Prev IP: {dev.previous_ip}
                        </span>
                      )}
                    </td>

                    <td className="py-3 px-3">
                      {dev.mac_address ? (
                        <div>
                          <span className="font-mono text-noc-white">
                            {dev.mac_address}
                          </span>
                          {dev.is_randomized_mac && (
                            <span className="block font-mono text-[10px] text-noc-blue mt-0.5">
                              LOCAL / RANDOMIZED (INFERRED)
                            </span>
                          )}
                        </div>
                      ) : (
                        <span className="font-mono italic text-noc-muted">
                          Unavailable
                        </span>
                      )}
                    </td>

                    <td className="py-3 px-3">
                      {dev.hostname ? (
                        <span className="font-mono text-noc-white">{dev.hostname}</span>
                      ) : (
                        <span className="font-mono italic text-noc-muted">
                          Unavailable
                        </span>
                      )}
                    </td>

                    <td className="py-3 px-3">
                      <StatusBadge status={dev.status} />
                    </td>

                    <td className="py-3 px-3">
                      <div className="flex flex-wrap gap-1">
                        {(dev.discovery_sources?.length
                          ? dev.discovery_sources
                          : [dev.discovery_source]
                        ).map((src) => (
                          <DiscoverySourceBadge key={src} source={src} />
                        ))}
                      </div>
                    </td>

                    <td className="py-3 px-3 font-mono text-[11px] text-noc-muted">
                      <div>First: {dev.first_seen_at}</div>
                      <div className="text-noc-white">Last: {dev.last_seen_at}</div>
                    </td>

                    <td className="py-3 px-3 text-right">
                      <button
                        type="button"
                        onClick={() => handleInspectDevice(dev.device_id)}
                        className="px-2.5 py-1 rounded bg-noc-dark hover:bg-noc-bg border border-noc-muted/30 font-mono text-[11px] text-noc-blue cursor-pointer"
                      >
                        INSPECT
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>

      {/* Selected Device Detail Panel */}
      {selectedDevice && (
        <section
          data-testid="device-detail-panel"
          className="bg-noc-dark border border-noc-blue/40 rounded-lg p-5 space-y-3"
        >
          <div className="flex items-center justify-between gap-2 pb-2 border-b border-noc-card">
            <div>
              <h3 className="font-display text-base font-bold uppercase tracking-wider text-noc-white">
                Device Record Details — {selectedDevice.ip_address}
              </h3>
              <p className="font-mono text-[11px] text-noc-muted">
                Record ID: {selectedDevice.device_id} • Interface:{' '}
                {selectedDevice.interface_name}
              </p>
            </div>
            <button
              type="button"
              onClick={() => setSelectedDevice(null)}
              className="font-mono text-xs text-noc-muted hover:text-noc-white cursor-pointer"
            >
              CLOSE
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 font-mono text-xs">
            <div>
              <span className="text-noc-muted block">MAC Origin:</span>
              <span className="text-noc-white uppercase">
                {selectedDevice.mac_origin} ({selectedDevice.mac_address || 'Unavailable'})
              </span>
            </div>
            <div>
              <span className="text-noc-muted block">Hostname Origin:</span>
              <span className="text-noc-white uppercase">
                {selectedDevice.hostname_origin} ({selectedDevice.hostname || 'Unavailable'})
              </span>
            </div>
            <div>
              <span className="text-noc-muted block">Last Availability Check:</span>
              <span className="text-noc-white">
                {selectedDevice.last_availability_check_at || 'Unavailable'}
              </span>
            </div>
          </div>

          {selectedDevice.accuracy_notes?.length > 0 && (
            <ul className="text-xs text-noc-muted space-y-1 pt-2 border-t border-noc-card">
              {selectedDevice.accuracy_notes.map((n) => (
                <li key={n}>• {n}</li>
              ))}
            </ul>
          )}
        </section>
      )}

      {/* Recent Scan History */}
      {history.length > 0 && (
        <section
          data-testid="discovery-history-panel"
          className="bg-noc-card/90 border border-noc-muted/20 rounded-lg p-5 space-y-3"
        >
          <h3 className="font-display text-sm font-bold uppercase tracking-wider text-noc-white">
            Recent Discovery Scans
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
            {history.map((item) => (
              <div
                key={item.scan_id}
                className="bg-noc-dark/80 border border-noc-muted/15 rounded p-3 font-mono text-xs space-y-1"
              >
                <div className="flex items-center justify-between">
                  <span className="text-noc-blue">{item.subnet_cidr}</span>
                  <span className="uppercase text-[10px] text-noc-green">
                    {item.status}
                  </span>
                </div>
                <div className="text-noc-white">
                  {item.discovered_count} observed • {item.online_count} online
                </div>
                <div className="text-[11px] text-noc-muted">
                  {item.started_at} ({item.duration_ms ?? '--'} ms)
                </div>
              </div>
            ))}
          </div>
        </section>
      )}
    </main>
  );
}
