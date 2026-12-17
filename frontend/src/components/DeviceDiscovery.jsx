import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  clearCustomDeviceName,
  fetchDeviceIntelligence,
  fetchDiscoveredDevices,
  fetchDiscoveryHistory,
  fetchDiscoveryStatus,
  fetchNetworkVisibilityDiagnostics,
  fetchRouterIntegrationStatus,
  configureRouterIntegration,
  investigateIp,
  resolveDeviceName,
  saveCustomDeviceName,
  startDiscoveryScan,
} from '../services/api';

const SOURCE_LABELS = {
  local_interface: 'LOCAL IFACE',
  os_gateway_config: 'OS GATEWAY',
  arp_cache: 'ARP TABLE',
  neighbor_cache: 'NEIGHBOR CACHE',
  icmp_probe: 'ICMP ECHO',
  ipv6_neighbor_cache: 'IPv6 NEIGHBOR',
  router_client_list: 'ROUTER CLIENT LIST',
  targeted_investigation: 'TARGETED CHECK',
};

const CLASSIFICATION_STYLES = {
  LIVE_OBSERVED: 'border-noc-green/50 bg-noc-green/15 text-noc-green',
  ICMP_VERIFIED: 'border-noc-blue/50 bg-noc-blue/15 text-noc-blue',
  CACHE_ONLY: 'border-noc-muted/40 bg-noc-card text-noc-muted',
  ROUTER_REPORTED: 'border-noc-green/40 bg-noc-green/10 text-noc-white',
  HISTORICAL: 'border-noc-red/40 bg-noc-red/10 text-noc-red',
  MANUALLY_IDENTIFIED: 'border-noc-blue/40 bg-noc-blue/10 text-noc-white',
};

function ClassificationBadge({ value }) {
  if (!value) return null;
  return <span className={`font-mono text-[10px] uppercase px-1.5 py-0.5 rounded border ${CLASSIFICATION_STYLES[value] || 'border-noc-muted/30 text-noc-muted'}`}>{value.replaceAll('_', ' ')}</span>;
}

const NAME_SOURCE_STYLES = {
  Manual: 'border-noc-green/50 bg-noc-green/15 text-noc-green',
  'Reverse DNS': 'border-noc-blue/50 bg-noc-blue/15 text-noc-blue',
  mDNS: 'border-noc-blue/40 bg-noc-blue/10 text-noc-white',
  NetBIOS: 'border-noc-muted/40 bg-noc-card text-noc-white',
  LLMNR: 'border-noc-muted/35 bg-noc-bg text-noc-muted',
  DHCP: 'border-noc-green/40 bg-noc-green/10 text-noc-white',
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

function NameSourceBadge({ source }) {
  if (!source) return null;
  const cls =
    NAME_SOURCE_STYLES[source] ||
    'border-noc-muted/30 bg-noc-bg text-noc-muted';
  return (
    <span
      data-testid={`name-source-badge-${source}`}
      className={`inline-flex items-center font-mono text-[10px] px-2 py-0.5 rounded border ${cls}`}
    >
      {source}
    </span>
  );
}

export default function DeviceDiscovery({ initialDeviceId = null, onInitialDeviceIdHandled }) {
  const [statusData, setStatusData] = useState(null);
  const [devices, setDevices] = useState([]);
  const [counts, setCounts] = useState({
    total: 0,
    online: 0,
    offline: 0,
    unknown: 0,
  });
  const [history, setHistory] = useState([]);
  const [diagnostics, setDiagnostics] = useState(null);
  const [routerStatus, setRouterStatus] = useState(null);
  const [inventoryFilter, setInventoryFilter] = useState('all');
  const [investigationIp, setInvestigationIp] = useState('');
  const [investigation, setInvestigation] = useState(null);
  const [investigating, setInvestigating] = useState(false);
  const [confirmedInvestigation, setConfirmedInvestigation] = useState(false);
  const [routerAuthorized, setRouterAuthorized] = useState(false);
  const [savingRouterConfig, setSavingRouterConfig] = useState(false);
  const [routerConfig, setRouterConfig] = useState({
    adapter_type: 'rest_json', display_name: '', api_url: '', leases_file_path: '', api_token: '', verify_tls: true,
  });

  const [isLoading, setIsLoading] = useState(true);
  const [isScanning, setIsScanning] = useState(false);
  const [scanStageText, setScanStageText] = useState('');
  const [confirmedAuthorization, setConfirmedAuthorization] = useState(false);

  // Filter & search controls
  const [statusFilter, setStatusFilter] = useState('all');
  const [roleFilter, setRoleFilter] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');

  // Phase 04 Device Intelligence actions state
  const [resolvingDeviceId, setResolvingDeviceId] = useState(null);
  const [editingDeviceId, setEditingDeviceId] = useState(null);
  const [customNameDraft, setCustomNameDraft] = useState('');
  const [savingNameDeviceId, setSavingNameDeviceId] = useState(null);

  // Selected device intelligence detail panel
  const [selectedDevice, setSelectedDevice] = useState(null);
  const [selectedIntelligence, setSelectedIntelligence] = useState(null);
  const [feedback, setFeedback] = useState(null);

  const replaceDeviceInState = useCallback((updatedDevice) => {
    if (!updatedDevice?.device_id) return;
    setDevices((prev) =>
      prev.map((d) =>
        d.device_id === updatedDevice.device_id ? updatedDevice : d
      )
    );
    setSelectedDevice((prev) =>
      prev?.device_id === updatedDevice.device_id ? updatedDevice : prev
    );
  }, []);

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
      const [diagResult, routerResult] = await Promise.allSettled([
        fetchNetworkVisibilityDiagnostics(signal),
        fetchRouterIntegrationStatus(signal),
      ]);
      if (diagResult.status === 'fulfilled') setDiagnostics(diagResult.value);
      if (routerResult.status === 'fulfilled') setRouterStatus(routerResult.value);
      else if (statusRes?.router_integration) setRouterStatus(statusRes.router_integration);
    } catch (error) {
      if (error?.name === 'AbortError') {
        return;
      }
      setFeedback({
        type: 'error',
        message: error?.message || 'Unable to load local network discovery workspace.',
      });
      setDiagnostics(null);
      if (statusData?.router_integration) setRouterStatus(statusData.router_integration);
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
      'Combining ARP, IPv4/IPv6 neighbor caches, bounded ICMP, router data, and local name sources...'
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
        classification_counts: scanRes.classification_counts,
        router_integration: prev?.router_integration,
      }));

      const histRes = await fetchDiscoveryHistory({
        networkProfileId: scanRes.scope?.network_profile_id || null,
        limit: 8,
      });
      setHistory(histRes?.scans || []);
      const [diagResult, routerResult] = await Promise.allSettled([
        fetchNetworkVisibilityDiagnostics(), fetchRouterIntegrationStatus(),
      ]);
      if (diagResult.status === 'fulfilled') setDiagnostics(diagResult.value);
      if (routerResult.status === 'fulfilled') setRouterStatus(routerResult.value);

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

  const handleInvestigateIp = async (event) => {
    event.preventDefault();
    if (!confirmedInvestigation) {
      setFeedback({ type: 'error', message: 'Confirm authorization before sending a targeted local network check.' });
      return;
    }
    setInvestigating(true);
    setFeedback(null);
    try {
      const result = await investigateIp({ ipAddress: investigationIp, confirmAuthorizedLocalScan: true });
      setInvestigation(result);
      await loadWorkspace();
    } catch (error) {
      setFeedback({ type: 'error', message: error?.message || 'IP investigation failed.' });
    } finally {
      setInvestigating(false);
    }
  };

  const handleSaveRouterConfig = async (event) => {
    event.preventDefault();
    if (!routerAuthorized) {
      setFeedback({ type: 'error', message: 'Confirm that you are authorized to access this router/AP client list.' });
      return;
    }
    setSavingRouterConfig(true);
    setFeedback(null);
    try {
      const response = await configureRouterIntegration({
        ...routerConfig,
        enabled: true,
        confirm_authorized_access: true,
        api_url: routerConfig.api_url || null,
        leases_file_path: routerConfig.leases_file_path || null,
        api_token: routerConfig.api_token || null,
      });
      setRouterStatus(response.status);
      setRouterConfig((prev) => ({ ...prev, api_token: '' }));
      setFeedback({ type: response.status?.status === 'error' ? 'error' : 'success', message: response.status?.message || response.message });
      const [diagResult] = await Promise.allSettled([fetchNetworkVisibilityDiagnostics()]);
      if (diagResult.status === 'fulfilled') setDiagnostics(diagResult.value);
    } catch (error) {
      setFeedback({ type: 'error', message: error?.message || 'Router integration configuration failed.' });
    } finally {
      setSavingRouterConfig(false);
    }
  };

  const handleInspectDevice = useCallback(async (deviceId) => {
    try {
      const intel = await fetchDeviceIntelligence(deviceId);
      setSelectedDevice(intel.device || null);
      setSelectedIntelligence(intel);
    } catch (error) {
      setFeedback({
        type: 'error',
        message: error?.message || 'Unable to load device intelligence details.',
      });
    }
  }, []);

  useEffect(() => {
    if (!initialDeviceId) return;
    handleInspectDevice(initialDeviceId).finally(() => onInitialDeviceIdHandled?.());
  }, [handleInspectDevice, initialDeviceId, onInitialDeviceIdHandled]);

  const handleResolveName = async (deviceId) => {
    setResolvingDeviceId(deviceId);
    setFeedback(null);
    try {
      const intel = await resolveDeviceName(deviceId, { forceRefresh: true });
      if (intel?.device) {
        replaceDeviceInState(intel.device);
      }
      if (selectedDevice?.device_id === deviceId || !selectedDevice) {
        setSelectedDevice(intel.device);
        setSelectedIntelligence(intel);
      }
      const detHost = intel?.detected_hostname;
      const detSrc = intel?.hostname_source;
      setFeedback({
        type: 'success',
        message: detHost
          ? `Resolved hostname '${detHost}' via ${detSrc} for ${intel.device?.ip_address}.`
          : `Completed multi-source lookup for ${intel.device?.ip_address}; no automatic hostname responded.`,
      });
    } catch (error) {
      setFeedback({
        type: 'error',
        message: error?.message || 'Multi-source name resolution failed.',
      });
    } finally {
      setResolvingDeviceId(null);
    }
  };

  const openEditName = (dev) => {
    setEditingDeviceId(dev.device_id);
    setCustomNameDraft(dev.custom_device_name || '');
  };

  const cancelEditName = () => {
    setEditingDeviceId(null);
    setCustomNameDraft('');
  };

  const handleSaveCustomName = async (event, deviceId) => {
    event.preventDefault();
    const trimmed = customNameDraft.trim();
    if (!trimmed) {
      setFeedback({
        type: 'error',
        message: 'Custom device name cannot be empty.',
      });
      return;
    }

    setSavingNameDeviceId(deviceId);
    setFeedback(null);
    try {
      const res = await saveCustomDeviceName(deviceId, trimmed);
      replaceDeviceInState(res.device);
      if (selectedDevice?.device_id === deviceId) {
        const refreshedIntel = await fetchDeviceIntelligence(deviceId);
        setSelectedIntelligence(refreshedIntel);
      }
      setEditingDeviceId(null);
      setCustomNameDraft('');
      setFeedback({
        type: 'success',
        message: res.message,
      });
    } catch (error) {
      setFeedback({
        type: 'error',
        message: error?.message || 'Failed to save custom device name.',
      });
    } finally {
      setSavingNameDeviceId(null);
    }
  };

  const handleClearCustomName = async (deviceId) => {
    setSavingNameDeviceId(deviceId);
    setFeedback(null);
    try {
      const res = await clearCustomDeviceName(deviceId);
      replaceDeviceInState(res.device);
      if (selectedDevice?.device_id === deviceId) {
        const refreshedIntel = await fetchDeviceIntelligence(deviceId);
        setSelectedIntelligence(refreshedIntel);
      }
      if (editingDeviceId === deviceId) {
        cancelEditName();
      }
      setFeedback({
        type: 'success',
        message: res.message,
      });
    } catch (error) {
      setFeedback({
        type: 'error',
        message: error?.message || 'Failed to clear custom device name.',
      });
    } finally {
      setSavingNameDeviceId(null);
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
      if (inventoryFilter === 'new' && !dev.is_newly_discovered) return false;
      if (inventoryFilter === 'router' && !(dev.source_classifications || []).includes('ROUTER_REPORTED')) return false;
      if (inventoryFilter === 'cache' && dev.detection_classification !== 'CACHE_ONLY') return false;
      if (inventoryFilter === 'historical' && !dev.is_historical) return false;
      if (searchQuery.trim()) {
        const q = searchQuery.trim().toLowerCase();
        const matchIp = dev.ip_address?.toLowerCase().includes(q);
        const matchMac = dev.mac_address?.toLowerCase().includes(q);
        const matchHost =
          dev.hostname?.toLowerCase().includes(q) ||
          dev.detected_hostname?.toLowerCase().includes(q) ||
          dev.custom_device_name?.toLowerCase().includes(q) ||
          dev.display_name?.toLowerCase().includes(q);
        const matchSrc =
          dev.discovery_source?.toLowerCase().includes(q) ||
          (dev.discovery_sources || []).some((s) => s.toLowerCase().includes(q)) ||
          (dev.available_name_sources || []).some((ns) =>
            ns.toLowerCase().includes(q)
          );
        if (!matchIp && !matchMac && !matchHost && !matchSrc) {
          return false;
        }
      }
      return true;
    });
  }, [devices, statusFilter, roleFilter, inventoryFilter, searchQuery]);

  const scope = statusData?.scope || {};
  const gateway = statusData?.gateway || {};
  const lastScan = statusData?.last_scan || null;
  const classificationCounts = statusData?.classification_counts || {};
  const summaryCards = [
    { label: 'Total devices', value: counts.total, active: statusFilter === 'all' && roleFilter === 'all' && inventoryFilter === 'all', tone: 'text-noc-white', select: () => { setStatusFilter('all'); setRoleFilter('all'); setInventoryFilter('all'); } },
    { label: 'Online', value: counts.online, active: statusFilter === 'online', tone: 'text-noc-green', select: () => setStatusFilter('online') },
    { label: 'Offline', value: counts.offline, active: statusFilter === 'offline', tone: 'text-noc-red', select: () => setStatusFilter('offline') },
    { label: 'Unknown', value: counts.unknown, active: statusFilter === 'unknown', tone: 'text-noc-blue', select: () => setStatusFilter('unknown') },
    { label: 'Router reported', value: classificationCounts.router_reported ?? devices.filter((device) => (device.source_classifications || []).includes('ROUTER_REPORTED')).length, active: inventoryFilter === 'router', tone: 'text-noc-green', select: () => { setInventoryFilter('router'); setStatusFilter('all'); } },
    { label: 'Newly discovered', value: classificationCounts.newly_discovered ?? devices.filter((device) => device.is_newly_discovered).length, active: inventoryFilter === 'new', tone: 'text-noc-blue', select: () => { setInventoryFilter('new'); setStatusFilter('all'); } },
  ];

  return (
    <main className="flex-1 min-w-0 p-3 sm:p-4 xl:p-6 space-y-5 noc-grid-bg overflow-y-auto">
      {/* Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-3">
            <h2 className="font-display text-2xl font-bold uppercase tracking-wider text-noc-white">
              Device Discovery &amp; Intelligence
            </h2>
            <span className="font-mono text-[11px] uppercase px-2 py-0.5 rounded bg-noc-card border border-noc-blue/30 text-noc-blue">
              Phase 03–04 // Multi-Source Naming
            </span>
          </div>
          <p className="text-xs text-noc-muted mt-0.5">
            Bounded local subnet asset discovery with Reverse DNS, mDNS, NetBIOS, LLMNR, authorized DHCP, and persistent manual naming.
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
              {feedback.type === 'success' ? '[UPDATED]' : '[ALERT]'}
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
            {isScanning ? 'ENHANCED SCAN IN PROGRESS...' : 'ENHANCED SCAN'}
          </button>
        </div>

        {!scope.eligible && scope.eligibility_reason && (
          <p className="font-mono text-xs text-noc-red">
            Scope Restriction: {scope.eligibility_reason}
          </p>
        )}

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

      <section className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <div data-testid="router-integration-card" className="bg-noc-card/90 border border-noc-muted/20 rounded-lg p-5 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h3 className="font-display text-sm font-bold uppercase tracking-wider text-noc-white">Router / AP Integration</h3>
              <p className="font-mono text-[11px] text-noc-muted mt-1">Authorized client list and DHCP lease sources</p>
            </div>
            <span className={`font-mono text-[10px] uppercase px-2 py-1 rounded border ${routerStatus?.status === 'connected' ? 'border-noc-green/40 text-noc-green' : 'border-noc-muted/30 text-noc-muted'}`}>
              {routerStatus?.status || 'checking'}
            </span>
          </div>
          <p className="text-xs text-noc-white" data-testid="router-integration-message">
            {routerStatus?.message || statusData?.router_integration?.message || 'Router integration is not configured.'}
          </p>
          {routerStatus?.error_detail && <p className="font-mono text-[11px] text-noc-red">{routerStatus.error_detail}</p>}
          <form onSubmit={handleSaveRouterConfig} className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 border-t border-noc-muted/15 pt-3">
            <label className="text-[11px] text-noc-muted">Adapter
              <select aria-label="Router adapter" value={routerConfig.adapter_type} onChange={(e) => setRouterConfig((p) => ({ ...p, adapter_type: e.target.value }))} className="mt-1 w-full px-2 py-1.5 rounded bg-noc-bg border border-noc-muted/30 text-noc-white font-mono text-xs">
                <option value="rest_json">Documented REST JSON</option>
                <option value="mikrotik_rest">MikroTik RouterOS REST</option>
                <option value="dhcp_json_file">DHCP JSON lease export</option>
                <option value="dnsmasq_leases">dnsmasq lease file</option>
              </select>
            </label>
            <label className="text-[11px] text-noc-muted">Display name
              <input aria-label="Router display name" value={routerConfig.display_name} onChange={(e) => setRouterConfig((p) => ({ ...p, display_name: e.target.value }))} className="mt-1 w-full px-2 py-1.5 rounded bg-noc-bg border border-noc-muted/30 text-noc-white font-mono text-xs" />
            </label>
            {['rest_json', 'mikrotik_rest'].includes(routerConfig.adapter_type) ? <>
              <label className="text-[11px] text-noc-muted sm:col-span-2">Documented client-list API URL
                <input aria-label="Router API URL" type="url" value={routerConfig.api_url} onChange={(e) => setRouterConfig((p) => ({ ...p, api_url: e.target.value }))} placeholder="https://192.168.1.1/api/clients" className="mt-1 w-full px-2 py-1.5 rounded bg-noc-bg border border-noc-muted/30 text-noc-white font-mono text-xs" />
              </label>
              <label className="text-[11px] text-noc-muted sm:col-span-2">API token or user:password
                <input aria-label="Router API token" type="password" autoComplete="new-password" value={routerConfig.api_token} onChange={(e) => setRouterConfig((p) => ({ ...p, api_token: e.target.value }))} className="mt-1 w-full px-2 py-1.5 rounded bg-noc-bg border border-noc-muted/30 text-noc-white font-mono text-xs" />
              </label>
              <label className="flex items-center gap-2 text-[11px] text-noc-muted sm:col-span-2"><input type="checkbox" checked={routerConfig.verify_tls} onChange={(e) => setRouterConfig((p) => ({ ...p, verify_tls: e.target.checked }))} className="accent-noc-blue" /> Verify TLS certificates</label>
            </> : <label className="text-[11px] text-noc-muted sm:col-span-2">Authorized lease file path
              <input aria-label="Router lease file path" value={routerConfig.leases_file_path} onChange={(e) => setRouterConfig((p) => ({ ...p, leases_file_path: e.target.value }))} placeholder="C:\\path\\to\\dnsmasq.leases" className="mt-1 w-full px-2 py-1.5 rounded bg-noc-bg border border-noc-muted/30 text-noc-white font-mono text-xs" />
            </label>}
            <label className="flex items-start gap-2 text-[11px] text-noc-muted sm:col-span-2"><input type="checkbox" checked={routerAuthorized} onChange={(e) => setRouterAuthorized(e.target.checked)} className="mt-0.5 accent-noc-blue" />I am authorized to access this router/AP client list or lease export.</label>
            <button type="submit" disabled={savingRouterConfig} className="sm:col-span-2 justify-self-start px-3 py-2 rounded bg-noc-blue/15 border border-noc-blue/40 font-mono text-xs text-noc-blue disabled:opacity-50">{savingRouterConfig ? 'CHECKING INTEGRATION...' : 'SAVE & CHECK INTEGRATION'}</button>
            <p className="sm:col-span-2 text-[10px] text-noc-muted">Tokens stay in process memory and are never returned. UniNet does not guess credentials or scrape router administration pages.</p>
          </form>
        </div>

        <div data-testid="network-visibility-diagnostics" className="bg-noc-card/90 border border-noc-muted/20 rounded-lg p-5 space-y-3">
          <div className="flex items-center justify-between gap-3">
            <h3 className="font-display text-sm font-bold uppercase tracking-wider text-noc-white">Network Visibility Diagnostics</h3>
            <span className="font-mono text-[10px] text-noc-muted">{diagnostics?.timestamp || 'Not checked'}</span>
          </div>
          {diagnostics ? <>
            <div className="grid grid-cols-2 gap-2 font-mono text-[11px]">
              <div><span className="text-noc-muted">Network:</span> <span className="text-noc-white">{diagnostics.network?.ssid || diagnostics.network?.interface_type || 'Unavailable'}</span></div>
              <div><span className="text-noc-muted">Interface:</span> <span className="text-noc-white">{diagnostics.network?.interface_name || 'Unavailable'}</span></div>
              <div><span className="text-noc-muted">IPv4 / CIDR:</span> <span className="text-noc-white">{diagnostics.network?.local_ipv4 || 'Unavailable'} / {diagnostics.network?.network_cidr || 'Unavailable'}</span></div>
              <div><span className="text-noc-muted">Gateway:</span> <span className="text-noc-white">{diagnostics.network?.default_gateway || 'Unavailable'}</span></div>
              <div className="col-span-2"><span className="text-noc-muted">IPv6:</span> <span className="text-noc-white">{diagnostics.network?.local_ipv6_addresses?.join(', ') || 'Unavailable'}</span></div>
              <div className="col-span-2"><span className="text-noc-muted">DNS:</span> <span className="text-noc-white">{diagnostics.network?.dns_servers?.join(', ') || 'Unavailable'}</span></div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 max-h-52 overflow-y-auto">
              {(diagnostics.capabilities || []).map((item) => <div key={item.key} className="bg-noc-dark/70 rounded px-2.5 py-2 font-mono text-[10px]">
                <div className="flex justify-between gap-2"><span className="text-noc-white">{item.label}</span><span className={item.available === false ? 'text-noc-red' : item.available === true ? 'text-noc-green' : 'text-noc-muted'}>{item.result}</span></div>
                <p className="text-noc-muted mt-1">{item.evidence} · {item.origin} · {item.confidence}</p>
              </div>)}
            </div>
            <div className="space-y-1 border-t border-noc-muted/15 pt-2">
              {(diagnostics.limitations || []).map((item) => <p key={item.key} className="text-[10px] text-noc-muted"><strong className="text-noc-blue">{item.label}:</strong> {item.result}</p>)}
            </div>
          </> : <p className="text-xs text-noc-muted">Diagnostics are unavailable until the Windows network service returns current observations.</p>}
        </div>
      </section>

      <section data-testid="ip-investigation-panel" className="bg-noc-card/90 border border-noc-blue/25 rounded-lg p-5 space-y-3">
        <div>
          <h3 className="font-display text-sm font-bold uppercase tracking-wider text-noc-white">Investigate IP</h3>
          <p className="font-mono text-[11px] text-noc-muted mt-1">One IPv4 target within the active subnet; no port scanning.</p>
        </div>
        <form onSubmit={handleInvestigateIp} className="flex flex-wrap items-center gap-2.5">
          <input aria-label="IP address to investigate" data-testid="investigate-ip-input" type="text" inputMode="decimal" value={investigationIp} onChange={(e) => setInvestigationIp(e.target.value)} placeholder={scope.local_ipv4 ? '192.168.1.25' : 'Active local IPv4'} className="w-52 px-3 py-2 rounded bg-noc-bg border border-noc-muted/30 text-noc-white font-mono text-xs" />
          <label className="flex items-center gap-2 text-[11px] text-noc-muted"><input type="checkbox" checked={confirmedInvestigation} onChange={(e) => setConfirmedInvestigation(e.target.checked)} className="accent-noc-blue" />I am authorized to check this IP on {scope.subnet_cidr || 'the active subnet'}.</label>
          <button type="submit" data-testid="investigate-ip-button" disabled={!confirmedInvestigation || !investigationIp || investigating || !scope.eligible} className="px-3 py-2 rounded bg-noc-blue/15 border border-noc-blue/40 font-mono text-xs text-noc-blue disabled:opacity-40">{investigating ? 'INVESTIGATING...' : 'INVESTIGATE IP'}</button>
        </form>
        {investigation && <div data-testid="investigation-result" className="bg-noc-dark/70 border border-noc-muted/20 rounded p-3 space-y-2">
          <div className="flex flex-wrap items-center gap-2"><strong className="font-mono text-sm text-noc-white">{investigation.target_ip}</strong><StatusBadge status={investigation.status} />{(investigation.source_classifications || []).map((value) => <ClassificationBadge key={value} value={value} />)}</div>
          <p className="text-xs text-noc-muted">{investigation.status_explanation}</p>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px] font-mono text-noc-muted">
            <p>MAC: <span className="text-noc-white">{investigation.mac_address || 'Unavailable'}</span> · Hostname: <span className="text-noc-white">{investigation.hostname || 'Unavailable'}</span></p>
            <p>Sources: <span className="text-noc-white">{investigation.detection_sources?.join(', ') || 'None'}</span></p>
            <p>Last observation: <span className="text-noc-white">{investigation.last_observation_at || 'No current observation'}</span></p>
            <p>Failed checks: <span className="text-noc-white">{investigation.failed_checks?.join(', ') || 'None'}</span></p>
          </div>
          {(investigation.visibility_limitations || []).map((line) => <p key={line} className="text-[10px] text-noc-muted">{line}</p>)}
          {(investigation.suggested_next_steps || []).map((line) => <p key={line} className="text-[10px] text-noc-blue">Next: {line}</p>)}
        </div>}
      </section>

      {/* Summary Counts, Search, & Filter Toolbar */}
      <section className="bg-noc-card/90 border border-noc-muted/20 rounded-lg p-3 sm:p-5 space-y-4">
        <div data-testid="summary-counts" className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 gap-2">
          {summaryCards.map((card) => (
            <button
              key={card.label}
              type="button"
              onClick={card.select}
              className={`min-w-0 rounded border px-3 py-2.5 text-left transition-colors ${card.active ? 'bg-noc-blue/15 border-noc-blue/60' : 'bg-noc-dark border-noc-muted/20 hover:border-noc-blue/40'}`}
            >
              <span className="block truncate font-display text-[10px] uppercase tracking-wider text-noc-muted">{card.label}</span>
              <strong className={`mt-1 block font-mono text-lg ${card.tone}`}>{card.value ?? 0}</strong>
            </button>
          ))}
        </div>

        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setRoleFilter((prev) => (prev === 'gateway' ? 'all' : 'gateway'))}
              className={`px-3 py-1.5 rounded border font-mono text-[11px] cursor-pointer ${roleFilter === 'gateway' ? 'bg-noc-blue/20 border-noc-blue text-noc-white' : 'bg-noc-dark border-noc-muted/25 text-noc-muted hover:text-noc-white'}`}
            >
              GATEWAY ONLY
            </button>
            <select
              aria-label="Device source filter"
              data-testid="device-source-filter"
              value={inventoryFilter}
              onChange={(e) => setInventoryFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded bg-noc-dark border border-noc-muted/25 font-mono text-[11px] text-noc-white"
            >
              <option value="all">ALL DEVICES</option>
              <option value="new">NEWLY DISCOVERED</option>
              <option value="router">ROUTER REPORTED</option>
              <option value="cache">CACHE ONLY</option>
              <option value="historical">HISTORICAL</option>
            </select>
          </div>

          <div className="w-full md:w-72">
            <input
              type="search"
              data-testid="device-search-input"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter IP, MAC, name, source..."
              className="w-full px-3 py-1.5 rounded bg-noc-bg border border-noc-muted/30 focus:border-noc-blue focus:outline-none font-mono text-xs text-noc-white"
            />
          </div>
        </div>

        {/* Device Inventory Table */}
        <div className="overflow-visible md:overflow-x-auto" data-testid="device-inventory-table">
          {filteredDevices.length === 0 ? (
            <div className="py-10 text-center font-mono text-xs text-noc-muted bg-noc-dark/60 rounded border border-noc-muted/15">
              {devices.length === 0
                ? 'No discovered devices recorded for this network profile yet. Confirm authorization above and click START DISCOVERY.'
                : 'No inventoried devices match the active search/filter criteria.'}
            </div>
          ) : (
            <table className="block w-full text-left border-collapse md:table">
              <thead className="hidden md:table-header-group">
                <tr className="border-b border-noc-muted/20 font-display text-xs uppercase tracking-wider text-noc-muted">
                  <th className="py-2.5 px-3">Role / IPv4</th>
                  <th className="py-2.5 px-3">Device Name &amp; Source</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3">Discovery Sources</th>
                  <th className="py-2.5 px-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="block md:table-row-group md:divide-y md:divide-noc-muted/15 text-xs">
                {filteredDevices.map((dev) => {
                  const detectedHost = dev.detected_hostname ?? dev.hostname ?? null;
                  const customName = dev.custom_device_name ?? null;
                  const displayName =
                    dev.display_name ?? customName ?? detectedHost ?? null;
                  const effectiveSource =
                    dev.effective_name_source ??
                    (customName
                      ? 'Manual'
                      : dev.hostname_source || (detectedHost ? 'Reverse DNS' : null));
                  const isEditingThis = editingDeviceId === dev.device_id;
                  const isResolvingThis = resolvingDeviceId === dev.device_id;
                  const isSavingThis = savingNameDeviceId === dev.device_id;

                  return (
                    <tr
                      key={dev.device_id}
                      data-testid={`device-row-${dev.ip_address}`}
                      className={`mb-2 block rounded border border-noc-muted/15 px-2 py-1 transition-colors md:mb-0 md:table-row md:rounded-none md:border-0 md:px-0 md:py-0 md:hover:bg-noc-dark/70 ${
                        dev.is_gateway ? 'bg-noc-blue/5' : ''
                      }`}
                    >
                      {/* Role / IPv4 */}
                      <td className="block py-2 px-2 align-top md:table-cell md:py-3 md:px-3">
                        <span className="mb-1 block font-display text-[10px] uppercase tracking-wider text-noc-muted md:hidden">Device / IPv4</span>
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
                          {dev.is_historical && <ClassificationBadge value="HISTORICAL" />}
                          {dev.is_newly_discovered && <span className="font-mono text-[10px] uppercase px-1.5 py-0.5 rounded border border-noc-green/40 bg-noc-green/10 text-noc-green">NEW</span>}
                        </div>
                        {dev.previous_ip && (
                          <span className="block font-mono text-[10px] text-noc-muted mt-0.5">
                            Prev IP: {dev.previous_ip}
                          </span>
                        )}
                      </td>

                      {/* Device Name (Manual priority over Detected) & Inline Editor */}
                      <td className="block py-2 px-2 align-top md:table-cell md:py-3 md:px-3 md:min-w-[190px]">
                        <span className="mb-1 block font-display text-[10px] uppercase tracking-wider text-noc-muted md:hidden">Device name</span>
                        <div className="flex flex-wrap items-center gap-1.5">
                          {displayName ? (
                            <span className="font-sans font-semibold text-noc-white">
                              {displayName}
                            </span>
                          ) : (
                            <span className="font-mono italic text-noc-muted">
                              Unnamed Device
                            </span>
                          )}
                          {effectiveSource && (
                            <NameSourceBadge source={effectiveSource} />
                          )}
                        </div>

                        {customName && (
                          <div className="font-mono text-[10px] text-noc-green mt-0.5">
                            Custom Name: {customName}
                          </div>
                        )}

                        <details className="mt-1.5 text-[10px] font-mono text-noc-muted">
                          <summary className="w-fit cursor-pointer text-noc-blue hover:text-noc-white">More device details</summary>
                          <div className="mt-2 grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-1 rounded bg-noc-bg/70 p-2">
                            <span>Detected hostname: <strong className="font-normal text-noc-white">{detectedHost || 'Unavailable'}</strong>{dev.hostname_source ? ` via ${dev.hostname_source}` : ''}</span>
                            <span>MAC: <strong className="font-normal text-noc-white">{dev.mac_address || 'Unavailable'}</strong>{dev.is_randomized_mac ? ' · LOCAL / RANDOMIZED (INFERRED)' : ''}</span>
                            <span>Type: <strong className="font-normal text-noc-white">{dev.device_type || 'Unclassified'}</strong>{dev.device_type_origin ? ` · ${dev.device_type_origin}` : ''}</span>
                            <span>OS: <strong className="font-normal text-noc-white">{dev.operating_system || 'Unavailable'}</strong></span>
                            <span>Network / interface: <strong className="font-normal text-noc-white">{dev.network_profile_id || 'Unavailable'} / {dev.interface_name || 'Unavailable'}</strong></span>
                            <span>First seen: <strong className="font-normal text-noc-white">{dev.first_seen_at || 'Unavailable'}</strong></span>
                            <span>Last seen: <strong className="font-normal text-noc-white">{dev.last_seen_at || 'Unavailable'}</strong></span>
                            {dev.relationships?.map((rel, index) => <span key={`${rel.relationship_type || rel.label}-${index}`}>Relationship: <strong className="font-normal text-noc-white">{rel.label}</strong> · {rel.origin || 'unknown'} · {rel.confidence || 'unknown'}</span>)}
                          </div>
                        </details>

                        {isEditingThis && (
                          <form
                            onSubmit={(e) => handleSaveCustomName(e, dev.device_id)}
                            className="mt-2 flex flex-wrap items-center gap-1.5"
                          >
                            <input
                              type="text"
                              data-testid={`custom-name-input-${dev.device_id}`}
                              value={customNameDraft}
                              onChange={(e) => setCustomNameDraft(e.target.value)}
                              placeholder="Enter custom device name"
                              maxLength={64}
                              className="px-2 py-1 rounded bg-noc-bg border border-noc-blue/50 focus:outline-none font-sans text-xs text-noc-white w-40"
                            />
                            <button
                              type="submit"
                              data-testid={`save-name-btn-${dev.device_id}`}
                              disabled={isSavingThis}
                              className="px-2 py-1 rounded bg-noc-green/20 border border-noc-green/50 font-mono text-[10px] text-noc-green cursor-pointer"
                            >
                              SAVE
                            </button>
                            <button
                              type="button"
                              onClick={cancelEditName}
                              className="px-2 py-1 rounded bg-noc-bg border border-noc-muted/30 font-mono text-[10px] text-noc-muted cursor-pointer"
                            >
                              CANCEL
                            </button>
                          </form>
                        )}
                      </td>

                      {/* Status */}
                      <td className="block py-2 px-2 align-top md:table-cell md:py-3 md:px-3">
                        <span className="mb-1 block font-display text-[10px] uppercase tracking-wider text-noc-muted md:hidden">Status</span>
                        <StatusBadge status={dev.status} />
                      </td>

                      {/* Discovery Sources */}
                      <td className="block py-2 px-2 align-top md:table-cell md:py-3 md:px-3">
                        <span className="mb-1 block font-display text-[10px] uppercase tracking-wider text-noc-muted md:hidden">Evidence sources</span>
                        <div className="flex flex-wrap gap-1">
                          {(dev.discovery_sources?.length
                            ? dev.discovery_sources
                            : [dev.discovery_source]
                          ).map((src) => (
                            <DiscoverySourceBadge key={src} source={src} />
                          ))}
                        </div>
                        <div className="flex flex-wrap gap-1 mt-1">
                          {(dev.source_classifications || [dev.detection_classification]).filter(Boolean).map((sourceClass) => (
                            <ClassificationBadge key={sourceClass} value={sourceClass} />
                          ))}
                        </div>
                        {dev.device_type && <span className="block mt-1 font-mono text-[10px] text-noc-blue">{dev.device_type} · {dev.device_type_origin}</span>}
                        {dev.relationships?.length > 0 && <span className="block mt-1 font-mono text-[10px] text-noc-muted">{dev.relationships.slice(0, 2).map((rel) => rel.label).join(' · ')}</span>}
                      </td>

                      {/* Actions (INSPECT kept first for Phase 03 test compatibility) */}
                      <td className="block py-2 px-2 align-top md:table-cell md:py-3 md:px-3 md:text-right">
                        <span className="mb-1 block font-display text-[10px] uppercase tracking-wider text-noc-muted md:hidden">Actions</span>
                        <div className="inline-flex flex-wrap justify-start gap-1.5 md:justify-end">
                          <button
                            type="button"
                            onClick={() => handleInspectDevice(dev.device_id)}
                            className="px-2.5 py-1 rounded bg-noc-dark hover:bg-noc-bg border border-noc-muted/30 font-mono text-[11px] text-noc-blue cursor-pointer"
                          >
                            INSPECT
                          </button>
                          <button
                            type="button"
                            data-testid={`resolve-name-btn-${dev.device_id}`}
                            onClick={() => handleResolveName(dev.device_id)}
                            disabled={isResolvingThis}
                            className="px-2.5 py-1 rounded bg-noc-dark hover:bg-noc-bg border border-noc-blue/40 font-mono text-[11px] text-noc-white disabled:opacity-50 cursor-pointer"
                          >
                            {isResolvingThis ? 'RESOLVING...' : 'RESOLVE NAME'}
                          </button>
                          <button
                            type="button"
                            data-testid={`edit-name-btn-${dev.device_id}`}
                            onClick={() => openEditName(dev)}
                            className="px-2.5 py-1 rounded bg-noc-dark hover:bg-noc-bg border border-noc-green/40 font-mono text-[11px] text-noc-green cursor-pointer"
                          >
                            {customName ? 'EDIT NAME' : 'NAME'}
                          </button>
                          {customName && (
                            <button
                              type="button"
                              data-testid={`clear-name-btn-${dev.device_id}`}
                              onClick={() => handleClearCustomName(dev.device_id)}
                              disabled={isSavingThis}
                              className="px-2 py-1 rounded bg-noc-red/10 hover:bg-noc-red/20 border border-noc-red/40 font-mono text-[11px] text-noc-red cursor-pointer"
                            >
                              CLEAR
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </section>

      {/* Device Intelligence Detail Panel */}
      {selectedDevice && (
        <section
          data-testid="device-detail-panel"
          className="bg-noc-dark border border-noc-blue/40 rounded-lg p-5 space-y-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-noc-card">
            <div>
              <div className="flex flex-wrap items-center gap-2.5">
                <h3 className="font-display text-base font-bold uppercase tracking-wider text-noc-white">
                  Device Intelligence —{' '}
                  {selectedDevice.display_name || selectedDevice.ip_address}
                </h3>
                {selectedDevice.effective_name_source && (
                  <NameSourceBadge source={selectedDevice.effective_name_source} />
                )}
              </div>
              <p className="font-mono text-[11px] text-noc-muted mt-0.5">
                Record ID: {selectedDevice.device_id} • IPv4: {selectedDevice.ip_address}{' '}
                • Interface: {selectedDevice.interface_name}
              </p>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => handleResolveName(selectedDevice.device_id)}
                disabled={resolvingDeviceId === selectedDevice.device_id}
                className="px-3 py-1.5 rounded bg-noc-card hover:bg-noc-bg border border-noc-blue/40 font-mono text-xs text-noc-blue disabled:opacity-50 cursor-pointer"
              >
                {resolvingDeviceId === selectedDevice.device_id
                  ? 'RESOLVING...'
                  : 'RE-RUN NAME RESOLUTION'}
              </button>
              <button
                type="button"
                onClick={() => {
                  setSelectedDevice(null);
                  setSelectedIntelligence(null);
                }}
                className="font-mono text-xs text-noc-muted hover:text-noc-white px-2 py-1 cursor-pointer"
              >
                CLOSE
              </button>
            </div>
          </div>

          {/* Primary Intelligence Attributes */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 font-mono text-xs bg-noc-bg/60 border border-noc-card rounded p-3.5">
            <div>
              <span className="text-noc-muted block text-[11px]">Custom Name (Manual):</span>
              <span className="text-noc-white">
                {selectedDevice.custom_device_name || 'Not Set'}
              </span>
            </div>
            <div>
              <span className="text-noc-muted block text-[11px]">Detected Hostname:</span>
              <span className="text-noc-white">
                {selectedDevice.detected_hostname ||
                  selectedDevice.hostname ||
                  'Unavailable'}
              </span>
            </div>
            <div>
              <span className="text-noc-muted block text-[11px]">
                Hostname Source &amp; Confidence:
              </span>
              <span className="text-noc-white">
                {selectedDevice.hostname_source || 'None'} (
                {selectedDevice.hostname_confidence || 'none'})
              </span>
            </div>
            <div>
              <span className="text-noc-muted block text-[11px]">
                Last Name Resolution:
              </span>
              <span className="text-noc-white">
                {selectedDevice.last_hostname_resolution_at || 'Not yet probed'}
              </span>
            </div>
            <div>
              <span className="text-noc-muted block text-[11px]">MAC Origin:</span>
              <span className="text-noc-white uppercase">
                {selectedDevice.mac_origin} ({selectedDevice.mac_address || 'Unavailable'})
              </span>
            </div>
            <div>
              <span className="text-noc-muted block text-[11px]">
                Available Name Sources:
              </span>
              <div className="flex flex-wrap gap-1 mt-1">
                {selectedDevice.available_name_sources?.length > 0 ? (
                  selectedDevice.available_name_sources.map((src) => (
                    <NameSourceBadge key={src} source={src} />
                  ))
                ) : (
                  <span className="text-noc-muted italic">None</span>
                )}
              </div>
            </div>
            <div className="sm:col-span-2">
              <span className="text-noc-muted block text-[11px]">
                Authorized DHCP Integration:
              </span>
              <span className="text-noc-white text-[11px]">
                {selectedIntelligence?.dhcp_integration?.detail ||
                  'Unconfigured (router credentials are never guessed or scraped)'}
              </span>
            </div>
          </div>

          {/* Multi-Source Name Candidates (when multiple sources return names) */}
          {selectedIntelligence?.name_candidates?.length > 0 && (
            <div className="space-y-1.5">
              <h4 className="font-display text-xs uppercase tracking-wider text-noc-muted">
                Observed Name Candidates by Source
              </h4>
              <div className="flex flex-wrap gap-2">
                {selectedIntelligence.name_candidates.map((cand) => (
                  <div
                    key={`${cand.source}-${cand.hostname}`}
                    className="px-3 py-1.5 rounded bg-noc-card/80 border border-noc-muted/25 font-mono text-xs flex items-center gap-2"
                  >
                    <NameSourceBadge source={cand.source} />
                    <span className="text-noc-white">{cand.hostname}</span>
                    <span className="text-[10px] text-noc-muted uppercase">
                      ({cand.confidence})
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Per-Method Resolution Attempts Audit */}
          {selectedIntelligence?.resolution_attempts?.length > 0 && (
            <div className="space-y-2">
              <h4 className="font-display text-xs uppercase tracking-wider text-noc-muted">
                Multi-Source Resolution Audit (Priority Order)
              </h4>
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-2.5">
                {selectedIntelligence.resolution_attempts.map((att) => (
                  <div
                    key={att.source}
                    className="bg-noc-card/60 border border-noc-muted/20 rounded p-2.5 font-mono text-[11px] space-y-1"
                  >
                    <div className="flex items-center justify-between gap-1">
                      <NameSourceBadge source={att.source} />
                      <span
                        className={`uppercase text-[10px] ${
                          att.status === 'resolved'
                            ? 'text-noc-green'
                            : 'text-noc-muted'
                        }`}
                      >
                        {att.status}
                      </span>
                    </div>
                    <div className="text-noc-white truncate">
                      {att.hostname || 'No hostname'}
                    </div>
                    <div className="text-[10px] text-noc-muted">
                      {att.duration_ms} ms
                      {att.detail ? ` • ${att.detail}` : ''}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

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
