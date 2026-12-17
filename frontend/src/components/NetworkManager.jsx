import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  connectWifiNetwork,
  disconnectWifiNetwork,
  fetchCurrentNetwork,
  fetchNetworkInterfaces,
  fetchWifiNetworks,
} from '../services/api';

const NETWORK_POLL_MS = Number(import.meta.env.VITE_NETWORK_POLL_MS) || 10000;

function SignalBars({ percent = 0 }) {
  const safePercent = Math.max(0, Math.min(100, Number(percent) || 0));
  const activeBars =
    safePercent >= 75 ? 4 : safePercent >= 50 ? 3 : safePercent >= 25 ? 2 : safePercent > 0 ? 1 : 0;

  const activeColor =
    safePercent >= 70
      ? 'bg-noc-green'
      : safePercent >= 40
        ? 'bg-noc-blue'
        : 'bg-noc-red';

  const heights = ['h-1.5', 'h-2.5', 'h-3.5', 'h-4'];

  return (
    <div
      className="inline-flex items-end gap-0.5 h-4"
      aria-label={`Signal strength ${safePercent}%`}
    >
      {heights.map((heightClass, index) => (
        <span
          key={heightClass}
          className={`w-1 rounded-xs transition-colors ${heightClass} ${
            index < activeBars ? activeColor : 'bg-noc-muted/25'
          }`}
        />
      ))}
    </div>
  );
}

function SecurityBadge({ security, isOpen }) {
  if (isOpen) {
    return (
      <span className="font-mono text-[10px] uppercase px-2 py-0.5 rounded border border-noc-red/40 bg-noc-red/10 text-noc-red">
        OPEN / UNENCRYPTED
      </span>
    );
  }
  return (
    <span className="font-mono text-[10px] uppercase px-2 py-0.5 rounded border border-noc-muted/30 bg-noc-bg text-noc-white">
      {security || 'SECURED'}
    </span>
  );
}

export default function NetworkManager() {
  const [currentNet, setCurrentNet] = useState(null);
  const [wifiState, setWifiState] = useState({
    wifi_available: true,
    interface_name: null,
    connected_ssid: null,
    count: 0,
    networks: [],
    warning: null,
  });
  const [interfacesState, setInterfacesState] = useState({
    total_count: 0,
    active_ethernet_count: 0,
    ethernet_connected: false,
    interfaces: [],
  });

  const [isInitialLoading, setIsInitialLoading] = useState(true);
  const [isRefreshingCurrent, setIsRefreshingCurrent] = useState(false);
  const [isScanningWifi, setIsScanningWifi] = useState(false);
  const [pendingActionSsid, setPendingActionSsid] = useState(null);
  const [isDisconnecting, setIsDisconnecting] = useState(false);

  // Inline credential prompt state (cleared immediately after submit/cancel)
  const [selectedSsidForAuth, setSelectedSsidForAuth] = useState(null);
  const [passwordInput, setPasswordInput] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  // User notifications
  const [feedback, setFeedback] = useState(null); // { type: 'success' | 'error', message: string }
  const [switchBanner, setSwitchBanner] = useState(null); // { summary: string, detectedAt: string }

  const lastSeenFingerprintRef = useRef(null);
  const lastSeenSwitchIdRef = useRef(null);

  const applyCurrentNetworkUpdate = useCallback((currentPayload) => {
    setCurrentNet(currentPayload);

    const prevFp = lastSeenFingerprintRef.current;
    const nextFp = currentPayload?.fingerprint || null;

    if (currentPayload?.network_switched && currentPayload?.latest_switch_event) {
      const evt = currentPayload.latest_switch_event;
      lastSeenSwitchIdRef.current = evt.id ?? evt.detected_at;
      setSwitchBanner({
        summary: evt.summary,
        detectedAt: evt.detected_at,
      });
    } else if (prevFp !== null && nextFp !== null && prevFp !== nextFp) {
      const targetDesc = currentPayload.connected
        ? `${currentPayload.connection_type} (${currentPayload.ssid || currentPayload.interface_name || 'Active Link'})`
        : 'Disconnected';
      setSwitchBanner({
        summary: `Network change detected: active connection is now ${targetDesc}.`,
        detectedAt: currentPayload.timestamp || new Date().toISOString(),
      });
    }

    if (nextFp !== null) {
      lastSeenFingerprintRef.current = nextFp;
    }
  }, []);

  const loadCurrentAndInterfaces = useCallback(
    async (signal) => {
      setIsRefreshingCurrent(true);
      try {
        const [curr, ifaces] = await Promise.all([
          fetchCurrentNetwork(signal),
          fetchNetworkInterfaces(signal),
        ]);
        applyCurrentNetworkUpdate(curr);
        setInterfacesState(ifaces);
      } catch (error) {
        if (error?.name === 'AbortError') {
          return;
        }
        setFeedback({
          type: 'error',
          message: error?.message || 'Unable to query Windows network status.',
        });
      } finally {
        setIsRefreshingCurrent(false);
      }
    },
    [applyCurrentNetworkUpdate]
  );

  const scanWifiNetworks = useCallback(async (signal) => {
    setIsScanningWifi(true);
    try {
      const wifi = await fetchWifiNetworks(signal);
      setWifiState(wifi);
    } catch (error) {
      if (error?.name === 'AbortError') {
        return;
      }
      setFeedback({
        type: 'error',
        message: error?.message || 'Unable to scan available Wi-Fi networks.',
      });
    } finally {
      setIsScanningWifi(false);
    }
  }, []);

  const refreshAll = useCallback(
    async (signal) => {
      await Promise.all([
        loadCurrentAndInterfaces(signal),
        scanWifiNetworks(signal),
      ]);
      setIsInitialLoading(false);
    },
    [loadCurrentAndInterfaces, scanWifiNetworks]
  );

  useEffect(() => {
    const controller = new AbortController();
    refreshAll(controller.signal);

    // Poll current network status to detect external OS network switches
    const pollTimer = setInterval(() => {
      loadCurrentAndInterfaces(controller.signal);
    }, NETWORK_POLL_MS);

    const handleBrowserNetEvent = () => {
      loadCurrentAndInterfaces(controller.signal);
    };
    window.addEventListener('online', handleBrowserNetEvent);
    window.addEventListener('offline', handleBrowserNetEvent);

    return () => {
      controller.abort();
      clearInterval(pollTimer);
      window.removeEventListener('online', handleBrowserNetEvent);
      window.removeEventListener('offline', handleBrowserNetEvent);
    };
  }, [refreshAll, loadCurrentAndInterfaces]);

  const closePasswordPrompt = () => {
    setSelectedSsidForAuth(null);
    setPasswordInput('');
    setShowPassword(false);
  };

  const executeConnect = async ({
    ssid,
    password = null,
    security = null,
    useSavedProfile = false,
  }) => {
    setPendingActionSsid(ssid);
    setFeedback(null);
    try {
      const result = await connectWifiNetwork({
        ssid,
        password,
        security,
        useSavedProfile,
        interfaceName: wifiState.interface_name || undefined,
      });
      closePasswordPrompt();
      setFeedback({
        type: 'success',
        message: result.message || `Connected to '${ssid}'.`,
      });
      await refreshAll();
    } catch (error) {
      setPasswordInput('');
      setFeedback({
        type: 'error',
        message: error?.message || `Failed to connect to '${ssid}'.`,
      });
    } finally {
      setPendingActionSsid(null);
    }
  };

  const handleConnectClick = (network) => {
    if (network.is_open) {
      executeConnect({
        ssid: network.ssid,
        security: 'Open',
        useSavedProfile: false,
      });
      return;
    }

    if (network.has_saved_profile) {
      executeConnect({
        ssid: network.ssid,
        security: network.security,
        useSavedProfile: true,
      });
      return;
    }

    setSelectedSsidForAuth(network.ssid);
    setPasswordInput('');
    setShowPassword(false);
    setFeedback(null);
  };

  const handlePasswordSubmit = (event, network) => {
    event.preventDefault();
    if (passwordInput.length < 8 || passwordInput.length > 63) {
      setFeedback({
        type: 'error',
        message: 'Wi-Fi password must be between 8 and 63 characters.',
      });
      return;
    }
    const transientPassword = passwordInput;
    setPasswordInput('');
    executeConnect({
      ssid: network.ssid,
      password: transientPassword,
      security: network.security,
      useSavedProfile: false,
    });
  };

  const handleDisconnect = async () => {
    setIsDisconnecting(true);
    setFeedback(null);
    try {
      const targetInterface =
        (currentNet?.connection_type === 'Wi-Fi' && currentNet?.interface_name) ||
        wifiState.interface_name ||
        null;
      const result = await disconnectWifiNetwork({
        interfaceName: targetInterface,
      });
      setFeedback({
        type: 'success',
        message: result.message || 'Disconnected from Wi-Fi network.',
      });
      await refreshAll();
    } catch (error) {
      setFeedback({
        type: 'error',
        message: error?.message || 'Failed to disconnect from Wi-Fi.',
      });
    } finally {
      setIsDisconnecting(false);
    }
  };

  const ethernetInterfaces = (interfacesState.interfaces || []).filter(
    (iface) => iface.interface_type === 'Ethernet'
  );

  const isConnected = Boolean(currentNet?.connected);

  return (
    <main className="flex-1 p-6 space-y-6 noc-grid-bg overflow-y-auto">
      {/* Header Bar */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-3">
            <h2 className="font-display text-2xl font-bold uppercase tracking-wider text-noc-white">
              Network Connection Manager
            </h2>
            <span className="font-mono text-[11px] uppercase px-2 py-0.5 rounded bg-noc-card border border-noc-blue/30 text-noc-blue">
              Phase 01 // Windows Host Link
            </span>
          </div>
          <p className="text-xs text-noc-muted mt-0.5">
            Inspect active IPv4 routing, Ethernet links, and manage legitimate Windows Wi-Fi connections.
          </p>
        </div>

        <button
          type="button"
          onClick={() => refreshAll()}
          disabled={isRefreshingCurrent || isScanningWifi}
          className="px-3.5 py-2 rounded bg-noc-card hover:bg-noc-card/80 border border-noc-blue/40 font-mono text-xs text-noc-white transition-colors disabled:opacity-50 cursor-pointer"
        >
          {isRefreshingCurrent || isScanningWifi ? 'SYNCING TELEMETRY...' : 'REFRESH ALL'}
        </button>
      </div>

      {/* Network Switching Detection Banner */}
      {switchBanner && (
        <div
          role="status"
          data-testid="network-switch-banner"
          className="bg-noc-dark border border-noc-blue/50 shadow-glow-blue rounded-lg px-4 py-3 flex flex-wrap items-center justify-between gap-3"
        >
          <div className="flex items-center gap-2.5">
            <span className="h-2.5 w-2.5 rounded-full bg-noc-blue animate-pulse" />
            <div className="text-xs sm:text-sm text-noc-white">
              <span className="font-mono font-semibold text-noc-blue mr-2">
                [NETWORK SWITCH DETECTED]
              </span>
              <span>{switchBanner.summary}</span>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setSwitchBanner(null)}
            className="font-mono text-xs text-noc-muted hover:text-noc-white cursor-pointer"
          >
            DISMISS
          </button>
        </div>
      )}

      {/* Action Success / Error Banner */}
      {feedback && (
        <div
          role="alert"
          data-testid="network-action-alert"
          className={`bg-noc-dark border rounded-lg px-4 py-3 flex flex-wrap items-center justify-between gap-3 ${
            feedback.type === 'success'
              ? 'border-noc-green/50 shadow-glow-green'
              : 'border-noc-red/50 shadow-glow-red'
          }`}
        >
          <div className="flex items-center gap-2.5">
            <span
              className={`h-2.5 w-2.5 rounded-full ${
                feedback.type === 'success' ? 'bg-noc-green' : 'bg-noc-red'
              }`}
            />
            <p className="text-xs sm:text-sm text-noc-white">
              <span
                className={`font-mono font-semibold mr-2 ${
                  feedback.type === 'success' ? 'text-noc-green' : 'text-noc-red'
                }`}
              >
                {feedback.type === 'success' ? '[CONNECTED]' : '[ERROR]'}
              </span>
              {feedback.message}
            </p>
          </div>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            className="font-mono text-xs text-noc-muted hover:text-noc-white cursor-pointer"
          >
            DISMISS
          </button>
        </div>
      )}

      {/* Top Grid: Current Connection + Ethernet Detection */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* Current Connection Card */}
        <section
          data-testid="current-connection-card"
          className="xl:col-span-2 bg-noc-card/90 border border-noc-muted/20 rounded-lg p-5 flex flex-col justify-between gap-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-noc-muted/15">
            <div>
              <h3 className="font-display text-base font-bold uppercase tracking-wider text-noc-white">
                Current Network Connection
              </h3>
              <p className="text-xs text-noc-muted">
                Primary active host interface and IPv4 routing configuration
              </p>
            </div>

            <div className="flex items-center gap-2">
              <span className="font-mono text-[11px] uppercase px-2.5 py-1 rounded bg-noc-dark border border-noc-blue/30 text-noc-blue">
                {currentNet?.connection_type || 'NONE'}
              </span>
              <span
                data-testid="current-connection-status"
                className={`inline-flex items-center gap-1.5 font-mono text-[11px] uppercase px-2.5 py-1 rounded border ${
                  isConnected
                    ? 'border-noc-green/40 bg-noc-green/10 text-noc-green'
                    : 'border-noc-red/40 bg-noc-red/10 text-noc-red'
                }`}
              >
                <span
                  className={`h-2 w-2 rounded-full ${
                    isConnected ? 'bg-noc-green shadow-glow-green' : 'bg-noc-red'
                  }`}
                />
                {isInitialLoading
                  ? 'LOADING...'
                  : isConnected
                    ? 'CONNECTED'
                    : 'DISCONNECTED'}
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
            <div className="bg-noc-dark/80 border border-noc-muted/15 rounded p-3.5">
              <span className="font-display text-xs uppercase tracking-wider text-noc-muted">
                Connected SSID / Link
              </span>
              <p className="font-mono text-base font-semibold text-noc-white mt-1 truncate">
                {currentNet?.connection_type === 'Wi-Fi'
                  ? currentNet?.ssid || 'Unknown SSID'
                  : currentNet?.connection_type === 'Ethernet'
                    ? 'Wired Ethernet Link'
                    : 'Not Connected'}
              </p>
              {currentNet?.connection_type === 'Wi-Fi' && (
                <div className="flex items-center gap-2 mt-1.5 font-mono text-[11px] text-noc-muted">
                  <SignalBars percent={currentNet?.signal_percent || 0} />
                  <span>{currentNet?.signal_percent ?? '--'}%</span>
                  {currentNet?.band && <span>• {currentNet.band}</span>}
                </div>
              )}
            </div>

            <div className="bg-noc-dark/80 border border-noc-muted/15 rounded p-3.5">
              <span className="font-display text-xs uppercase tracking-wider text-noc-muted">
                Local IPv4 Address
              </span>
              <p className="font-mono text-base font-semibold text-noc-white mt-1">
                {currentNet?.ipv4_address || '—'}
              </p>
              <p className="font-mono text-[11px] text-noc-muted mt-1">
                Mask: {currentNet?.subnet_mask || '—'}
              </p>
            </div>

            <div className="bg-noc-dark/80 border border-noc-muted/15 rounded p-3.5">
              <span className="font-display text-xs uppercase tracking-wider text-noc-muted">
                Default Gateway
              </span>
              <p className="font-mono text-base font-semibold text-noc-white mt-1">
                {currentNet?.default_gateway || '—'}
              </p>
              <p className="font-mono text-[11px] text-noc-muted mt-1">
                Type: {currentNet?.connection_type || 'None'}
              </p>
            </div>

            <div className="bg-noc-dark/80 border border-noc-muted/15 rounded p-3.5">
              <span className="font-display text-xs uppercase tracking-wider text-noc-muted">
                DNS Servers
              </span>
              <p className="font-mono text-sm font-medium text-noc-white mt-1 break-all">
                {currentNet?.dns_servers?.length
                  ? currentNet.dns_servers.join(', ')
                  : '—'}
              </p>
            </div>

            <div className="bg-noc-dark/80 border border-noc-muted/15 rounded p-3.5 sm:col-span-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-display text-xs uppercase tracking-wider text-noc-muted">
                    Network Interface
                  </span>
                  <p className="font-mono text-sm font-semibold text-noc-white mt-1">
                    {currentNet?.interface_name || 'No active interface'}
                  </p>
                  <p className="text-xs text-noc-muted mt-0.5">
                    {currentNet?.adapter_description || 'Awaiting active network link'}
                  </p>
                </div>

                {isConnected && currentNet?.connection_type === 'Wi-Fi' && (
                  <button
                    type="button"
                    data-testid="current-disconnect-btn"
                    onClick={handleDisconnect}
                    disabled={isDisconnecting}
                    className="px-3.5 py-2 rounded bg-noc-red/15 hover:bg-noc-red/25 border border-noc-red/50 font-mono text-xs font-medium text-noc-red transition-colors disabled:opacity-50 cursor-pointer"
                  >
                    {isDisconnecting ? 'DISCONNECTING...' : 'DISCONNECT WI-FI'}
                  </button>
                )}
              </div>
            </div>
          </div>
        </section>

        {/* Ethernet Detection Panel */}
        <section
          data-testid="ethernet-panel"
          className="bg-noc-card/90 border border-noc-muted/20 rounded-lg p-5 flex flex-col justify-between"
        >
          <div>
            <div className="flex items-center justify-between gap-2 pb-3 mb-3 border-b border-noc-muted/15">
              <div>
                <h3 className="font-display text-base font-bold uppercase tracking-wider text-noc-white">
                  Ethernet Detection
                </h3>
                <p className="text-xs text-noc-muted">Wired &amp; bridge adapter status</p>
              </div>
              <span
                className={`font-mono text-[10px] uppercase px-2 py-1 rounded border ${
                  interfacesState.ethernet_connected
                    ? 'border-noc-green/40 bg-noc-green/10 text-noc-green'
                    : 'border-noc-muted/25 bg-noc-dark text-noc-muted'
                }`}
              >
                {interfacesState.active_ethernet_count} ACTIVE
              </span>
            </div>

            {ethernetInterfaces.length === 0 ? (
              <p className="text-xs text-noc-muted py-6 text-center font-mono">
                No Ethernet adapters detected on this host.
              </p>
            ) : (
              <div className="space-y-2.5 max-h-64 overflow-y-auto pr-1">
                {ethernetInterfaces.map((eth) => (
                  <div
                    key={eth.name}
                    className="bg-noc-dark/90 border border-noc-muted/15 rounded p-3 space-y-1.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <span className="font-mono text-xs font-semibold text-noc-white truncate">
                          {eth.name}
                        </span>
                        {eth.is_virtual && (
                          <span className="font-mono text-[9px] uppercase px-1.5 py-0.5 rounded bg-noc-card text-noc-muted">
                            VIRTUAL
                          </span>
                        )}
                        {eth.is_primary && (
                          <span className="font-mono text-[9px] uppercase px-1.5 py-0.5 rounded bg-noc-blue/15 text-noc-blue">
                            PRIMARY
                          </span>
                        )}
                      </div>
                      <span
                        className={`font-mono text-[10px] uppercase ${
                          eth.is_active ? 'text-noc-green' : 'text-noc-muted'
                        }`}
                      >
                        {eth.status}
                      </span>
                    </div>

                    {eth.description && (
                      <p className="text-[11px] text-noc-muted truncate">{eth.description}</p>
                    )}

                    {eth.is_active && (
                      <div className="pt-1 border-t border-noc-card font-mono text-[11px] text-noc-muted flex flex-wrap justify-between gap-2">
                        <span>IP: <strong className="text-noc-white">{eth.ipv4_address || '—'}</strong></span>
                        <span>GW: <strong className="text-noc-white">{eth.default_gateway || '—'}</strong></span>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="mt-4 pt-3 border-t border-noc-muted/15 flex items-center justify-between font-mono text-[11px] text-noc-muted">
            <span>TOTAL INTERFACES</span>
            <span className="text-noc-white">{interfacesState.total_count}</span>
          </div>
        </section>
      </div>

      {/* Available Wi-Fi Networks List */}
      <section
        data-testid="wifi-networks-card"
        className="bg-noc-card/90 border border-noc-muted/20 rounded-lg p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-3 pb-4 mb-4 border-b border-noc-muted/15">
          <div>
            <div className="flex items-center gap-2.5">
              <h3 className="font-display text-base font-bold uppercase tracking-wider text-noc-white">
                Available Wi-Fi Networks
              </h3>
              <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-noc-dark border border-noc-muted/25 text-noc-blue">
                {wifiState.count} VISIBLE
              </span>
            </div>
            <p className="text-xs text-noc-muted mt-0.5">
              {wifiState.interface_name
                ? `Wireless Interface: ${wifiState.interface_name}`
                : 'Windows WLAN AutoConfig Scanner'}
            </p>
          </div>

          <button
            type="button"
            data-testid="refresh-wifi-btn"
            onClick={() => scanWifiNetworks()}
            disabled={isScanningWifi}
            className="px-3.5 py-1.5 rounded bg-noc-dark hover:bg-noc-bg border border-noc-blue/40 font-mono text-xs text-noc-blue transition-colors disabled:opacity-50 cursor-pointer"
          >
            {isScanningWifi ? 'SCANNING...' : 'REFRESH NETWORKS'}
          </button>
        </div>

        {wifiState.warning && (
          <div className="mb-4 bg-noc-dark border border-noc-muted/30 rounded px-4 py-3 font-mono text-xs text-noc-muted">
            {wifiState.warning}
          </div>
        )}

        {isInitialLoading && isScanningWifi ? (
          <div className="py-10 text-center font-mono text-xs text-noc-muted">
            Scanning available Wi-Fi networks...
          </div>
        ) : wifiState.networks.length === 0 ? (
          <div className="py-10 text-center font-mono text-xs text-noc-muted">
            No visible Wi-Fi networks found. Click REFRESH NETWORKS to rescan.
          </div>
        ) : (
          <div className="space-y-3">
            {wifiState.networks.map((net) => {
              const isPromptOpen = selectedSsidForAuth === net.ssid;
              const isConnectingThis = pendingActionSsid === net.ssid;

              return (
                <div
                  key={net.ssid}
                  data-testid={`wifi-row-${net.ssid}`}
                  className={`bg-noc-dark/85 border rounded-lg p-4 transition-colors ${
                    net.is_connected
                      ? 'border-noc-green/40 shadow-glow-green'
                      : 'border-noc-muted/15 hover:border-noc-muted/35'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-4">
                    <div className="flex items-center gap-4 min-w-0">
                      <div className="flex flex-col items-center justify-center w-12 shrink-0 bg-noc-bg/80 border border-noc-card rounded py-1.5 px-2">
                        <SignalBars percent={net.signal_percent} />
                        <span className="font-mono text-[10px] text-noc-muted mt-1">
                          {net.signal_percent}%
                        </span>
                      </div>

                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <h4 className="font-sans text-sm font-semibold text-noc-white truncate">
                            {net.ssid}
                          </h4>
                          {net.is_connected && (
                            <span className="font-mono text-[10px] uppercase px-2 py-0.5 rounded bg-noc-green/15 border border-noc-green/40 text-noc-green">
                              CONNECTED
                            </span>
                          )}
                          {net.has_saved_profile && (
                            <span className="font-mono text-[10px] uppercase px-2 py-0.5 rounded bg-noc-blue/15 border border-noc-blue/30 text-noc-blue">
                              SAVED PROFILE
                            </span>
                          )}
                        </div>

                        <div className="flex flex-wrap items-center gap-2 mt-1.5">
                          <SecurityBadge
                            security={net.security}
                            isOpen={net.is_open}
                          />
                          {net.band && (
                            <span className="font-mono text-[10px] px-2 py-0.5 rounded bg-noc-card text-noc-muted">
                              {net.band}
                              {net.channel ? ` • CH ${net.channel}` : ''}
                            </span>
                          )}
                          {net.radio_type && (
                            <span className="font-mono text-[10px] text-noc-muted">
                              {net.radio_type}
                            </span>
                          )}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-2">
                      {net.is_connected ? (
                        <button
                          type="button"
                          onClick={handleDisconnect}
                          disabled={isDisconnecting}
                          className="px-3 py-1.5 rounded bg-noc-red/15 hover:bg-noc-red/25 border border-noc-red/40 font-mono text-xs text-noc-red transition-colors disabled:opacity-50 cursor-pointer"
                        >
                          {isDisconnecting ? 'DISCONNECTING...' : 'DISCONNECT'}
                        </button>
                      ) : (
                        <>
                          {net.has_saved_profile && !net.is_open && (
                            <button
                              type="button"
                              onClick={() => {
                                setSelectedSsidForAuth(
                                  isPromptOpen ? null : net.ssid
                                );
                                setPasswordInput('');
                                setShowPassword(false);
                              }}
                              disabled={Boolean(pendingActionSsid)}
                              className="px-2.5 py-1.5 rounded bg-noc-bg hover:bg-noc-card border border-noc-muted/30 font-mono text-[11px] text-noc-muted hover:text-noc-white transition-colors cursor-pointer"
                            >
                              USE PASSWORD
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => handleConnectClick(net)}
                            disabled={Boolean(pendingActionSsid) || isDisconnecting}
                            className="px-3.5 py-1.5 rounded bg-noc-blue/15 hover:bg-noc-blue/25 border border-noc-blue/50 font-mono text-xs font-medium text-noc-blue transition-colors disabled:opacity-50 cursor-pointer"
                          >
                            {isConnectingThis
                              ? 'CONNECTING...'
                              : net.is_open
                                ? 'CONNECT (OPEN)'
                                : net.has_saved_profile
                                  ? 'CONNECT (SAVED)'
                                  : 'CONNECT'}
                          </button>
                        </>
                      )}
                    </div>
                  </div>

                  {/* Inline Password Form for Protected Wi-Fi Networks */}
                  {isPromptOpen && !net.is_connected && (
                    <form
                      onSubmit={(e) => handlePasswordSubmit(e, net)}
                      className="mt-3 pt-3 border-t border-noc-card flex flex-wrap items-center gap-2.5"
                    >
                      <label
                        htmlFor={`wifi-pass-${net.ssid}`}
                        className="font-mono text-xs text-noc-muted"
                      >
                        Passphrase:
                      </label>
                      <input
                        id={`wifi-pass-${net.ssid}`}
                        type={showPassword ? 'text' : 'password'}
                        value={passwordInput}
                        onChange={(e) => setPasswordInput(e.target.value)}
                        placeholder="Enter 8-63 character Wi-Fi key"
                        autoComplete="new-password"
                        minLength={8}
                        maxLength={63}
                        required
                        className="flex-1 min-w-[220px] px-3 py-1.5 rounded bg-noc-bg border border-noc-muted/30 focus:border-noc-blue focus:outline-none font-mono text-xs text-noc-white"
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword((prev) => !prev)}
                        className="px-2.5 py-1.5 rounded bg-noc-card border border-noc-muted/25 font-mono text-[11px] text-noc-muted hover:text-noc-white cursor-pointer"
                      >
                        {showPassword ? 'HIDE' : 'SHOW'}
                      </button>
                      <button
                        type="submit"
                        disabled={isConnectingThis}
                        className="px-3.5 py-1.5 rounded bg-noc-green/15 hover:bg-noc-green/25 border border-noc-green/50 font-mono text-xs font-semibold text-noc-green transition-colors disabled:opacity-50 cursor-pointer"
                      >
                        {isConnectingThis ? 'AUTHENTICATING...' : 'JOIN NETWORK'}
                      </button>
                      <button
                        type="button"
                        onClick={closePasswordPrompt}
                        className="px-2.5 py-1.5 rounded bg-noc-bg border border-noc-muted/25 font-mono text-xs text-noc-muted hover:text-noc-white cursor-pointer"
                      >
                        CANCEL
                      </button>
                    </form>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>
    </main>
  );
}
