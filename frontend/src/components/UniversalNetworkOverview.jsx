import React, { useCallback, useEffect, useState } from 'react';
import {
  fetchNetworkDetection,
  fetchNetworkProfiles,
  updateNetworkProfileLabel,
} from '../services/api';

const DETECTION_POLL_MS = Number(import.meta.env.VITE_DETECTION_POLL_MS) || 12000;
const DEFAULT_USER_LABELS = ['Home', 'University', 'Office', 'Public', 'Corporate'];

const SOURCE_BADGES = {
  detected: {
    label: 'OS DETECTED',
    className: 'border-noc-green/40 bg-noc-green/10 text-noc-green',
  },
  inferred: {
    label: 'HEURISTIC INFERRED',
    className: 'border-noc-blue/40 bg-noc-blue/10 text-noc-blue',
  },
  'user-labelled': {
    label: 'USER LABELLED',
    className: 'border-noc-blue/60 bg-noc-blue/20 text-noc-white',
  },
  unavailable: {
    label: 'UNAVAILABLE',
    className: 'border-noc-muted/30 bg-noc-bg text-noc-muted',
  },
};

function SourceBadge({ source }) {
  const meta = SOURCE_BADGES[source] || SOURCE_BADGES.unavailable;
  return (
    <span
      className={`font-mono text-[10px] uppercase px-2 py-0.5 rounded border ${meta.className}`}
    >
      {meta.label}
    </span>
  );
}

function ValueOrUnavailable({ value, mono = true }) {
  if (value === null || value === undefined || value === '') {
    return (
      <span className="font-mono text-xs italic text-noc-muted">Unavailable</span>
    );
  }
  return (
    <span className={mono ? 'font-mono text-noc-white' : 'text-noc-white'}>
      {value}
    </span>
  );
}

export default function UniversalNetworkOverview() {
  const [detection, setDetection] = useState(null);
  const [profiles, setProfiles] = useState([]);
  const [allowedLabels, setAllowedLabels] = useState(DEFAULT_USER_LABELS);
  const [isLoading, setIsLoading] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [updatingProfileId, setUpdatingProfileId] = useState(null);

  const [changeNotice, setChangeNotice] = useState(null);
  const [feedback, setFeedback] = useState(null);

  const loadDetectionAndProfiles = useCallback(async (signal) => {
    setIsRefreshing(true);
    try {
      const [det, profList] = await Promise.all([
        fetchNetworkDetection(signal),
        fetchNetworkProfiles(signal),
      ]);

      setDetection(det);
      setProfiles(profList?.profiles || det?.active_profiles || []);
      if (det?.allowed_user_labels?.length) {
        setAllowedLabels(det.allowed_user_labels);
      }

      if (det?.change_detection?.changed && det.change_detection.changes?.length) {
        setChangeNotice({
          changes: det.change_detection.changes,
          timestamp: det.change_detection.last_change_at || det.last_updated,
        });
      }
    } catch (error) {
      if (error?.name === 'AbortError') {
        return;
      }
      setFeedback({
        type: 'error',
        message: error?.message || 'Unable to load universal network detection telemetry.',
      });
    } finally {
      setIsLoading(false);
      setIsRefreshing(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    loadDetectionAndProfiles(controller.signal);

    const intervalId = setInterval(() => {
      loadDetectionAndProfiles(controller.signal);
    }, DETECTION_POLL_MS);

    const handleNetEvent = () => loadDetectionAndProfiles(controller.signal);
    window.addEventListener('online', handleNetEvent);
    window.addEventListener('offline', handleNetEvent);

    return () => {
      controller.abort();
      clearInterval(intervalId);
      window.removeEventListener('online', handleNetEvent);
      window.removeEventListener('offline', handleNetEvent);
    };
  }, [loadDetectionAndProfiles]);

  const handleAssignLabel = async (networkId, nextLabel) => {
    setUpdatingProfileId(networkId);
    setFeedback(null);
    try {
      const res = await updateNetworkProfileLabel({
        networkId,
        label: nextLabel,
      });
      setFeedback({
        type: 'success',
        message: res.message,
      });
      await loadDetectionAndProfiles();
    } catch (error) {
      setFeedback({
        type: 'error',
        message: error?.message || 'Failed to update manual network label.',
      });
    } finally {
      setUpdatingProfileId(null);
    }
  };

  const activeNet = detection?.active_network || null;
  const vpnStatus = detection?.vpn_status || {
    vpn_detected: false,
    vpn_connected: false,
    active_vpn_interfaces: [],
    vpn_interfaces: [],
  };
  const ifaceSummary = detection?.interfaces_summary || {
    total_count: 0,
    active_count: 0,
    inactive_count: 0,
  };
  const interfaces = detection?.interfaces || [];

  return (
    <main className="flex-1 p-6 space-y-6 noc-grid-bg overflow-y-auto">
      {/* Header Bar */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-3">
            <h2 className="font-display text-2xl font-bold uppercase tracking-wider text-noc-white">
              Universal Network Overview
            </h2>
            <span className="font-mono text-[11px] uppercase px-2 py-0.5 rounded bg-noc-card border border-noc-blue/30 text-noc-blue">
              Phase 02 // Environment Classification
            </span>
          </div>
          <p className="text-xs text-noc-muted mt-0.5">
            Multi-interface network classification, VPN tunnel telemetry, and persistent environment profiles.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div
            data-testid="detection-last-updated"
            className="px-3 py-1.5 rounded bg-noc-dark border border-noc-card font-mono text-xs text-noc-muted"
          >
            UPDATED:{' '}
            <span className="text-noc-white">
              {detection?.last_updated || (isLoading ? 'SYNCING...' : 'Unavailable')}
            </span>
          </div>

          <button
            type="button"
            data-testid="refresh-detection-btn"
            onClick={() => loadDetectionAndProfiles()}
            disabled={isRefreshing}
            className="px-3.5 py-2 rounded bg-noc-card hover:bg-noc-card/80 border border-noc-blue/40 font-mono text-xs text-noc-white transition-colors disabled:opacity-50 cursor-pointer"
          >
            {isRefreshing ? 'ANALYZING...' : 'REFRESH DETECTION'}
          </button>
        </div>
      </div>

      {/* Epistemic Data Accuracy Notice */}
      <div className="bg-noc-dark/90 border border-noc-muted/20 rounded-lg px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-noc-muted">
        <span>
          <strong className="font-mono text-noc-blue mr-1.5">[CLASSIFICATION SCOPE]</strong>
          {detection?.accuracy_notice ||
            'Classifications distinguish OS-detected facts, technical inferences, and user-provided labels. An SSID alone never proves organizational ownership.'}
        </span>
      </div>

      {/* Dynamic Environment Change Banner */}
      {changeNotice && (
        <div
          role="status"
          data-testid="environment-change-banner"
          className="bg-noc-dark border border-noc-blue/50 shadow-glow-blue rounded-lg px-4 py-3 flex flex-wrap items-start justify-between gap-3"
        >
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <span className="h-2.5 w-2.5 rounded-full bg-noc-blue animate-pulse" />
              <span className="font-mono text-xs font-semibold text-noc-blue">
                [NETWORK ENVIRONMENT CHANGE DETECTED]
              </span>
              <span className="font-mono text-[11px] text-noc-muted">
                {changeNotice.timestamp}
              </span>
            </div>
            <ul className="list-disc list-inside text-xs text-noc-white space-y-0.5 pl-1">
              {changeNotice.changes.map((msg) => (
                <li key={msg}>{msg}</li>
              ))}
            </ul>
          </div>
          <button
            type="button"
            onClick={() => setChangeNotice(null)}
            className="font-mono text-xs text-noc-muted hover:text-noc-white cursor-pointer"
          >
            DISMISS
          </button>
        </div>
      )}

      {/* Label / Error Feedback Banner */}
      {feedback && (
        <div
          role="alert"
          data-testid="label-feedback-alert"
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
              {feedback.type === 'success' ? '[PROFILE UPDATED]' : '[ERROR]'}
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

      {/* Top 4 NOC Summary Tiles */}
      <section
        aria-label="Universal Network Summary"
        className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4"
      >
        {/* 1. Active Network */}
        <div
          data-testid="overview-active-network"
          className="bg-noc-card/90 border border-noc-muted/20 rounded-lg p-4 flex flex-col justify-between gap-3"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="font-display text-xs font-semibold uppercase tracking-widest text-noc-muted">
              Active Network
            </span>
            <span
              className={`font-mono text-[10px] uppercase px-2 py-0.5 rounded border ${
                detection?.connected
                  ? 'border-noc-green/40 bg-noc-green/10 text-noc-green'
                  : 'border-noc-red/40 bg-noc-red/10 text-noc-red'
              }`}
            >
              {isLoading
                ? 'CHECKING'
                : detection?.connected
                  ? 'CONNECTED'
                  : 'DISCONNECTED'}
            </span>
          </div>
          <div>
            <p className="font-mono text-lg font-semibold text-noc-white truncate">
              {activeNet
                ? activeNet.ssid || activeNet.interface_name
                : 'No Active Network'}
            </p>
            <p className="font-mono text-xs text-noc-muted mt-1">
              {activeNet
                ? `Interface: ${activeNet.interface_name} • IP: ${activeNet.local_ip || 'Unavailable'}`
                : 'All monitored host interfaces offline'}
            </p>
          </div>
        </div>

        {/* 2. Detected Network Type */}
        <div
          data-testid="overview-network-type"
          className="bg-noc-card/90 border border-noc-muted/20 rounded-lg p-4 flex flex-col justify-between gap-3"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="font-display text-xs font-semibold uppercase tracking-widest text-noc-muted">
              Detected Network Type
            </span>
            <span className="font-mono text-[10px] uppercase px-2 py-0.5 rounded bg-noc-dark text-noc-blue border border-noc-blue/30">
              {activeNet?.connection_type || 'NONE'}
            </span>
          </div>
          <div>
            <p className="font-mono text-lg font-semibold text-noc-white">
              {detection?.detected_network_type || (isLoading ? 'Detecting...' : 'Unknown')}
            </p>
            <p className="text-xs text-noc-muted mt-1">
              {detection?.user_label
                ? `User Label: ${detection.user_label} (OS Detected: ${detection.raw_detected_category})`
                : `OS Classification: ${detection?.raw_detected_category || 'Unavailable'}`}
            </p>
          </div>
        </div>

        {/* 3. Detection Source & Confidence */}
        <div
          data-testid="overview-detection-source"
          className="bg-noc-card/90 border border-noc-muted/20 rounded-lg p-4 flex flex-col justify-between gap-3"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="font-display text-xs font-semibold uppercase tracking-widest text-noc-muted">
              Detection Source
            </span>
            <SourceBadge source={detection?.detection_source || 'unavailable'} />
          </div>
          <div>
            <p className="font-mono text-lg font-semibold text-noc-white uppercase">
              {detection?.detection_source || 'unavailable'}
            </p>
            <p className="font-mono text-xs text-noc-muted mt-1 uppercase">
              Confidence: {detection?.detection_confidence || 'low'}
            </p>
          </div>
        </div>

        {/* 4. VPN Status */}
        <div
          data-testid="overview-vpn-status"
          className="bg-noc-card/90 border border-noc-muted/20 rounded-lg p-4 flex flex-col justify-between gap-3"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="font-display text-xs font-semibold uppercase tracking-widest text-noc-muted">
              VPN Status
            </span>
            <span
              className={`font-mono text-[10px] uppercase px-2 py-0.5 rounded border ${
                vpnStatus.vpn_connected
                  ? 'border-noc-green/40 bg-noc-green/10 text-noc-green'
                  : 'border-noc-muted/30 bg-noc-dark text-noc-muted'
              }`}
            >
              {vpnStatus.vpn_connected
                ? 'TUNNEL UP'
                : vpnStatus.vpn_detected
                  ? 'STANDBY'
                  : 'NONE'}
            </span>
          </div>
          <div>
            <p className="font-mono text-lg font-semibold text-noc-white">
              {vpnStatus.vpn_connected
                ? 'VPN Active'
                : vpnStatus.vpn_detected
                  ? 'VPN Disconnected'
                  : 'No VPN Adapter'}
            </p>
            <p className="font-mono text-xs text-noc-muted mt-1 truncate">
              {vpnStatus.vpn_connected
                ? `Active: ${vpnStatus.active_vpn_interfaces.join(', ')}`
                : `${vpnStatus.vpn_interfaces?.length || 0} tunnel adapter(s) installed`}
            </p>
          </div>
        </div>
      </section>

      {/* Network Environment Profiles & Manual Labelling */}
      <section
        data-testid="environment-profiles-panel"
        className="bg-noc-card/90 border border-noc-muted/20 rounded-lg p-5 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-noc-muted/15">
          <div>
            <h3 className="font-display text-base font-bold uppercase tracking-wider text-noc-white">
              Network Environment Profiles
            </h3>
            <p className="text-xs text-noc-muted">
              Observed network environments persisted in SQLite. Assign an explicit user label to classify Home, University, Office, Public, or Corporate networks.
            </p>
          </div>
          <span className="font-mono text-[11px] px-2.5 py-1 rounded bg-noc-dark border border-noc-muted/25 text-noc-blue">
            {profiles.length} PROFILE(S)
          </span>
        </div>

        {profiles.length === 0 ? (
          <div className="py-8 text-center font-mono text-xs text-noc-muted">
            No active or historical network environment profiles recorded yet.
          </div>
        ) : (
          <div className="space-y-4">
            {profiles.map((prof) => {
              const isBusy = updatingProfileId === prof.network_id;
              return (
                <div
                  key={prof.network_id}
                  data-testid={`profile-card-${prof.network_id}`}
                  className={`bg-noc-dark/85 border rounded-lg p-4 space-y-3 ${
                    prof.is_active
                      ? 'border-noc-green/40 shadow-glow-green'
                      : 'border-noc-muted/20'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <span className="font-mono text-xs text-noc-blue px-2 py-0.5 rounded bg-noc-bg border border-noc-blue/30">
                        {prof.network_id}
                      </span>
                      <h4 className="font-sans text-sm font-semibold text-noc-white">
                        {prof.network_category}
                      </h4>
                      <SourceBadge source={prof.detection_source} />
                      <span
                        className={`font-mono text-[10px] uppercase px-2 py-0.5 rounded ${
                          prof.is_active
                            ? 'bg-noc-green/15 text-noc-green border border-noc-green/40'
                            : 'bg-noc-card text-noc-muted'
                        }`}
                      >
                        {prof.is_active ? 'ACTIVE' : 'HISTORICAL'}
                      </span>
                    </div>

                    <div className="font-mono text-[11px] text-noc-muted">
                      OS Detected:{' '}
                      <span className="text-noc-white">{prof.detected_category}</span>
                      {' • '}Confidence:{' '}
                      <span className="text-noc-white uppercase">
                        {prof.detection_confidence}
                      </span>
                    </div>
                  </div>

                  {/* Profile Telemetry Grid */}
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs bg-noc-bg/60 border border-noc-card rounded p-3">
                    <div>
                      <span className="block font-display uppercase tracking-wider text-noc-muted text-[11px]">
                        SSID
                      </span>
                      <ValueOrUnavailable value={prof.ssid} />
                    </div>
                    <div>
                      <span className="block font-display uppercase tracking-wider text-noc-muted text-[11px]">
                        Interface / Transport
                      </span>
                      <span className="font-mono text-noc-white">
                        {prof.interface_name} ({prof.connection_type})
                      </span>
                    </div>
                    <div>
                      <span className="block font-display uppercase tracking-wider text-noc-muted text-[11px]">
                        Local IP (IPv4 / IPv6)
                      </span>
                      <ValueOrUnavailable value={prof.local_ip} />
                      {prof.ipv6_address && prof.ipv6_address !== prof.local_ip && (
                        <span className="block font-mono text-[11px] text-noc-muted truncate">
                          IPv6: {prof.ipv6_address}
                        </span>
                      )}
                    </div>
                    <div>
                      <span className="block font-display uppercase tracking-wider text-noc-muted text-[11px]">
                        Default Gateway
                      </span>
                      <ValueOrUnavailable value={prof.gateway_address} />
                    </div>
                    <div>
                      <span className="block font-display uppercase tracking-wider text-noc-muted text-[11px]">
                        DNS Servers
                      </span>
                      <ValueOrUnavailable
                        value={
                          prof.dns_servers?.length
                            ? prof.dns_servers.join(', ')
                            : null
                        }
                      />
                    </div>
                    <div>
                      <span className="block font-display uppercase tracking-wider text-noc-muted text-[11px]">
                        User Label
                      </span>
                      {prof.user_label ? (
                        <span className="font-mono text-noc-blue font-semibold">
                          {prof.user_label}
                        </span>
                      ) : (
                        <span className="font-mono text-xs italic text-noc-muted">
                          None (OS Default)
                        </span>
                      )}
                    </div>
                    <div>
                      <span className="block font-display uppercase tracking-wider text-noc-muted text-[11px]">
                        First Detected
                      </span>
                      <ValueOrUnavailable value={prof.first_detected_at} />
                    </div>
                    <div>
                      <span className="block font-display uppercase tracking-wider text-noc-muted text-[11px]">
                        Last Detected
                      </span>
                      <ValueOrUnavailable value={prof.last_detected_at} />
                    </div>
                  </div>

                  {/* Classification Notes */}
                  {prof.classification_notes?.length > 0 && (
                    <div className="text-[11px] text-noc-muted space-y-0.5">
                      {prof.classification_notes.map((note) => (
                        <p key={note}>• {note}</p>
                      ))}
                    </div>
                  )}

                  {/* Manual Network Labelling Bar */}
                  <div className="pt-2 border-t border-noc-card flex flex-wrap items-center justify-between gap-2">
                    <span className="font-display text-xs uppercase tracking-wider text-noc-muted">
                      Manual Environment Label:
                    </span>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {allowedLabels.map((lbl) => {
                        const isSelected = prof.user_label === lbl;
                        return (
                          <button
                            key={lbl}
                            type="button"
                            disabled={isBusy}
                            onClick={() => handleAssignLabel(prof.network_id, lbl)}
                            className={`px-2.5 py-1 rounded font-mono text-[11px] border transition-colors cursor-pointer disabled:opacity-50 ${
                              isSelected
                                ? 'bg-noc-blue/20 border-noc-blue text-noc-white'
                                : 'bg-noc-bg hover:bg-noc-card border-noc-muted/30 text-noc-muted hover:text-noc-white'
                            }`}
                          >
                            {lbl}
                          </button>
                        );
                      })}
                      {prof.user_label && (
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => handleAssignLabel(prof.network_id, null)}
                          className="px-2.5 py-1 rounded font-mono text-[11px] bg-noc-red/10 hover:bg-noc-red/20 border border-noc-red/40 text-noc-red transition-colors cursor-pointer disabled:opacity-50"
                        >
                          CLEAR LABEL
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Available Interfaces Inventory (Active + Inactive) */}
      <section
        data-testid="universal-interfaces-panel"
        className="bg-noc-card/90 border border-noc-muted/20 rounded-lg p-5 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-noc-muted/15">
          <div>
            <h3 className="font-display text-base font-bold uppercase tracking-wider text-noc-white">
              Available Network Interfaces
            </h3>
            <p className="text-xs text-noc-muted">
              Active and inactive host adapters with IPv4, IPv6, subnet, gateway, and DNS telemetry
            </p>
          </div>
          <div className="flex items-center gap-2 font-mono text-[11px]">
            <span className="px-2.5 py-1 rounded bg-noc-green/10 border border-noc-green/30 text-noc-green">
              {ifaceSummary.active_count} ACTIVE
            </span>
            <span className="px-2.5 py-1 rounded bg-noc-dark border border-noc-muted/25 text-noc-muted">
              {ifaceSummary.inactive_count} INACTIVE
            </span>
          </div>
        </div>

        {interfaces.length === 0 ? (
          <div className="py-8 text-center font-mono text-xs text-noc-muted">
            No network interfaces reported by host operating system.
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3.5">
            {interfaces.map((iface) => (
              <div
                key={iface.name}
                data-testid={`interface-card-${iface.name}`}
                className={`bg-noc-dark/85 border rounded-lg p-4 space-y-2.5 ${
                  iface.is_active
                    ? 'border-noc-muted/35'
                    : 'border-noc-muted/15 opacity-80'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="font-mono text-sm font-semibold text-noc-white">
                      {iface.name}
                    </span>
                    {iface.is_primary && (
                      <span className="font-mono text-[10px] uppercase px-1.5 py-0.5 rounded bg-noc-blue/15 text-noc-blue border border-noc-blue/30">
                        PRIMARY
                      </span>
                    )}
                    {iface.is_vpn && (
                      <span className="font-mono text-[10px] uppercase px-1.5 py-0.5 rounded bg-noc-green/15 text-noc-green border border-noc-green/30">
                        VPN
                      </span>
                    )}
                    {iface.is_virtual && !iface.is_vpn && (
                      <span className="font-mono text-[10px] uppercase px-1.5 py-0.5 rounded bg-noc-card text-noc-muted">
                        VIRTUAL
                      </span>
                    )}
                  </div>

                  <span
                    className={`font-mono text-[10px] uppercase px-2 py-0.5 rounded border ${
                      iface.is_active
                        ? 'border-noc-green/40 bg-noc-green/10 text-noc-green'
                        : 'border-noc-muted/25 bg-noc-bg text-noc-muted'
                    }`}
                  >
                    {iface.status}
                  </span>
                </div>

                <p className="text-xs text-noc-muted">
                  {iface.description || 'Adapter description unavailable'}
                </p>

                <div className="grid grid-cols-2 gap-2 pt-2 border-t border-noc-card text-xs">
                  <div>
                    <span className="block text-[10px] font-display uppercase text-noc-muted">
                      Classification
                    </span>
                    <span className="font-mono text-noc-white">
                      {iface.detected_network_type}
                    </span>
                  </div>
                  <div>
                    <span className="block text-[10px] font-display uppercase text-noc-muted">
                      IPv4 / Subnet
                    </span>
                    {iface.ipv4_address ? (
                      <span className="font-mono text-noc-white">
                        {iface.ipv4_address}
                        {iface.subnet_mask ? ` (${iface.subnet_mask})` : ''}
                      </span>
                    ) : (
                      <ValueOrUnavailable value={null} />
                    )}
                  </div>
                  <div>
                    <span className="block text-[10px] font-display uppercase text-noc-muted">
                      IPv6 Address
                    </span>
                    <ValueOrUnavailable value={iface.ipv6_address} />
                  </div>
                  <div>
                    <span className="block text-[10px] font-display uppercase text-noc-muted">
                      Default Gateway
                    </span>
                    <ValueOrUnavailable value={iface.default_gateway} />
                  </div>
                  <div className="col-span-2">
                    <span className="block text-[10px] font-display uppercase text-noc-muted">
                      DNS Servers
                    </span>
                    <ValueOrUnavailable
                      value={
                        iface.dns_servers?.length
                          ? iface.dns_servers.join(', ')
                          : null
                      }
                    />
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </main>
  );
}
