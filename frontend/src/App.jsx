import React, { useCallback, useEffect, useState } from 'react';
import TopBar from './components/TopBar';
import Sidebar from './components/Sidebar';
import Dashboard from './components/Dashboard';
import NetworkManager from './components/NetworkManager';
import UniversalNetworkOverview from './components/UniversalNetworkOverview';
import DeviceDiscovery from './components/DeviceDiscovery';
import NetworkTopology from './components/NetworkTopology';
import {
  FALLBACK_MODULES,
  fetchHealthStatus,
  fetchSystemOverview,
} from './services/api';

const POLL_INTERVAL_MS = Number(import.meta.env.VITE_POLL_INTERVAL_MS) || 15000;
const MAX_HISTORY_POINTS = 12;

export default function App() {
  const [activeView, setActiveView] = useState('overview');
  const [topologyDeviceId, setTopologyDeviceId] = useState(null);
  const [connectionState, setConnectionState] = useState('checking');
  const [healthData, setHealthData] = useState(null);
  const [modules, setModules] = useState(FALLBACK_MODULES);
  const [history, setHistory] = useState([]);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [lastError, setLastError] = useState(null);

  const probeBackend = useCallback(async (signal) => {
    setIsRefreshing(true);
    try {
      const [health, overview] = await Promise.all([
        fetchHealthStatus(signal),
        fetchSystemOverview(signal).catch(() => null),
      ]);

      setHealthData(health);
      if (overview?.modules?.length) {
        setModules(overview.modules);
      }
      setConnectionState('online');
      setLastError(null);

      const sampleLabel = new Date().toISOString().slice(11, 19);
      setHistory((prev) => [
        ...prev.slice(-(MAX_HISTORY_POINTS - 1)),
        {
          time: sampleLabel,
          latencyMs: health.latencyMs,
          ok: health.status === 'healthy',
        },
      ]);
    } catch (error) {
      if (error?.name === 'AbortError') {
        return;
      }
      setConnectionState('offline');
      setLastError(error?.message || 'Unable to connect to FastAPI service');
    } finally {
      setIsRefreshing(false);
    }
  }, []);

  const openDeviceIntelligence = useCallback((deviceId) => {
    setTopologyDeviceId(deviceId);
    setActiveView('discovery');
  }, []);
  const clearTopologyDeviceId = useCallback(() => setTopologyDeviceId(null), []);

  useEffect(() => {
    const controller = new AbortController();
    probeBackend(controller.signal);

    const intervalId = setInterval(() => {
      probeBackend(controller.signal);
    }, POLL_INTERVAL_MS);

    return () => {
      controller.abort();
      clearInterval(intervalId);
    };
  }, [probeBackend]);

  return (
    <div className="min-h-screen bg-noc-bg text-noc-white flex flex-col">
      <TopBar
        connectionState={connectionState}
        onRefresh={() => probeBackend()}
        isRefreshing={isRefreshing}
      />
      <div className="flex-1 flex flex-col lg:flex-row">
        <Sidebar activeView={activeView} onSelectView={setActiveView} />
        {activeView === 'network-manager' ? (
          <NetworkManager />
        ) : activeView === 'universal-detection' ? (
          <UniversalNetworkOverview />
        ) : activeView === 'discovery' ? (
          <DeviceDiscovery
            initialDeviceId={topologyDeviceId}
            onInitialDeviceIdHandled={clearTopologyDeviceId}
          />
        ) : activeView === 'topology' ? (
          <NetworkTopology onOpenDeviceIntelligence={openDeviceIntelligence} />
        ) : (
          <Dashboard
            connectionState={connectionState}
            healthData={healthData}
            modules={modules}
            history={history}
            lastError={lastError}
          />
        )}
      </div>
    </div>
  );
}
