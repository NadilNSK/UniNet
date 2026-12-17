import React from 'react';
import StatusCard from './StatusCard';
import HeartbeatChart from './HeartbeatChart';

export default function Dashboard({
  connectionState,
  healthData,
  modules,
  history,
  lastError,
}) {
  const isOnline = connectionState === 'online' && healthData?.status === 'healthy';
  const dbConnected = Boolean(healthData?.database?.connected);

  const subsystems = [
    {
      name: 'React + Vite NOC Shell',
      state: 'READY',
      tone: 'text-noc-green',
      detail: 'Tailwind Design System Active',
    },
    {
      name: 'FastAPI Control Plane',
      state: isOnline ? 'ONLINE' : connectionState === 'checking' ? 'PROBING' : 'OFFLINE',
      tone: isOnline
        ? 'text-noc-green'
        : connectionState === 'checking'
          ? 'text-noc-blue'
          : 'text-noc-red',
      detail: healthData?.version ? `Service v${healthData.version}` : 'Awaiting API response',
    },
    {
      name: 'Pydantic Schema Layer',
      state: isOnline ? 'VERIFIED' : 'STANDBY',
      tone: isOnline ? 'text-noc-green' : 'text-noc-muted',
      detail: 'HealthCheckResponse Contract',
    },
    {
      name: 'SQLite Baseline Store',
      state: dbConnected ? 'OPERATIONAL' : 'STANDBY',
      tone: dbConnected ? 'text-noc-green' : 'text-noc-muted',
      detail: healthData?.database?.schema_version
        ? `Schema v${healthData.database.schema_version}`
        : 'Local Dev Store',
    },
  ];

  return (
    <main className="flex-1 p-6 space-y-6 noc-grid-bg overflow-y-auto">
      {connectionState === 'offline' && (
        <div
          role="alert"
          className="bg-noc-dark border border-noc-red/50 rounded-lg px-4 py-3 flex flex-wrap items-center justify-between gap-2"
        >
          <div className="flex items-center gap-2.5">
            <span className="h-2.5 w-2.5 rounded-full bg-noc-red shadow-glow-red" />
            <p className="text-xs sm:text-sm text-noc-white">
              <span className="font-mono font-semibold text-noc-red mr-2">
                [STANDALONE MODE]
              </span>
              Backend health endpoint unreachable. UI remains operational independently.
            </p>
          </div>
          {lastError && (
            <span className="font-mono text-xs text-noc-muted">{lastError}</span>
          )}
        </div>
      )}

      <section aria-label="Core Telemetry Summary" className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <StatusCard
          label="API Gateway Status"
          value={isOnline ? 'HEALTHY' : connectionState === 'checking' ? 'CHECKING...' : 'UNREACHABLE'}
          sublabel={healthData?.service || 'FastAPI Control Plane (/api/v1/health)'}
          statusText={isOnline ? 'ONLINE' : connectionState.toUpperCase()}
          tone={isOnline ? 'green' : connectionState === 'checking' ? 'blue' : 'red'}
        />

        <StatusCard
          label="Database Subsystem"
          value={healthData?.database?.engine || 'SQLite'}
          sublabel={
            dbConnected
              ? `Schema v${healthData.database.schema_version} initialized`
              : 'Awaiting backend health verification'
          }
          statusText={dbConnected ? 'CONNECTED' : 'STANDBY'}
          tone={dbConnected ? 'green' : 'muted'}
        />

        <StatusCard
          label="API Round-Trip"
          value={healthData?.latencyMs ? `${healthData.latencyMs} ms` : '-- ms'}
          sublabel={
            healthData?.timestamp
              ? `Last sync: ${healthData.timestamp}`
              : 'No health sample recorded yet'
          }
          statusText={healthData?.latencyMs ? 'NOMINAL' : 'IDLE'}
          tone={healthData?.latencyMs ? 'blue' : 'muted'}
        />

        <StatusCard
          label="Platform Lifecycle"
          value="PHASE 00"
          sublabel="Project Initialization Baseline Only"
          statusText="LOCKED SCOPE"
          tone="blue"
        />
      </section>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div className="xl:col-span-2">
          <HeartbeatChart history={history} />
        </div>

        <section className="bg-noc-card/90 border border-noc-muted/20 rounded-lg p-5 flex flex-col justify-between">
          <div>
            <h2 className="font-display text-base font-bold uppercase tracking-wider text-noc-white mb-1">
              Subsystem Readiness Matrix
            </h2>
            <p className="text-xs text-noc-muted mb-4">
              Core architectural components initialized in Phase 00
            </p>

            <div className="space-y-3">
              {subsystems.map((item) => (
                <div
                  key={item.name}
                  className="bg-noc-dark/90 border border-noc-muted/15 rounded px-3.5 py-2.5 flex items-center justify-between gap-3"
                >
                  <div>
                    <p className="text-sm font-medium text-noc-white">{item.name}</p>
                    <p className="text-xs text-noc-muted">{item.detail}</p>
                  </div>
                  <span className={`font-mono text-xs font-semibold ${item.tone}`}>
                    {item.state}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="mt-4 pt-3 border-t border-noc-muted/15 flex items-center justify-between font-mono text-[11px] text-noc-muted">
            <span>ENVIRONMENT</span>
            <span className="text-noc-white uppercase">
              {healthData?.environment || 'development'}
            </span>
          </div>
        </section>
      </div>

      <section className="bg-noc-card/90 border border-noc-muted/20 rounded-lg p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
          <div>
            <h2 className="font-display text-base font-bold uppercase tracking-wider text-noc-white">
              Reserved Architecture Modules (Future Phases)
            </h2>
            <p className="text-xs text-noc-muted">
              Functional scanning, discovery, and SOC monitoring modules are intentionally uninitialized in Phase 00.
            </p>
          </div>
          <span className="font-mono text-[11px] px-2.5 py-1 rounded bg-noc-dark border border-noc-muted/25 text-noc-muted">
            0 ACTIVE AGENTS
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
          {modules.map((mod) => (
            <div
              key={mod.id}
              className="bg-noc-dark/80 border border-noc-muted/15 rounded p-3.5 flex flex-col justify-between gap-3"
            >
              <div>
                <span className="font-mono text-[10px] uppercase text-noc-blue">
                  {mod.id}
                </span>
                <h3 className="text-sm font-semibold text-noc-white mt-0.5">
                  {mod.name}
                </h3>
              </div>
              <div className="flex items-center justify-between pt-2 border-t border-noc-card font-mono text-[11px]">
                <span className="text-noc-muted">{mod.phase_target}</span>
                <span className="px-2 py-0.5 rounded bg-noc-bg text-noc-muted uppercase">
                  NOT INITIALIZED
                </span>
              </div>
            </div>
          ))}
        </div>
      </section>
    </main>
  );
}
