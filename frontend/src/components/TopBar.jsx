import React, { useEffect, useState } from 'react';

const CONNECTION_BADGES = {
  online: {
    label: 'API LINK ONLINE',
    dotClass: 'bg-noc-green shadow-glow-green',
    borderClass: 'border-noc-green/40 bg-noc-green/10 text-noc-green',
  },
  checking: {
    label: 'VERIFYING LINK',
    dotClass: 'bg-noc-blue animate-pulse',
    borderClass: 'border-noc-blue/40 bg-noc-blue/10 text-noc-blue',
  },
  offline: {
    label: 'BACKEND OFFLINE (STANDALONE)',
    dotClass: 'bg-noc-red shadow-glow-red',
    borderClass: 'border-noc-red/40 bg-noc-red/10 text-noc-red',
  },
};

export default function TopBar({ connectionState, onRefresh, isRefreshing }) {
  const [utcTime, setUtcTime] = useState(() => new Date().toISOString().slice(11, 19));

  useEffect(() => {
    const timer = setInterval(() => {
      setUtcTime(new Date().toISOString().slice(11, 19));
    }, 1000);
    return () => clearInterval(timer);
  }, []);

  const badge = CONNECTION_BADGES[connectionState] || CONNECTION_BADGES.checking;

  return (
    <header className="bg-noc-dark border-b border-noc-card px-6 py-3.5 flex flex-wrap items-center justify-between gap-4">
      <div className="flex items-center gap-4">
        <div className="h-9 w-9 rounded-md bg-noc-card border border-noc-blue/40 flex items-center justify-center shadow-glow-blue">
          <span className="font-display font-bold text-lg tracking-wider text-noc-blue">
            UN
          </span>
        </div>
        <div>
          <div className="flex items-center gap-3">
            <h1 className="font-display font-bold text-xl tracking-wide text-noc-white uppercase">
              UniNet
            </h1>
            <span className="font-mono text-[11px] uppercase px-2 py-0.5 rounded bg-noc-card border border-noc-blue/30 text-noc-blue">
              Phase 00 // Initialization
            </span>
          </div>
          <p className="text-xs text-noc-muted">
            Universal Network Intelligence &amp; Security Monitoring Platform
          </p>
        </div>
      </div>

      <div className="flex items-center gap-3">
        <div className="hidden sm:flex items-center gap-2 px-3 py-1.5 rounded bg-noc-bg border border-noc-card font-mono text-xs text-noc-muted">
          <span>UTC</span>
          <span className="text-noc-white font-medium">{utcTime}Z</span>
        </div>

        <div
          data-testid="connection-badge"
          className={`flex items-center gap-2 px-3 py-1.5 rounded border font-mono text-xs font-medium ${badge.borderClass}`}
        >
          <span className={`h-2 w-2 rounded-full ${badge.dotClass}`} />
          <span>{badge.label}</span>
        </div>

        <button
          type="button"
          onClick={onRefresh}
          disabled={isRefreshing}
          className="px-3 py-1.5 rounded bg-noc-card hover:bg-noc-card/80 border border-noc-muted/30 hover:border-noc-blue/60 font-mono text-xs text-noc-white transition-colors disabled:opacity-50 cursor-pointer"
        >
          {isRefreshing ? 'PROBING...' : 'PROBE HEALTH'}
        </button>
      </div>
    </header>
  );
}
