import React from 'react';

const NAV_ITEMS = [
  { id: 'overview', label: 'Command Baseline', code: 'SYS-00', active: true },
  { id: 'topology', label: 'Network Topology', code: 'NET-01', active: false },
  { id: 'discovery', label: 'Device Discovery', code: 'DSC-02', active: false },
  { id: 'security', label: 'Security Monitor', code: 'SOC-03', active: false },
  { id: 'incidents', label: 'Alert Correlation', code: 'INC-04', active: false },
];

export default function Sidebar() {
  return (
    <aside className="w-full lg:w-64 shrink-0 bg-noc-dark border-b lg:border-b-0 lg:border-r border-noc-card flex flex-col justify-between">
      <div className="p-4">
        <div className="px-2 pb-2 mb-2 border-b border-noc-card flex items-center justify-between">
          <span className="font-display text-xs font-semibold uppercase tracking-widest text-noc-muted">
            NOC / SOC Console
          </span>
          <span className="font-mono text-[10px] text-noc-blue">v0.1.0</span>
        </div>

        <nav aria-label="Primary Console Navigation" className="space-y-1.5">
          {NAV_ITEMS.map((item) => (
            <div
              key={item.id}
              className={`flex items-center justify-between px-3 py-2.5 rounded text-sm transition-colors ${
                item.active
                  ? 'bg-noc-card border border-noc-blue/40 text-noc-white shadow-glow-blue'
                  : 'text-noc-muted/70 border border-transparent opacity-75'
              }`}
            >
              <div className="flex items-center gap-2.5">
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    item.active ? 'bg-noc-green' : 'bg-noc-muted/40'
                  }`}
                />
                <span className="font-medium">{item.label}</span>
              </div>
              <span
                className={`font-mono text-[10px] px-1.5 py-0.5 rounded ${
                  item.active
                    ? 'bg-noc-blue/15 text-noc-blue'
                    : 'bg-noc-bg text-noc-muted'
                }`}
              >
                {item.active ? item.code : 'LOCKED'}
              </span>
            </div>
          ))}
        </nav>
      </div>

      <div className="p-4 border-t border-noc-card bg-noc-bg/40">
        <p className="font-display text-xs uppercase tracking-wider text-noc-muted mb-2">
          Architecture Stack
        </p>
        <div className="space-y-1 font-mono text-[11px] text-noc-muted">
          <div className="flex justify-between">
            <span>UI Shell</span>
            <span className="text-noc-white">React + Vite</span>
          </div>
          <div className="flex justify-between">
            <span>API Core</span>
            <span className="text-noc-white">FastAPI</span>
          </div>
          <div className="flex justify-between">
            <span>Storage</span>
            <span className="text-noc-white">SQLite</span>
          </div>
        </div>
      </div>
    </aside>
  );
}
