import React from 'react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';

export default function HeartbeatChart({ history }) {
  const chartData =
    history && history.length > 0
      ? history
      : [{ time: 'INIT', latencyMs: 0, ok: false }];

  return (
    <section className="bg-noc-card/90 border border-noc-muted/20 rounded-lg p-5 flex flex-col justify-between">
      <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
        <div>
          <h2 className="font-display text-base font-bold uppercase tracking-wider text-noc-white">
            Control-Plane API Heartbeat Latency
          </h2>
          <p className="text-xs text-noc-muted">
            Live round-trip response telemetry from <code className="font-mono text-noc-blue">/api/v1/health</code> (Phase 00 Readiness Check)
          </p>
        </div>
        <span className="font-mono text-[11px] px-2.5 py-1 rounded bg-noc-bg border border-noc-muted/20 text-noc-blue">
          SAMPLES: {history.length}
        </span>
      </div>

      <div className="h-56 w-full" data-testid="heartbeat-chart-container">
        <ResponsiveContainer width="100%" height="100%" minWidth={240} minHeight={180}>
          <AreaChart data={chartData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
            <defs>
              <linearGradient id="nocLatencyFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#00BFFF" stopOpacity={0.35} />
                <stop offset="95%" stopColor="#00BFFF" stopOpacity={0.02} />
              </linearGradient>
            </defs>
            <CartesianGrid stroke="#8493A3" strokeOpacity={0.12} strokeDasharray="3 3" />
            <XAxis
              dataKey="time"
              stroke="#8493A3"
              tick={{ fill: '#8493A3', fontSize: 11, fontFamily: 'JetBrains Mono' }}
            />
            <YAxis
              stroke="#8493A3"
              unit="ms"
              tick={{ fill: '#8493A3', fontSize: 11, fontFamily: 'JetBrains Mono' }}
            />
            <Tooltip
              contentStyle={{
                backgroundColor: '#111820',
                borderColor: '#19232D',
                borderRadius: '6px',
                color: '#F1F5F9',
                fontFamily: 'JetBrains Mono',
                fontSize: '12px',
              }}
              formatter={(val) => [`${val} ms`, 'Latency']}
            />
            <Area
              type="monotone"
              dataKey="latencyMs"
              stroke="#00FF88"
              strokeWidth={2}
              fill="url(#nocLatencyFill)"
              isAnimationActive={false}
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </section>
  );
}
