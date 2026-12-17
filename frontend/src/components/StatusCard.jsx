import React from 'react';

const TONE_STYLES = {
  green: {
    dot: 'bg-noc-green shadow-glow-green',
    text: 'text-noc-green',
    border: 'border-noc-green/30',
  },
  blue: {
    dot: 'bg-noc-blue shadow-glow-blue',
    text: 'text-noc-blue',
    border: 'border-noc-blue/30',
  },
  red: {
    dot: 'bg-noc-red shadow-glow-red',
    text: 'text-noc-red',
    border: 'border-noc-red/30',
  },
  muted: {
    dot: 'bg-noc-muted',
    text: 'text-noc-muted',
    border: 'border-noc-muted/20',
  },
};

export default function StatusCard({ label, value, sublabel, statusText, tone = 'blue' }) {
  const style = TONE_STYLES[tone] || TONE_STYLES.blue;

  return (
    <div className="bg-noc-card/90 border border-noc-muted/20 rounded-lg p-4 flex flex-col justify-between gap-3">
      <div className="flex items-center justify-between gap-2">
        <span className="font-display text-xs font-semibold uppercase tracking-widest text-noc-muted">
          {label}
        </span>
        {statusText && (
          <span
            className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded border bg-noc-bg/60 font-mono text-[10px] uppercase ${style.border} ${style.text}`}
          >
            <span className={`h-1.5 w-1.5 rounded-full ${style.dot}`} />
            {statusText}
          </span>
        )}
      </div>

      <div>
        <p className="font-mono text-xl font-semibold text-noc-white tracking-tight">
          {value}
        </p>
        {sublabel && <p className="text-xs text-noc-muted mt-1">{sublabel}</p>}
      </div>
    </div>
  );
}
