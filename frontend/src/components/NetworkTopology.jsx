import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { fetchNetworkRelationships } from '../services/api';

const COLORS = {
  green: '#00FF88', blue: '#00BFFF', red: '#FF3344', white: '#F1F5F9', muted: '#8493A3',
  surface: '#19232D', dark: '#111820',
};
const VIEWPORT_WIDTH = 1400;
const VIEWPORT_HEIGHT = 800;
const DEVICE_NODE_TYPES = new Set(['device', 'local_host', 'gateway']);
const isDeviceRecord = (node) => Boolean(
  node && DEVICE_NODE_TYPES.has(node.node_type) && (node.first_seen_at || node.network_profile_id)
);

function makeLayout(nodes) {
  const records = nodes.filter(isDeviceRecord);
  const devices = records.filter((node) => !node.is_gateway && node.node_type !== 'gateway' && !node.is_local_host);
  const cols = Math.max(3, Math.min(64, Math.ceil(Math.sqrt(Math.max(devices.length, 1) * 1.4))));
  const width = Math.max(1100, cols * 190 + 120);
  const rows = Math.ceil(devices.length / cols);
  const height = Math.max(720, 610 + rows * 150);
  const center = width / 2;
  const positions = {};
  const deviceIds = new Set(records.map((n) => n.node_id));
  const gateways = records.filter((n) => n.is_gateway || n.node_type === 'gateway');
  const local = records.find((n) => n.is_local_host || n.node_type === 'local_host');
  const gatewayIds = new Set(gateways.map((n) => n.node_id));

  nodes.forEach((node) => {
    if (node.node_type === 'network_profile') positions[node.node_id] = { x: center, y: 75 };
    else if (node.node_type === 'subnet') positions[node.node_id] = { x: center, y: 220 };
    else if (node.node_type === 'network_interface') positions[node.node_id] = { x: center - 250, y: 380 };
    else if (node.node_type === 'access_point') positions[node.node_id] = { x: center + 250, y: 380 };
    else if (node.node_type === 'gateway' && !isDeviceRecord(node)) positions[node.node_id] = { x: center + 250, y: 380 };
  });
  gateways.forEach((node, index) => {
    positions[node.node_id] = { x: center + (index - (gateways.length - 1) / 2) * 210, y: 400 };
  });
  if (local) positions[local.node_id] = { x: center, y: 545 };
  devices.forEach((node, index) => {
    const col = index % cols;
    const row = Math.floor(index / cols);
    positions[node.node_id] = {
      x: 60 + ((col + 0.5) * (width - 120)) / cols,
      y: 690 + row * 150,
    };
  });
  // Inventory nodes can share the gateway node ID; the record remains the one visible node.
  return { positions, width, height, deviceIds, gatewayIds };
}

function edgeKind(edge) {
  if (edge.relationship_type === 'HISTORICAL_NETWORK_ASSOCIATION') return 'historical';
  if (edge.relationship_type === 'ROUTER_REPORTED_CLIENT') return 'router';
  if (edge.origin === 'unavailable' || edge.confidence === 'none') return 'unknown';
  if (edge.origin === 'inferred' || edge.confidence === 'low' || edge.confidence === 'medium') return 'inferred';
  return 'confirmed';
}

const EDGE_STYLE = {
  confirmed: { stroke: COLORS.blue, dash: undefined, label: 'Confirmed' },
  router: { stroke: COLORS.green, dash: undefined, label: 'Router reported' },
  inferred: { stroke: COLORS.muted, dash: '7 6', label: 'Inferred' },
  unknown: { stroke: '#526170', dash: '2 7', label: 'Unknown' },
  historical: { stroke: '#687887', dash: '3 8', label: 'Historical' },
};

function nodeColor(node) {
  if (node.is_historical || node.detection_classification === 'HISTORICAL') return COLORS.muted;
  if (node.node_type === 'access_point') return COLORS.green;
  if (node.is_gateway || node.node_type === 'gateway' || node.node_type === 'network_interface') return COLORS.blue;
  if (node.status === 'online') return COLORS.green;
  if (node.status === 'offline') return COLORS.red;
  return COLORS.blue;
}

function NodeGlyph({ node }) {
  const text = `${node.device_type || ''} ${node.label || ''}`.toLowerCase();
  const glyph = node.node_type === 'network_profile' ? 'NET'
    : node.node_type === 'subnet' ? 'LAN'
      : node.node_type === 'network_interface' ? 'IF'
        : node.node_type === 'access_point' ? 'AP'
          : node.is_gateway || node.node_type === 'gateway' ? 'GW'
            : node.is_local_host ? 'PC'
              : text.includes('printer') ? 'PRN'
                : text.includes('mobile') || text.includes('phone') || text.includes('tablet') ? 'MOB'
                  : text.includes('laptop') ? 'LTP' : 'DEV';
  return <text x="0" y="-13" textAnchor="middle" fontSize="10" fontFamily="ui-monospace, monospace" fill={nodeColor(node)}>{glyph}</text>;
}

function MetricCard({ label, value, accent }) {
  return (
    <div className="bg-noc-card/90 border border-noc-muted/20 rounded-lg px-4 py-3 min-w-0">
      <p className="font-display text-[10px] uppercase tracking-widest text-noc-muted">{label}</p>
      <p className={`mt-1 font-mono text-xl font-semibold ${accent || 'text-noc-white'}`}>{value}</p>
    </div>
  );
}

export default function NetworkTopology({ onOpenDeviceIntelligence }) {
  const [graph, setGraph] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [selectedId, setSelectedId] = useState(null);
  const [viewport, setViewport] = useState({ x: 0, y: 0, scale: 1 });
  const [offsets, setOffsets] = useState({});
  const svgRef = useRef(null);
  const interactionRef = useRef(null);

  useEffect(() => {
    const controller = new AbortController();
    fetchNetworkRelationships(controller.signal)
      .then((result) => { setGraph(result); setError(null); })
      .catch((fetchError) => {
        if (fetchError?.name !== 'AbortError') setError(fetchError?.message || 'Unable to load network topology.');
      })
      .finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, []);

  const allDeviceNodes = useMemo(() => (graph?.nodes || []).filter(isDeviceRecord), [graph]);
  const types = useMemo(() => [...new Set(allDeviceNodes.map((node) => node.device_type || 'Unclassified'))].sort(), [allDeviceNodes]);
  const filteredDeviceIds = useMemo(() => {
    const query = search.trim().toLowerCase();
    return new Set(allDeviceNodes.filter((node) => {
      if (statusFilter !== 'all' && node.status !== statusFilter) return false;
      if (typeFilter !== 'all' && (node.device_type || 'Unclassified') !== typeFilter) return false;
      if (!query) return true;
      return [node.label, node.display_name, node.ip_address, node.ipv6_address,
        node.mac_address, node.manufacturer, node.device_type, node.operating_system]
        .some((value) => value?.toLowerCase().includes(query));
    }).map((node) => node.node_id));
  }, [allDeviceNodes, search, statusFilter, typeFilter]);

  const visibleNodes = useMemo(() => (graph?.nodes || []).filter((node) => (
    !isDeviceRecord(node) || filteredDeviceIds.has(node.node_id)
  )), [graph, filteredDeviceIds]);
  const visibleIds = useMemo(() => new Set(visibleNodes.map((node) => node.node_id)), [visibleNodes]);
  const visibleEdges = useMemo(() => (graph?.edges || []).filter((edge) => (
    visibleIds.has(edge.source_id) && visibleIds.has(edge.target_id)
  )), [graph, visibleIds]);
  const layout = useMemo(() => makeLayout(visibleNodes), [visibleNodes]);
  const nodeById = useMemo(() => new Map((graph?.nodes || []).map((node) => [node.node_id, node])), [graph]);
  const selected = selectedId ? nodeById.get(selectedId) : null;
  const relatedIds = useMemo(() => new Set(visibleEdges.flatMap((edge) => (
    edge.source_id === selectedId ? [edge.target_id]
      : edge.target_id === selectedId ? [edge.source_id] : []
  ))), [visibleEdges, selectedId]);
  const counts = graph?.counts || { total: allDeviceNodes.length, online: 0, offline: 0, unknown: allDeviceNodes.length };
  const classCounts = graph?.classification_counts || {};

  useEffect(() => {
    if (selectedId && !filteredDeviceIds.has(selectedId)) setSelectedId(null);
  }, [filteredDeviceIds, selectedId]);

  const fitToScreen = useCallback(() => {
    if (!svgRef.current) return;
    const scale = Math.min(VIEWPORT_WIDTH / layout.width, VIEWPORT_HEIGHT / layout.height, 1.1);
    const fittedScale = Math.max(0.015, scale || 0.6);
    setViewport({
      scale: fittedScale,
      x: (VIEWPORT_WIDTH - layout.width * fittedScale) / 2,
      y: (VIEWPORT_HEIGHT - layout.height * fittedScale) / 2,
    });
  }, [layout.width, layout.height]);

  useEffect(() => { if (graph) fitToScreen(); }, [graph, fitToScreen]);

  const zoom = useCallback((factor, centerX = VIEWPORT_WIDTH / 2, centerY = VIEWPORT_HEIGHT / 2) => {
    setViewport((current) => {
      const scale = Math.max(0.015, Math.min(2.4, current.scale * factor));
      const ratio = scale / current.scale;
      return {
        scale,
        x: centerX - (centerX - current.x) * ratio,
        y: centerY - (centerY - current.y) * ratio,
      };
    });
  }, [layout.width, layout.height]);

  const toGraphPoint = (event) => {
    const rect = svgRef.current?.getBoundingClientRect();
    if (!rect) return { x: 0, y: 0 };
    return { x: ((event.clientX - rect.left) / rect.width) * VIEWPORT_WIDTH, y: ((event.clientY - rect.top) / rect.height) * VIEWPORT_HEIGHT };
  };

  const handlePointerMove = (event) => {
    const interaction = interactionRef.current;
    if (!interaction) return;
    const point = toGraphPoint(event);
    if (interaction.kind === 'pan') {
      const dx = point.x - interaction.last.x;
      const dy = point.y - interaction.last.y;
      setViewport((current) => ({ ...current, x: current.x + dx, y: current.y + dy }));
      interaction.last = point;
    } else if (interaction.kind === 'node') {
      const dx = (point.x - interaction.start.x) / viewport.scale;
      const dy = (point.y - interaction.start.y) / viewport.scale;
      setOffsets((current) => ({ ...current, [interaction.id]: { x: interaction.offset.x + dx, y: interaction.offset.y + dy } }));
    }
  };

  const handlePointerUp = () => { interactionRef.current = null; };
  const handleWheel = (event) => {
    event.preventDefault();
    const point = toGraphPoint(event);
    zoom(event.deltaY < 0 ? 1.1 : 0.9, point.x, point.y);
  };

  const handleNodePointerDown = (event, node) => {
    event.preventDefault();
    event.stopPropagation();
    const point = toGraphPoint(event);
    const offset = offsets[node.node_id] || { x: 0, y: 0 };
    interactionRef.current = { kind: 'node', id: node.node_id, start: point, offset };
    setSelectedId(node.node_id);
  };

  const deviceNodeCount = visibleNodes.filter(isDeviceRecord).length;
  const resetLayout = () => { setOffsets({}); setViewport({ x: 0, y: 0, scale: 1 }); fitToScreen(); };

  return (
    <main className="flex-1 min-w-0 p-4 md:p-6 space-y-5 noc-grid-bg overflow-y-auto" data-testid="network-topology-page">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-[0.22em] text-noc-blue">Phase 05 · Evidence-based graph</p>
          <h2 className="font-display text-2xl font-bold uppercase tracking-wider text-noc-white">Network Topology</h2>
          <p className="mt-1 text-xs text-noc-muted">Relationships reflect OS observations, inventory records, or authorized router telemetry. Lines do not imply physical cabling.</p>
        </div>
        <div className="font-mono text-[10px] text-noc-muted">{graph?.timestamp ? `Updated ${graph.timestamp}` : 'Waiting for topology data'}</div>
      </header>

      <section aria-label="Network overview" className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 gap-3">
        <MetricCard label="Total devices" value={counts.total ?? 0} />
        <MetricCard label="Online" value={counts.online ?? 0} accent="text-noc-green" />
        <MetricCard label="Offline" value={counts.offline ?? 0} accent="text-noc-red" />
        <MetricCard label="Unknown" value={counts.unknown ?? 0} accent="text-noc-blue" />
        <MetricCard label="Router reported" value={classCounts.router_reported ?? 0} accent="text-noc-green" />
        <MetricCard label="Newly discovered" value={classCounts.newly_discovered ?? 0} accent="text-noc-blue" />
      </section>

      <section aria-label="Current network details" className="grid grid-cols-2 md:grid-cols-5 gap-2.5 bg-noc-card/80 border border-noc-muted/20 rounded-lg p-4 font-mono text-[11px]">
        <div><span className="text-noc-muted block">SSID</span><span className="text-noc-white">{graph?.scope?.ssid || 'Unavailable'}</span></div>
        <div><span className="text-noc-muted block">Interface</span><span className="text-noc-white">{graph?.scope?.interface_name || 'Unavailable'}</span></div>
        <div><span className="text-noc-muted block">IPv4 subnet</span><span className="text-noc-white">{graph?.subnet_cidr || 'Unavailable'}</span></div>
        <div><span className="text-noc-muted block">Default gateway</span><span className="text-noc-white">{graph?.gateway_ip || 'Unavailable'}</span></div>
        <div><span className="text-noc-muted block">Network category</span><span className="text-noc-white">{graph?.scope?.network_category || 'Unavailable'}</span></div>
      </section>

      <section className="bg-noc-card/90 border border-noc-muted/20 rounded-lg overflow-hidden" aria-label="Interactive network topology">
        <div className="flex flex-col 2xl:flex-row 2xl:items-center justify-between gap-3 p-4 border-b border-noc-muted/15">
          <div className="flex flex-wrap items-center gap-2">
            <input aria-label="Search devices" data-testid="topology-search" type="search" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search name, IP, MAC, type..." className="w-full sm:w-64 px-3 py-2 rounded bg-noc-bg border border-noc-muted/30 text-noc-white font-mono text-xs" />
            <select aria-label="Filter by device type" data-testid="topology-type-filter" value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)} className="px-2.5 py-2 rounded bg-noc-bg border border-noc-muted/30 text-noc-white font-mono text-xs">
              <option value="all">All types</option>
              {types.map((type) => <option key={type} value={type}>{type}</option>)}
            </select>
            <select aria-label="Filter by status" data-testid="topology-status-filter" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className="px-2.5 py-2 rounded bg-noc-bg border border-noc-muted/30 text-noc-white font-mono text-xs">
              <option value="all">All statuses</option><option value="online">Online</option><option value="offline">Offline</option><option value="unknown">Unknown</option>
            </select>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <button type="button" aria-label="Zoom in" onClick={() => zoom(1.2)} className="px-2.5 py-2 rounded bg-noc-dark border border-noc-muted/25 text-noc-white font-mono">+</button>
            <button type="button" aria-label="Zoom out" onClick={() => zoom(0.83)} className="px-2.5 py-2 rounded bg-noc-dark border border-noc-muted/25 text-noc-white font-mono">−</button>
            <button type="button" onClick={fitToScreen} className="px-2.5 py-2 rounded bg-noc-dark border border-noc-muted/25 text-noc-blue font-mono text-[10px] uppercase">Fit to screen</button>
            <button type="button" onClick={resetLayout} className="px-2.5 py-2 rounded bg-noc-dark border border-noc-muted/25 text-noc-muted font-mono text-[10px] uppercase">Reset layout</button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-2 border-b border-noc-muted/10 font-mono text-[10px]">
          {Object.entries(EDGE_STYLE).map(([key, style]) => <span key={key} className="inline-flex items-center gap-1.5 text-noc-muted"><i className="inline-block w-5 border-t-2" style={{ borderColor: style.stroke, borderStyle: style.dash ? 'dashed' : 'solid' }} />{style.label}</span>)}
          <span className="ml-auto text-noc-muted">{deviceNodeCount} device node(s) shown · Drag nodes or background to pan</span>
        </div>

        {loading ? (
          <div className="h-[420px] grid place-items-center text-noc-muted font-mono text-xs" data-testid="topology-loading">Loading relationship data…</div>
        ) : error ? (
          <div role="alert" className="m-4 p-4 rounded border border-noc-red/30 bg-noc-dark text-noc-red font-mono text-xs" data-testid="topology-error">{error}</div>
        ) : !graph || allDeviceNodes.length === 0 ? (
          <div className="h-[420px] grid place-items-center text-center p-8" data-testid="topology-empty">
            <div><p className="font-display text-sm uppercase tracking-widest text-noc-white">No device records for this network yet</p><p className="mt-2 text-xs text-noc-muted">Run an authorized Enhanced Scan from Device Discovery to populate the topology.</p></div>
          </div>
        ) : filteredDeviceIds.size === 0 ? (
          <div className="h-[420px] grid place-items-center text-noc-muted font-mono text-xs" data-testid="topology-no-match">No devices match the current search and filters.</div>
        ) : (
          <svg
            ref={svgRef}
            role="img"
            aria-label="Interactive network topology graph"
            data-testid="topology-graph"
            viewBox={`0 0 ${VIEWPORT_WIDTH} ${VIEWPORT_HEIGHT}`}
            className="block w-full h-[520px] xl:h-[680px] touch-none cursor-grab active:cursor-grabbing"
            onPointerMove={handlePointerMove}
            onPointerUp={handlePointerUp}
            onPointerCancel={handlePointerUp}
            onWheel={handleWheel}
          >
            <defs>
              <pattern id="topology-grid" width="40" height="40" patternUnits="userSpaceOnUse"><path d="M 40 0 L 0 0 0 40" fill="none" stroke="#8493A3" strokeOpacity="0.08" strokeWidth="1" /></pattern>
            </defs>
            <rect width={VIEWPORT_WIDTH} height={VIEWPORT_HEIGHT} fill="url(#topology-grid)" onPointerDown={(event) => {
              if (event.target !== event.currentTarget) return;
              const point = toGraphPoint(event);
              interactionRef.current = { kind: 'pan', last: point };
              setSelectedId(null);
            }} />
            <g transform={`translate(${viewport.x} ${viewport.y}) scale(${viewport.scale})`}>
              {visibleEdges.map((edge, index) => {
                const source = layout.positions[edge.source_id];
                const target = layout.positions[edge.target_id];
                if (!source || !target) return null;
                const sourceOffset = offsets[edge.source_id] || { x: 0, y: 0 };
                const targetOffset = offsets[edge.target_id] || { x: 0, y: 0 };
                const from = { x: source.x + sourceOffset.x, y: source.y + sourceOffset.y };
                const to = { x: target.x + targetOffset.x, y: target.y + targetOffset.y };
                const kind = edgeKind(edge);
                const style = EDGE_STYLE[kind];
                const isRelated = !selectedId || edge.source_id === selectedId || edge.target_id === selectedId || relatedIds.has(edge.source_id) || relatedIds.has(edge.target_id);
                return <line key={`${edge.source_id}-${edge.target_id}-${edge.relationship_type}-${index}`} data-edge-type={kind} x1={from.x} y1={from.y} x2={to.x} y2={to.y} stroke={style.stroke} strokeWidth={kind === 'router' ? 3 : 2} strokeDasharray={style.dash} opacity={isRelated ? 0.72 : 0.12}><title>{`${style.label}: ${edge.evidence}`}</title></line>;
              })}
              {visibleNodes.map((node) => {
                const pos = layout.positions[node.node_id];
                if (!pos) return null;
                const offset = offsets[node.node_id] || { x: 0, y: 0 };
                const x = pos.x + offset.x;
                const y = pos.y + offset.y;
                const isRecord = isDeviceRecord(node);
                const isSelected = selectedId === node.node_id;
                const isRelated = relatedIds.has(node.node_id);
                const color = nodeColor(node);
                const dim = selectedId && !isSelected && !isRelated ? 0.3 : 1;
                return (
                  <g key={node.node_id} role={isRecord ? 'button' : undefined} tabIndex={isRecord ? 0 : undefined} aria-label={isRecord ? `${node.display_name || node.label}, ${node.ip_address || ''}, ${node.status || 'unknown'}` : undefined} data-testid={isRecord ? `topology-node-${node.node_id}` : undefined} transform={`translate(${x} ${y})`} opacity={dim} onPointerDown={(event) => isRecord && handleNodePointerDown(event, node)} onClick={() => isRecord && setSelectedId(node.node_id)} onKeyDown={(event) => { if (isRecord && (event.key === 'Enter' || event.key === ' ')) setSelectedId(node.node_id); }} className={isRecord ? 'cursor-pointer' : ''}>
                    <rect x="-76" y="-39" width="152" height="78" rx="9" fill={COLORS.surface} stroke={isSelected ? COLORS.white : color} strokeWidth={isSelected ? 3 : isRelated ? 2.5 : 1.6} strokeDasharray={node.is_historical ? '5 4' : undefined} />
                    <NodeGlyph node={node} />
                    <text x="0" y="4" textAnchor="middle" fontSize="11" fontWeight="600" fontFamily="Inter, sans-serif" fill={COLORS.white}>{String(node.label || node.node_type).slice(0, 21)}</text>
                    <text x="0" y="23" textAnchor="middle" fontSize="9" fontFamily="ui-monospace, monospace" fill={COLORS.muted}>{node.ip_address || node.mac_address || node.node_type.replaceAll('_', ' ')}</text>
                    {isRecord && node.status && <circle cx="65" cy="-29" r="4.5" fill={node.status === 'online' ? COLORS.green : node.status === 'offline' ? COLORS.red : COLORS.blue} />}
                    <title>{`${node.display_name || node.label}${node.ip_address ? ` · ${node.ip_address}` : ''}${node.device_type ? ` · ${node.device_type}` : ''}`}</title>
                  </g>
                );
              })}
            </g>
          </svg>
        )}

        <div className="px-4 py-2 border-t border-noc-muted/10 text-[10px] font-mono text-noc-muted">Internet reachability has not been tested; no Internet node is shown. Gateway nodes reflect OS route evidence. Access point nodes appear only when authorized router/AP telemetry reports them.</div>
      </section>

      {selected && isDeviceRecord(selected) && (
        <section data-testid="topology-device-details" className="bg-noc-dark border border-noc-blue/35 rounded-lg p-4 md:p-5 space-y-3">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div><p className="font-mono text-[10px] uppercase text-noc-blue">Selected device · {selected.node_id}</p><h3 className="mt-1 font-display text-lg font-bold text-noc-white">{selected.display_name || selected.label}</h3><p className="font-mono text-xs text-noc-muted">{selected.ip_address || 'IPv4 unavailable'} · {selected.status || 'unknown'} {selected.is_historical ? '· HISTORICAL' : ''}</p></div>
            <button type="button" onClick={() => onOpenDeviceIntelligence?.(selected.node_id)} className="px-3 py-2 rounded bg-noc-blue/15 border border-noc-blue/40 font-mono text-[10px] uppercase text-noc-blue">Open Device Intelligence</button>
          </div>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-2.5 font-mono text-[11px]">
            <div className="bg-noc-bg/70 rounded p-2.5"><span className="text-noc-muted block">MAC</span><span className="text-noc-white">{selected.mac_address || 'Unavailable'}</span></div>
            <div className="bg-noc-bg/70 rounded p-2.5"><span className="text-noc-muted block">Manufacturer</span><span className="text-noc-white">{selected.manufacturer || 'Unavailable'} {selected.manufacturer ? `(${selected.manufacturer_origin})` : ''}</span></div>
            <div className="bg-noc-bg/70 rounded p-2.5"><span className="text-noc-muted block">Device type</span><span className="text-noc-white">{selected.device_type || 'Unclassified'} {selected.device_type ? `(${selected.device_type_origin})` : ''}</span></div>
            <div className="bg-noc-bg/70 rounded p-2.5"><span className="text-noc-muted block">Operating system</span><span className="text-noc-white">{selected.operating_system || 'Unavailable'}</span></div>
            <div className="bg-noc-bg/70 rounded p-2.5"><span className="text-noc-muted block">Network / interface</span><span className="text-noc-white">{selected.network_profile_id || 'Unavailable'} / {selected.interface_name || 'Unavailable'}</span></div>
            <div className="bg-noc-bg/70 rounded p-2.5"><span className="text-noc-muted block">Gateway relationship</span><span className="text-noc-white">{selected.gateway_relationship || 'Unavailable'}</span></div>
            <div className="bg-noc-bg/70 rounded p-2.5"><span className="text-noc-muted block">First seen</span><span className="text-noc-white">{selected.first_seen_at || 'Unavailable'}</span></div>
            <div className="bg-noc-bg/70 rounded p-2.5"><span className="text-noc-muted block">Last seen</span><span className="text-noc-white">{selected.last_seen_at || 'Unavailable'}</span></div>
            <div className="bg-noc-bg/70 rounded p-2.5"><span className="text-noc-muted block">Sources</span><span className="text-noc-white">{selected.discovery_sources?.join(', ') || 'Unavailable'}</span></div>
          </div>
          <div className="flex flex-wrap gap-1.5">{(selected.relationships || []).map((relationship, index) => <span key={`${relationship.relationship_type}-${index}`} title={relationship.evidence} className="rounded border border-noc-muted/25 bg-noc-bg px-2 py-1 font-mono text-[10px] text-noc-muted">{relationship.label} · {relationship.origin} · {relationship.confidence}</span>)}</div>
          {selected.historical_ips?.length > 0 && <p className="text-[11px] font-mono text-noc-muted">Historical IPs: {selected.historical_ips.join(', ')}</p>}
        </section>
      )}
    </main>
  );
}
