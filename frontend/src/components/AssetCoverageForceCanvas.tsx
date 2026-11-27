import { useMemo, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import type { AnchorEdge, AssetNode, ExplorationNode } from '../types/api';

interface AssetCoverageForceCanvasProps {
  enterpriseName: string;
  assets: AssetNode[];
  coveredAssetIds: string[];
  anchors: AnchorEdge[];
  nodes: ExplorationNode[];
  onSelectAsset?: (asset: AssetNode, linkedNodes: ExplorationNode[]) => void;
}

interface ForceNode {
  id: string;
  label: string;
  sublabel: string;
  kind: 'enterprise' | 'domain' | 'subdomain' | 'ip' | 'service' | 'endpoint';
  covered: boolean;
  hasFinding: boolean;
  x: number;
  y: number;
  r: number;
  rawAsset?: AssetNode;
}

const NODE_COLORS: Record<ForceNode['kind'], string> = {
  enterprise: '#94a3b8',
  domain: '#6366f1',
  subdomain: '#3b82f6',
  ip: '#0d9488',
  service: '#f59e0b',
  endpoint: '#e11d48',
};

export function AssetCoverageForceCanvas({
  enterpriseName,
  assets,
  coveredAssetIds,
  anchors,
  nodes,
  onSelectAsset,
}: AssetCoverageForceCanvasProps) {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [seed, setSeed] = useState(0);

  const coveredSet = useMemo(() => new Set(coveredAssetIds), [coveredAssetIds]);

  const assetToNodes = useMemo(() => {
    const map = new Map<string, ExplorationNode[]>();
    const nodeById = new Map(nodes.map((n) => [n.node_id, n]));
    for (const anc of anchors) {
      const n = nodeById.get(anc.node_id);
      if (!n) continue;
      if (!map.has(anc.asset_id)) map.set(anc.asset_id, []);
      map.get(anc.asset_id)!.push(n);
    }
    return map;
  }, [anchors, nodes]);

  const { fNodes, fEdges } = useMemo(() => {
    const cx = 560;
    const cy = 290;
    const outNodes: ForceNode[] = [];
    const outEdges: Array<{ id: string; x1: number; y1: number; x2: number; y2: number }> = [];

    const rootNode: ForceNode = {
      id: '__ent__',
      label: enterpriseName,
      sublabel: '授权目标范围',
      kind: 'enterprise',
      covered: true,
      hasFinding: false,
      x: cx,
      y: cy,
      r: 30,
    };
    outNodes.push(rootNode);

    const hosts = assets.filter((a) =>
      [
        'domain',
        'subdomain',
        'ip',
        'internal_host',
        'cidr',
        'network_zone',
        'pivot_node',
        'ad_domain',
        'identity_account',
      ].includes(a.asset_type),
    );
    const ports = assets.filter((a) =>
      ['port', 'service', 'internal_service'].includes(a.asset_type),
    );
    const endpoints = assets.filter((a) =>
      ['endpoint', 'repository', 'binary_sample', 'credential_artifact'].includes(a.asset_type),
    );

    const angleOffset = (seed % 8) * 0.18;

    // Inner Ring: Hosts / Domains
    const hostList = hosts.length > 0 ? hosts : [];
    const hostPositions = new Map<string, { x: number; y: number }>();
    hostList.forEach((h, idx) => {
      const angle =
        angleOffset + (idx / Math.max(1, hostList.length)) * Math.PI * 2 - Math.PI / 2;
      const dist = hostList.length === 1 ? 110 : 125;
      const hx = cx + Math.cos(angle) * dist;
      const hy = cy + Math.sin(angle) * dist;
      hostPositions.set(h.display_value, { x: hx, y: hy });
      const linked = assetToNodes.get(h.asset_id) ?? [];
      const hasFind = linked.some((n) => n.node_type === 'finding');
      outNodes.push({
        id: h.asset_id,
        label: h.display_value,
        sublabel: h.asset_type,
        kind: h.asset_type === 'domain' ? 'domain' : h.asset_type === 'subdomain' ? 'subdomain' : 'ip',
        covered: coveredSet.has(h.asset_id),
        hasFinding: hasFind,
        x: hx,
        y: hy,
        r: 22,
        rawAsset: h,
      });
      outEdges.push({ id: `e_root_${h.asset_id}`, x1: cx, y1: cy, x2: hx, y2: hy });
    });

    // Middle Ring: Ports / Services
    const portPositions = new Map<string, { x: number; y: number }>();
    ports.forEach((p, idx) => {
      const angle =
        angleOffset + 0.35 + (idx / Math.max(1, ports.length)) * Math.PI * 2 - Math.PI / 4;
      const dist = 195;
      const px = cx + Math.cos(angle) * dist;
      const py = cy + Math.sin(angle) * dist;
      portPositions.set(String(p.attributes?.port || p.display_value), { x: px, y: py });
      const parentPos = hostList[0]
        ? hostPositions.get(hostList[0].display_value) ?? { x: cx, y: cy }
        : { x: cx, y: cy };
      const linked = assetToNodes.get(p.asset_id) ?? [];
      outNodes.push({
        id: p.asset_id,
        label: `:${p.attributes?.port || p.display_value}`,
        sublabel: 'HTTP Service',
        kind: 'service',
        covered: coveredSet.has(p.asset_id),
        hasFinding: linked.some((n) => n.node_type === 'finding'),
        x: px,
        y: py,
        r: 20,
        rawAsset: p,
      });
      outEdges.push({
        id: `e_host_${p.asset_id}`,
        x1: parentPos.x,
        y1: parentPos.y,
        x2: px,
        y2: py,
      });
    });

    // Outer Ring: Discovered Endpoints
    const maxEps = endpoints.slice(0, 22);
    const defaultHub =
      ports.length > 0
        ? {
            x: outNodes.find((n) => n.kind === 'service')?.x ?? cx,
            y: outNodes.find((n) => n.kind === 'service')?.y ?? cy,
          }
        : hostList.length > 0
          ? hostPositions.get(hostList[0].display_value) ?? { x: cx, y: cy }
          : { x: cx, y: cy };

    maxEps.forEach((ep, idx) => {
      const spread = (idx / Math.max(1, maxEps.length)) * Math.PI * 1.85 - Math.PI * 0.85 + angleOffset;
      const radius = 235 + (idx % 2) * 38;
      const ex = cx + Math.cos(spread) * radius;
      const ey = cy + Math.sin(spread) * radius;
      let shortPath = ep.display_value;
      try {
        const u = new URL(ep.display_value);
        shortPath = u.pathname + u.search;
      } catch {
        shortPath = ep.display_value;
      }
      const linked = assetToNodes.get(ep.asset_id) ?? [];
      const hasFind = linked.some((n) => n.node_type === 'finding');
      outNodes.push({
        id: ep.asset_id,
        label: shortPath.length > 24 ? `${shortPath.slice(0, 22)}…` : shortPath,
        sublabel: ep.attributes?.status_code ? `HTTP ${ep.attributes.status_code}` : 'Endpoint',
        kind: 'endpoint',
        covered: coveredSet.has(ep.asset_id),
        hasFinding: hasFind,
        x: ex,
        y: ey,
        r: 17,
        rawAsset: ep,
      });
      outEdges.push({
        id: `e_ep_${ep.asset_id}`,
        x1: defaultHub.x,
        y1: defaultHub.y,
        x2: ex,
        y2: ey,
      });
    });

    return { fNodes: outNodes, fEdges: outEdges };
  }, [enterpriseName, assets, coveredSet, assetToNodes, seed]);

  const selectedForceNode = fNodes.find((n) => n.id === selectedId) ?? null;
  const selectedLinked = selectedForceNode?.rawAsset
    ? assetToNodes.get(selectedForceNode.rawAsset.asset_id) ?? []
    : [];

  return (
    <div className="relative xf-surface rounded-xl overflow-hidden border xf-border">
      {/* Top-Left Legend Overlay (matching assets_test.png) */}
      <div className="absolute top-4 left-4 z-10 w-64 rounded-xl border xf-border bg-[var(--bg-surface)]/95 backdrop-blur p-3.5 shadow-sm space-y-2.5 text-[11.5px]">
        <div className="flex items-center justify-between">
          <div>
            <span className="text-[var(--text-secondary)]">范围内 </span>
            <span className="font-semibold">{assets.length}</span>
            <span className="mx-1 text-[var(--text-muted)]">·</span>
            <span className="text-emerald-600 dark:text-emerald-400 font-semibold">
              已测 {coveredAssetIds.length}
            </span>
          </div>
          <button
            onClick={() => setSeed((s) => s + 1)}
            className="p-1 rounded hover:bg-[var(--bg-subtle)] cursor-pointer"
            title="重新布局"
          >
            <RefreshCw className="h-3.5 w-3.5 text-[var(--text-muted)]" />
          </button>
        </div>

        <div className="flex flex-wrap gap-2 text-[11px]">
          {[
            { k: 'enterprise', l: '公司' },
            { k: 'domain', l: '根域名' },
            { k: 'subdomain', l: '子域名' },
            { k: 'ip', l: 'IP' },
            { k: 'service', l: '服务' },
            { k: 'endpoint', l: '端点' },
          ].map((item) => (
            <span key={item.k} className="inline-flex items-center gap-1">
              <span
                className="h-3 w-3 rounded inline-block"
                style={{ backgroundColor: NODE_COLORS[item.k as ForceNode['kind']] }}
              />
              <span>{item.l}</span>
            </span>
          ))}
        </div>

        <div className="flex items-center gap-3 text-[11px] pt-1 border-t xf-border">
          <span className="inline-flex items-center gap-1">
            <span className="h-2.5 w-2.5 rounded-full bg-emerald-500" /> 已测 (高亮)
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="h-2.5 w-2.5 rounded-full bg-zinc-400" /> 未测
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="h-2.5 w-2.5 rounded-full border border-dashed border-zinc-400" /> 范围外
          </span>
        </div>

        <p className="text-[10.5px] text-[var(--text-muted)] leading-relaxed">
          力导向拓扑布局，点击任意资产节点可查看锚定的探测事实与已验证漏洞。
        </p>
      </div>

      {/* Selected Asset Detail Card (Top-Right) */}
      {selectedForceNode?.rawAsset && (
        <div className="absolute top-4 right-4 z-10 w-80 rounded-xl border xf-border bg-[var(--bg-surface)]/95 backdrop-blur p-3.5 shadow-sm space-y-2 text-[11.5px]">
          <div className="flex items-center justify-between">
            <span className="font-mono text-[10.5px] uppercase text-[var(--text-muted)]">
              {selectedForceNode.rawAsset.asset_type}
            </span>
            <span
              className={`px-2 py-0.5 rounded-full text-[10px] font-semibold ${
                selectedForceNode.covered
                  ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                  : 'bg-zinc-500/15 text-zinc-500'
              }`}
            >
              {selectedForceNode.covered ? '已测 (Anchored)' : '未测'}
            </span>
          </div>
          <div className="font-mono font-semibold break-all">
            {selectedForceNode.rawAsset.display_value}
          </div>
          <div className="text-[11px] text-[var(--text-secondary)]">
            关联探索节点：{selectedLinked.length} 个（事实{' '}
            {selectedLinked.filter((n) => n.node_type === 'fact').length} · 漏洞{' '}
            {selectedLinked.filter((n) => n.node_type === 'finding').length}）
          </div>
        </div>
      )}

      {/* Radial Force Canvas */}
      <div className="overflow-auto bg-[var(--bg-canvas)]">
        <svg width={1120} height={580} viewBox="0 0 1120 580" className="block mx-auto select-none">
          {/* Topology Edges */}
          {fEdges.map((e) => (
            <line
              key={e.id}
              x1={e.x1}
              y1={e.y1}
              x2={e.x2}
              y2={e.y2}
              stroke="var(--border-strong)"
              strokeWidth={1.4}
              opacity={0.65}
            />
          ))}

          {/* Force Nodes */}
          {fNodes.map((n) => {
            const fill = n.covered ? NODE_COLORS[n.kind] : '#94a3b8';
            const ringColor = n.hasFinding ? '#e11d48' : n.covered ? '#10b981' : '#cbd5e1';
            const isSelected = selectedId === n.id;
            return (
              <g
                key={n.id}
                transform={`translate(${n.x}, ${n.y})`}
                onClick={() => {
                  setSelectedId(isSelected ? null : n.id);
                  if (n.rawAsset && onSelectAsset) {
                    onSelectAsset(n.rawAsset, assetToNodes.get(n.rawAsset.asset_id) ?? []);
                  }
                }}
                style={{ cursor: 'pointer' }}
              >
                <circle
                  r={n.r + 4}
                  fill="none"
                  stroke={isSelected ? '#2563eb' : ringColor}
                  strokeWidth={isSelected ? 2.5 : n.covered ? 2 : 1.2}
                  strokeDasharray={n.kind === 'enterprise' ? '4 3' : undefined}
                />
                <circle r={n.r} fill={fill} opacity={n.covered ? 0.95 : 0.6} />
                <text
                  y={4}
                  textAnchor="middle"
                  fill="#ffffff"
                  fontSize="10"
                  fontWeight="700"
                  fontFamily="ui-monospace, monospace"
                >
                  {n.kind === 'enterprise'
                    ? 'ENT'
                    : n.kind === 'ip'
                      ? 'IP'
                      : n.kind === 'service'
                        ? 'SVC'
                        : n.kind === 'endpoint'
                          ? 'EP'
                          : 'DOM'}
                </text>
                <g transform={`translate(0, ${n.r + 16})`}>
                  <rect
                    x={-Math.max(46, n.label.length * 3.7)}
                    y={-11}
                    width={Math.max(92, n.label.length * 7.4)}
                    height={18}
                    rx={4}
                    fill="var(--bg-surface)"
                    stroke="var(--border-hairline)"
                  />
                  <text
                    textAnchor="middle"
                    y={2}
                    fill="var(--text-primary)"
                    fontSize="10.5"
                    fontWeight="500"
                    fontFamily="ui-monospace, monospace"
                  >
                    {n.label}
                  </text>
                </g>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}
