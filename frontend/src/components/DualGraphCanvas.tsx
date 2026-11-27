import { useMemo, useState } from 'react';
import { Maximize2, ZoomIn, ZoomOut } from 'lucide-react';
import type {
  AnchorEdge,
  AssetNode,
  AssetRelation,
  ExplorationEdge,
  ExplorationNode,
} from '../types/api';

interface DualGraphCanvasProps {
  assets: AssetNode[];
  assetRelations: AssetRelation[];
  nodes: ExplorationNode[];
  edges: ExplorationEdge[];
  anchors: AnchorEdge[];
  coveredAssetIds: string[];
  onSelectExplorationNode: (node: ExplorationNode) => void;
  selectedAssetId: string | null;
  onSelectAssetId: (assetId: string | null) => void;
}

interface PositionedBox {
  id: string;
  x: number;
  y: number;
  w: number;
  h: number;
}

const ASSET_COL: Record<string, number> = {
  domain: 0,
  subdomain: 0,
  cidr: 0,
  ip: 1,
  internal_host: 1,
  port: 1,
  service: 1,
  endpoint: 2,
  repository: 2,
  binary_sample: 2,
  credential_target: 2,
};

const EXP_COL: Record<string, number> = {
  goal: 0,
  intent: 1,
  fact: 2,
  summary: 2,
  finding: 3,
};

function nodeStroke(status: string, isFinding: boolean): string {
  const s = status.toLowerCase();
  if (s === 'verified') return '#10b981';
  if (s === 'rejected' || s === 'denied' || s === 'failed') return '#f43f5e';
  if (s === 'candidate' || s === 'insufficient_evidence') return '#f59e0b';
  if (s === 'excluded') return '#a855f7';
  if (isFinding) return '#f59e0b';
  return 'var(--border-strong)';
}

export function DualGraphCanvas({
  assets,
  assetRelations,
  nodes,
  edges,
  anchors,
  coveredAssetIds,
  onSelectExplorationNode,
  selectedAssetId,
  onSelectAssetId,
}: DualGraphCanvasProps) {
  const [zoom, setZoom] = useState(1);
  const [hoveredAssetId, setHoveredAssetId] = useState<string | null>(null);
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);

  const coveredSet = useMemo(() => new Set(coveredAssetIds), [coveredAssetIds]);
  const visibleNodes = useMemo(
    () => nodes.filter((n) => n.status !== 'compressed'),
    [nodes],
  );

  // Bidirectional anchor lookup for live cross-highlighting
  const { assetToNodes, nodeToAssets } = useMemo(() => {
    const a2n = new Map<string, Set<string>>();
    const n2a = new Map<string, Set<string>>();
    for (const anc of anchors) {
      if (!a2n.has(anc.asset_id)) a2n.set(anc.asset_id, new Set());
      if (!n2a.has(anc.node_id)) n2a.set(anc.node_id, new Set());
      a2n.get(anc.asset_id)!.add(anc.node_id);
      n2a.get(anc.node_id)!.add(anc.asset_id);
    }
    return { assetToNodes: a2n, nodeToAssets: n2a };
  }, [anchors]);

  const activeAssetId = hoveredAssetId ?? selectedAssetId;

  const { assetPos, expPos, svgWidth, svgHeight } = useMemo(() => {
    const aBuckets: AssetNode[][] = [[], [], []];
    for (const a of assets) {
      const col = ASSET_COL[a.asset_type] ?? 2;
      aBuckets[col].push(a);
    }

    const eBuckets: ExplorationNode[][] = [[], [], [], []];
    for (const n of visibleNodes) {
      const col = EXP_COL[n.node_type] ?? 2;
      eBuckets[col].push(n);
    }

    const boxW = 168;
    const boxH = 44;
    const rowGap = 14;
    const colGap = 28;
    const leftPad = 24;
    const topPad = 56;
    const bridgeGap = 92;

    const aMap = new Map<string, PositionedBox>();
    let maxRows = 3;
    aBuckets.forEach((colItems, cIdx) => {
      maxRows = Math.max(maxRows, colItems.length);
      colItems.forEach((item, rIdx) => {
        aMap.set(item.asset_id, {
          id: item.asset_id,
          x: leftPad + cIdx * (boxW + colGap),
          y: topPad + rIdx * (boxH + rowGap),
          w: boxW,
          h: boxH,
        });
      });
    });

    const expStartX = leftPad + 3 * (boxW + colGap) + bridgeGap;
    const eMap = new Map<string, PositionedBox>();
    eBuckets.forEach((colItems, cIdx) => {
      maxRows = Math.max(maxRows, colItems.length);
      colItems.forEach((item, rIdx) => {
        eMap.set(item.node_id, {
          id: item.node_id,
          x: expStartX + cIdx * (boxW + colGap),
          y: topPad + rIdx * (boxH + rowGap),
          w: boxW,
          h: boxH,
        });
      });
    });

    const width = expStartX + 4 * (boxW + colGap) + leftPad;
    const height = Math.max(380, topPad + maxRows * (boxH + rowGap) + 40);
    return { assetPos: aMap, expPos: eMap, svgWidth: width, svgHeight: height };
  }, [assets, visibleNodes]);

  const isAnchorHighlighted = (anc: AnchorEdge): boolean => {
    if (hoveredNodeId) return anc.node_id === hoveredNodeId;
    if (activeAssetId) return anc.asset_id === activeAssetId;
    return false;
  };

  const isAssetHighlighted = (aid: string): boolean => {
    if (hoveredNodeId) return nodeToAssets.get(hoveredNodeId)?.has(aid) ?? false;
    if (activeAssetId) return aid === activeAssetId;
    return false;
  };

  const isExpHighlighted = (nid: string): boolean => {
    if (hoveredNodeId) return nid === hoveredNodeId;
    if (activeAssetId) return assetToNodes.get(activeAssetId)?.has(nid) ?? false;
    return false;
  };

  const hasFocus = Boolean(hoveredNodeId || activeAssetId);
  const expStartX = 24 + 3 * (168 + 28) + 92;

  return (
    <div className="xf-surface rounded-lg overflow-hidden flex flex-col">
      {/* Toolbar */}
      <div className="px-4 py-2.5 border-b xf-border flex items-center justify-between gap-3 flex-wrap">
        <div className="flex items-center gap-4 text-[11px] text-[var(--text-secondary)]">
          <span className="font-semibold text-[var(--text-primary)]">
            Dual-Graph Interactive Canvas
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-emerald-500" /> Covered / Verified
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-amber-500" /> Candidate / Uncovered
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-blue-500" /> Anchor Cross-Link
          </span>
        </div>

        <div className="flex items-center gap-1.5">
          {selectedAssetId && (
            <button
              onClick={() => onSelectAssetId(null)}
              className="xf-btn-secondary px-2 py-1 rounded text-[11px] cursor-pointer"
            >
              Clear Asset Filter
            </button>
          )}
          <button
            onClick={() => setZoom((z) => Math.max(0.55, Number((z - 0.15).toFixed(2))))}
            className="xf-btn-secondary p-1 rounded cursor-pointer"
            title="Zoom Out"
          >
            <ZoomOut className="h-3.5 w-3.5" />
          </button>
          <span className="font-mono text-[11px] text-[var(--text-muted)] w-11 text-center tabular-nums">
            {Math.round(zoom * 100)}%
          </span>
          <button
            onClick={() => setZoom((z) => Math.min(1.6, Number((z + 0.15).toFixed(2))))}
            className="xf-btn-secondary p-1 rounded cursor-pointer"
            title="Zoom In"
          >
            <ZoomIn className="h-3.5 w-3.5" />
          </button>
          <button
            onClick={() => setZoom(1)}
            className="xf-btn-secondary p-1 rounded cursor-pointer"
            title="Reset Zoom"
          >
            <Maximize2 className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {/* Scrollable SVG Viewport */}
      <div className="overflow-auto bg-[var(--bg-canvas)] max-h-[600px]">
        <svg
          width={svgWidth * zoom}
          height={svgHeight * zoom}
          viewBox={`0 0 ${svgWidth} ${svgHeight}`}
          className="block select-none"
        >
          {/* Section Headers & Divider */}
          <text
            x={24}
            y={28}
            fill="var(--text-muted)"
            fontSize="11"
            fontWeight="600"
            letterSpacing="0.06em"
          >
            UNIFIED ASSET GRAPH ({assets.length}) — DOMAIN / HOST / ENDPOINT &amp; REPO
          </text>
          <line
            x1={expStartX - 46}
            y1={14}
            x2={expStartX - 46}
            y2={svgHeight - 16}
            stroke="var(--border-hairline)"
            strokeDasharray="4 4"
          />
          <text
            x={expStartX}
            y={28}
            fill="var(--text-muted)"
            fontSize="11"
            fontWeight="600"
            letterSpacing="0.06em"
          >
            EXPLORATION GRAPH ({visibleNodes.length}) — GOAL → INTENT → FACT → FINDING
          </text>

          {/* Asset hierarchy edges */}
          {assetRelations.map((rel) => {
            const p = assetPos.get(rel.parent_asset_id);
            const c = assetPos.get(rel.child_asset_id);
            if (!p || !c) return null;
            const x1 = p.x + p.w;
            const y1 = p.y + p.h / 2;
            const x2 = c.x;
            const y2 = c.y + c.h / 2;
            const mx = (x1 + x2) / 2;
            return (
              <path
                key={rel.relation_id}
                d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                fill="none"
                stroke="var(--border-strong)"
                strokeWidth="1.2"
                opacity={hasFocus ? 0.25 : 0.75}
              />
            );
          })}

          {/* Exploration lineage edges */}
          {edges.map((ed) => {
            const s = expPos.get(ed.src_node_id);
            const d = expPos.get(ed.dst_node_id);
            if (!s || !d) return null;
            const x1 = s.x + s.w;
            const y1 = s.y + s.h / 2;
            const x2 = d.x;
            const y2 = d.y + d.h / 2;
            const mx = (x1 + x2) / 2;
            return (
              <path
                key={ed.edge_id}
                d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                fill="none"
                stroke="var(--border-strong)"
                strokeWidth="1.2"
                opacity={hasFocus ? 0.25 : 0.75}
              />
            );
          })}

          {/* Anchor Cross-Links (Exploration Node <-> Asset Node) */}
          {anchors.map((anc) => {
            const a = assetPos.get(anc.asset_id);
            const n = expPos.get(anc.node_id);
            if (!a || !n) return null;
            const highlighted = isAnchorHighlighted(anc);
            const x1 = a.x + a.w;
            const y1 = a.y + a.h / 2;
            const x2 = n.x;
            const y2 = n.y + n.h / 2;
            const c1x = x1 + 60;
            const c2x = x2 - 60;
            return (
              <path
                key={anc.anchor_id}
                d={`M ${x1} ${y1} C ${c1x} ${y1}, ${c2x} ${y2}, ${x2} ${y2}`}
                fill="none"
                stroke={highlighted ? '#3b82f6' : '#64748b'}
                strokeWidth={highlighted ? 2.2 : 1}
                strokeDasharray={highlighted ? undefined : '3 3'}
                opacity={highlighted ? 0.95 : hasFocus ? 0.08 : 0.28}
              />
            );
          })}

          {/* Asset Nodes */}
          {assets.map((asset) => {
            const pos = assetPos.get(asset.asset_id);
            if (!pos) return null;
            const covered = coveredSet.has(asset.asset_id);
            const hl = isAssetHighlighted(asset.asset_id);
            const merged =
              asset.origins.includes('external_import') &&
              asset.origins.includes('internal_discovery');
            const originTag = merged
              ? 'MERGED'
              : asset.origins.includes('external_import')
                ? 'EXT'
                : 'INT';
            return (
              <g
                key={asset.asset_id}
                transform={`translate(${pos.x}, ${pos.y})`}
                onMouseEnter={() => setHoveredAssetId(asset.asset_id)}
                onMouseLeave={() => setHoveredAssetId(null)}
                onClick={() =>
                  onSelectAssetId(selectedAssetId === asset.asset_id ? null : asset.asset_id)
                }
                style={{ cursor: 'pointer', opacity: hasFocus && !hl ? 0.35 : 1 }}
              >
                <rect
                  width={pos.w}
                  height={pos.h}
                  rx={7}
                  fill="var(--bg-surface)"
                  stroke={hl ? '#3b82f6' : covered ? '#10b981' : 'var(--border-strong)'}
                  strokeWidth={hl ? 2 : 1.2}
                />
                <circle cx={12} cy={14} r={3.5} fill={covered ? '#10b981' : '#f59e0b'} />
                <text
                  x={22}
                  y={17}
                  fill="var(--text-muted)"
                  fontSize="9.5"
                  fontFamily="ui-monospace, monospace"
                >
                  {asset.asset_type.toUpperCase()}
                </text>
                <text
                  x={pos.w - 8}
                  y={17}
                  textAnchor="end"
                  fill={merged ? '#3b82f6' : 'var(--text-muted)'}
                  fontSize="9"
                  fontWeight="600"
                  fontFamily="ui-monospace, monospace"
                >
                  {originTag}
                </text>
                <text
                  x={10}
                  y={33}
                  fill="var(--text-primary)"
                  fontSize="11"
                  fontWeight="500"
                  fontFamily="ui-monospace, monospace"
                >
                  {asset.display_value.length > 22
                    ? `${asset.display_value.slice(0, 21)}…`
                    : asset.display_value}
                </text>
              </g>
            );
          })}

          {/* Exploration Nodes */}
          {visibleNodes.map((node) => {
            const pos = expPos.get(node.node_id);
            if (!pos) return null;
            const hl = isExpHighlighted(node.node_id);
            const isFinding = node.node_type === 'finding';
            return (
              <g
                key={node.node_id}
                transform={`translate(${pos.x}, ${pos.y})`}
                onMouseEnter={() => setHoveredNodeId(node.node_id)}
                onMouseLeave={() => setHoveredNodeId(null)}
                onClick={() => onSelectExplorationNode(node)}
                style={{ cursor: 'pointer', opacity: hasFocus && !hl ? 0.35 : 1 }}
              >
                <rect
                  width={pos.w}
                  height={pos.h}
                  rx={7}
                  fill="var(--bg-surface)"
                  stroke={hl ? '#3b82f6' : nodeStroke(node.status, isFinding)}
                  strokeWidth={hl ? 2 : isFinding ? 1.8 : 1.2}
                />
                <text
                  x={10}
                  y={16}
                  fill="var(--text-muted)"
                  fontSize="9.5"
                  fontWeight="600"
                  fontFamily="ui-monospace, monospace"
                >
                  {node.node_type.toUpperCase()}
                </text>
                <text
                  x={pos.w - 8}
                  y={16}
                  textAnchor="end"
                  fill="var(--text-secondary)"
                  fontSize="9"
                  fontFamily="ui-monospace, monospace"
                >
                  {node.status}
                </text>
                <text
                  x={10}
                  y={33}
                  fill="var(--text-primary)"
                  fontSize="11"
                  fontWeight="500"
                >
                  {node.title.length > 21 ? `${node.title.slice(0, 20)}…` : node.title}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}
