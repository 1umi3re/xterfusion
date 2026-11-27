import { useMemo, useState } from 'react';
import { Maximize2, ZoomIn, ZoomOut } from 'lucide-react';
import type { ExplorationEdge, ExplorationNode, HumanHint } from '../types/api';

interface ExplorationChainCanvasProps {
  taskName: string;
  rawGoal: string;
  nodes: ExplorationNode[];
  edges: ExplorationEdge[];
  hints: HumanHint[];
  onSelectNode: (node: ExplorationNode) => void;
}

interface ChainCard {
  id: string;
  col: number;
  kind: 'root' | 'hint' | 'goal' | 'intent' | 'fact' | 'finding';
  title: string;
  subtitle: string;
  badgeText: string;
  priority?: string;
  statusColor: string;
  shortTag: string;
  rawNode?: ExplorationNode;
  x: number;
  y: number;
  w: number;
  h: number;
}

const KIND_STYLE: Record<
  ChainCard['kind'],
  { label: string; badgeBg: string; dotColor: string; edgeColor: string }
> = {
  root: { label: '起点', badgeBg: '#64748b', dotColor: '#64748b', edgeColor: '#10b981' },
  hint: { label: '提示', badgeBg: '#8b5cf6', dotColor: '#8b5cf6', edgeColor: '#6366f1' },
  goal: { label: '目标', badgeBg: '#10b981', dotColor: '#10b981', edgeColor: '#10b981' },
  intent: { label: '意图', badgeBg: '#2563eb', dotColor: '#2563eb', edgeColor: '#f59e0b' },
  fact: { label: '事实', badgeBg: '#d97706', dotColor: '#d97706', edgeColor: '#f59e0b' },
  finding: { label: '漏洞', badgeBg: '#e11d48', dotColor: '#e11d48', edgeColor: '#e11d48' },
};

export function ExplorationChainCanvas({
  taskName,
  rawGoal,
  nodes,
  edges,
  hints,
  onSelectNode,
}: ExplorationChainCanvasProps) {
  const [zoom, setZoom] = useState(1);
  const [hoveredId, setHoveredId] = useState<string | null>(null);

  const { cards, links, width, height } = useMemo(() => {
    const visible = nodes.filter((n) => n.status !== 'compressed');
    const colBuckets: ChainCard[][] = [[], [], [], [], []];

    // Col 0: Root origin card + Human steering hint cards (matching graph.png)
    colBuckets[0].push({
      id: '__root__',
      col: 0,
      kind: 'root',
      title: `根：${taskName}`,
      subtitle: rawGoal.slice(0, 64),
      badgeText: '起点',
      statusColor: '#64748b',
      shortTag: '#root',
      x: 0,
      y: 0,
      w: 220,
      h: 96,
    });

    hints.forEach((h, idx) => {
      colBuckets[0].push({
        id: `hint_${h.hint_id}`,
        col: 0,
        kind: 'hint',
        title: '人工转向提示',
        subtitle: h.hint_text,
        badgeText: h.consumed ? '已注入' : '待消费',
        statusColor: '#8b5cf6',
        shortTag: `#h${idx + 1}`,
        x: 0,
        y: 0,
        w: 220,
        h: 96,
      });
    });

    let gIdx = 1;
    let iIdx = 1;
    let faIdx = 1;
    let fiIdx = 1;

    for (const n of visible) {
      if (n.node_type === 'goal') {
        colBuckets[1].push({
          id: n.node_id,
          col: 1,
          kind: 'goal',
          title: n.title,
          subtitle: n.summary,
          badgeText: n.status === 'completed' ? '已达成' : '进行中',
          priority: 'P9',
          statusColor: '#10b981',
          shortTag: `#g${gIdx++}`,
          rawNode: n,
          x: 0,
          y: 0,
          w: 230,
          h: 102,
        });
      } else if (n.node_type === 'intent') {
        const prio = String(n.payload?.priority || (iIdx === 1 ? 'P9' : 'P8'));
        colBuckets[2].push({
          id: n.node_id,
          col: 2,
          kind: 'intent',
          title: n.title,
          subtitle: n.summary || String(n.payload?.action_kind || 'web_recon'),
          badgeText: n.status === 'completed' ? '已完成' : '执行中',
          priority: prio,
          statusColor: n.status === 'completed' ? '#10b981' : '#3b82f6',
          shortTag: `#i${iIdx++}`,
          rawNode: n,
          x: 0,
          y: 0,
          w: 248,
          h: 108,
        });
      } else if (n.node_type === 'fact' || n.node_type === 'summary') {
        colBuckets[3].push({
          id: n.node_id,
          col: 3,
          kind: 'fact',
          title: n.title,
          subtitle: n.summary,
          badgeText: '事实',
          statusColor: '#d97706',
          shortTag: `#fa${faIdx++}`,
          rawNode: n,
          x: 0,
          y: 0,
          w: 248,
          h: 102,
        });
      } else if (n.node_type === 'finding') {
        const flag = String(n.payload?.captured_flag || '');
        colBuckets[4].push({
          id: n.node_id,
          col: 4,
          kind: 'finding',
          title: n.title,
          subtitle: flag ? `Flag: ${flag}` : n.summary,
          badgeText: n.status === 'verified' ? '已验证漏洞' : '候选漏洞',
          priority: String(n.payload?.severity || 'high').toUpperCase(),
          statusColor: n.status === 'verified' ? '#e11d48' : '#f59e0b',
          shortTag: `#fi${fiIdx++}`,
          rawNode: n,
          x: 0,
          y: 0,
          w: 256,
          h: 108,
        });
      }
    }

    const colX = [36, 326, 636, 964, 1288];
    const rowGap = 24;
    const topPad = 88;
    const cardMap = new Map<string, ChainCard>();
    let maxColBottom = 520;

    colBuckets.forEach((items, cIdx) => {
      let curY = topPad + (cIdx === 0 || cIdx === 1 ? 48 : 0);
      for (const item of items) {
        item.x = colX[cIdx];
        item.y = curY;
        curY += item.h + rowGap;
        cardMap.set(item.id, item);
      }
      maxColBottom = Math.max(maxColBottom, curY + 40);
    });

    const computedLinks: Array<{
      id: string;
      src: ChainCard;
      dst: ChainCard;
      label: string;
      color: string;
      dashed?: boolean;
    }> = [];

    const goals = colBuckets[1];
    const rootCard = cardMap.get('__root__');
    if (rootCard && goals.length > 0) {
      for (const g of goals) {
        computedLinks.push({
          id: `root_${g.id}`,
          src: rootCard,
          dst: g,
          label: '派生',
          color: '#10b981',
        });
      }
    }

    for (const hCard of colBuckets[0].filter((c) => c.kind === 'hint')) {
      const targetG = goals[0] || colBuckets[2][0];
      if (targetG) {
        computedLinks.push({
          id: `${hCard.id}_${targetG.id}`,
          src: hCard,
          dst: targetG,
          label: '引导',
          color: '#6366f1',
        });
      }
    }

    for (const ed of edges) {
      const s = cardMap.get(ed.src_node_id);
      const d = cardMap.get(ed.dst_node_id);
      if (!s || !d) continue;
      let label = '产出';
      let color = '#f59e0b';
      if (s.kind === 'goal' && d.kind === 'intent') {
        label = '派生';
        color = '#10b981';
      } else if (s.kind === 'intent' && d.kind === 'intent') {
        label = '意图链';
        color = '#6366f1';
      } else if (d.kind === 'finding') {
        label = '证明';
        color = '#e11d48';
      }
      computedLinks.push({
        id: ed.edge_id,
        src: s,
        dst: d,
        label,
        color,
        dashed: d.rawNode?.status === 'in_progress',
      });
    }

    return {
      cards: Array.from(cardMap.values()),
      links: computedLinks,
      width: 1580,
      height: maxColBottom,
    };
  }, [taskName, rawGoal, nodes, edges, hints]);

  return (
    <div className="relative xf-surface rounded-xl overflow-hidden border xf-border">
      {/* Floating Legend Box (Top-Left, matching graph.png) */}
      <div className="absolute top-3.5 left-3.5 z-10 rounded-xl border xf-border bg-[var(--bg-surface)]/95 backdrop-blur px-3.5 py-2.5 shadow-sm space-y-1.5 text-[11.5px]">
        <div className="flex flex-wrap items-center gap-3">
          {(['root', 'goal', 'intent', 'fact', 'finding', 'hint'] as const).map((k) => (
            <span key={k} className="inline-flex items-center gap-1.5 font-medium">
              <span
                className="h-3.5 w-3.5 rounded flex items-center justify-center text-[9px] text-white font-bold"
                style={{ backgroundColor: KIND_STYLE[k].badgeBg }}
              >
                {KIND_STYLE[k].label[0]}
              </span>
              <span>{KIND_STYLE[k].label}</span>
            </span>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-3 text-[11px] text-[var(--text-secondary)]">
          <span className="inline-flex items-center gap-1">
            <span className="w-3 h-0.5 bg-emerald-500 inline-block" /> 派生
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="w-3 h-0.5 bg-indigo-500 inline-block" /> 意图链
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="w-3 h-0.5 bg-amber-500 inline-block" /> 产出
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="w-3 h-0.5 bg-rose-500 inline-block" /> 证明
          </span>
        </div>
      </div>

      {/* Bottom-Left Zoom Controls (matching graph.png) */}
      <div className="absolute bottom-4 left-4 z-10 flex flex-col rounded-lg border xf-border bg-[var(--bg-surface)] shadow-sm overflow-hidden">
        <button
          onClick={() => setZoom((z) => Math.min(1.5, Number((z + 0.15).toFixed(2))))}
          className="p-2 hover:bg-[var(--bg-subtle)] border-b xf-border cursor-pointer"
          title="放大"
        >
          <ZoomIn className="h-3.5 w-3.5" />
        </button>
        <button
          onClick={() => setZoom((z) => Math.max(0.55, Number((z - 0.15).toFixed(2))))}
          className="p-2 hover:bg-[var(--bg-subtle)] border-b xf-border cursor-pointer"
          title="缩小"
        >
          <ZoomOut className="h-3.5 w-3.5" />
        </button>
        <button
          onClick={() => setZoom(1)}
          className="p-2 hover:bg-[var(--bg-subtle)] cursor-pointer"
          title="重置视图"
        >
          <Maximize2 className="h-3.5 w-3.5" />
        </button>
      </div>

      {/* Bottom-Right Minimap (matching graph.png) */}
      <div className="absolute bottom-4 right-4 z-10 w-44 h-28 rounded-lg border xf-border bg-[var(--bg-surface)]/95 shadow-sm p-2 pointer-events-none">
        <svg viewBox={`0 0 ${width} ${height}`} className="w-full h-full">
          {cards.map((c) => (
            <rect
              key={`mini_${c.id}`}
              x={c.x}
              y={c.y}
              width={c.w}
              height={c.h}
              rx={16}
              fill={KIND_STYLE[c.kind].badgeBg}
              opacity={0.85}
            />
          ))}
        </svg>
      </div>

      {/* Dotted Background Canvas */}
      <div
        className="overflow-auto max-h-[680px]"
        style={{
          backgroundImage: 'radial-gradient(var(--border-strong) 1px, transparent 1px)',
          backgroundSize: '18px 18px',
          backgroundColor: 'var(--bg-canvas)',
        }}
      >
        <svg
          width={width * zoom}
          height={height * zoom}
          viewBox={`0 0 ${width} ${height}`}
          className="block select-none"
        >
          {/* Curved Edges with Labels */}
          {links.map((lnk) => {
            const x1 = lnk.src.x + lnk.src.w;
            const y1 = lnk.src.y + lnk.src.h / 2;
            const x2 = lnk.dst.x;
            const y2 = lnk.dst.y + lnk.dst.h / 2;
            const mx = (x1 + x2) / 2;
            const my = (y1 + y2) / 2;
            return (
              <g key={lnk.id}>
                <path
                  d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                  fill="none"
                  stroke={lnk.color}
                  strokeWidth={1.6}
                  strokeDasharray={lnk.dashed ? '5 4' : undefined}
                  opacity={0.85}
                />
                <text
                  x={mx}
                  y={my - 4}
                  textAnchor="middle"
                  fill={lnk.color}
                  fontSize="10"
                  fontWeight="600"
                >
                  {lnk.label}
                </text>
              </g>
            );
          })}

          {/* Exploration Cards */}
          {cards.map((c) => {
            const st = KIND_STYLE[c.kind];
            const isHovered = hoveredId === c.id;
            return (
              <g
                key={c.id}
                transform={`translate(${c.x}, ${c.y})`}
                onMouseEnter={() => setHoveredId(c.id)}
                onMouseLeave={() => setHoveredId(null)}
                onClick={() => c.rawNode && onSelectNode(c.rawNode)}
                style={{ cursor: c.rawNode ? 'pointer' : 'default' }}
              >
                <rect
                  width={c.w}
                  height={c.h}
                  rx={12}
                  fill="var(--bg-surface)"
                  stroke={isHovered ? st.badgeBg : 'var(--border-strong)'}
                  strokeWidth={isHovered ? 2 : 1.2}
                />
                {/* Top Row: Kind Icon + Kind Label + Priority Pill */}
                <rect x={14} y={12} width={18} height={18} rx={5} fill={st.badgeBg} />
                <text
                  x={23}
                  y={25}
                  textAnchor="middle"
                  fill="#ffffff"
                  fontSize="10"
                  fontWeight="700"
                >
                  {st.label[0]}
                </text>
                <text
                  x={38}
                  y={25}
                  fill="var(--text-primary)"
                  fontSize="11.5"
                  fontWeight="600"
                >
                  {st.label}
                </text>

                {c.priority && (
                  <g transform={`translate(${c.w - 42}, 12)`}>
                    <rect
                      width={28}
                      height={17}
                      rx={5}
                      fill={c.kind === 'finding' ? '#ffe4e6' : '#fef3c7'}
                    />
                    <text
                      x={14}
                      y={12}
                      textAnchor="middle"
                      fill={c.kind === 'finding' ? '#e11d48' : '#d97706'}
                      fontSize="9.5"
                      fontWeight="700"
                      fontFamily="ui-monospace, monospace"
                    >
                      {c.priority}
                    </text>
                  </g>
                )}

                {/* Title & Subtitle */}
                <text
                  x={14}
                  y={48}
                  fill="var(--text-primary)"
                  fontSize="12"
                  fontWeight="600"
                >
                  {c.title.length > 24 ? `${c.title.slice(0, 23)}…` : c.title}
                </text>
                <text
                  x={14}
                  y={66}
                  fill="var(--text-secondary)"
                  fontSize="10.5"
                >
                  {c.subtitle.length > 30 ? `${c.subtitle.slice(0, 29)}…` : c.subtitle}
                </text>

                {/* Bottom Row: Status Pill + Short ID Tag */}
                <g transform={`translate(14, ${c.h - 24})`}>
                  <rect
                    width={56}
                    height={16}
                    rx={8}
                    fill={c.kind === 'finding' ? '#ffe4e6' : '#d1fae5'}
                  />
                  <circle
                    cx={9}
                    cy={8}
                    r={2.5}
                    fill={c.kind === 'finding' ? '#e11d48' : '#10b981'}
                  />
                  <text
                    x={16}
                    y={11.5}
                    fill={c.kind === 'finding' ? '#be123c' : '#047857'}
                    fontSize="9.5"
                    fontWeight="600"
                  >
                    {c.badgeText.slice(0, 4)}
                  </text>
                </g>

                <text
                  x={c.w - 14}
                  y={c.h - 12}
                  textAnchor="end"
                  fill="var(--text-muted)"
                  fontSize="10"
                  fontFamily="ui-monospace, monospace"
                >
                  {c.shortTag}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}
