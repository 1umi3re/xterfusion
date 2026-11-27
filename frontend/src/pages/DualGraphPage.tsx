import { useMemo, useState } from 'react';
import { FileCode2, Network, Table2 } from 'lucide-react';
import type { ExplorationNode, TaskObservation } from '../types/api';
import { DualGraphCanvas } from '../components/DualGraphCanvas';
import { StatusBadge } from '../components/StatusBadge';

interface DualGraphPageProps {
  observation: TaskObservation | null;
  onOpenEvidence: (opts: { node?: ExplorationNode; hash?: string }) => void;
}

export function DualGraphPage({ observation, onOpenEvidence }: DualGraphPageProps) {
  const [viewMode, setViewMode] = useState<'canvas' | 'tables'>('canvas');
  const [filter, setFilter] = useState<'all' | 'findings' | 'uncovered'>('all');
  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);

  const coveredSet = useMemo(
    () => new Set(observation?.coverage.covered_asset_ids ?? []),
    [observation],
  );

  if (!observation) {
    return (
      <div className="xf-surface rounded-lg p-8 text-center text-[13px] text-[var(--text-muted)]">
        Select or run a task to inspect its Unified Asset Graph and Exploration Graph.
      </div>
    );
  }

  const { asset_graph, exploration_graph, coverage } = observation;

  const filteredAssets =
    filter === 'uncovered'
      ? asset_graph.assets.filter((a) => !coveredSet.has(a.asset_id))
      : asset_graph.assets;

  const filteredNodes =
    filter === 'findings'
      ? exploration_graph.nodes.filter((n) => n.node_type === 'finding')
      : exploration_graph.nodes;

  return (
    <div className="space-y-4 max-w-[1440px] mx-auto">
      {/* Header Controls */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[16px] font-semibold tracking-tight">
            Dual-Graph State Explorer &amp; Anchor Coverage
          </h1>
          <p className="text-[12px] text-[var(--text-secondary)]">
            Asset Graph v{asset_graph.version} ({asset_graph.asset_count} canonical assets) ⇄
            Exploration Graph ({exploration_graph.node_count} nodes,{' '}
            {exploration_graph.anchors.length} anchors ·{' '}
            {Math.round(coverage.coverage_ratio * 100)}% scoped coverage)
          </p>
        </div>

        <div className="flex items-center gap-2">
          <div className="inline-flex rounded-md border xf-border bg-[var(--bg-surface)] p-0.5 text-[11.5px]">
            {(['all', 'findings', 'uncovered'] as const).map((f) => (
              <button
                key={f}
                onClick={() => setFilter(f)}
                className={`px-2.5 py-1 rounded font-medium cursor-pointer capitalize ${
                  filter === f
                    ? 'bg-[var(--bg-subtle)] text-[var(--text-primary)]'
                    : 'text-[var(--text-secondary)]'
                }`}
              >
                {f}
              </button>
            ))}
          </div>

          <div className="inline-flex rounded-md border xf-border bg-[var(--bg-surface)] p-0.5 text-[11.5px]">
            <button
              onClick={() => setViewMode('canvas')}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded font-medium cursor-pointer ${
                viewMode === 'canvas'
                  ? 'bg-[var(--bg-subtle)] text-[var(--text-primary)]'
                  : 'text-[var(--text-secondary)]'
              }`}
            >
              <Network className="h-3.5 w-3.5" />
              <span>Graph</span>
            </button>
            <button
              onClick={() => setViewMode('tables')}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded font-medium cursor-pointer ${
                viewMode === 'tables'
                  ? 'bg-[var(--bg-subtle)] text-[var(--text-primary)]'
                  : 'text-[var(--text-secondary)]'
              }`}
            >
              <Table2 className="h-3.5 w-3.5" />
              <span>Tables</span>
            </button>
          </div>
        </div>
      </div>

      {/* Interactive SVG Canvas */}
      {viewMode === 'canvas' && (
        <DualGraphCanvas
          assets={filteredAssets}
          assetRelations={asset_graph.relations}
          nodes={filteredNodes}
          edges={exploration_graph.edges}
          anchors={exploration_graph.anchors}
          coveredAssetIds={coverage.covered_asset_ids}
          selectedAssetId={selectedAssetId}
          onSelectAssetId={setSelectedAssetId}
          onSelectExplorationNode={(node) => onOpenEvidence({ node })}
        />
      )}

      {/* Structured Tables View (always shown below or exclusively in Table mode) */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        {/* Asset Graph Table */}
        <div className="xf-surface rounded-lg overflow-hidden">
          <div className="px-4 py-2.5 border-b xf-border flex items-center justify-between">
            <span className="font-semibold text-[13px]">
              Unified Asset Graph ({filteredAssets.length})
            </span>
            <span className="text-[11px] text-[var(--text-muted)]">
              External Import + Internal Discovery
            </span>
          </div>
          <div className="overflow-x-auto max-h-[420px]">
            <table className="w-full text-[11.5px]">
              <thead className="sticky top-0 bg-[var(--bg-surface)]">
                <tr className="border-b xf-border text-[10.5px] text-[var(--text-muted)]">
                  <th className="text-left px-3 py-2 font-medium">Type</th>
                  <th className="text-left px-3 py-2 font-medium">Canonical Asset</th>
                  <th className="text-left px-3 py-2 font-medium">Origins</th>
                  <th className="text-left px-3 py-2 font-medium">Coverage</th>
                  <th className="text-right px-3 py-2 font-medium">Ver</th>
                </tr>
              </thead>
              <tbody className="divide-y xf-border">
                {filteredAssets.map((a) => {
                  const cov = coveredSet.has(a.asset_id);
                  const selected = selectedAssetId === a.asset_id;
                  return (
                    <tr
                      key={a.asset_id}
                      onClick={() => setSelectedAssetId(selected ? null : a.asset_id)}
                      className={`cursor-pointer ${
                        selected ? 'bg-[var(--accent-blue-soft)]' : 'hover:bg-[var(--bg-subtle)]/50'
                      }`}
                    >
                      <td className="px-3 py-2 font-mono text-[10.5px] text-[var(--text-muted)]">
                        {a.asset_type}
                      </td>
                      <td className="px-3 py-2 font-mono truncate max-w-[210px]" title={a.display_value}>
                        {a.display_value}
                      </td>
                      <td className="px-3 py-2">
                        <div className="flex flex-wrap gap-1">
                          {a.origins.map((o) => (
                            <span
                              key={o}
                              className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-[var(--bg-subtle)] border xf-border"
                            >
                              {o === 'external_import' ? 'iEASM' : 'Internal'}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="px-3 py-2">
                        <StatusBadge status={cov ? 'completed' : 'pending'} size="xs" />
                      </td>
                      <td className="px-3 py-2 text-right font-mono text-[var(--text-muted)]">
                        v{a.version}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* Exploration Graph Table */}
        <div className="xf-surface rounded-lg overflow-hidden">
          <div className="px-4 py-2.5 border-b xf-border flex items-center justify-between">
            <span className="font-semibold text-[13px]">
              Exploration Graph ({filteredNodes.length})
            </span>
            <span className="text-[11px] text-[var(--text-muted)]">
              Click row for SHA-256 Evidence Drawer
            </span>
          </div>
          <div className="overflow-x-auto max-h-[420px]">
            <table className="w-full text-[11.5px]">
              <thead className="sticky top-0 bg-[var(--bg-surface)]">
                <tr className="border-b xf-border text-[10.5px] text-[var(--text-muted)]">
                  <th className="text-left px-3 py-2 font-medium">Type</th>
                  <th className="text-left px-3 py-2 font-medium">Title</th>
                  <th className="text-left px-3 py-2 font-medium">Status</th>
                  <th className="text-left px-3 py-2 font-medium">Evidence</th>
                </tr>
              </thead>
              <tbody className="divide-y xf-border">
                {filteredNodes.map((n) => (
                  <tr
                    key={n.node_id}
                    onClick={() => onOpenEvidence({ node: n })}
                    className="cursor-pointer hover:bg-[var(--bg-subtle)]/50"
                  >
                    <td className="px-3 py-2 font-mono text-[10.5px] uppercase text-[var(--text-muted)]">
                      {n.node_type}
                    </td>
                    <td className="px-3 py-2">
                      <div className="font-medium truncate max-w-[220px]">{n.title}</div>
                      <div className="text-[10.5px] text-[var(--text-muted)] font-mono">
                        {n.created_by}
                      </div>
                    </td>
                    <td className="px-3 py-2">
                      <StatusBadge status={n.status} size="xs" />
                    </td>
                    <td className="px-3 py-2 font-mono text-[10.5px]">
                      {n.evidence ? (
                        <span className="inline-flex items-center gap-1 text-[var(--accent-blue)]">
                          <FileCode2 className="h-3 w-3" />
                          {Math.round(n.evidence.confidence * 100)}% ({n.evidence.evidence_hashes.length})
                        </span>
                      ) : (
                        <span className="text-[var(--text-muted)]">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
