import { useEffect, useState } from 'react';
import { Check, Copy, FileCode2, ShieldAlert, ShieldCheck, X } from 'lucide-react';
import { api } from '../lib/api';
import type { EvidenceRecord, ExplorationNode } from '../types/api';
import { StatusBadge } from './StatusBadge';

interface EvidenceDrawerProps {
  open: boolean;
  onClose: () => void;
  node?: ExplorationNode | null;
  initialHash?: string | null;
}

export function EvidenceDrawer({ open, onClose, node, initialHash }: EvidenceDrawerProps) {
  const hashes = node?.evidence?.evidence_hashes ?? (initialHash ? [initialHash] : []);
  const [selectedHash, setSelectedHash] = useState<string>('');
  const [record, setRecord] = useState<EvidenceRecord | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!open) return;
    const first = initialHash || hashes[0] || '';
    setSelectedHash(first);
  }, [open, node?.node_id, initialHash]);

  useEffect(() => {
    if (!open || !selectedHash) {
      setRecord(null);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError('');
    api
      .getEvidence(selectedHash)
      .then((rec) => {
        if (!cancelled) setRecord(rec);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open, selectedHash]);

  if (!open) return null;

  const formattedContent = (() => {
    if (!record?.content) return '';
    try {
      return JSON.stringify(JSON.parse(record.content), null, 2);
    } catch {
      return record.content;
    }
  })();

  const handleCopy = () => {
    if (!record?.content) return;
    navigator.clipboard?.writeText(formattedContent);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div className="fixed inset-0 bg-black/30 backdrop-blur-[1px]" onClick={onClose} />
      <aside
        className="relative z-10 w-full max-w-[520px] h-full bg-[var(--bg-surface)] border-l xf-border flex flex-col"
        style={{ boxShadow: 'var(--shadow-drawer)' }}
      >
        {/* Header */}
        <div className="h-12 px-4 border-b xf-border flex items-center justify-between gap-2 shrink-0">
          <div className="flex items-center gap-2 min-w-0">
            <FileCode2 className="h-4 w-4 text-[var(--text-muted)] shrink-0" />
            <span className="font-semibold text-[13px] truncate">
              {node ? node.title : 'SHA-256 Evidence Replay'}
            </span>
          </div>
          <button onClick={onClose} className="xf-btn-secondary p-1 rounded-md cursor-pointer">
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-4 space-y-4">
          {node && (
            <div className="rounded-lg border xf-border p-3.5 space-y-2.5 bg-[var(--bg-canvas)]">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[11px] text-[var(--text-muted)]">
                  {node.node_type.toUpperCase()} · {node.node_id}
                </span>
                <StatusBadge status={node.status} />
              </div>
              <p className="text-[12px] text-[var(--text-secondary)] whitespace-pre-wrap">
                {node.summary}
              </p>

              {node.evidence && (
                <div className="pt-2 border-t xf-border grid grid-cols-2 gap-2 text-[11px]">
                  <div>
                    <div className="text-[var(--text-muted)]">Source</div>
                    <div className="font-mono truncate" title={node.evidence.source}>
                      {node.evidence.source}
                    </div>
                  </div>
                  <div>
                    <div className="text-[var(--text-muted)]">Strength</div>
                    <div className="font-mono">{node.evidence.strength}</div>
                  </div>
                  <div>
                    <div className="text-[var(--text-muted)]">Confidence</div>
                    <div className="flex items-center gap-2 mt-0.5">
                      <div className="h-1.5 flex-1 rounded-full bg-[var(--bg-subtle)] overflow-hidden">
                        <div
                          className="h-full bg-emerald-500"
                          style={{ width: `${Math.round(node.evidence.confidence * 100)}%` }}
                        />
                      </div>
                      <span className="font-mono tabular-nums">
                        {Math.round(node.evidence.confidence * 100)}%
                      </span>
                    </div>
                  </div>
                  <div>
                    <div className="text-[var(--text-muted)]">Created By</div>
                    <div className="font-mono truncate">{node.created_by}</div>
                  </div>
                  <div className="col-span-2">
                    <div className="text-[var(--text-muted)]">Invalidation Conditions</div>
                    <div>{node.evidence.invalidation_conditions}</div>
                  </div>
                  {node.evidence.exclusion_basis && (
                    <div className="col-span-2">
                      <div className="text-[var(--text-muted)]">Exclusion Basis</div>
                      <div className="text-amber-600 dark:text-amber-400">
                        {node.evidence.exclusion_basis}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {/* Hash selector pills */}
          {hashes.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-[11px] font-medium uppercase tracking-wider text-[var(--text-muted)]">
                Content-Addressed Artifacts ({hashes.length})
              </div>
              <div className="flex flex-wrap gap-1.5">
                {hashes.map((h) => (
                  <button
                    key={h}
                    onClick={() => setSelectedHash(h)}
                    className={`px-2 py-1 rounded-md font-mono text-[11px] border cursor-pointer transition-colors ${
                      selectedHash === h
                        ? 'border-[var(--accent-blue)] bg-[var(--accent-blue-soft)] text-[var(--accent-blue)]'
                        : 'xf-border bg-[var(--bg-canvas)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    sha256:{h.slice(0, 12)}…
                  </button>
                ))}
              </div>
            </div>
          )}

          {/* Evidence Content */}
          {loading && <div className="text-[12px] text-[var(--text-muted)]">Loading artifact…</div>}
          {error && (
            <div className="p-3 rounded-md border border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400 text-[12px]">
              {error}
            </div>
          )}
          {record && !loading && (
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2 p-2.5 rounded-md border xf-border bg-[var(--bg-canvas)]">
                <div className="flex items-center gap-2 min-w-0">
                  {record.integrity_ok ? (
                    <ShieldCheck className="h-4 w-4 text-emerald-500 shrink-0" />
                  ) : (
                    <ShieldAlert className="h-4 w-4 text-rose-500 shrink-0" />
                  )}
                  <div className="min-w-0">
                    <div className="text-[12px] font-medium">
                      {record.integrity_ok
                        ? 'SHA-256 Integrity Verified'
                        : 'Integrity Mismatch / Missing'}
                    </div>
                    <div className="font-mono text-[10px] text-[var(--text-muted)] truncate">
                      {record.sha256}
                    </div>
                  </div>
                </div>
                <button
                  onClick={handleCopy}
                  className="xf-btn-secondary inline-flex items-center gap-1 px-2 py-1 rounded text-[11px] cursor-pointer shrink-0"
                >
                  {copied ? <Check className="h-3 w-3 text-emerald-500" /> : <Copy className="h-3 w-3" />}
                  <span>{copied ? 'Copied' : 'Copy'}</span>
                </button>
              </div>

              <div className="text-[11px] text-[var(--text-secondary)] flex items-center justify-between font-mono">
                <span>{record.media_type}</span>
                <span>{record.size_bytes} bytes</span>
              </div>

              <pre className="p-3 rounded-lg border xf-border bg-[var(--bg-subtle)] font-mono text-[11px] leading-relaxed overflow-x-auto whitespace-pre-wrap break-words max-h-[420px]">
                {formattedContent}
              </pre>
            </div>
          )}

          {!loading && hashes.length === 0 && (
            <div className="text-[12px] text-[var(--text-muted)] border border-dashed xf-border rounded-lg p-6 text-center">
              No raw SHA-256 artifact attached to this node.
            </div>
          )}
        </div>
      </aside>
    </div>
  );
}
