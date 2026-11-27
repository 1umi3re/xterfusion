import { useState, type FormEvent } from 'react';
import { X } from 'lucide-react';
import { api } from '../lib/api';

interface CreateTaskModalProps {
  open: boolean;
  onClose: () => void;
  defaultHarness: string;
  onCreated: (taskId: string) => void;
}

function splitList(raw: string): string[] {
  return raw
    .split(/[,\n]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function CreateTaskModal({
  open,
  onClose,
  defaultHarness,
  onCreated,
}: CreateTaskModalProps) {
  const [name, setName] = useState('Authorized Staging Assessment');
  const [rawGoal, setRawGoal] = useState(
    'Assess authorized staging target, map exposed assets, and independently verify findings.',
  );
  const [allowedHosts, setAllowedHosts] = useState('127.0.0.1');
  const [allowedDomains, setAllowedDomains] = useState('corp.local');
  const [allowedPorts, setAllowedPorts] = useState('80, 443, 8080');
  const [forbiddenTargets, setForbiddenTargets] = useState('10.99.0.1, mgmt.corp.local');
  const [harness, setHarness] = useState(defaultHarness || 'native');
  const [importIeasm, setImportIeasm] = useState(true);
  const [autoRun, setAutoRun] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  if (!open) return null;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError('');
    try {
      const ports = splitList(allowedPorts)
        .map((p) => Number(p))
        .filter((n) => Number.isInteger(n) && n > 0 && n <= 65535);
      const res = await api.createTask({
        name: name.trim(),
        raw_goal: rawGoal.trim(),
        harness,
        auto_run: autoRun,
        import_ieasm: importIeasm,
        scope: {
          allowed_cidrs: [],
          allowed_hosts: splitList(allowedHosts),
          allowed_domains: splitList(allowedDomains),
          allowed_ports: ports,
          forbidden_targets: splitList(forbiddenTargets),
          forbidden_ports: [22],
          stop_on_unknown_asset: true,
          notes: 'Created via XterFusion Web Console',
        },
      });
      onCreated(res.task_id);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div className="fixed inset-0 bg-black/40 backdrop-blur-[1px]" onClick={onClose} />
      <div className="relative z-10 w-full max-w-[540px] xf-surface rounded-xl overflow-hidden">
        <div className="h-12 px-5 border-b xf-border flex items-center justify-between">
          <h2 className="text-[14px] font-semibold">Create Authorized Pentest Task</h2>
          <button onClick={onClose} className="xf-btn-secondary p-1 rounded-md cursor-pointer">
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-5 space-y-3.5">
          {error && (
            <div className="p-2.5 rounded-md border border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400 text-[12px]">
              {error}
            </div>
          )}

          <div>
            <label className="block text-[11px] font-medium text-[var(--text-secondary)] mb-1">
              Task Name
            </label>
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              required
              className="xf-input w-full rounded-md px-3 py-1.5 text-[13px]"
            />
          </div>

          <div>
            <label className="block text-[11px] font-medium text-[var(--text-secondary)] mb-1">
              Authorized Objective
            </label>
            <textarea
              value={rawGoal}
              onChange={(e) => setRawGoal(e.target.value)}
              rows={2}
              required
              className="xf-input w-full rounded-md px-3 py-1.5 text-[13px]"
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-[11px] font-medium text-[var(--text-secondary)] mb-1">
                Allowed Hosts (comma-separated)
              </label>
              <input
                value={allowedHosts}
                onChange={(e) => setAllowedHosts(e.target.value)}
                className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono text-[12px]"
              />
            </div>
            <div>
              <label className="block text-[11px] font-medium text-[var(--text-secondary)] mb-1">
                Allowed Domains
              </label>
              <input
                value={allowedDomains}
                onChange={(e) => setAllowedDomains(e.target.value)}
                className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono text-[12px]"
              />
            </div>
            <div>
              <label className="block text-[11px] font-medium text-[var(--text-secondary)] mb-1">
                Allowed Ports
              </label>
              <input
                value={allowedPorts}
                onChange={(e) => setAllowedPorts(e.target.value)}
                className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono text-[12px]"
              />
            </div>
            <div>
              <label className="block text-[11px] font-medium text-[var(--text-secondary)] mb-1">
                Forbidden Targets (Strict Override)
              </label>
              <input
                value={forbiddenTargets}
                onChange={(e) => setForbiddenTargets(e.target.value)}
                className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono text-[12px]"
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3 items-end">
            <div>
              <label className="block text-[11px] font-medium text-[var(--text-secondary)] mb-1">
                Agent Harness
              </label>
              <select
                value={harness}
                onChange={(e) => setHarness(e.target.value)}
                className="xf-input w-full rounded-md px-2.5 py-1.5 text-[12px] font-mono"
              >
                <option value="native">native (自研 ReAct)</option>
                <option value="dsh">dsh (DeepSeek Harness)</option>
                <option value="claude">claude (CLI / API)</option>
                <option value="pi">pi (Pi Coding Agent)</option>
              </select>
            </div>
            <div className="space-y-1.5 text-[12px]">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={importIeasm}
                  onChange={(e) => setImportIeasm(e.target.checked)}
                />
                <span>Import iEASM external surface</span>
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={autoRun}
                  onChange={(e) => setAutoRun(e.target.checked)}
                />
                <span>Start orchestrator immediately</span>
              </label>
            </div>
          </div>

          <div className="pt-2 border-t xf-border flex justify-end gap-2">
            <button
              type="button"
              onClick={onClose}
              className="xf-btn-secondary px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="xf-btn-primary px-3.5 py-1.5 rounded-md text-[12px] font-medium cursor-pointer disabled:opacity-50"
            >
              {submitting ? 'Creating…' : 'Create Task'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
