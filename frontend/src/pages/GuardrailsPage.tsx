import { useEffect, useState, type FormEvent } from 'react';
import { GitCompare, Plus, RefreshCw, Shield, Trash2 } from 'lucide-react';
import { api } from '../lib/api';
import type {
  ApprovalRule,
  AssetACL,
  CollabAdapterInfo,
  CollabJob,
  ReconciliationRecord,
} from '../types/api';
import { StatusBadge } from '../components/StatusBadge';

export function GuardrailsPage() {
  const [adapters, setAdapters] = useState<CollabAdapterInfo[]>([]);
  const [jobs, setJobs] = useState<CollabJob[]>([]);
  const [reconciliations, setReconciliations] = useState<ReconciliationRecord[]>([]);
  const [rules, setRules] = useState<ApprovalRule[]>([]);
  const [acls, setAcls] = useState<AssetACL[]>([]);
  const [loading, setLoading] = useState(false);

  // Add Rule Form
  const [ruleName, setRuleName] = useState('');
  const [ruleTool, setRuleTool] = useState('*');
  const [ruleTarget, setRuleTarget] = useState('*');
  const [ruleRegex, setRuleRegex] = useState('');
  const [ruleDecision, setRuleDecision] = useState<'allow' | 'deny' | 'ask'>('ask');
  const [rulePriority, setRulePriority] = useState(40);
  const [ruleReason, setRuleReason] = useState('');

  // Add Asset ACL Form
  const [aclPattern, setAclPattern] = useState('');
  const [aclDecision, setAclDecision] = useState<'allow' | 'deny' | 'ask'>('ask');
  const [aclReason, setAclReason] = useState('');

  const loadAll = async () => {
    setLoading(true);
    try {
      const [collabRes, rulesRes, aclRes] = await Promise.all([
        api.collabOverview(),
        api.listRules(),
        api.listAssetAcls(),
      ]);
      setAdapters(collabRes.adapters);
      setJobs(collabRes.jobs);
      setReconciliations(collabRes.reconciliations);
      setRules(rulesRes.rules);
      setAcls(aclRes.acls);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleAddRule = async (e: FormEvent) => {
    e.preventDefault();
    if (!ruleName.trim() || !ruleReason.trim()) return;
    await api.createRule({
      name: ruleName.trim(),
      decision: ruleDecision,
      reason: ruleReason.trim(),
      match_tool: ruleTool.trim() || '*',
      match_target_pattern: ruleTarget.trim() || '*',
      match_param_regex: ruleRegex.trim(),
      priority: Number(rulePriority) || 50,
    });
    setRuleName('');
    setRuleRegex('');
    setRuleReason('');
    await loadAll();
  };

  const handleAddAcl = async (e: FormEvent) => {
    e.preventDefault();
    if (!aclPattern.trim() || !aclReason.trim()) return;
    await api.createAssetAcl({
      target_pattern: aclPattern.trim(),
      decision: aclDecision,
      reason: aclReason.trim(),
    });
    setAclPattern('');
    setAclReason('');
    await loadAll();
  };

  return (
    <div className="space-y-6 max-w-[1440px] mx-auto">
      {/* Header */}
      <div className="flex items-center justify-between gap-3">
        <div>
          <h1 className="text-[16px] font-semibold tracking-tight">
            External Collaboration &amp; Security Guardrails
          </h1>
          <p className="text-[12px] text-[var(--text-secondary)]">
            5-System Unified Collaboration Ledger (§5) + Database-Driven Approval Rules &amp; Asset ACL
            (§4.5)
          </p>
        </div>
        <button
          onClick={loadAll}
          className="xf-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {/* 5 External Systems Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
        {adapters.map((ad) => (
          <div key={ad.system_name} className="xf-surface rounded-lg p-3.5 space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="font-mono font-semibold text-[13px]">{ad.system_name}</span>
              <StatusBadge status="allow" size="xs" />
            </div>
            <div className="text-[11px] text-[var(--text-secondary)]">
              Truth owner: <span className="font-mono font-medium">{ad.truth_owner}</span>
            </div>
          </div>
        ))}
      </div>

      {/* Collaboration Jobs & Reconciliations */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-8 xf-surface rounded-lg overflow-hidden">
          <div className="px-4 py-2.5 border-b xf-border flex items-center justify-between">
            <span className="font-semibold text-[13px]">Collaboration Jobs ({jobs.length})</span>
            <span className="text-[11px] text-[var(--text-muted)]">
              Idempotent · Scope-Inherited · Budget-Accounted
            </span>
          </div>
          <div className="overflow-x-auto max-h-[280px]">
            <table className="w-full text-[11.5px]">
              <thead>
                <tr className="border-b xf-border bg-[var(--bg-subtle)]/50 text-[10.5px] text-[var(--text-muted)]">
                  <th className="text-left px-3 py-2 font-medium">System</th>
                  <th className="text-left px-3 py-2 font-medium">Operation</th>
                  <th className="text-left px-3 py-2 font-medium">Status</th>
                  <th className="text-left px-3 py-2 font-medium">Truth</th>
                  <th className="text-right px-3 py-2 font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y xf-border">
                {jobs.map((j) => (
                  <tr key={j.job_id}>
                    <td className="px-3 py-2 font-mono font-medium">{j.system_name}</td>
                    <td className="px-3 py-2 font-mono">{j.operation}</td>
                    <td className="px-3 py-2">
                      <StatusBadge status={j.status} size="xs" />
                    </td>
                    <td className="px-3 py-2 font-mono text-[var(--text-muted)]">{j.truth_owner}</td>
                    <td className="px-3 py-2 text-right">
                      <button
                        onClick={async () => {
                          await api.reconcileCollabJob(j.job_id);
                          await loadAll();
                        }}
                        className="xf-btn-secondary inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10.5px] cursor-pointer"
                      >
                        <GitCompare className="h-3 w-3" />
                        <span>Reconcile</span>
                      </button>
                    </td>
                  </tr>
                ))}
                {jobs.length === 0 && (
                  <tr>
                    <td colSpan={5} className="px-4 py-5 text-center text-[var(--text-muted)]">
                      No cross-system collaboration jobs recorded yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="xl:col-span-4 xf-surface rounded-lg overflow-hidden">
          <div className="px-4 py-2.5 border-b xf-border font-semibold text-[13px]">
            Reconciliation Ledger ({reconciliations.length})
          </div>
          <div className="divide-y xf-border max-h-[280px] overflow-y-auto">
            {reconciliations.map((rec) => (
              <div key={rec.record_id} className="p-3 text-[11.5px] space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-mono font-medium">{rec.system_name}</span>
                  <StatusBadge status={rec.resolved_status} size="xs" />
                </div>
                <div className="font-mono text-[10.5px] text-[var(--text-muted)]">
                  local:{rec.local_status} vs remote:{rec.remote_status}
                </div>
                <div className="text-[11px] text-[var(--text-secondary)]">{rec.notes}</div>
              </div>
            ))}
            {reconciliations.length === 0 && (
              <div className="p-5 text-center text-[11.5px] text-[var(--text-muted)]">
                Zero status divergences recorded.
              </div>
            )}
          </div>
        </div>
      </div>

      {/* DB Approval Rules & Asset ACL */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Approval Rules (8 cols) */}
        <div className="xl:col-span-8 xf-surface rounded-lg overflow-hidden">
          <div className="px-4 py-2.5 border-b xf-border flex items-center gap-2 font-semibold text-[13px]">
            <Shield className="h-4 w-4 text-[var(--text-muted)]" />
            <span>Database-Driven Approval Rules ({rules.length})</span>
          </div>

          <form
            onSubmit={handleAddRule}
            className="p-3 border-b xf-border bg-[var(--bg-canvas)] grid grid-cols-2 md:grid-cols-6 gap-2"
          >
            <input
              value={ruleName}
              onChange={(e) => setRuleName(e.target.value)}
              placeholder="Rule name"
              required
              className="xf-input rounded px-2 py-1 text-[11.5px] md:col-span-2"
            />
            <input
              value={ruleTool}
              onChange={(e) => setRuleTool(e.target.value)}
              placeholder="Tool (*)"
              className="xf-input rounded px-2 py-1 font-mono text-[11.5px]"
            />
            <input
              value={ruleTarget}
              onChange={(e) => setRuleTarget(e.target.value)}
              placeholder="Target (*)"
              className="xf-input rounded px-2 py-1 font-mono text-[11.5px]"
            />
            <select
              value={ruleDecision}
              onChange={(e) => setRuleDecision(e.target.value as 'allow' | 'deny' | 'ask')}
              className="xf-input rounded px-2 py-1 font-mono text-[11.5px]"
            >
              <option value="ask">ASK</option>
              <option value="deny">DENY</option>
              <option value="allow">ALLOW</option>
            </select>
            <input
              type="number"
              value={rulePriority}
              onChange={(e) => setRulePriority(Number(e.target.value))}
              placeholder="Priority"
              className="xf-input rounded px-2 py-1 font-mono text-[11.5px]"
            />
            <input
              value={ruleRegex}
              onChange={(e) => setRuleRegex(e.target.value)}
              placeholder="Param regex (optional)"
              className="xf-input rounded px-2 py-1 font-mono text-[11.5px] md:col-span-2"
            />
            <input
              value={ruleReason}
              onChange={(e) => setRuleReason(e.target.value)}
              placeholder="Reason shown in audit & approval gate"
              required
              className="xf-input rounded px-2 py-1 text-[11.5px] md:col-span-3"
            />
            <button
              type="submit"
              className="xf-btn-primary inline-flex items-center justify-center gap-1 rounded px-2.5 py-1 text-[11.5px] font-medium cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>Add</span>
            </button>
          </form>

          <div className="overflow-x-auto">
            <table className="w-full text-[11.5px]">
              <thead>
                <tr className="border-b xf-border bg-[var(--bg-subtle)]/50 text-[10.5px] text-[var(--text-muted)]">
                  <th className="text-left px-3 py-2 font-medium">Prio</th>
                  <th className="text-left px-3 py-2 font-medium">Rule</th>
                  <th className="text-left px-3 py-2 font-medium">Match</th>
                  <th className="text-left px-3 py-2 font-medium">Decision</th>
                  <th className="text-right px-3 py-2 font-medium">Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y xf-border">
                {rules.map((r) => (
                  <tr key={r.rule_id} className={r.enabled ? '' : 'opacity-50'}>
                    <td className="px-3 py-2 font-mono tabular-nums">{r.priority}</td>
                    <td className="px-3 py-2">
                      <div className="font-medium">{r.name}</div>
                      <div className="text-[10.5px] text-[var(--text-muted)]">{r.reason}</div>
                    </td>
                    <td className="px-3 py-2 font-mono text-[10.5px] text-[var(--text-secondary)]">
                      tool:{r.match_tool} · target:{r.match_target_pattern}
                    </td>
                    <td className="px-3 py-2">
                      <StatusBadge status={r.decision} size="xs" />
                    </td>
                    <td className="px-3 py-2 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          onClick={async () => {
                            await api.toggleRule(r.rule_id, !r.enabled);
                            await loadAll();
                          }}
                          className="xf-btn-secondary px-2 py-0.5 rounded text-[10.5px] cursor-pointer"
                        >
                          {r.enabled ? 'Disable' : 'Enable'}
                        </button>
                        <button
                          onClick={async () => {
                            await api.deleteRule(r.rule_id);
                            await loadAll();
                          }}
                          className="p-1 rounded border xf-border text-rose-600 hover:bg-rose-500/10 cursor-pointer"
                          title="Delete Rule"
                        >
                          <Trash2 className="h-3 w-3" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Asset-Level ACL (4 cols) */}
        <div className="xl:col-span-4 xf-surface rounded-lg overflow-hidden">
          <div className="px-4 py-2.5 border-b xf-border font-semibold text-[13px]">
            Asset-Level Admission List ({acls.length})
          </div>
          <form onSubmit={handleAddAcl} className="p-3 border-b xf-border bg-[var(--bg-canvas)] space-y-2">
            <div className="flex gap-2">
              <input
                value={aclPattern}
                onChange={(e) => setAclPattern(e.target.value)}
                placeholder="e.g. prod-db.corp.local or 10.10.*"
                required
                className="xf-input flex-1 rounded px-2 py-1 font-mono text-[11.5px]"
              />
              <select
                value={aclDecision}
                onChange={(e) => setAclDecision(e.target.value as 'allow' | 'deny' | 'ask')}
                className="xf-input rounded px-2 py-1 font-mono text-[11.5px]"
              >
                <option value="ask">ASK</option>
                <option value="deny">DENY</option>
                <option value="allow">ALLOW</option>
              </select>
            </div>
            <div className="flex gap-2">
              <input
                value={aclReason}
                onChange={(e) => setAclReason(e.target.value)}
                placeholder="Admission control reason"
                required
                className="xf-input flex-1 rounded px-2 py-1 text-[11.5px]"
              />
              <button
                type="submit"
                className="xf-btn-primary inline-flex items-center gap-1 rounded px-2.5 py-1 text-[11.5px] font-medium cursor-pointer"
              >
                <Plus className="h-3.5 w-3.5" />
                <span>Set</span>
              </button>
            </div>
          </form>

          <div className="divide-y xf-border">
            {acls.map((acl) => (
              <div key={acl.acl_id} className="p-3 flex items-start justify-between gap-2 text-[11.5px]">
                <div className="min-w-0 space-y-0.5">
                  <div className="flex items-center gap-2">
                    <span className="font-mono font-medium truncate">{acl.target_pattern}</span>
                    <StatusBadge status={acl.decision} size="xs" />
                  </div>
                  <div className="text-[11px] text-[var(--text-secondary)]">{acl.reason}</div>
                </div>
                <button
                  onClick={async () => {
                    await api.deleteAssetAcl(acl.acl_id);
                    await loadAll();
                  }}
                  className="p-1 rounded border xf-border text-rose-600 hover:bg-rose-500/10 cursor-pointer shrink-0"
                  title="Delete ACL"
                >
                  <Trash2 className="h-3 w-3" />
                </button>
              </div>
            ))}
            {acls.length === 0 && (
              <div className="p-5 text-center text-[11.5px] text-[var(--text-muted)]">
                No asset-level ACL overrides configured.
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
