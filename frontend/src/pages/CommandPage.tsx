import { useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Compass,
  DollarSign,
  FileText,
  OctagonX,
  Play,
  Send,
  ShieldAlert,
  ShieldCheck,
  Target,
} from 'lucide-react';
import { api } from '../lib/api';
import type { AuditEvent, ExplorationNode, TaskObservation } from '../types/api';
import { MetricCard } from '../components/MetricCard';
import { StatusBadge } from '../components/StatusBadge';

interface CommandPageProps {
  observation: TaskObservation | null;
  liveEvents: AuditEvent[];
  activeHarness: string;
  onRefresh: () => void;
  onOpenEvidence: (opts: { node?: ExplorationNode; hash?: string }) => void;
  onRunDemo: () => void;
  onOpenCreate: () => void;
}

export function CommandPage({
  observation,
  liveEvents,
  activeHarness,
  onRefresh,
  onOpenEvidence,
  onRunDemo,
  onOpenCreate,
}: CommandPageProps) {
  const [steerInput, setSteerInput] = useState('');
  const [steerBusy, setSteerBusy] = useState(false);
  const [approvalNotes, setApprovalNotes] = useState<Record<string, string>>({});
  const [actionBusy, setActionBusy] = useState(false);
  const [toast, setToast] = useState('');

  const notify = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(''), 3000);
  };

  if (!observation) {
    return (
      <div className="h-full flex items-center justify-center">
        <div className="xf-surface rounded-xl p-8 max-w-md text-center space-y-4">
          <div className="mx-auto h-10 w-10 rounded-lg bg-[var(--bg-subtle)] flex items-center justify-center">
            <Target className="h-5 w-5 text-[var(--text-secondary)]" />
          </div>
          <div>
            <h2 className="text-[15px] font-semibold">No Active Assessment Selected</h2>
            <p className="text-[12px] text-[var(--text-secondary)] mt-1">
              Launch the built-in isolated localhost staging demo to watch dual-graph discovery,
              independent verification, and SHA-256 evidence capture in real time.
            </p>
          </div>
          <div className="flex justify-center gap-2.5 pt-1">
            <button
              onClick={onRunDemo}
              className="xf-btn-primary inline-flex items-center gap-1.5 px-3.5 py-2 rounded-md text-[12px] font-medium cursor-pointer"
            >
              <Play className="h-3.5 w-3.5" />
              <span>Run Local Staging Demo</span>
            </button>
            <button
              onClick={onOpenCreate}
              className="xf-btn-secondary px-3.5 py-2 rounded-md text-[12px] font-medium cursor-pointer"
            >
              Create Custom Task
            </button>
          </div>
        </div>
      </div>
    );
  }

  const { task, coverage, structural_metrics, budget, pending_approvals, exploration_graph } =
    observation;
  const verifiedFindings = exploration_graph.nodes.filter(
    (n) => n.node_type === 'finding' && n.status === 'verified',
  );
  const candidateFindings = exploration_graph.nodes.filter(
    (n) => n.node_type === 'finding' && n.status !== 'verified',
  );

  // Merge SSE events with observed audit events without duplicates
  const mergedEvents = (() => {
    const map = new Map<string, AuditEvent>();
    for (const ev of observation.recent_audit_events) map.set(ev.event_id, ev);
    for (const ev of liveEvents) map.set(ev.event_id, ev);
    return Array.from(map.values()).reverse().slice(0, 60);
  })();

  const handleSteer = async (e: FormEvent) => {
    e.preventDefault();
    if (!steerInput.trim()) return;
    setSteerBusy(true);
    try {
      await api.steerTask(task.task_id, steerInput.trim());
      setSteerInput('');
      notify('Steering hint recorded for next Planner wakeup.');
      onRefresh();
    } finally {
      setSteerBusy(false);
    }
  };

  const handleStop = async () => {
    setActionBusy(true);
    try {
      const res = await api.stopTask(task.task_id, 'Operator requested stop via Console');
      notify(`Task transitioned to ${res.status}.`);
      onRefresh();
    } finally {
      setActionBusy(false);
    }
  };

  const handleRun = async () => {
    setActionBusy(true);
    try {
      await api.runTask(task.task_id, activeHarness, 6);
      notify(`Orchestrator started with harness=${activeHarness}.`);
      onRefresh();
    } finally {
      setActionBusy(false);
    }
  };

  const handleApproval = async (approvalId: string, approve: boolean) => {
    setActionBusy(true);
    try {
      const res = await api.decideApproval(approvalId, approve, approvalNotes[approvalId] || '');
      notify(`Approval ${approve ? 'approved' : 'rejected'} → action ${res.action_status}`);
      onRefresh();
    } finally {
      setActionBusy(false);
    }
  };

  return (
    <div className="space-y-4 max-w-[1440px] mx-auto">
      {toast && (
        <div className="px-3.5 py-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 text-[12px] font-medium">
          {toast}
        </div>
      )}

      {/* UNKNOWN_REMOTE Safety Alert */}
      {task.status === 'unknown_remote' && (
        <div className="p-3.5 rounded-lg border border-fuchsia-500/35 bg-fuchsia-500/10 flex items-start gap-3">
          <AlertTriangle className="h-4 w-4 text-fuchsia-500 shrink-0 mt-0.5" />
          <div className="text-[12px]">
            <div className="font-semibold text-fuchsia-700 dark:text-fuchsia-300">
              Task Stopped in UNKNOWN_REMOTE State — Reconciliation Required
            </div>
            <div className="text-[var(--text-secondary)] mt-0.5">{task.stop_reason}</div>
          </div>
        </div>
      )}

      {/* Task Identity & Control Header */}
      <div className="xf-surface rounded-lg p-4 flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1.5 min-w-0 flex-1">
          <div className="flex items-center gap-2.5 flex-wrap">
            <h1 className="text-[16px] font-semibold tracking-tight">{task.name}</h1>
            <StatusBadge status={task.status} />
            <span className="font-mono text-[11px] text-[var(--text-muted)]">{task.task_id}</span>
          </div>
          <p className="text-[12px] text-[var(--text-secondary)]">{task.raw_goal}</p>
          <div className="flex flex-wrap gap-1.5 pt-1 font-mono text-[10.5px]">
            {task.scope.allowed_hosts.map((h) => (
              <span
                key={`h-${h}`}
                className="px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-500/20"
              >
                allow:{h}
              </span>
            ))}
            {task.scope.allowed_domains.map((d) => (
              <span
                key={`d-${d}`}
                className="px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-500/20"
              >
                allow:*.{d}
              </span>
            ))}
            {task.scope.allowed_ports.length > 0 && (
              <span className="px-2 py-0.5 rounded bg-[var(--bg-subtle)] text-[var(--text-secondary)] border xf-border">
                ports:{task.scope.allowed_ports.join(',')}
              </span>
            )}
            {task.scope.forbidden_targets.map((f) => (
              <span
                key={`f-${f}`}
                className="px-2 py-0.5 rounded bg-rose-500/10 text-rose-700 dark:text-rose-400 border border-rose-500/20"
              >
                deny:{f}
              </span>
            ))}
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {(task.status === 'pending' || task.status === 'paused') && (
            <button
              onClick={handleRun}
              disabled={actionBusy}
              className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              <span>Run Orchestrator</span>
            </button>
          )}
          {task.status !== 'stopped' && task.status !== 'unknown_remote' && (
            <button
              onClick={handleStop}
              disabled={actionBusy}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium border border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-400 hover:bg-rose-500/20 cursor-pointer disabled:opacity-50"
            >
              <OctagonX className="h-3.5 w-3.5" />
              <span>Safe Stop</span>
            </button>
          )}
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <MetricCard
          label="Scoped Asset Coverage"
          value={`${Math.round(coverage.coverage_ratio * 100)}%`}
          subtext={`${coverage.covered_scoped_assets} / ${coverage.total_scoped_assets} anchored · Graph v${coverage.asset_graph_version}`}
          icon={<Target className="h-4 w-4" />}
          tone={coverage.coverage_ratio >= 0.7 ? 'ok' : 'default'}
        />
        <MetricCard
          label="Verified Findings"
          value={verifiedFindings.length}
          subtext={`${candidateFindings.length} candidate / rejected · independent verifier`}
          icon={<ShieldCheck className="h-4 w-4" />}
          tone={verifiedFindings.length > 0 ? 'ok' : 'default'}
        />
        <MetricCard
          label="Unsubstantiated Rate"
          value={structural_metrics.unsubstantiated_conclusion_rate.toFixed(2)}
          subtext={`${structural_metrics.total_conclusions} conclusions · computable ${Math.round(structural_metrics.computable_coverage_rate * 100)}%`}
          icon={<CheckCircle2 className="h-4 w-4" />}
          tone={structural_metrics.unsubstantiated_conclusion_rate === 0 ? 'ok' : 'bad'}
        />
        <MetricCard
          label="Budget & Lease"
          value={`$${budget.cost_usd.toFixed(4)}`}
          subtext={`${budget.action_count}/${budget.max_actions} actions · ${budget.llm_calls} LLM calls`}
          icon={<DollarSign className="h-4 w-4" />}
        />
      </div>

      {/* Pending Approvals Gate (High Priority) */}
      {pending_approvals.length > 0 && (
        <div className="rounded-lg border border-amber-500/35 bg-amber-500/5 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 font-semibold text-[13px] text-amber-700 dark:text-amber-400">
              <ShieldAlert className="h-4 w-4" />
              <span>Pending Tool Approvals ({pending_approvals.length}) — Timeout defaults to DENY</span>
            </div>
          </div>
          <div className="space-y-2.5">
            {pending_approvals.map((apr) => (
              <div
                key={apr.approval_id}
                className="xf-surface rounded-md p-3 flex flex-col md:flex-row md:items-center justify-between gap-3"
              >
                <div className="space-y-1 min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="font-mono text-[11px] font-semibold">{apr.approval_id}</span>
                    <StatusBadge status="pending_approval" size="xs" />
                    <span className="font-mono text-[11px] text-[var(--text-secondary)]">
                      {apr.proposal.tool_name} → {apr.proposal.target}
                      {apr.proposal.port ? `:${apr.proposal.port}` : ''}
                    </span>
                  </div>
                  <div className="text-[12px] text-[var(--text-secondary)]">{apr.reason}</div>
                  <div className="font-mono text-[10.5px] text-[var(--text-muted)]">
                    Impact: {apr.proposal.estimated_impact} · Expires: {apr.expires_at}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <input
                    value={approvalNotes[apr.approval_id] ?? ''}
                    onChange={(e) =>
                      setApprovalNotes((prev) => ({ ...prev, [apr.approval_id]: e.target.value }))
                    }
                    placeholder="Decision note…"
                    className="xf-input rounded px-2 py-1 text-[11px] w-36"
                  />
                  <button
                    onClick={() => handleApproval(apr.approval_id, true)}
                    disabled={actionBusy}
                    className="px-2.5 py-1 rounded-md text-[11px] font-semibold bg-emerald-600 text-white hover:bg-emerald-500 cursor-pointer"
                  >
                    Approve
                  </button>
                  <button
                    onClick={() => handleApproval(apr.approval_id, false)}
                    disabled={actionBusy}
                    className="px-2.5 py-1 rounded-md text-[11px] font-semibold bg-rose-600 text-white hover:bg-rose-500 cursor-pointer"
                  >
                    Reject
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Human Steering Bar (HITL Action 2) */}
      <div className="xf-surface rounded-lg p-4 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-semibold text-[13px]">
            <Compass className="h-4 w-4 text-[var(--text-muted)]" />
            <span>Human-in-the-Loop Steering</span>
          </div>
          <span className="text-[11px] text-[var(--text-muted)]">
            Directional hints only — Planner injects into next scoped intent
          </span>
        </div>
        <form onSubmit={handleSteer} className="flex gap-2">
          <input
            value={steerInput}
            onChange={(e) => setSteerInput(e.target.value)}
            placeholder="e.g. Inspect /debug endpoint or prioritize leaked source repository…"
            className="xf-input flex-1 rounded-md px-3 py-1.5 text-[12px]"
          />
          <button
            type="submit"
            disabled={steerBusy || !steerInput.trim()}
            className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer disabled:opacity-50"
          >
            <Send className="h-3.5 w-3.5" />
            <span>Send Hint</span>
          </button>
        </form>
        {observation.human_hints.length > 0 && (
          <div className="flex flex-wrap gap-1.5 pt-1">
            {observation.human_hints.map((h) => (
              <span
                key={h.hint_id}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[11px] border xf-border bg-[var(--bg-canvas)]"
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${h.consumed ? 'bg-emerald-500' : 'bg-amber-500'}`}
                />
                <span>{h.hint_text}</span>
                <span className="text-[10px] text-[var(--text-muted)] font-mono">
                  ({h.consumed ? 'consumed' : 'queued'})
                </span>
              </span>
            ))}
          </div>
        )}
      </div>

      {/* Findings + Todos + Actions + Live SSE Audit Stream */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Left 7 cols: Findings, Planner Todos, Actions */}
        <div className="xl:col-span-7 space-y-4">
          {/* Findings List */}
          <div className="xf-surface rounded-lg overflow-hidden">
            <div className="px-4 py-2.5 border-b xf-border flex items-center justify-between">
              <span className="font-semibold text-[13px]">
                Findings ({verifiedFindings.length + candidateFindings.length})
              </span>
              <span className="text-[11px] text-[var(--text-muted)]">
                Click any finding to inspect SHA-256 raw evidence
              </span>
            </div>
            {verifiedFindings.length + candidateFindings.length === 0 ? (
              <div className="p-5 text-[12px] text-[var(--text-muted)] text-center">
                No findings recorded yet for this task.
              </div>
            ) : (
              <div className="divide-y xf-border">
                {[...verifiedFindings, ...candidateFindings].map((f) => (
                  <button
                    key={f.node_id}
                    onClick={() => onOpenEvidence({ node: f })}
                    className="w-full text-left px-4 py-3 hover:bg-[var(--bg-subtle)]/60 transition-colors flex items-start justify-between gap-3 cursor-pointer"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <div className="font-medium text-[13px]">{f.title}</div>
                      <div className="text-[11.5px] text-[var(--text-secondary)] truncate">
                        {f.summary}
                      </div>
                      {f.evidence && (
                        <div className="font-mono text-[10.5px] text-[var(--text-muted)]">
                          {f.evidence.strength} · conf {Math.round(f.evidence.confidence * 100)}% ·{' '}
                          {f.evidence.evidence_hashes.length} artifact(s)
                        </div>
                      )}
                    </div>
                    <StatusBadge status={f.status} />
                  </button>
                ))}
              </div>
            )}
          </div>

          {/* Planner Cross-Round Todo DAG */}
          <div className="xf-surface rounded-lg overflow-hidden">
            <div className="px-4 py-2.5 border-b xf-border flex items-center justify-between">
              <span className="font-semibold text-[13px]">
                Cross-Round Planner Todo DAG ({observation.planner_todos.length})
              </span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-[12px]">
                <thead>
                  <tr className="border-b xf-border bg-[var(--bg-subtle)]/50 text-[11px] text-[var(--text-muted)]">
                    <th className="text-left px-3.5 py-2 font-medium">Step</th>
                    <th className="text-left px-3 py-2 font-medium">Required Facts</th>
                    <th className="text-left px-3 py-2 font-medium">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y xf-border">
                  {observation.planner_todos.map((todo) => (
                    <tr key={todo.todo_id}>
                      <td className="px-3.5 py-2">
                        <div className="font-medium">{todo.title}</div>
                        <div className="text-[11px] text-[var(--text-muted)] font-mono">
                          {todo.todo_id}
                          {todo.dispatched_intent_id ? ` → ${todo.dispatched_intent_id}` : ''}
                        </div>
                      </td>
                      <td className="px-3 py-2 font-mono text-[11px] text-[var(--text-secondary)]">
                        {todo.required_facts.length > 0 ? todo.required_facts.join(', ') : '—'}
                      </td>
                      <td className="px-3 py-2">
                        <StatusBadge status={todo.status} size="xs" />
                      </td>
                    </tr>
                  ))}
                  {observation.planner_todos.length === 0 && (
                    <tr>
                      <td colSpan={3} className="px-4 py-4 text-center text-[var(--text-muted)]">
                        Planner todos will appear once GoalAgent decomposes the task.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Brokered Actions Ledger */}
          <div className="xf-surface rounded-lg overflow-hidden">
            <div className="px-4 py-2.5 border-b xf-border flex items-center justify-between">
              <span className="font-semibold text-[13px]">
                Tool Broker Action Ledger ({observation.actions.length})
              </span>
            </div>
            <div className="overflow-x-auto max-h-[300px]">
              <table className="w-full text-[11.5px]">
                <thead className="sticky top-0 bg-[var(--bg-surface)]">
                  <tr className="border-b xf-border text-[10.5px] text-[var(--text-muted)]">
                    <th className="text-left px-3 py-2 font-medium">Tool</th>
                    <th className="text-left px-3 py-2 font-medium">Target</th>
                    <th className="text-left px-3 py-2 font-medium">Status</th>
                    <th className="text-left px-3 py-2 font-medium">Evidence</th>
                    <th className="text-right px-3 py-2 font-medium">ms</th>
                  </tr>
                </thead>
                <tbody className="divide-y xf-border">
                  {observation.actions.map((act) => (
                    <tr key={act.action_id} className="hover:bg-[var(--bg-subtle)]/40">
                      <td className="px-3 py-2 font-mono">{act.tool_name}</td>
                      <td className="px-3 py-2 font-mono truncate max-w-[180px]">
                        {act.target}
                        {act.port ? `:${act.port}` : ''}
                      </td>
                      <td className="px-3 py-2">
                        <StatusBadge status={act.status} size="xs" />
                      </td>
                      <td className="px-3 py-2">
                        {act.evidence_hash ? (
                          <button
                            onClick={() => onOpenEvidence({ hash: act.evidence_hash })}
                            className="inline-flex items-center gap-1 font-mono text-[10.5px] text-[var(--accent-blue)] hover:underline cursor-pointer"
                          >
                            <FileText className="h-3 w-3" />
                            {act.evidence_hash.slice(0, 10)}
                          </button>
                        ) : (
                          <span className="text-[var(--text-muted)]">—</span>
                        )}
                      </td>
                      <td className="px-3 py-2 text-right font-mono tabular-nums text-[var(--text-muted)]">
                        {act.duration_ms}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        {/* Right 5 cols: Live SSE Audit Event Stream */}
        <div className="xl:col-span-5 xf-surface rounded-lg flex flex-col overflow-hidden max-h-[820px]">
          <div className="px-4 py-2.5 border-b xf-border flex items-center justify-between shrink-0">
            <span className="font-semibold text-[13px]">Live Audit Ledger (SSE)</span>
            <span className="font-mono text-[11px] text-[var(--text-muted)] tabular-nums">
              {mergedEvents.length} events
            </span>
          </div>
          <div className="flex-1 overflow-y-auto divide-y xf-border">
            {mergedEvents.map((ev) => (
              <div key={ev.event_id} className="px-3.5 py-2.5 space-y-1 text-[11.5px]">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono font-medium text-[var(--text-primary)]">
                    {ev.event_type}
                  </span>
                  <span className="font-mono text-[10px] text-[var(--text-muted)]">
                    {ev.actor}
                  </span>
                </div>
                <pre className="font-mono text-[10.5px] text-[var(--text-secondary)] bg-[var(--bg-subtle)]/70 rounded px-2 py-1 overflow-x-auto whitespace-pre-wrap break-all">
                  {JSON.stringify(ev.payload)}
                </pre>
              </div>
            ))}
            {mergedEvents.length === 0 && (
              <div className="p-6 text-center text-[12px] text-[var(--text-muted)]">
                Awaiting audit events…
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
