import { useEffect, useState } from 'react';
import {
  CheckCircle2,
  ClipboardCheck,
  Clock,
  ExternalLink,
  Pencil,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { api } from '../lib/api';
import type { ApprovalRecord } from '../types/api';
import { StatusBadge } from '../components/StatusBadge';

interface ApprovalsPageProps {
  onOpenTask: (taskId: string, initialTab?: string) => void;
  onRefreshGlobal: () => void;
}

export function ApprovalsPage({ onOpenTask, onRefreshGlobal }: ApprovalsPageProps) {
  const [approvals, setApprovals] = useState<ApprovalRecord[]>([]);
  const [statusFilter, setStatusFilter] = useState<string>('');
  const [loading, setLoading] = useState(false);
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editedParamsText, setEditedParamsText] = useState<string>('');
  const [errorMsg, setErrorMsg] = useState<string>('');

  const load = async () => {
    setLoading(true);
    try {
      const res = await api.listApprovals(statusFilter);
      setApprovals(res.approvals);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [statusFilter]);

  const handleDecision = async (
    apr: ApprovalRecord,
    approve: boolean,
    mode: string,
    editedParams?: Record<string, unknown>,
  ) => {
    setErrorMsg('');
    try {
      await api.decideApproval(
        apr.approval_id,
        approve,
        notes[apr.approval_id] || '',
        mode,
        editedParams,
      );
      setEditingId(null);
      await load();
      onRefreshGlobal();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleApproveWithEditedParams = async (apr: ApprovalRecord) => {
    try {
      const parsed = JSON.parse(editedParamsText);
      await handleDecision(apr, true, 'approve_with_params', parsed);
    } catch {
      setErrorMsg('编辑的参数 JSON 格式不合法，请修正后再批准。');
    }
  };

  const pendingCount = approvals.filter((a) => a.status === 'pending').length;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <ClipboardCheck className="h-5 w-5 text-amber-500" />
          <div>
            <h1 className="text-[16px] font-semibold tracking-tight">审批记录</h1>
            <p className="text-[12px] text-[var(--text-secondary)]">
              集中审阅高风险工具调用说明卡，支持单次批准、修改参数后批准、任务级加白或拒绝并自动注入转向提示（超时默认拒绝）
            </p>
          </div>
        </div>
        <button
          onClick={load}
          className="xf-btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-[12px] cursor-pointer"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>刷新</span>
        </button>
      </div>

      {/* Status Filter Tabs */}
      <div className="flex items-center gap-1.5">
        {[
          { id: '', label: `全部 (${approvals.length})` },
          { id: 'pending', label: `待审批 (${pendingCount})` },
          { id: 'approved', label: '已批准' },
          { id: 'rejected', label: '已拒绝' },
          { id: 'timed_out', label: '已超时 (默认拒)' },
        ].map((tab) => (
          <button
            key={tab.id}
            onClick={() => setStatusFilter(tab.id)}
            className={`px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer ${
              statusFilter === tab.id
                ? 'bg-[var(--accent-bg)] text-[var(--accent-fg)]'
                : 'xf-btn-secondary'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {errorMsg && (
        <div className="p-3 rounded-lg border border-rose-500/30 bg-rose-500/10 text-rose-500 text-[12px]">
          {errorMsg}
        </div>
      )}

      {/* Approval Cards */}
      <div className="space-y-3">
        {approvals.length === 0 ? (
          <div className="xf-surface rounded-xl p-12 text-center text-[12.5px] text-[var(--text-muted)]">
            当前筛选条件下暂无审批记录。当 Agent 触发 <code className="font-mono">ASK (申请)</code> 规则时，调用说明卡将实时出现在这里。
          </div>
        ) : (
          approvals.map((apr) => {
            const exp = apr.proposal.call_explanation || {};
            const isPending = apr.status === 'pending';
            const isEditing = editingId === apr.approval_id;
            return (
              <div
                key={apr.approval_id}
                className={`xf-surface rounded-xl p-4 space-y-3 ${
                  isPending ? 'border-amber-500/50 ring-1 ring-amber-500/20' : ''
                }`}
              >
                {/* Card Header */}
                <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 border-b xf-border">
                  <div className="flex items-center gap-2 flex-wrap">
                    <StatusBadge status={apr.status} />
                    <span className="font-mono font-semibold text-[13px]">
                      {apr.proposal.tool_name} → {apr.proposal.target}
                      {apr.proposal.port ? `:${apr.proposal.port}` : ''}
                    </span>
                    <span className="px-2 py-0.5 rounded text-[10.5px] font-mono bg-amber-500/15 text-amber-600 dark:text-amber-400">
                      影响级别: {(exp.estimated_impact || apr.proposal.estimated_impact || 'high').toUpperCase()}
                    </span>
                  </div>
                  <div className="flex items-center gap-3 text-[11.5px] text-[var(--text-secondary)]">
                    <button
                      onClick={() => onOpenTask(apr.task_id, 'approvals')}
                      className="text-[var(--accent-blue)] hover:underline inline-flex items-center gap-1 cursor-pointer"
                    >
                      <span>{apr.task_name || apr.task_id}</span>
                      <ExternalLink className="h-3 w-3" />
                    </button>
                    <span className="inline-flex items-center gap-1 font-mono text-[11px] text-[var(--text-muted)]">
                      <Clock className="h-3 w-3" />
                      <span>过期: {apr.expires_at.slice(11, 19)} UTC</span>
                    </span>
                  </div>
                </div>

                {/* Structured Tool Call Explanation Card */}
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[12px]">
                  <div className="p-3 rounded-lg bg-[var(--bg-canvas)] border xf-border space-y-2">
                    <div className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                      Agent 工具调用说明契约
                    </div>
                    <div>
                      <span className="text-[var(--text-muted)]">命中拦截规则：</span>
                      <span className="font-mono text-amber-600 dark:text-amber-400">{apr.rule_id}</span>
                      <span className="ml-1.5">({apr.reason})</span>
                    </div>
                    <div>
                      <span className="text-[var(--text-muted)]">调用目的 (Rationale)：</span>
                      <span className="font-medium">{exp.rationale || apr.proposal.rationale}</span>
                    </div>
                    <div>
                      <span className="text-[var(--text-muted)]">预期观测 (Expected)：</span>
                      <span>{exp.expected_observation || apr.proposal.expected_observation || '验证目标响应状态'}</span>
                    </div>
                    <div>
                      <span className="text-[var(--text-muted)]">副作用与清理方案：</span>
                      <span>{exp.cleanup_plan || apr.proposal.cleanup_plan || '人工审批后执行，记录完整 SHA-256 证据'}</span>
                    </div>
                  </div>

                  <div className="p-3 rounded-lg bg-[var(--bg-canvas)] border xf-border space-y-1.5">
                    <div className="flex items-center justify-between text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                      <span>调用参数 (Params)</span>
                      {isPending && (
                        <button
                          onClick={() => {
                            if (isEditing) {
                              setEditingId(null);
                            } else {
                              setEditingId(apr.approval_id);
                              setEditedParamsText(JSON.stringify(apr.proposal.params, null, 2));
                            }
                          }}
                          className="text-[var(--accent-blue)] inline-flex items-center gap-1 cursor-pointer normal-case"
                        >
                          <Pencil className="h-3 w-3" />
                          <span>{isEditing ? '取消改参' : '修改参数后批准'}</span>
                        </button>
                      )}
                    </div>
                    {isEditing ? (
                      <textarea
                        value={editedParamsText}
                        onChange={(e) => setEditedParamsText(e.target.value)}
                        rows={5}
                        className="xf-input w-full rounded p-2 font-mono text-[11px]"
                      />
                    ) : (
                      <pre className="p-2 rounded bg-[var(--bg-subtle)] font-mono text-[11px] overflow-x-auto whitespace-pre-wrap max-h-[140px]">
                        {JSON.stringify(apr.proposal.params, null, 2)}
                      </pre>
                    )}
                  </div>
                </div>

                {/* Decision Bar */}
                {isPending ? (
                  <div className="pt-2 flex flex-wrap items-center justify-between gap-2.5">
                    <input
                      value={notes[apr.approval_id] || ''}
                      onChange={(e) =>
                        setNotes((prev) => ({ ...prev, [apr.approval_id]: e.target.value }))
                      }
                      placeholder="填写审批备注或拒绝后的 Agent 转向指导..."
                      className="xf-input flex-1 min-w-[240px] rounded-md px-3 py-1.5 text-[12px]"
                    />
                    <div className="flex flex-wrap items-center gap-2">
                      {isEditing ? (
                        <button
                          onClick={() => handleApproveWithEditedParams(apr)}
                          className="xf-btn-primary inline-flex items-center gap-1 px-3 py-1.5 rounded-md text-[12px] cursor-pointer"
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" />
                          <span>保存新参数并批准</span>
                        </button>
                      ) : (
                        <>
                          <button
                            onClick={() => handleDecision(apr, true, 'approve_once')}
                            className="xf-btn-primary inline-flex items-center gap-1 px-3 py-1.5 rounded-md text-[12px] cursor-pointer"
                          >
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            <span>批准一次</span>
                          </button>
                          <button
                            onClick={() =>
                              handleDecision(apr, true, 'approve_and_whitelist_task')
                            }
                            className="xf-btn-secondary inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md text-[12px] cursor-pointer"
                          >
                            <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" />
                            <span>批准并本任务加白</span>
                          </button>
                        </>
                      )}
                      <button
                        onClick={() => handleDecision(apr, false, 'reject_and_steer')}
                        className="xf-btn-secondary inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md text-[12px] text-rose-500 cursor-pointer"
                      >
                        <XCircle className="h-3.5 w-3.5" />
                        <span>拒绝并转向 Agent</span>
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="text-[11.5px] text-[var(--text-muted)] flex items-center justify-between pt-1">
                    <span>
                      决策人: <strong className="font-mono">{apr.decided_by || '—'}</strong> · 备注:{' '}
                      {apr.decision_note || '—'}
                    </span>
                    <span className="font-mono">{apr.decided_at?.slice(0, 19)}</span>
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
