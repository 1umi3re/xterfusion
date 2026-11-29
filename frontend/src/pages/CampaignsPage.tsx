import { useEffect, useState, type FormEvent } from 'react';
import {
  CheckCircle2,
  Download,
  FileCode2,
  Flag,
  Lock,
  Plus,
  RefreshCw,
  ShieldCheck,
  Swords,
  Unlock,
  X,
  XCircle,
} from 'lucide-react';
import { api } from '../lib/api';
import type { CampaignItem, ManagedNodeItem, TaskSummary } from '../types/api';

interface CampaignsPageProps {
  tasks: TaskSummary[];
  onOpenTask: (taskId: string) => void;
  onOpenEvidence: (hash: string) => void;
}

export function CampaignsPage({ tasks, onOpenTask, onOpenEvidence }: CampaignsPageProps) {
  const [campaigns, setCampaigns] = useState<CampaignItem[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [nodes, setNodes] = useState<ManagedNodeItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');

  // Create Campaign Modal
  const [createOpen, setCreateOpen] = useState(false);
  const [campName, setCampName] = useState('2026 Q4 全公司内网多阶段红队演练');
  const [campDesc, setCampDesc] = useState('覆盖 DMZ 边界突破 → 跳板内网测绘 → 核心靶标无害验证全链路');
  const [attachTaskId, setAttachTaskId] = useState('');

  // Stage Gate Request Modal
  const [gateOpen, setGateOpen] = useState(false);
  const [gateStage, setGateStage] = useState('stage_3_internal_pivot');
  const [gateZone, setGateZone] = useState('intranet_app');
  const [gateCidrs, setGateCidrs] = useState('10.50.0.0/24');
  const [gatePorts, setGatePorts] = useState('80, 443, 6379, 8080');
  const [gateNodeId, setGateNodeId] = useState('');
  const [gateRationale, setGateRationale] = useState(
    '已在 DMZ 边界获得独立验证的立足点证据，申请解锁内网应用区网段执行受控跳板测绘。',
  );

  const load = async () => {
    setLoading(true);
    try {
      const [cRes, nRes] = await Promise.all([api.listCampaigns(), api.listNodes()]);
      setCampaigns(cRes.campaigns);
      setNodes(nRes.nodes);
      if (!selectedId && cRes.campaigns.length > 0) {
        setSelectedId(cRes.campaigns[0].campaign_id);
      }
      if (!attachTaskId && tasks.length > 0) {
        setAttachTaskId(tasks[0].task_id);
      }
      if (!gateNodeId && nRes.nodes.length > 0) {
        setGateNodeId(nRes.nodes[0].node_id);
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [tasks.length]);

  // AI agents request Stage Gates from background task runs. Keep this page
  // live so an operator already looking at the campaign sees a new pending
  // gate (and its approve button) without a manual page refresh.
  useEffect(() => {
    const timer = window.setInterval(() => {
      if (!document.hidden) load();
    }, 5000);
    return () => window.clearInterval(timer);
  }, [tasks.length]);

  const current = campaigns.find((c) => c.campaign_id === selectedId) ?? campaigns[0] ?? null;

  const handleCreateCampaign = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg('');
    try {
      const created = await api.createCampaign({
        name: campName.trim(),
        description: campDesc.trim(),
        task_ids: attachTaskId ? [attachTaskId] : [],
        blue_telemetry_enabled: false,
      });
      setCreateOpen(false);
      await load();
      setSelectedId(created.campaign_id);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleRequestGate = async (e: FormEvent) => {
    e.preventDefault();
    if (!current) return;
    setErrorMsg('');
    try {
      await api.requestStageGate(current.campaign_id, {
        target_stage: gateStage,
        target_zone: gateZone,
        unlock_cidrs: gateCidrs
          .split(/[,\s]+/)
          .map((s) => s.trim())
          .filter(Boolean),
        unlock_ports: gatePorts
          .split(/[,\s]+/)
          .map((s) => Number(s.trim()))
          .filter((n) => Number.isInteger(n) && n > 0),
        pivot_node_id: gateNodeId,
        rationale: gateRationale.trim(),
      });
      setGateOpen(false);
      await load();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDecideGate = async (gateId: string, approve: boolean) => {
    setErrorMsg('');
    try {
      await api.decideStageGate(
        gateId,
        approve,
        approve ? '安全审批官核验立足点证据后放行内网阶段' : '证据不足，暂缓跨网段解锁',
      );
      await load();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleToggleBlueHook = async () => {
    if (!current) return;
    await api.updateCampaign(current.campaign_id, {
      blue_telemetry_enabled: !current.blue_telemetry_enabled,
    });
    await load();
  };

  const currentStageOrder =
    current?.stages.find((s) => s.stage_id === current.current_stage)?.order ?? 1;

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <Swords className="h-5 w-5 text-rose-500" />
          <div>
            <h1 className="text-[16px] font-semibold tracking-tight">红队多阶段演练战役</h1>
            <p className="text-[12px] text-[var(--text-secondary)]">
              外网边界 → DMZ 突破 → 人工 Stage Gate 解锁内网 → 受控跳板横向 → 核心靶标独立证明与战报交付
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {campaigns.length > 0 && (
            <select
              value={current?.campaign_id ?? ''}
              onChange={(e) => setSelectedId(e.target.value)}
              className="xf-input rounded-md px-2.5 py-1.5 text-[12px] font-medium"
            >
              {campaigns.map((c) => (
                <option key={c.campaign_id} value={c.campaign_id}>
                  {c.name} ({c.current_stage})
                </option>
              ))}
            </select>
          )}
          <button
            onClick={() => setCreateOpen(true)}
            className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>新建红队战役</span>
          </button>
          <button
            onClick={load}
            className="xf-btn-secondary p-1.5 rounded-md cursor-pointer"
            title="刷新"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {errorMsg && (
        <div className="p-3 rounded-lg border border-rose-500/40 bg-rose-500/10 text-rose-500 text-[12px]">
          {errorMsg}
        </div>
      )}

      {!current ? (
        <div className="xf-surface rounded-xl p-12 text-center space-y-3">
          <div className="text-[14px] font-semibold">尚未创建企业级红队多阶段演练战役</div>
          <p className="text-[12px] text-[var(--text-secondary)] max-w-lg mx-auto">
            点击右上角「新建红队战役」，绑定 DMZ/内网分阶段范围与受控跳板节点，开启全链路可审批、全流量明文留痕的模拟演练。
          </p>
          <button
            onClick={() => setCreateOpen(true)}
            className="xf-btn-primary inline-flex items-center gap-1.5 px-4 py-2 rounded-md text-[12.5px] font-medium cursor-pointer"
          >
            <Plus className="h-4 w-4" />
            <span>立即创建首场红队演练战役</span>
          </button>
        </div>
      ) : (
        <div className="space-y-4">
          {/* Top KPI & Export Strip */}
          <div className="xf-surface rounded-xl p-4 flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2 flex-wrap">
                <h2 className="text-[15px] font-semibold">{current.name}</h2>
                <span className="px-2 py-0.5 rounded-full text-[10.5px] font-mono bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
                  {current.status.toUpperCase()}
                </span>
              </div>
              <p className="text-[12px] text-[var(--text-secondary)]">{current.description}</p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={() => setGateOpen(true)}
                className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
              >
                <Unlock className="h-3.5 w-3.5" />
                <span>申请跨网段 Stage Gate</span>
              </button>
              <a
                href={`/api/campaigns/${encodeURIComponent(current.campaign_id)}/report?format=html`}
                target="_blank"
                rel="noreferrer"
                className="xf-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px]"
              >
                <Download className="h-3.5 w-3.5" />
                <span>导出 HTML 战报</span>
              </a>
              <a
                href={`/api/campaigns/${encodeURIComponent(current.campaign_id)}/report?format=md`}
                target="_blank"
                rel="noreferrer"
                className="xf-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px]"
              >
                <FileCode2 className="h-3.5 w-3.5" />
                <span>Markdown 战报</span>
              </a>
            </div>
          </div>

          {/* 4-Stage Red-Team Kill-Chain Progress */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            {current.stages.map((st) => {
              const reached = currentStageOrder >= st.order;
              const isCurrent = current.current_stage === st.stage_id;
              const zoneObj = current.zone_scopes[st.zone] || {};
              return (
                <div
                  key={st.stage_id}
                  className={`xf-surface rounded-xl p-4 space-y-2 ${
                    isCurrent ? 'ring-2 ring-[var(--accent-blue)]' : ''
                  }`}
                >
                  <div className="flex items-center justify-between text-[11px] font-mono">
                    <span className="text-[var(--text-muted)]">STAGE {st.order}</span>
                    {zoneObj.unlocked ? (
                      <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-semibold">
                        <Unlock className="h-3 w-3" /> 已解锁 ({st.zone})
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-amber-500 font-semibold">
                        <Lock className="h-3 w-3" /> 门禁锁定 ({st.zone})
                      </span>
                    )}
                  </div>
                  <div className="text-[13px] font-semibold">{st.name}</div>
                  <div className="text-[11px] font-mono text-[var(--text-secondary)]">
                    {st.tactic}
                  </div>
                  <div className="h-1.5 rounded-full bg-[var(--bg-subtle)] overflow-hidden">
                    <div
                      className={`h-full ${reached ? 'bg-emerald-500' : 'bg-zinc-400/40'}`}
                      style={{ width: reached ? '100%' : '15%' }}
                    />
                  </div>
                </div>
              );
            })}
          </div>

          {/* Stage Gates + ATT&CK + Findings */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            {/* Stage Gates Approval Queue */}
            <div className="lg:col-span-7 xf-surface rounded-xl p-4 space-y-3">
              <div className="flex items-center justify-between pb-2 border-b xf-border">
                <div className="flex items-center gap-2 font-semibold text-[13px]">
                  <ShieldCheck className="h-4 w-4 text-amber-500" />
                  <span>跨网段 Stage Gate 门禁审批链 ({current.stage_gates.length})</span>
                </div>
                <span className="text-[11px] text-[var(--text-muted)]">
                  RBAC 职责分离：仅安全审批官/导演可放行
                </span>
              </div>

              {current.stage_gates.length === 0 ? (
                <div className="py-6 text-center text-[12px] text-[var(--text-muted)]">
                  尚无跨网段门禁申请。完成 DMZ 立足点验证后点击「申请跨网段 Stage Gate」发起审批。
                </div>
              ) : (
                <div className="space-y-2.5">
                  {current.stage_gates.map((g) => (
                    <div
                      key={g.gate_id}
                      className="p-3 rounded-lg border xf-border bg-[var(--bg-canvas)] space-y-2 text-[12px]"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="font-mono font-semibold">
                          {g.from_stage} → {g.to_stage} ({g.target_zone})
                        </div>
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10.5px] font-semibold ${
                            g.status === 'approved'
                              ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                              : g.status === 'rejected'
                                ? 'bg-rose-500/15 text-rose-500'
                                : 'bg-amber-500/15 text-amber-600 dark:text-amber-400'
                          }`}
                        >
                          {g.status}
                        </span>
                      </div>
                      <div className="text-[11.5px] text-[var(--text-secondary)]">{g.rationale}</div>
                      <div className="flex flex-wrap gap-2 text-[11px] font-mono text-[var(--text-muted)]">
                        <span>解锁网段: {g.unlock_cidrs.join(', ') || '—'}</span>
                        {g.pivot_node_id && <span>· 跳板节点: {g.pivot_node_id}</span>}
                      </div>
                      {g.status === 'pending' && (
                        <div className="flex items-center gap-2 pt-1">
                          <button
                            onClick={() => handleDecideGate(g.gate_id, true)}
                            className="xf-btn-primary inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11.5px] cursor-pointer"
                          >
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            <span>批准并解锁内网网段</span>
                          </button>
                          <button
                            onClick={() => handleDecideGate(g.gate_id, false)}
                            className="xf-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11.5px] text-rose-500 cursor-pointer"
                          >
                            <XCircle className="h-3.5 w-3.5" />
                            <span>拒绝</span>
                          </button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Right Column: Red Score + ATT&CK + Verified Findings */}
            <div className="lg:col-span-5 space-y-4">
              <div className="xf-surface rounded-xl p-4 space-y-2.5">
                <div className="flex items-center justify-between">
                  <span className="text-[13px] font-semibold">红队战果与 ATT&amp;CK 覆盖</span>
                  <span className="font-mono text-[13px] font-bold text-rose-500">
                    红队得分 {current.red_score}
                  </span>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {current.attck_matrix.length === 0 ? (
                    <span className="text-[11.5px] text-[var(--text-muted)]">
                      关联任务执行后自动映射 ATT&amp;CK 战术技术
                    </span>
                  ) : (
                    current.attck_matrix.map((a) => (
                      <span
                        key={`${a.tactic}_${a.technique}`}
                        className="px-2 py-0.5 rounded bg-[var(--bg-subtle)] border xf-border font-mono text-[10.5px]"
                      >
                        {a.technique} ({a.count})
                      </span>
                    ))
                  )}
                </div>
              </div>

              <div className="xf-surface rounded-xl p-4 space-y-2.5">
                <div className="flex items-center gap-2 text-[13px] font-semibold">
                  <Flag className="h-4 w-4 text-emerald-500" />
                  <span>战役已验证漏洞与靶标 Proof ({current.verified_findings.length})</span>
                </div>
                <div className="space-y-2 max-h-[220px] overflow-y-auto">
                  {current.verified_findings.map((vf) => (
                    <div
                      key={vf.node_id}
                      className="p-2.5 rounded-lg border xf-border bg-[var(--bg-canvas)] text-[11.5px] space-y-1"
                    >
                      <div className="font-semibold flex items-center justify-between gap-2">
                        <span className="truncate">{vf.title}</span>
                        <button
                          onClick={() => onOpenTask(vf.task_id)}
                          className="text-[var(--accent-blue)] hover:underline shrink-0 cursor-pointer"
                        >
                          查看任务
                        </button>
                      </div>
                      {vf.captured_flag && (
                        <div className="font-mono text-[11px] text-emerald-600 dark:text-emerald-400">
                          {vf.captured_flag}
                        </div>
                      )}
                      {vf.evidence_hashes?.[0] && (
                        <button
                          onClick={() => onOpenEvidence(vf.evidence_hashes[0])}
                          className="text-[10.5px] font-mono text-[var(--accent-blue)] hover:underline cursor-pointer"
                        >
                          sha256:{vf.evidence_hashes[0].slice(0, 12)}…
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </div>

              {/* Collapsed Optional Blue-Team Telemetry Slot (Default OFF per user feedback) */}
              <div className="xf-surface rounded-xl p-3.5 text-[12px] space-y-2">
                <div className="flex items-center justify-between">
                  <div>
                    <div className="font-semibold">蓝队 SIEM/EDR 告警扩展口（预留）</div>
                    <div className="text-[11px] text-[var(--text-muted)]">
                      默认关闭；后续需对接蓝队告警 Webhook（<code className="font-mono">/blue-alerts</code>）时一键开启
                    </div>
                  </div>
                  <button
                    onClick={handleToggleBlueHook}
                    className={`px-2.5 py-1 rounded-full text-[11px] font-semibold cursor-pointer ${
                      current.blue_telemetry_enabled
                        ? 'bg-blue-500/15 text-blue-600 dark:text-blue-400'
                        : 'bg-zinc-500/15 text-zinc-500'
                    }`}
                  >
                    {current.blue_telemetry_enabled ? '已开启' : '已关闭'}
                  </button>
                </div>
                {current.blue_telemetry_enabled && (
                  <div className="pt-2 border-t xf-border text-[11.5px] font-mono text-[var(--text-secondary)]">
                    蓝队得分: {current.blue_score} · 平均 MTTD: {current.avg_mttd_sec}s · 已接入告警:{' '}
                    {current.blue_alerts.length} 条
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Create Campaign Modal */}
      {createOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-black/40 backdrop-blur-[1px]" onClick={() => setCreateOpen(false)} />
          <form
            onSubmit={handleCreateCampaign}
            className="relative z-10 w-full max-w-lg xf-surface rounded-xl p-5 space-y-3.5 text-[12px]"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-[14px] font-semibold">新建全公司红队多阶段演练战役</h3>
              <button type="button" onClick={() => setCreateOpen(false)} className="xf-btn-secondary p-1 rounded cursor-pointer">
                <X className="h-4 w-4" />
              </button>
            </div>
            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">战役名称 *</label>
              <input value={campName} onChange={(e) => setCampName(e.target.value)} required className="xf-input w-full rounded-md px-3 py-1.5" />
            </div>
            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">演练目标说明</label>
              <textarea value={campDesc} onChange={(e) => setCampDesc(e.target.value)} rows={2} className="xf-input w-full rounded-md px-3 py-1.5" />
            </div>
            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">关联初始红队任务（可选）</label>
              <select value={attachTaskId} onChange={(e) => setAttachTaskId(e.target.value)} className="xf-input w-full rounded-md px-2.5 py-1.5">
                <option value="">暂不关联</option>
                {tasks.map((t) => (
                  <option key={t.task_id} value={t.task_id}>
                    {t.name}
                  </option>
                ))}
              </select>
            </div>
            <div className="flex justify-end gap-2 pt-2 border-t xf-border">
              <button type="button" onClick={() => setCreateOpen(false)} className="xf-btn-secondary px-3 py-1.5 rounded-md cursor-pointer">
                取消
              </button>
              <button type="submit" className="xf-btn-primary px-3.5 py-1.5 rounded-md cursor-pointer">
                创建战役
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Stage Gate Request Modal */}
      {gateOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-black/40 backdrop-blur-[1px]" onClick={() => setGateOpen(false)} />
          <form
            onSubmit={handleRequestGate}
            className="relative z-10 w-full max-w-lg xf-surface rounded-xl p-5 space-y-3.5 text-[12px]"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-[14px] font-semibold">发起跨网段 Stage Gate 解锁申请</h3>
              <button type="button" onClick={() => setGateOpen(false)} className="xf-btn-secondary p-1 rounded cursor-pointer">
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">目标演练阶段</label>
                <select value={gateStage} onChange={(e) => setGateStage(e.target.value)} className="xf-input w-full rounded-md px-2.5 py-1.5">
                  <option value="stage_2_initial_access">Stage 2 · 边界突破</option>
                  <option value="stage_3_internal_pivot">Stage 3 · 内网跳板测绘</option>
                  <option value="stage_4_objective_proof">Stage 4 · 核心靶标证明</option>
                </select>
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">解锁网络域</label>
                <select value={gateZone} onChange={(e) => setGateZone(e.target.value)} className="xf-input w-full rounded-md px-2.5 py-1.5">
                  <option value="intranet_app">intranet_app (内网应用区)</option>
                  <option value="intranet_core">intranet_core (内网核心区)</option>
                </select>
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">申请解锁 CIDR</label>
                <input value={gateCidrs} onChange={(e) => setGateCidrs(e.target.value)} className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono" />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">允许端口</label>
                <input value={gatePorts} onChange={(e) => setGatePorts(e.target.value)} className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono" />
              </div>
            </div>
            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">指定受控跳板节点</label>
              <select value={gateNodeId} onChange={(e) => setGateNodeId(e.target.value)} className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono">
                <option value="">自动路由 / 本地通道</option>
                {nodes.map((n) => (
                  <option key={n.node_id} value={n.node_id}>
                    {n.node_id} ({n.network_zone})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">跨网段依据与立足点说明 *</label>
              <textarea value={gateRationale} onChange={(e) => setGateRationale(e.target.value)} rows={3} required className="xf-input w-full rounded-md px-3 py-1.5" />
            </div>
            <div className="flex justify-end gap-2 pt-2 border-t xf-border">
              <button type="button" onClick={() => setGateOpen(false)} className="xf-btn-secondary px-3 py-1.5 rounded-md cursor-pointer">
                取消
              </button>
              <button type="submit" className="xf-btn-primary px-3.5 py-1.5 rounded-md cursor-pointer">
                提交审批门禁
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
