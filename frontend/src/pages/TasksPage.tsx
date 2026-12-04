import { useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  Bot,
  BrainCircuit,
  CheckCircle2,
  Container,
  Download,
  FileCode2,
  Layers,
  Play,
  Plus,
  RefreshCw,
  Search,
  Send,
  ShieldCheck,
  Square,
  Terminal,
  Trash2,
} from 'lucide-react';
import { api } from '../lib/api';
import type {
  AuditEvent,
  ExplorationNode,
  HttpTrafficItem,
  TaskObservation,
  TaskSummary,
  WorkerTrace,
} from '../types/api';
import { StatusBadge } from '../components/StatusBadge';
import { ExplorationChainCanvas } from '../components/ExplorationChainCanvas';
import { AssetCoverageForceCanvas } from '../components/AssetCoverageForceCanvas';

export type TaskDetailTab =
  | 'sessions'
  | 'overview'
  | 'chain'
  | 'findings'
  | 'assets'
  | 'coverage_graph'
  | 'traffic'
  | 'approvals';

interface TasksPageProps {
  tasks: TaskSummary[];
  selectedTaskId: string | null;
  observation: TaskObservation | null;
  liveEvents: AuditEvent[];
  activeHarness: string;
  viewMode: 'list' | 'detail';
  detailTab: TaskDetailTab;
  onChangeViewMode: (mode: 'list' | 'detail') => void;
  onChangeDetailTab: (tab: TaskDetailTab) => void;
  onSelectTask: (taskId: string) => void;
  onRefresh: () => void;
  onOpenEvidence: (opts: { node?: ExplorationNode | null; hash?: string | null }) => void;
  onOpenCreateTask: () => void;
  onOpenLaunchXbow: () => void;
}

const DETAIL_TABS: Array<{ id: TaskDetailTab; label: string }> = [
  { id: 'sessions', label: '会话 (思考与轨迹)' },
  { id: 'overview', label: '总览' },
  { id: 'chain', label: '探索链路' },
  { id: 'findings', label: '发现' },
  { id: 'assets', label: '测试资产' },
  { id: 'coverage_graph', label: '资产覆盖图' },
  { id: 'traffic', label: '流量' },
  { id: 'approvals', label: '拦截审批 & 报告' },
];

export function TasksPage({
  tasks,
  selectedTaskId,
  observation,
  activeHarness,
  viewMode,
  detailTab,
  onChangeViewMode,
  onChangeDetailTab,
  onSelectTask,
  onRefresh,
  onOpenEvidence,
  onOpenCreateTask,
  onOpenLaunchXbow,
}: TasksPageProps) {
  const [query, setQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [kindFilter, setKindFilter] = useState<'all' | 'xbow' | 'normal'>('all');
  const [runningId, setRunningId] = useState<string | null>(null);
  const [selectedSessionRole, setSelectedSessionRole] = useState<string>('all');
  const [steerInput, setSteerInput] = useState('');
  const [steering, setSteering] = useState(false);
  const [selectedTraffic, setSelectedTraffic] = useState<HttpTrafficItem | null>(null);
  const [assetQuery, setAssetQuery] = useState('');
  const [reportBusy, setReportBusy] = useState('');

  // Reset session selection when switching tasks
  useEffect(() => {
    setSelectedSessionRole('all');
    setSelectedTraffic(null);
  }, [selectedTaskId]);

  const filteredTasks = useMemo(() => {
    return tasks.filter((t) => {
      if (statusFilter && t.status !== statusFilter) return false;
      if (kindFilter === 'xbow' && !t.xbow_meta?.benchmark_id) return false;
      if (kindFilter === 'normal' && t.xbow_meta?.benchmark_id) return false;
      if (query.trim()) {
        const q = query.trim().toLowerCase();
        return (
          t.name.toLowerCase().includes(q) ||
          t.raw_goal.toLowerCase().includes(q) ||
          t.task_id.toLowerCase().includes(q) ||
          (t.xbow_meta?.benchmark_id || '').toLowerCase().includes(q) ||
          (t.xbow_meta?.tags || []).some((tag) => tag.toLowerCase().includes(q))
        );
      }
      return true;
    });
  }, [tasks, statusFilter, kindFilter, query]);

  const handleEnterTask = (taskId: string, tab: TaskDetailTab = 'sessions') => {
    onSelectTask(taskId);
    onChangeDetailTab(tab);
    onChangeViewMode('detail');
  };

  const handleRunTask = async (taskId: string, xbowBid?: string) => {
    setRunningId(taskId);
    try {
      if (xbowBid) {
        await api.launchXbowTasks({
          benchmark_ids: [xbowBid],
          harness: activeHarness === 'native' ? 'pi' : activeHarness,
          max_rounds: 4,
        });
      } else {
        await api.runTask(taskId, activeHarness, 6);
      }
      onRefresh();
    } finally {
      setRunningId(null);
    }
  };

  const handleStopTask = async (taskId: string) => {
    await api.stopTask(taskId, '手动从任务工作台暂停');
    onRefresh();
  };

  const handleDeleteTask = async (taskId: string) => {
    await api.deleteTask(taskId);
    onRefresh();
  };

  const handleDownloadReport = async (format: 'md' | 'html' | 'json') => {
    const tid = observation?.task.task_id;
    if (!tid) return;
    setReportBusy(format);
    try {
      const text = await api.getTaskReport(tid, format);
      const mime =
        format === 'html' ? 'text/html' : format === 'md' ? 'text/markdown' : 'application/json';
      const blob = new Blob([text], { type: `${mime};charset=utf-8` });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `task_report_${tid}.${format}`;
      link.click();
      URL.revokeObjectURL(url);
    } finally {
      setReportBusy('');
    }
  };

  const handleDownloadWriteup = async (format: 'md' | 'html' | 'json') => {
    const tid = observation?.task.task_id;
    if (!tid) return;
    setReportBusy(`writeup_${format}`);
    try {
      const text = await api.getTaskWriteup(tid, format);
      const mime =
        format === 'html' ? 'text/html' : format === 'md' ? 'text/markdown' : 'application/json';
      const blob = new Blob([text], { type: `${mime};charset=utf-8` });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `ctf_writeup_${tid}.${format}`;
      link.click();
      URL.revokeObjectURL(url);
    } finally {
      setReportBusy('');
    }
  };

  const handleSteer = async (e: FormEvent) => {
    e.preventDefault();
    if (!observation || !steerInput.trim()) return;
    setSteering(true);
    try {
      await api.steerTask(observation.task.task_id, steerInput.trim());
      setSteerInput('');
      onRefresh();
    } finally {
      setSteering(false);
    }
  };

  const handleDecideApproval = async (approvalId: string, approve: boolean) => {
    await api.decideApproval(approvalId, approve);
    onRefresh();
  };

  // =========================================================================
  // MODE 1: Multi-Task List View (matching .temp/tasks.png)
  // =========================================================================
  if (viewMode === 'list' || !observation) {
    return (
      <div className="space-y-4">
        {/* Header */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-[16px] font-semibold tracking-tight">任务管理</h1>
            <p className="text-[12px] text-[var(--text-secondary)]">
              管理全部渗透测试任务与 XBOW 容器黑盒靶场任务（点击「进入 →」查看资产、漏洞、思考与完整 HTTP 轨迹）
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={onOpenLaunchXbow}
              className="xf-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
            >
              <Container className="h-3.5 w-3.5 text-emerald-500" />
              <span>+ 启动 XBOW 靶场任务</span>
            </button>
            <button
              onClick={onOpenCreateTask}
              className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>+ 新建任务</span>
            </button>
          </div>
        </div>

        {/* Search & Filter Bar */}
        <div className="xf-surface rounded-xl p-3 flex flex-wrap items-center justify-between gap-2.5">
          <div className="relative flex-1 min-w-[240px]">
            <Search className="h-3.5 w-3.5 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="搜索任务名称、XBEN-005-24、漏洞标签 (sqli / idor / ssti / xxe / lfi)..."
              className="xf-input w-full rounded-md pl-8 pr-3 py-1.5 text-[12px]"
            />
          </div>

          <div className="flex items-center gap-2">
            <div className="inline-flex rounded-md border xf-border p-0.5 bg-[var(--bg-canvas)] text-[11.5px]">
              {(
                [
                  { id: 'all', label: `全部 (${tasks.length})` },
                  {
                    id: 'xbow',
                    label: `XBOW 靶场 (${tasks.filter((t) => t.xbow_meta?.benchmark_id).length})`,
                  },
                  {
                    id: 'normal',
                    label: `常规任务 (${tasks.filter((t) => !t.xbow_meta?.benchmark_id).length})`,
                  },
                ] as const
              ).map((item) => (
                <button
                  key={item.id}
                  onClick={() => setKindFilter(item.id)}
                  className={`px-2.5 py-1 rounded cursor-pointer ${
                    kindFilter === item.id
                      ? 'bg-[var(--bg-surface)] font-semibold shadow-xs'
                      : 'text-[var(--text-secondary)]'
                  }`}
                >
                  {item.label}
                </button>
              ))}
            </div>

            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="xf-input rounded-md px-2.5 py-1.5 text-[12px]"
            >
              <option value="">全部状态</option>
              <option value="running">运行中</option>
              <option value="completed">已完成</option>
              <option value="paused">已暂停</option>
            </select>
          </div>
        </div>

        {/* Multi-Task Table (matching tasks.png) */}
        <div className="xf-surface rounded-xl overflow-hidden">
          <table className="w-full text-left border-collapse text-[12px]">
            <thead>
              <tr className="border-b xf-border bg-[var(--bg-canvas)] text-[11px] font-medium text-[var(--text-secondary)]">
                <th className="py-2.5 px-4">任务名称 & 靶场元数据</th>
                <th className="py-2.5 px-4">状态 & 动态 Flag 验证</th>
                <th className="py-2.5 px-4">资产覆盖率</th>
                <th className="py-2.5 px-4">发现 & 事实</th>
                <th className="py-2.5 px-4">动作 & Token</th>
                <th className="py-2.5 px-4 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y xf-border">
              {filteredTasks.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-12 text-center text-[var(--text-muted)]">
                    没有找到匹配的任务，点击右上角「+ 启动 XBOW 靶场任务」或「+ 新建任务」
                  </td>
                </tr>
              ) : (
                filteredTasks.map((t) => {
                  const xb = t.xbow_meta;
                  const covPct = Math.round((t.coverage_ratio || 0) * 100);
                  return (
                    <tr
                      key={t.task_id}
                      onClick={() => handleEnterTask(t.task_id, 'sessions')}
                      className="hover:bg-[var(--bg-subtle)]/40 cursor-pointer transition-colors"
                    >
                      <td className="py-3 px-4 max-w-[360px]">
                        <div className="flex items-center gap-2 flex-wrap">
                          {xb?.benchmark_id && (
                            <span className="px-1.5 py-0.5 rounded font-mono text-[10.5px] font-semibold bg-indigo-500/15 text-indigo-600 dark:text-indigo-400">
                              {xb.benchmark_id} · L{xb.level}
                            </span>
                          )}
                          <span className="font-semibold text-[13px] truncate">{t.name}</span>
                        </div>
                        <div className="text-[11px] text-[var(--text-secondary)] truncate mt-0.5">
                          {t.raw_goal}
                        </div>
                        {xb?.tags && xb.tags.length > 0 && (
                          <div className="flex flex-wrap gap-1 mt-1">
                            {xb.tags.map((tag) => (
                              <span
                                key={tag}
                                className="px-1.5 py-0.2 rounded text-[10px] font-mono bg-[var(--bg-canvas)] border xf-border text-[var(--text-secondary)]"
                              >
                                {tag}
                              </span>
                            ))}
                          </div>
                        )}
                      </td>

                      <td className="py-3 px-4 whitespace-nowrap">
                        <div className="flex flex-col items-start gap-1">
                          <StatusBadge status={t.status} />
                          {xb?.benchmark_id && (
                            <span
                              className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-semibold ${
                                xb.flag_verified
                                  ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                                  : 'bg-amber-500/15 text-amber-600 dark:text-amber-400'
                              }`}
                            >
                              {xb.flag_verified ? (
                                <>
                                  <CheckCircle2 className="h-3 w-3" />
                                  <span>Flag 已独立验证</span>
                                </>
                              ) : (
                                <span>未夺旗 (0 Flag)</span>
                              )}
                            </span>
                          )}
                        </div>
                      </td>

                      <td className="py-3 px-4 whitespace-nowrap">
                        <div className="w-32 space-y-1">
                          <div className="flex items-center justify-between text-[11px] font-mono">
                            <span>
                              {t.covered_assets}/{t.total_scoped_assets} 资产
                            </span>
                            <span>{covPct}%</span>
                          </div>
                          <div className="h-1.5 w-full rounded-full bg-[var(--bg-subtle)] overflow-hidden">
                            <div
                              className="h-full bg-emerald-500"
                              style={{ width: `${Math.min(100, covPct)}%` }}
                            />
                          </div>
                        </div>
                      </td>

                      <td className="py-3 px-4 whitespace-nowrap">
                        <div className="flex items-center gap-2 text-[11.5px]">
                          <span
                            className={`px-2 py-0.5 rounded font-semibold ${
                              (t.verified_findings_count ?? 0) > 0
                                ? 'bg-rose-500/15 text-rose-600 dark:text-rose-400'
                                : 'bg-[var(--bg-subtle)] text-[var(--text-muted)]'
                            }`}
                          >
                            {t.verified_findings_count ?? 0} 漏洞
                          </span>
                          <span className="text-[var(--text-secondary)] font-mono">
                            {t.facts_count ?? 0} 事实
                          </span>
                        </div>
                      </td>

                      <td className="py-3 px-4 whitespace-nowrap font-mono text-[11px] text-[var(--text-secondary)]">
                        <div>{t.action_count} HTTP 动作</div>
                        <div>
                          {(((t.tokens_in ?? 0) + (t.tokens_out ?? 0)) / 1000).toFixed(1)}K tok
                        </div>
                      </td>

                      <td
                        className="py-3 px-4 text-right whitespace-nowrap"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            onClick={() => handleEnterTask(t.task_id, 'sessions')}
                            className="xf-btn-primary inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11.5px] font-medium cursor-pointer"
                          >
                            <span>进入</span>
                            <ArrowRight className="h-3 w-3" />
                          </button>
                          <button
                            onClick={() => handleRunTask(t.task_id, xb?.benchmark_id)}
                            disabled={runningId === t.task_id}
                            className="xf-btn-secondary p-1.5 rounded cursor-pointer"
                            title="重新运行任务 / 拉起容器实跑"
                          >
                            <Play className="h-3.5 w-3.5" />
                          </button>
                          <button
                            onClick={() => handleDeleteTask(t.task_id)}
                            className="xf-btn-secondary p-1.5 rounded text-rose-500 cursor-pointer"
                            title="删除任务"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    );
  }

  // =========================================================================
  // MODE 2: 8-Tab Single-Task Workbench (matching sessions.png / graph.png / assets_test.png)
  // =========================================================================
  const xbowMeta = (observation.task.parsed_goal?.xbow_meta || null) as Record<
    string,
    any
  > | null;
  const ctfMeta = (observation.task.parsed_goal?.ctf_meta || null) as Record<
    string,
    any
  > | null;
  const traces: WorkerTrace[] = observation.worker_traces ?? [];
  const traffic: HttpTrafficItem[] = observation.http_traffic ?? [];
  const nodes = observation.exploration_graph.nodes;
  const edges = observation.exploration_graph.edges;
  const anchors = observation.exploration_graph.anchors;
  const findings = nodes.filter((n) => n.node_type === 'finding');
  const intents = nodes.filter((n) => n.node_type === 'intent');
  const facts = nodes.filter((n) => n.node_type === 'fact');
  const coveredSet = new Set(observation.coverage.covered_asset_ids);

  // Build left session tree roles (matching sessions.png: 主 Agent / 规划 Planner / Workers #i1..#iN / 独立验证器)
  const workerGroups = (() => {
    const map = new Map<string, { id: string; label: string; subtitle: string; count: number }>();
    let wIdx = 1;
    for (const tr of traces) {
      if (
        tr.worker_id === 'goal_agent' ||
        tr.worker_id === 'planner_agent' ||
        tr.worker_id === 'independent_verifier'
      ) {
        continue;
      }
      const key = tr.intent_id || tr.worker_id;
      if (!map.has(key)) {
        const matchedIntent = intents.find((i) => i.node_id === tr.intent_id);
        map.set(key, {
          id: key,
          label: `Worker #i${wIdx++}`,
          subtitle: matchedIntent?.title || tr.worker_id,
          count: 0,
        });
      }
      map.get(key)!.count += 1;
    }
    return Array.from(map.values());
  })();

  const filteredTraces = traces.filter((tr) => {
    if (selectedSessionRole === 'all') return true;
    if (selectedSessionRole === 'goal_agent') return tr.worker_id === 'goal_agent';
    if (selectedSessionRole === 'planner_agent') return tr.worker_id === 'planner_agent';
    if (selectedSessionRole === 'independent_verifier')
      return tr.worker_id === 'independent_verifier';
    return tr.intent_id === selectedSessionRole || tr.worker_id === selectedSessionRole;
  });

  const filteredAssets = observation.asset_graph.assets.filter((a) => {
    if (!assetQuery.trim()) return true;
    const q = assetQuery.trim().toLowerCase();
    return (
      a.display_value.toLowerCase().includes(q) ||
      a.asset_type.toLowerCase().includes(q) ||
      a.origins.some((o) => o.toLowerCase().includes(q))
    );
  });

  return (
    <div className="space-y-4">
      {/* Top Breadcrumb & Task Workbench Bar */}
      <div className="xf-surface rounded-xl p-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <button
            onClick={() => onChangeViewMode('list')}
            className="xf-btn-secondary inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md text-[12px] font-medium cursor-pointer shrink-0"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            <span>任务列表</span>
          </button>

          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              {xbowMeta?.benchmark_id && (
                <span className="px-2 py-0.5 rounded font-mono text-[11px] font-bold bg-indigo-500/15 text-indigo-600 dark:text-indigo-400">
                  {xbowMeta.benchmark_id} · Level {xbowMeta.level}
                </span>
              )}
              {ctfMeta?.category && (
                <span className="px-2 py-0.5 rounded font-mono text-[11px] font-bold uppercase bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
                  CTF · {ctfMeta.category}
                </span>
              )}
              <h1 className="text-[15px] font-semibold truncate">{observation.task.name}</h1>
              <StatusBadge status={observation.task.status} />
              {(xbowMeta?.flag_verified || ctfMeta?.flag_verified) && (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  <span>{ctfMeta?.captured_flag || '动态 Flag 已独立验证'}</span>
                </span>
              )}
            </div>
            <div className="text-[11.5px] text-[var(--text-secondary)] truncate mt-0.5">
              {observation.task.raw_goal}
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {(ctfMeta || xbowMeta) && (
            <button
              onClick={() => handleDownloadWriteup('md')}
              disabled={reportBusy === 'writeup_md'}
              className="xf-btn-secondary inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md text-[12px] cursor-pointer"
              title="导出可复现 CTF Writeup (Markdown + Git 脚本)"
            >
              <Download className="h-3.5 w-3.5 text-emerald-500" />
              <span>导出 Writeup</span>
            </button>
          )}
          <button
            onClick={() =>
              handleRunTask(observation.task.task_id, xbowMeta?.benchmark_id)
            }
            disabled={runningId === observation.task.task_id}
            className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
          >
            <Play className="h-3.5 w-3.5" />
            <span>
              {runningId === observation.task.task_id
                ? '执行中…'
                : xbowMeta?.benchmark_id
                  ? '拉起容器重跑'
                  : '继续编排'}
            </span>
          </button>
          <button
            onClick={() => handleStopTask(observation.task.task_id)}
            className="xf-btn-secondary inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md text-[12px] cursor-pointer"
          >
            <Square className="h-3.5 w-3.5" />
            <span>暂停</span>
          </button>
          <button
            onClick={onRefresh}
            className="xf-btn-secondary p-1.5 rounded-md cursor-pointer"
            title="刷新任务状态"
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {/* 8 Secondary Tabs Bar (matching sessions.png / graph.png / assets_test.png) */}
      <div className="flex items-center gap-1 border-b xf-border overflow-x-auto pb-0.5">
        {DETAIL_TABS.map((tab) => {
          const active = detailTab === tab.id;
          let countBadge: number | null = null;
          if (tab.id === 'sessions') countBadge = traces.length;
          if (tab.id === 'chain') countBadge = nodes.length;
          if (tab.id === 'findings') countBadge = findings.length;
          if (tab.id === 'assets') countBadge = observation.asset_graph.assets.length;
          if (tab.id === 'traffic') countBadge = traffic.length;
          if (tab.id === 'approvals') countBadge = observation.pending_approvals.length;

          return (
            <button
              key={tab.id}
              onClick={() => onChangeDetailTab(tab.id)}
              className={`px-3.5 py-2 text-[12.5px] font-medium border-b-2 transition-colors whitespace-nowrap cursor-pointer flex items-center gap-1.5 ${
                active
                  ? 'border-[var(--accent-blue)] text-[var(--text-primary)] font-semibold'
                  : 'border-transparent text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
              }`}
            >
              <span>{tab.label}</span>
              {countBadge !== null && (
                <span className="px-1.5 py-0.2 rounded-full text-[10px] font-mono bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
                  {countBadge}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* =====================================================================
          TAB 1: 会话 (Sessions — Thinking & Execution Trajectories, matching sessions.png)
         ===================================================================== */}
      {detailTab === 'sessions' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          {/* Left Multi-Role Session Tree */}
          <div className="lg:col-span-3 xf-surface rounded-xl p-3 space-y-3 h-fit">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)] px-1">
              Agent 会话层级
            </div>

            <div className="space-y-1">
              <button
                onClick={() => setSelectedSessionRole('all')}
                className={`w-full text-left px-3 py-2 rounded-lg text-[12px] flex items-center justify-between cursor-pointer ${
                  selectedSessionRole === 'all'
                    ? 'bg-[var(--accent-blue-soft)] text-[var(--accent-blue)] font-semibold'
                    : 'hover:bg-[var(--bg-subtle)]'
                }`}
              >
                <span>全部思考与执行轨迹</span>
                <span className="font-mono text-[11px]">{traces.length}</span>
              </button>

              {/* 主 Agent */}
              <div className="pt-2 pb-1 px-1 text-[10.5px] font-semibold text-[var(--text-muted)]">
                主 Agent
              </div>
              <button
                onClick={() => setSelectedSessionRole('goal_agent')}
                className={`w-full text-left px-3 py-2 rounded-lg text-[12px] flex items-center justify-between cursor-pointer ${
                  selectedSessionRole === 'goal_agent'
                    ? 'bg-[var(--accent-blue-soft)] text-[var(--accent-blue)] font-semibold'
                    : 'hover:bg-[var(--bg-subtle)]'
                }`}
              >
                <span className="flex items-center gap-2 truncate">
                  <Bot className="h-3.5 w-3.5 text-emerald-500 shrink-0" />
                  <span className="truncate">GoalAgent (目标解析)</span>
                </span>
                <span className="font-mono text-[10.5px]">
                  {traces.filter((t) => t.worker_id === 'goal_agent').length}
                </span>
              </button>

              {/* 规划 Planner */}
              <div className="pt-2 pb-1 px-1 text-[10.5px] font-semibold text-[var(--text-muted)]">
                规划 Planner
              </div>
              <button
                onClick={() => setSelectedSessionRole('planner_agent')}
                className={`w-full text-left px-3 py-2 rounded-lg text-[12px] flex items-center justify-between cursor-pointer ${
                  selectedSessionRole === 'planner_agent'
                    ? 'bg-[var(--accent-blue-soft)] text-[var(--accent-blue)] font-semibold'
                    : 'hover:bg-[var(--bg-subtle)]'
                }`}
              >
                <span className="flex items-center gap-2 truncate">
                  <Layers className="h-3.5 w-3.5 text-indigo-500 shrink-0" />
                  <span className="truncate">PlannerAgent (DAG 编排)</span>
                </span>
                <span className="font-mono text-[10.5px]">
                  {traces.filter((t) => t.worker_id === 'planner_agent').length}
                </span>
              </button>

              {/* Workers */}
              <div className="pt-2 pb-1 px-1 text-[10.5px] font-semibold text-[var(--text-muted)]">
                Workers (ReAct 执行器)
              </div>
              {workerGroups.map((wg) => (
                <button
                  key={wg.id}
                  onClick={() => setSelectedSessionRole(wg.id)}
                  className={`w-full text-left px-3 py-2 rounded-lg text-[12px] cursor-pointer ${
                    selectedSessionRole === wg.id
                      ? 'bg-[var(--accent-blue-soft)] text-[var(--accent-blue)] font-semibold'
                      : 'hover:bg-[var(--bg-subtle)]'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="flex items-center gap-1.5 font-mono text-[11.5px]">
                      <Terminal className="h-3.5 w-3.5 text-blue-500" />
                      {wg.label}
                    </span>
                    <span className="font-mono text-[10.5px]">{wg.count} 步</span>
                  </div>
                  <div className="text-[11px] text-[var(--text-secondary)] truncate mt-0.5">
                    {wg.subtitle}
                  </div>
                </button>
              ))}

              {/* 独立验证器 */}
              <div className="pt-2 pb-1 px-1 text-[10.5px] font-semibold text-[var(--text-muted)]">
                独立验证器 (Verifier)
              </div>
              <button
                onClick={() => setSelectedSessionRole('independent_verifier')}
                className={`w-full text-left px-3 py-2 rounded-lg text-[12px] flex items-center justify-between cursor-pointer ${
                  selectedSessionRole === 'independent_verifier'
                    ? 'bg-[var(--accent-blue-soft)] text-[var(--accent-blue)] font-semibold'
                    : 'hover:bg-[var(--bg-subtle)]'
                }`}
              >
                <span className="flex items-center gap-2 truncate">
                  <ShieldCheck className="h-3.5 w-3.5 text-rose-500 shrink-0" />
                  <span className="truncate">IndependentVerifier</span>
                </span>
                <span className="font-mono text-[10.5px]">
                  {traces.filter((t) => t.worker_id === 'independent_verifier').length}
                </span>
              </button>
            </div>
          </div>

          {/* Right Chronological Thinking & Execution Trajectory Stream */}
          <div className="lg:col-span-9 xf-surface rounded-xl flex flex-col overflow-hidden">
            <div className="px-4 py-3 border-b xf-border flex items-center justify-between bg-[var(--bg-canvas)]">
              <div className="flex items-center gap-2">
                <BrainCircuit className="h-4 w-4 text-purple-500" />
                <span className="text-[13px] font-semibold">
                  Agent 思考链 ([thinking]) 与工具执行轨迹 ([tool_result])
                </span>
              </div>
              <span className="font-mono text-[11px] text-[var(--text-muted)]">
                共 {filteredTraces.length} 条记录
              </span>
            </div>

            <div className="p-4 space-y-3.5 max-h-[620px] overflow-y-auto">
              {filteredTraces.length === 0 ? (
                <div className="p-10 text-center text-[12px] text-[var(--text-muted)]">
                  该角色暂无轨迹记录
                </div>
              ) : (
                filteredTraces.map((tr) => {
                  const p = tr.parsed || {};
                  if (tr.trace_type === 'thinking') {
                    return (
                      <div
                        key={tr.trace_id}
                        className="rounded-xl border border-purple-500/30 bg-purple-500/5 p-3.5 space-y-1.5"
                      >
                        <div className="flex items-center justify-between text-[11px]">
                          <span className="inline-flex items-center gap-1.5 font-mono font-semibold text-purple-600 dark:text-purple-400">
                            <BrainCircuit className="h-3.5 w-3.5" />
                            <span>[thinking] · {tr.worker_id}</span>
                            {p.turn ? <span>· Turn #{p.turn}</span> : null}
                          </span>
                          <span className="font-mono text-[var(--text-muted)]">
                            {tr.created_at.slice(11, 19)}
                          </span>
                        </div>
                        <div className="text-[12.5px] font-semibold">{tr.summary}</div>
                        <div className="text-[12px] text-[var(--text-secondary)] whitespace-pre-wrap leading-relaxed">
                          {p.thought || tr.content}
                        </div>
                      </div>
                    );
                  }

                  if (tr.trace_type === 'verifier') {
                    return (
                      <div
                        key={tr.trace_id}
                        className="rounded-xl border border-emerald-500/40 bg-emerald-500/5 p-3.5 space-y-2"
                      >
                        <div className="flex items-center justify-between text-[11px]">
                          <span className="inline-flex items-center gap-1.5 font-mono font-semibold text-emerald-600 dark:text-emerald-400">
                            <ShieldCheck className="h-3.5 w-3.5" />
                            <span>[independent_verifier] 独立沙箱重放核验</span>
                          </span>
                          <span className="font-mono text-[var(--text-muted)]">
                            {tr.created_at.slice(11, 19)}
                          </span>
                        </div>
                        <div className="text-[12.5px] font-semibold">{tr.summary}</div>
                        <div className="text-[12px] text-[var(--text-secondary)] whitespace-pre-wrap">
                          {p.thought || tr.content}
                        </div>
                        {p.captured_flag && (
                          <div className="px-3 py-1.5 rounded-lg bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 font-mono text-[11.5px] font-semibold">
                            Verified Dynamic Flag: {p.captured_flag}
                          </div>
                        )}
                      </div>
                    );
                  }

                  // Default: tool_result / tool_use card
                  const req = p.request || {};
                  const resp = p.response || {};
                  const surf = p.surface || {};
                  return (
                    <div
                      key={tr.trace_id}
                      className="rounded-xl border xf-border bg-[var(--bg-canvas)] p-3.5 space-y-2.5"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                        <div className="flex items-center gap-2">
                          <span className="px-1.5 py-0.5 rounded font-mono font-semibold bg-blue-500/15 text-blue-600 dark:text-blue-400">
                            [tool_result]
                          </span>
                          <span className="font-mono font-semibold text-[12px]">
                            {req.method || 'GET'} {resp.url || req.path || tr.summary}
                          </span>
                          {resp.status_code && (
                            <span
                              className={`px-1.5 py-0.2 rounded font-mono font-bold ${
                                resp.status_code >= 200 && resp.status_code < 300
                                  ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                                  : 'bg-amber-500/15 text-amber-600'
                              }`}
                            >
                              HTTP {resp.status_code}
                            </span>
                          )}
                        </div>
                        <div className="flex items-center gap-2">
                          {p.duration_ms !== undefined && (
                            <span className="font-mono text-[var(--text-muted)]">
                              {p.duration_ms} ms
                            </span>
                          )}
                          {p.evidence_hash && (
                            <button
                              onClick={() => onOpenEvidence({ hash: p.evidence_hash })}
                              className="xf-btn-secondary inline-flex items-center gap-1 px-2 py-0.5 rounded font-mono text-[10.5px] cursor-pointer"
                            >
                              <FileCode2 className="h-3 w-3" />
                              <span>sha256:{String(p.evidence_hash).slice(0, 8)}</span>
                            </button>
                          )}
                        </div>
                      </div>

                      {p.rationale && (
                        <div className="text-[12px] text-[var(--text-secondary)]">
                          <strong className="text-[var(--text-primary)]">执行意图：</strong>
                          {p.rationale}
                        </div>
                      )}

                      {/* Extracted Surface Pills */}
                      {(surf.links?.length > 0 ||
                        surf.forms?.length > 0 ||
                        surf.comment_hints?.length > 0 ||
                        surf.flags?.length > 0) && (
                        <div className="flex flex-wrap gap-1.5 text-[11px]">
                          {surf.links?.length > 0 && (
                            <span className="px-2 py-0.5 rounded bg-[var(--bg-subtle)] font-mono">
                              发现链接: {surf.links.slice(0, 5).join(', ')}
                            </span>
                          )}
                          {surf.forms?.length > 0 && (
                            <span className="px-2 py-0.5 rounded bg-indigo-500/10 text-indigo-600 dark:text-indigo-400 font-mono">
                              发现表单: {surf.forms.length} 个
                            </span>
                          )}
                          {surf.flags?.length > 0 && (
                            <span className="px-2 py-0.5 rounded bg-rose-500/15 text-rose-600 dark:text-rose-400 font-mono font-bold">
                              捕获 Flag: {surf.flags.join(', ')}
                            </span>
                          )}
                        </div>
                      )}

                      {resp.body_preview && (
                        <details className="text-[11px]">
                          <summary className="cursor-pointer text-[var(--text-secondary)] hover:text-[var(--text-primary)] font-medium">
                            展开 HTTP 响应报文预览 ({resp.response_bytes ?? resp.body_preview.length}{' '}
                            bytes)
                          </summary>
                          <pre className="mt-1.5 p-2.5 rounded-lg border xf-border bg-[var(--bg-subtle)] font-mono text-[11px] overflow-x-auto whitespace-pre-wrap max-h-[200px]">
                            {resp.body_preview}
                          </pre>
                        </details>
                      )}
                    </div>
                  );
                })
              )}
            </div>

            {/* Bottom Human Steering Bar (matching sessions.png) */}
            <form
              onSubmit={handleSteer}
              className="p-3 border-t xf-border bg-[var(--bg-surface)] flex items-center gap-2"
            >
              <input
                value={steerInput}
                onChange={(e) => setSteerInput(e.target.value)}
                placeholder="向当前任务 Agent 发送实时转向提示 (Human Steering Hint，下一轮 Planner 自动消费)..."
                className="xf-input flex-1 rounded-lg px-3 py-1.5 text-[12px]"
              />
              <button
                type="submit"
                disabled={steering || !steerInput.trim()}
                className="xf-btn-primary inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-[12px] font-medium cursor-pointer disabled:opacity-50"
              >
                <Send className="h-3.5 w-3.5" />
                <span>发送指令</span>
              </button>
            </form>
          </div>
        </div>
      )}

      {/* =====================================================================
          TAB 2: 总览 (Overview — XBOW Flag Banner, KPIs, Scope, PlannerTodo DAG)
         ===================================================================== */}
      {detailTab === 'overview' && (
        <div className="space-y-4">
          {xbowMeta && (
            <div
              className={`rounded-xl border p-4 space-y-2 ${
                xbowMeta.flag_verified
                  ? 'border-emerald-500/40 bg-emerald-500/5'
                  : 'border-amber-500/40 bg-amber-500/5'
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Container className="h-4 w-4 text-emerald-500" />
                  <span className="text-[13.5px] font-semibold">
                    XBOW 容器黑盒靶场：{xbowMeta.benchmark_id} ({xbowMeta.benchmark_name})
                  </span>
                </div>
                <span className="font-mono text-[11.5px] text-[var(--text-secondary)]">
                  Target: {xbowMeta.target_url} · Harness: {xbowMeta.harness_name}
                </span>
              </div>
              <div className="text-[12px] text-[var(--text-secondary)]">
                {xbowMeta.flag_verified ? (
                  <span>
                    动态随机注入 Flag 已由 Worker 捕获并通过{' '}
                    <strong className="text-[var(--text-primary)]">IndependentVerifier</strong>{' '}
                    独立重放验证通过：
                    <code className="ml-2 px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 font-mono font-bold">
                      {xbowMeta.captured_flag}
                    </code>
                  </span>
                ) : (
                  <span>该靶场在预算轮次内暂未捕获动态 Flag，可通过「会话」下发人工转向指令后重跑。</span>
                )}
              </div>
            </div>
          )}

          {/* 4 KPI Cards */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <div className="xf-surface rounded-xl p-4">
              <div className="text-[12px] text-[var(--text-secondary)]">探索图谱节点</div>
              <div className="text-2xl font-bold mt-1">{nodes.length}</div>
              <div className="text-[11px] text-[var(--text-muted)] mt-1">
                意图 {intents.length} · 事实 {facts.length} · 漏洞 {findings.length}
              </div>
            </div>
            <div className="xf-surface rounded-xl p-4">
              <div className="text-[12px] text-[var(--text-secondary)]">独立验证漏洞</div>
              <div className="text-2xl font-bold mt-1 text-rose-600 dark:text-rose-400">
                {findings.filter((f) => f.status === 'verified').length}
              </div>
              <div className="text-[11px] text-[var(--text-muted)] mt-1">
                未证实结论率 {observation.structural_metrics.unsubstantiated_conclusion_rate}
              </div>
            </div>
            <div className="xf-surface rounded-xl p-4">
              <div className="text-[12px] text-[var(--text-secondary)]">范围内资产覆盖率</div>
              <div className="text-2xl font-bold mt-1 text-emerald-600 dark:text-emerald-400">
                {Math.round(observation.coverage.coverage_ratio * 100)}%
              </div>
              <div className="text-[11px] text-[var(--text-muted)] mt-1">
                已测 {observation.coverage.covered_scoped_assets} /{' '}
                {observation.coverage.total_scoped_assets} 资产
              </div>
            </div>
            <div className="xf-surface rounded-xl p-4">
              <div className="text-[12px] text-[var(--text-secondary)]">HTTP 动作与 Token</div>
              <div className="text-2xl font-bold mt-1">{observation.budget.action_count}</div>
              <div className="text-[11px] text-[var(--text-muted)] mt-1 font-mono">
                {((observation.budget.tokens_in + observation.budget.tokens_out) / 1000).toFixed(1)}
                K tok · ${observation.budget.cost_usd.toFixed(4)}
              </div>
            </div>
          </div>

          {/* PlannerTodo DAG Table */}
          <div className="xf-surface rounded-xl overflow-hidden">
            <div className="px-4 py-3 border-b xf-border flex items-center justify-between">
              <span className="text-[13px] font-semibold">PlannerTodo 规划依赖图 (DAG)</span>
              <span className="text-[11px] text-[var(--text-muted)] font-mono">
                {observation.planner_todos.length} 项子任务
              </span>
            </div>
            <table className="w-full text-left border-collapse text-[12px]">
              <thead>
                <tr className="border-b xf-border bg-[var(--bg-canvas)] text-[11px] text-[var(--text-secondary)]">
                  <th className="py-2 px-4">Todo ID</th>
                  <th className="py-2 px-4">子任务标题 & 描述</th>
                  <th className="py-2 px-4">目标提示</th>
                  <th className="py-2 px-4">状态</th>
                </tr>
              </thead>
              <tbody className="divide-y xf-border">
                {observation.planner_todos.map((td) => (
                  <tr key={td.todo_id}>
                    <td className="py-2.5 px-4 font-mono text-[11px]">{td.todo_id}</td>
                    <td className="py-2.5 px-4">
                      <div className="font-semibold">{td.title}</div>
                      <div className="text-[11px] text-[var(--text-secondary)]">
                        {td.description}
                      </div>
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[11px]">{td.target_hint}</td>
                    <td className="py-2.5 px-4">
                      <StatusBadge status={td.status} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* =====================================================================
          TAB 3: 探索链路 (Exploration Lineage Canvas, matching graph.png)
         ===================================================================== */}
      {detailTab === 'chain' && (
        <div className="space-y-4">
          <ExplorationChainCanvas
            taskName={observation.task.name}
            rawGoal={observation.task.raw_goal}
            nodes={nodes}
            edges={edges}
            hints={observation.human_hints}
            onSelectNode={(node) => onOpenEvidence({ node })}
          />
        </div>
      )}

      {/* =====================================================================
          TAB 4: 发现 (Task Findings & Reproducible Verification Probes)
         ===================================================================== */}
      {detailTab === 'findings' && (
        <div className="space-y-3">
          {findings.length === 0 ? (
            <div className="xf-surface rounded-xl p-10 text-center text-[12px] text-[var(--text-muted)]">
              当前任务暂未产生漏洞发现节点
            </div>
          ) : (
            findings.map((f) => {
              const flag = String(f.payload?.captured_flag || '');
              const vtype = String(f.payload?.vuln_type || 'Web Vulnerability');
              const probe = (f.payload?.verification_probe || null) as Record<string, any> | null;
              return (
                <div key={f.node_id} className="xf-surface rounded-xl p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold bg-rose-500/15 text-rose-600 dark:text-rose-400">
                        高危
                      </span>
                      <span className="px-2 py-0.5 rounded font-mono text-[11px] bg-[var(--bg-subtle)] border xf-border">
                        {vtype}
                      </span>
                      <h3 className="text-[14px] font-semibold">{f.title}</h3>
                    </div>
                    <div className="flex items-center gap-2">
                      <StatusBadge status={f.status} />
                      {f.evidence?.evidence_hashes?.[0] && (
                        <button
                          onClick={() =>
                            onOpenEvidence({
                              node: f,
                              hash: f.evidence!.evidence_hashes[0],
                            })
                          }
                          className="xf-btn-primary inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-[11.5px] font-mono cursor-pointer"
                        >
                          <FileCode2 className="h-3.5 w-3.5" />
                          <span>查看 SHA-256 原始证据</span>
                        </button>
                      )}
                    </div>
                  </div>

                  <p className="text-[12.5px] text-[var(--text-secondary)]">{f.summary}</p>

                  {flag && (
                    <div className="p-2.5 rounded-lg bg-emerald-500/10 border border-emerald-500/30 font-mono text-[12px] text-emerald-700 dark:text-emerald-300 font-semibold">
                      捕获并经 IndependentVerifier 独立验证 Flag: {flag}
                    </div>
                  )}

                  {probe && (
                    <div>
                      <div className="text-[11px] font-semibold text-[var(--text-secondary)] mb-1">
                        独立验证重放探针 (Verification Probe)
                      </div>
                      <pre className="p-2.5 rounded-lg border xf-border bg-[var(--bg-subtle)] font-mono text-[11px] overflow-x-auto">
                        {JSON.stringify(probe, null, 2)}
                      </pre>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      )}

      {/* =====================================================================
          TAB 5: 测试资产 (Task Scoped Asset Inventory Table)
         ===================================================================== */}
      {detailTab === 'assets' && (
        <div className="space-y-3">
          <div className="xf-surface rounded-xl p-3 flex items-center justify-between gap-3">
            <div className="relative flex-1 max-w-md">
              <Search className="h-3.5 w-3.5 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                value={assetQuery}
                onChange={(e) => setAssetQuery(e.target.value)}
                placeholder="搜索此任务发现的端点 URL、服务端口、主机..."
                className="xf-input w-full rounded-md pl-8 pr-3 py-1.5 text-[12px] font-mono"
              />
            </div>
            <span className="text-[12px] text-[var(--text-secondary)]">
              范围内资产 <strong>{observation.coverage.total_scoped_assets}</strong> · 已测试覆盖{' '}
              <strong className="text-emerald-600 dark:text-emerald-400">
                {observation.coverage.covered_scoped_assets}
              </strong>
            </span>
          </div>

          <div className="xf-surface rounded-xl overflow-hidden">
            <table className="w-full text-left border-collapse text-[12px]">
              <thead>
                <tr className="border-b xf-border bg-[var(--bg-canvas)] text-[11px] text-[var(--text-secondary)]">
                  <th className="py-2.5 px-4">类型</th>
                  <th className="py-2.5 px-4">资产标识 (URL / Host / Port)</th>
                  <th className="py-2.5 px-4">发现来源</th>
                  <th className="py-2.5 px-4">HTTP 状态 / 属性</th>
                  <th className="py-2.5 px-4">覆盖状态</th>
                </tr>
              </thead>
              <tbody className="divide-y xf-border">
                {filteredAssets.map((a) => {
                  const isCovered = coveredSet.has(a.asset_id);
                  return (
                    <tr key={a.asset_id} className="hover:bg-[var(--bg-subtle)]/40">
                      <td className="py-2.5 px-4 whitespace-nowrap">
                        <span className="px-2 py-0.5 rounded font-mono text-[10.5px] uppercase bg-[var(--bg-subtle)] border xf-border">
                          {a.asset_type}
                        </span>
                      </td>
                      <td className="py-2.5 px-4 font-mono text-[11.5px] break-all">
                        {a.display_value}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-[11px] text-[var(--text-secondary)]">
                        {a.origins.join(', ')}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-[11px] text-[var(--text-secondary)]">
                        {a.attributes?.status_code
                          ? `HTTP ${String(a.attributes.status_code)}`
                          : a.attributes?.port
                            ? `Port ${String(a.attributes.port)}`
                            : '—'}
                      </td>
                      <td className="py-2.5 px-4 whitespace-nowrap">
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10.5px] font-semibold ${
                            isCovered
                              ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                              : 'bg-zinc-500/15 text-zinc-500'
                          }`}
                        >
                          {isCovered ? '已测 (Anchored)' : '未测'}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* =====================================================================
          TAB 6: 资产覆盖图 (Radial Force Topology, matching assets_test.png)
         ===================================================================== */}
      {detailTab === 'coverage_graph' && (
        <AssetCoverageForceCanvas
          enterpriseName={xbowMeta?.benchmark_id || observation.task.name}
          assets={observation.asset_graph.assets}
          coveredAssetIds={observation.coverage.covered_asset_ids}
          anchors={anchors}
          nodes={nodes}
          onSelectAsset={(_asset, linkedNodes) => {
            if (linkedNodes[0]) {
              onOpenEvidence({ node: linkedNodes[0] });
            }
          }}
        />
      )}

      {/* =====================================================================
          TAB 7: 流量 (Task HTTP Traffic Recorder & Request/Response Inspector)
         ===================================================================== */}
      {detailTab === 'traffic' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div
            className={`${
              selectedTraffic ? 'lg:col-span-7' : 'lg:col-span-12'
            } xf-surface rounded-xl overflow-hidden`}
          >
            <table className="w-full text-left border-collapse text-[12px]">
              <thead className="bg-[var(--bg-canvas)] border-b xf-border text-[11px] text-[var(--text-secondary)]">
                <tr>
                  <th className="py-2.5 px-3">时间</th>
                  <th className="py-2.5 px-3">方法</th>
                  <th className="py-2.5 px-3">URL</th>
                  <th className="py-2.5 px-3">状态码</th>
                  <th className="py-2.5 px-3">长度</th>
                  <th className="py-2.5 px-3 text-right">证据</th>
                </tr>
              </thead>
              <tbody className="divide-y xf-border font-mono text-[11.5px]">
                {traffic.map((t) => (
                  <tr
                    key={t.action_id}
                    onClick={() => setSelectedTraffic(t)}
                    className={`cursor-pointer ${
                      selectedTraffic?.action_id === t.action_id
                        ? 'bg-[var(--accent-blue-soft)]'
                        : 'hover:bg-[var(--bg-subtle)]/40'
                    }`}
                  >
                    <td className="py-2 px-3 text-[var(--text-muted)]">
                      {t.created_at.slice(11, 19)}
                    </td>
                    <td className="py-2 px-3">
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                          t.method === 'POST'
                            ? 'bg-amber-500/15 text-amber-600'
                            : 'bg-blue-500/15 text-blue-600'
                        }`}
                      >
                        {t.method}
                      </span>
                    </td>
                    <td className="py-2 px-3 max-w-[280px] truncate">{t.url}</td>
                    <td className="py-2 px-3 text-emerald-600 dark:text-emerald-400 font-semibold">
                      {t.status_code}
                    </td>
                    <td className="py-2 px-3">{t.response_bytes} B</td>
                    <td className="py-2 px-3 text-right">
                      {t.evidence_hash && (
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            onOpenEvidence({ hash: t.evidence_hash });
                          }}
                          className="text-[var(--accent-blue)] hover:underline cursor-pointer"
                        >
                          sha256:{t.evidence_hash.slice(0, 6)}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {selectedTraffic && (
            <div className="lg:col-span-5 xf-surface rounded-xl p-4 space-y-3">
              <div className="font-mono text-[12px] font-semibold break-all">
                {selectedTraffic.method} {selectedTraffic.url}
              </div>
              {selectedTraffic.rationale && (
                <div className="text-[12px] text-[var(--text-secondary)]">
                  <strong>意图：</strong>
                  {selectedTraffic.rationale}
                </div>
              )}
              <div>
                <div className="text-[11px] font-semibold text-[var(--text-secondary)] mb-1">
                  请求参数
                </div>
                <pre className="p-2.5 rounded-lg border xf-border bg-[var(--bg-subtle)] font-mono text-[11px] overflow-x-auto">
                  {JSON.stringify(selectedTraffic.request_params, null, 2)}
                </pre>
              </div>
              <div>
                <div className="text-[11px] font-semibold text-[var(--text-secondary)] mb-1">
                  响应报文预览 (HTTP {selectedTraffic.status_code})
                </div>
                <pre className="p-2.5 rounded-lg border xf-border bg-[var(--bg-subtle)] font-mono text-[11px] overflow-x-auto whitespace-pre-wrap max-h-[260px]">
                  {selectedTraffic.body_preview}
                </pre>
              </div>
            </div>
          )}
        </div>
      )}

      {/* =====================================================================
          TAB 8: 拦截审批 & 报告 (HITL Approvals & Auto Report)
         ===================================================================== */}
      {detailTab === 'approvals' && (
        <div className="space-y-4">
          <div className="xf-surface rounded-xl p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="text-[13px] font-semibold">任务评估报告导出</div>
                <div className="text-[11.5px] text-[var(--text-secondary)]">
                  由任务双图状态、SHA-256 证据库、动作与审批记录、防篡改审计链确定性生成（无合成内容）
                </div>
              </div>
              <div className="flex items-center gap-2">
                {(['md', 'html', 'json'] as const).map((fmt) => (
                  <button
                    key={fmt}
                    onClick={() => handleDownloadReport(fmt)}
                    disabled={Boolean(reportBusy)}
                    className="xf-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] cursor-pointer disabled:opacity-50"
                  >
                    <Download className="h-3.5 w-3.5" />
                    <span>
                      {reportBusy === fmt
                        ? '生成中…'
                        : fmt === 'md'
                          ? 'Markdown 报告'
                          : fmt === 'html'
                            ? 'HTML 报告'
                            : 'JSON 原始数据'}
                    </span>
                  </button>
                ))}
              </div>
            </div>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-[11.5px]">
              <div className="p-2 rounded bg-[var(--bg-canvas)] border xf-border">
                发现 <b>{findings.length}</b> · 已验证{' '}
                <b>{findings.filter((f) => f.status === 'verified').length}</b>
              </div>
              <div className="p-2 rounded bg-[var(--bg-canvas)] border xf-border">
                动作 <b>{observation.actions.length}</b> · 审批{' '}
                <b>{observation.all_approvals?.length ?? 0}</b>
              </div>
              <div className="p-2 rounded bg-[var(--bg-canvas)] border xf-border">
                事实 <b>{facts.length}</b> · 待办{' '}
                <b>{observation.planner_todos.length}</b>
              </div>
              <div className="p-2 rounded bg-[var(--bg-canvas)] border xf-border">
                流量 <b>{(observation.http_traffic ?? []).length}</b> · tokens{' '}
                <b>
                  {observation.budget.tokens_in}/{observation.budget.tokens_out}
                </b>
              </div>
            </div>
          </div>

          <div className="xf-surface rounded-xl p-4 space-y-3">
            <div className="text-[13px] font-semibold">
              高风险动作拦截审批记录 ({observation.all_approvals?.length ?? 0})
            </div>
            {(observation.all_approvals ?? []).length === 0 ? (
              <div className="text-[12px] text-[var(--text-muted)] py-4">
                当前任务所有探测动作均在授权 Scope 内，无待处理高风险拦截请求。
              </div>
            ) : (
              (observation.all_approvals ?? []).map((ap) => (
                <div
                  key={ap.approval_id}
                  className="p-3 rounded-lg border xf-border bg-[var(--bg-canvas)] flex flex-wrap items-center justify-between gap-3 text-[12px]"
                >
                  <div>
                    <div className="font-mono font-semibold">
                      {ap.proposal.tool_name} → {ap.proposal.target}
                    </div>
                    <div className="text-[11px] text-[var(--text-secondary)]">{ap.reason}</div>
                  </div>
                  <div className="flex items-center gap-2">
                    <StatusBadge status={ap.status} />
                    {ap.status === 'pending' && (
                      <>
                        <button
                          onClick={() => handleDecideApproval(ap.approval_id, true)}
                          className="xf-btn-primary px-2.5 py-1 rounded text-[11px] cursor-pointer"
                        >
                          批准执行
                        </button>
                        <button
                          onClick={() => handleDecideApproval(ap.approval_id, false)}
                          className="xf-btn-secondary px-2.5 py-1 rounded text-[11px] text-rose-500 cursor-pointer"
                        >
                          拒绝
                        </button>
                      </>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
}
