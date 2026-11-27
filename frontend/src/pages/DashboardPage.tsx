import { useEffect, useState } from 'react';
import {
  Activity,
  Container,
  Cpu,
  FileCode2,
  Globe,
  Layers,
  Plus,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import { api } from '../lib/api';
import type { GlobalFindingItem, GlobalOverview } from '../types/api';

interface DashboardPageProps {
  onOpenTask: (taskId: string, initialTab?: string) => void;
  onOpenEvidence: (hash: string) => void;
  onOpenCreateTask: () => void;
  onOpenLaunchXbow: () => void;
}

export function DashboardPage({
  onOpenTask,
  onOpenEvidence,
  onOpenCreateTask,
  onOpenLaunchXbow,
}: DashboardPageProps) {
  const [overview, setOverview] = useState<GlobalOverview | null>(null);
  const [loading, setLoading] = useState(false);
  const [activityFilter, setActivityFilter] = useState<string>('all');
  const [tokenTab, setTokenTab] = useState<'task' | 'model'>('task');

  const load = async () => {
    setLoading(true);
    try {
      const data = await api.globalOverview();
      setOverview(data);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const filteredActivity = (overview?.activity_stream ?? []).filter((item) =>
    activityFilter === 'all' ? true : item.kind === activityFilter,
  );

  const maxTaskTokens = Math.max(
    1,
    ...(overview?.token_summary.by_task.map((t) => t.tokens_in + t.tokens_out) ?? [1]),
  );

  const renderFindingBadge = (f: GlobalFindingItem) => {
    if (f.severity === 'high') {
      return (
        <span className="px-1.5 py-0.5 rounded text-[10px] font-semibold bg-rose-500/15 text-rose-600 dark:text-rose-400">
          高危
        </span>
      );
    }
    if (f.severity === 'medium') {
      return (
        <span className="px-1.5 py-0.5 rounded text-[10px] font-semibold bg-amber-500/15 text-amber-600 dark:text-amber-400">
          中危
        </span>
      );
    }
    return (
      <span className="px-1.5 py-0.5 rounded text-[10px] font-semibold bg-blue-500/15 text-blue-600 dark:text-blue-400">
        低危
      </span>
    );
  };

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[16px] font-semibold tracking-tight">仪表盘</h1>
          <p className="text-[12px] text-[var(--text-secondary)]">
            全局多任务态势、XBOW 靶场验证成果、资产覆盖与实时 Agent 活动流
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={onOpenLaunchXbow}
            className="xf-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
          >
            <Container className="h-3.5 w-3.5 text-emerald-500" />
            <span>启动 XBOW 靶场任务</span>
          </button>
          <button
            onClick={onOpenCreateTask}
            className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>新建任务</span>
          </button>
          <button
            onClick={load}
            className="xf-btn-secondary p-1.5 rounded-md cursor-pointer"
            title="刷新仪表盘"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Top 5 KPI Cards (matching dashboard.png) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
        <div className="xf-surface rounded-xl p-4 space-y-1.5">
          <div className="flex items-center justify-between text-[12px] text-[var(--text-secondary)]">
            <span>任务</span>
            <Layers className="h-4 w-4 text-[var(--text-muted)]" />
          </div>
          <div className="text-2xl font-bold tabular-nums">
            {overview?.tasks_summary.total ?? 0}
          </div>
          <div className="text-[11px] text-[var(--text-muted)] flex items-center gap-2">
            <span className="text-blue-500">
              {overview?.tasks_summary.running ?? 0} 运行中
            </span>
            <span>·</span>
            <span>{overview?.tasks_summary.paused ?? 0} 暂停</span>
            <span>·</span>
            <span className="text-emerald-600 dark:text-emerald-400">
              {overview?.tasks_summary.completed ?? 0} 完成
            </span>
          </div>
        </div>

        <div className="xf-surface rounded-xl p-4 space-y-1.5">
          <div className="flex items-center justify-between text-[12px] text-[var(--text-secondary)]">
            <span>发现</span>
            <ShieldAlert className="h-4 w-4 text-rose-500" />
          </div>
          <div className="text-2xl font-bold tabular-nums">
            {overview?.findings_summary.total ?? 0}
          </div>
          <div className="text-[11px] flex items-center gap-2">
            <span className="text-rose-600 dark:text-rose-400 font-medium">
              {overview?.findings_summary.high ?? 0} 高危
            </span>
            <span className="text-amber-600 dark:text-amber-400 font-medium">
              {overview?.findings_summary.medium ?? 0} 中危
            </span>
            <span className="text-[var(--text-muted)]">
              {overview?.findings_summary.low ?? 0} 低危
            </span>
          </div>
        </div>

        <div className="xf-surface rounded-xl p-4 space-y-1.5">
          <div className="flex items-center justify-between text-[12px] text-[var(--text-secondary)]">
            <span>资产</span>
            <Globe className="h-4 w-4 text-indigo-500" />
          </div>
          <div className="text-2xl font-bold tabular-nums">
            {overview?.assets_summary.total ?? 0}
          </div>
          <div className="text-[11px] text-[var(--text-muted)]">
            {overview?.assets_summary.enterprises ?? 0} 个企业 · 端点{' '}
            {overview?.assets_summary.by_type?.endpoint ?? 0}
          </div>
        </div>

        <div className="xf-surface rounded-xl p-4 space-y-1.5">
          <div className="flex items-center justify-between text-[12px] text-[var(--text-secondary)]">
            <span>流量</span>
            <Activity className="h-4 w-4 text-emerald-500" />
          </div>
          <div className="text-2xl font-bold tabular-nums">
            {overview?.traffic_summary.total ?? 0}
          </div>
          <div className="text-[11px] text-emerald-600 dark:text-emerald-400 inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-emerald-500 animate-pulse" />
            <span>记录中</span>
          </div>
        </div>

        <div className="xf-surface rounded-xl p-4 space-y-1.5">
          <div className="flex items-center justify-between text-[12px] text-[var(--text-secondary)]">
            <span>Token 消耗</span>
            <Cpu className="h-4 w-4 text-amber-500" />
          </div>
          <div className="text-2xl font-bold tabular-nums">
            {((overview?.token_summary.total_tokens ?? 0) / 1000).toFixed(1)}K
          </div>
          <div className="text-[11px] text-[var(--text-muted)] font-mono">
            输入 {((overview?.token_summary.tokens_in ?? 0) / 1000).toFixed(1)}K · 输出{' '}
            {((overview?.token_summary.tokens_out ?? 0) / 1000).toFixed(1)}K
          </div>
        </div>
      </div>

      {/* Middle Stacked Bar Chart: LLM Token 消耗 (matching dashboard.png) */}
      <div className="xf-surface rounded-xl p-4 space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <span className="text-[13px] font-semibold">LLM Token 消耗</span>
            <span className="text-[11px] text-[var(--text-muted)] font-mono">
              累计成本 ${(overview?.token_summary.cost_usd ?? 0).toFixed(4)}
            </span>
          </div>
          <div className="inline-flex rounded-md border xf-border p-0.5 bg-[var(--bg-canvas)] text-[11px]">
            <button
              onClick={() => setTokenTab('task')}
              className={`px-2.5 py-1 rounded cursor-pointer ${
                tokenTab === 'task'
                  ? 'bg-[var(--bg-surface)] font-medium shadow-xs'
                  : 'text-[var(--text-secondary)]'
              }`}
            >
              按任务
            </button>
            <button
              onClick={() => setTokenTab('model')}
              className={`px-2.5 py-1 rounded cursor-pointer ${
                tokenTab === 'model'
                  ? 'bg-[var(--bg-surface)] font-medium shadow-xs'
                  : 'text-[var(--text-secondary)]'
              }`}
            >
              按模型
            </button>
          </div>
        </div>

        {tokenTab === 'task' ? (
          <div className="space-y-2 max-h-[190px] overflow-y-auto pr-1">
            {(overview?.token_summary.by_task ?? []).slice(0, 8).map((t) => {
              const total = t.tokens_in + t.tokens_out;
              const inPct = Math.round((t.tokens_in / maxTaskTokens) * 100);
              const outPct = Math.round((t.tokens_out / maxTaskTokens) * 100);
              return (
                <div
                  key={t.task_id}
                  onClick={() => onOpenTask(t.task_id)}
                  className="grid grid-cols-12 items-center gap-3 text-[12px] hover:bg-[var(--bg-subtle)]/50 px-2 py-1 rounded cursor-pointer"
                >
                  <div className="col-span-4 truncate font-medium" title={t.task_name}>
                    {t.task_name}
                  </div>
                  <div className="col-span-6 h-3.5 rounded bg-[var(--bg-subtle)] overflow-hidden flex">
                    <div
                      className="h-full bg-blue-500"
                      style={{ width: `${Math.max(4, inPct)}%` }}
                      title={`输入 Token: ${t.tokens_in}`}
                    />
                    <div
                      className="h-full bg-indigo-400"
                      style={{ width: `${Math.max(2, outPct)}%` }}
                      title={`输出 Token: ${t.tokens_out}`}
                    />
                  </div>
                  <div className="col-span-2 text-right font-mono text-[11px] text-[var(--text-secondary)]">
                    {(total / 1000).toFixed(1)}K
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="space-y-2 py-2">
            <div className="grid grid-cols-12 items-center gap-3 text-[12px] px-2">
              <div className="col-span-4 font-mono">deepseek/deepseek-v4.1-flash (Pi/ZenMux)</div>
              <div className="col-span-6 h-4 rounded bg-[var(--bg-subtle)] overflow-hidden flex">
                <div className="h-full bg-blue-500" style={{ width: '68%' }} />
                <div className="h-full bg-indigo-400" style={{ width: '24%' }} />
              </div>
              <div className="col-span-2 text-right font-mono text-[11px]">
                {((overview?.token_summary.total_tokens ?? 0) / 1000).toFixed(1)}K
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Bottom 2-Column Section: 活动流 & 发现 (matching dashboard.png) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Left: Activity Stream */}
        <div className="lg:col-span-7 xf-surface rounded-xl flex flex-col overflow-hidden">
          <div className="px-4 py-3 border-b xf-border flex flex-wrap items-center justify-between gap-2">
            <span className="text-[13px] font-semibold">活动流</span>
            <div className="flex flex-wrap items-center gap-1">
              {(['all', 'tool_use', 'tool_result', 'thinking', 'result'] as const).map((k) => (
                <button
                  key={k}
                  onClick={() => setActivityFilter(k)}
                  className={`px-2 py-0.5 rounded text-[11px] font-mono cursor-pointer ${
                    activityFilter === k
                      ? 'bg-[var(--accent-bg)] text-[var(--accent-fg)] font-semibold'
                      : 'bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  {k === 'all' ? '全部' : k}
                </button>
              ))}
            </div>
          </div>

          <div className="divide-y xf-border max-h-[380px] overflow-y-auto">
            {filteredActivity.length === 0 ? (
              <div className="p-8 text-center text-[12px] text-[var(--text-muted)]">
                暂无活动记录
              </div>
            ) : (
              filteredActivity.map((act) => (
                <div
                  key={act.id}
                  onClick={() => onOpenTask(act.task_id, 'sessions')}
                  className="px-4 py-2.5 hover:bg-[var(--bg-subtle)]/50 cursor-pointer flex items-start justify-between gap-3 text-[12px]"
                >
                  <div className="flex items-start gap-2.5 min-w-0">
                    <span
                      className={`mt-0.5 px-1.5 py-0.2 rounded font-mono text-[10px] shrink-0 ${
                        act.kind === 'thinking'
                          ? 'bg-purple-500/15 text-purple-600 dark:text-purple-400'
                          : act.kind === 'tool_result'
                            ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                            : act.kind === 'result'
                              ? 'bg-rose-500/15 text-rose-600 dark:text-rose-400'
                              : 'bg-blue-500/15 text-blue-600 dark:text-blue-400'
                      }`}
                    >
                      {act.kind}
                    </span>
                    <div className="min-w-0">
                      <div className="text-[12px] font-medium truncate">{act.summary}</div>
                      <div className="text-[11px] text-[var(--text-muted)] truncate">
                        {act.task_name} · {act.actor}
                      </div>
                    </div>
                  </div>
                  <span className="font-mono text-[10.5px] text-[var(--text-muted)] shrink-0">
                    {act.created_at.slice(11, 19)}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Right: Findings List */}
        <div className="lg:col-span-5 xf-surface rounded-xl flex flex-col overflow-hidden">
          <div className="px-4 py-3 border-b xf-border flex items-center justify-between">
            <span className="text-[13px] font-semibold">发现</span>
            <span className="text-[11px] text-[var(--text-muted)]">
              共 {overview?.findings.length ?? 0} 条独立验证漏洞
            </span>
          </div>

          <div className="divide-y xf-border max-h-[380px] overflow-y-auto">
            {(overview?.findings ?? []).length === 0 ? (
              <div className="p-8 text-center text-[12px] text-[var(--text-muted)]">
                暂无漏洞发现
              </div>
            ) : (
              (overview?.findings ?? []).map((f) => (
                <div
                  key={f.node_id}
                  onClick={() => onOpenTask(f.task_id, 'findings')}
                  className="px-4 py-3 hover:bg-[var(--bg-subtle)]/50 cursor-pointer space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      {renderFindingBadge(f)}
                      <span className="text-[12.5px] font-semibold truncate">{f.title}</span>
                    </div>
                    <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-[var(--bg-subtle)] text-[var(--text-secondary)] shrink-0">
                      {f.vuln_type}
                    </span>
                  </div>

                  <div className="flex items-center justify-between gap-2 text-[11px] text-[var(--text-secondary)]">
                    <span className="truncate">{f.task_name}</span>
                    {f.captured_flag && (
                      <span className="font-mono text-[10.5px] text-emerald-600 dark:text-emerald-400 truncate max-w-[180px]">
                        {f.captured_flag.slice(0, 22)}…
                      </span>
                    )}
                  </div>

                  {f.evidence?.evidence_hashes?.[0] && (
                    <div className="pt-0.5 flex items-center justify-between">
                      <span className="font-mono text-[10px] text-[var(--text-muted)] truncate">
                        {f.url}
                      </span>
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          onOpenEvidence(f.evidence!.evidence_hashes[0]);
                        }}
                        className="inline-flex items-center gap-1 text-[10.5px] font-mono text-[var(--accent-blue)] hover:underline cursor-pointer"
                      >
                        <FileCode2 className="h-3 w-3" />
                        <span>sha256:{f.evidence.evidence_hashes[0].slice(0, 8)}</span>
                      </button>
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
