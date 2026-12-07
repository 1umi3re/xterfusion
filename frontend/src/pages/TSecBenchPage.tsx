import { useEffect, useMemo, useRef, useState } from 'react';
import {
  CheckCircle2,
  Flag,
  Play,
  RefreshCw,
  ShieldCheck,
  Trash2,
  XCircle,
} from 'lucide-react';
import { api } from '../lib/api';
import type {
  TSecBenchChallenge,
  TSecBenchConfig,
  TSecBenchReport,
  TSecBenchRunSummary,
  TSecBenchStatus,
} from '../types/api';

const TERMINAL_RUN_STATUSES = new Set(['completed', 'aborted', 'fatal', 'failed', 'preflight_failed']);

function changeLabel(value: unknown): string {
  const n = Number(value ?? 0);
  if (Number.isNaN(n)) return '0';
  return n > 0 ? `+${n}` : `${n}`;
}

function runTone(status: string): string {
  const s = status.toLowerCase();
  if (s === 'completed' || s === 'solved' || s === 'dry_run') return 'text-emerald-600 dark:text-emerald-400';
  if (s === 'aborted' || s === 'partial') return 'text-amber-600 dark:text-amber-400';
  if (s === 'fatal' || s === 'preflight_failed' || s === 'failed') return 'text-rose-600 dark:text-rose-400';
  return 'text-[var(--text-secondary)]';
}

export function TSecBenchPage() {
  const [status, setStatus] = useState<TSecBenchStatus | null>(null);
  const [config, setConfig] = useState<TSecBenchConfig | null>(null);
  const [challenges, setChallenges] = useState<TSecBenchChallenge[]>([]);
  const [runs, setRuns] = useState<TSecBenchRunSummary[]>([]);
  const [selected, setSelected] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [activeRunId, setActiveRunId] = useState('');
  const [report, setReport] = useState<TSecBenchReport | null>(null);

  const initializedRef = useRef(false);
  const [baseUrl, setBaseUrl] = useState('');
  const [token, setToken] = useState('');
  const [vpnUrl, setVpnUrl] = useState('http://10.0.100.58');
  const [enabled, setEnabled] = useState(false);
  const [flagRegex, setFlagRegex] = useState('');
  const [harness, setHarness] = useState('native');
  const [order, setOrder] = useState('score');
  const [maxChallenges, setMaxChallenges] = useState(0);
  const [maxRounds, setMaxRounds] = useState(3);
  const [maxRuntime, setMaxRuntime] = useState(1800);
  const [submitPolicy, setSubmitPolicy] = useState('verified');
  const [hintPolicy, setHintPolicy] = useState('none');
  const [cooldown, setCooldown] = useState(2);
  const [readyTimeout, setReadyTimeout] = useState(60);

  const applyConfig = (cfg: TSecBenchConfig) => {
    setConfig(cfg);
    setBaseUrl(cfg.base_url || '');
    setVpnUrl(cfg.vpn_health_url || 'http://10.0.100.58');
    setEnabled(Boolean(cfg.enabled));
    setFlagRegex(cfg.flag_regex || '');
    setHarness(cfg.default_harness || 'native');
    setMaxRounds(cfg.max_rounds || 3);
    setMaxRuntime(cfg.max_runtime_sec || 1800);
    setSubmitPolicy(cfg.submit_policy || 'verified');
    setHintPolicy(cfg.hint_policy || 'none');
    setCooldown(cfg.cooldown_sec ?? 2);
  };

  const applyStatus = (next: TSecBenchStatus) => {
    setStatus(next);
    setConfig(next.config);
    setChallenges(next.challenges || []);
    setRuns(next.recent_runs || []);
    const incomplete = (next.challenges || [])
      .filter((c) => !c.is_completed)
      .map((c) => c.unique_code);
    setSelected((prev) => (prev.length ? prev.filter((c) => incomplete.includes(c)) : incomplete));
    if (!initializedRef.current) {
      initializedRef.current = true;
      applyConfig(next.config);
    }
  };

  const load = async () => {
    setBusy(true);
    try {
      const next = await api.getTSecBenchStatus();
      applyStatus(next);
    } catch (err) {
      setMessage(String(err));
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  useEffect(() => {
    if (!activeRunId) return;
    let cancelled = false;
    const tick = async () => {
      try {
        const detail = await api.getTSecBenchRun(activeRunId);
        if (cancelled) return;
        setReport(detail.report ?? null);
        setMessage(`run ${detail.run_id}: ${detail.status}`);
        if (TERMINAL_RUN_STATUSES.has(detail.status)) {
          setActiveRunId('');
          const next = await api.getTSecBenchStatus();
          if (!cancelled) applyStatus(next);
        }
      } catch (err) {
        if (!cancelled) setMessage(String(err));
      }
    };
    const timer = window.setInterval(tick, 1500);
    tick();
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeRunId]);

  const counts = status?.counts;
  const selectedCount = selected.length;
  const totalPossible = useMemo(
    () => challenges.filter((c) => !c.is_completed).reduce((sum, c) => sum + c.total_score, 0),
    [challenges],
  );

  const saveConfig = async () => {
    setBusy(true);
    try {
      const patch: Record<string, unknown> = {
        base_url: baseUrl,
        vpn_health_url: vpnUrl,
        enabled,
        flag_regex: flagRegex,
        default_harness: harness,
        max_rounds: maxRounds,
        max_runtime_sec: maxRuntime,
        submit_policy: submitPolicy,
        hint_policy: hintPolicy,
        cooldown_sec: cooldown,
      };
      if (token.trim()) patch.benchmark_token = token.trim();
      const cfg = await api.saveTSecBenchConfig(patch);
      setConfig(cfg);
      setToken('');
      setMessage('TSecBench 连接器配置已保存（token 已脱敏保存）。');
    } catch (err) {
      setMessage(String(err));
    } finally {
      setBusy(false);
    }
  };

  const preflight = async () => {
    setBusy(true);
    try {
      const res = await api.preflightTSecBench();
      setMessage(
        `VPN 预检通过 · ${res.client_ip || 'unknown'} · ${res.latency_ms ?? 0} ms`,
      );
    } catch (err) {
      setMessage(`VPN 预检失败：${String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const syncChallenges = async () => {
    setBusy(true);
    try {
      const next = await api.syncTSecBenchChallenges();
      applyStatus(next);
      setMessage(`已同步 ${next.counts.challenges} 道题目。`);
    } catch (err) {
      setMessage(String(err));
    } finally {
      setBusy(false);
    }
  };

  const launchRun = async () => {
    setBusy(true);
    try {
      const res = await api.runTSecBench({
        challenge_codes: selectedCount ? selected : [],
        order,
        max_challenges: maxChallenges,
        harness,
        max_rounds: maxRounds,
        max_runtime_sec: maxRuntime,
        submit_policy: submitPolicy,
        hint_policy: hintPolicy,
        cooldown_sec: cooldown,
        ready_timeout_sec: readyTimeout,
        continuation_rounds: 1,
        auto_close: true,
        reconcile_orphans: true,
      });
      setReport(null);
      setActiveRunId(res.run_id);
      setMessage(`run ${res.run_id} 已启动。`);
    } catch (err) {
      setMessage(String(err));
    } finally {
      setBusy(false);
    }
  };

  const cleanup = async () => {
    setBusy(true);
    try {
      const res = await api.cleanupTSecBench(selectedCount ? selected : undefined);
      setMessage(`已请求关闭 ${res.closed.length} 个容器。`);
      await load();
    } catch (err) {
      setMessage(String(err));
    } finally {
      setBusy(false);
    }
  };

  const toggleSelected = (code: string) => {
    setSelected((prev) =>
      prev.includes(code) ? prev.filter((c) => c !== code) : [...prev, code],
    );
  };

  return (
    <div className="space-y-5 max-w-[1440px] mx-auto">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[16px] font-semibold tracking-tight">TSecBench 真实平台评测</h1>
          <p className="text-[12px] text-[var(--text-secondary)]">
            VPN 预检 → 题目同步 → 靶场启停 → 独立验证 Flag → 平台提交与计分对账
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={load}
            disabled={busy}
            className="xf-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`} />
            <span>刷新</span>
          </button>
        </div>
      </div>

      {message && (
        <div className="xf-surface rounded-lg px-3 py-2 text-[11.5px] font-mono text-[var(--text-secondary)]">
          {message}
        </div>
      )}

      {/* Connector configuration */}
      <div className="xf-surface rounded-xl p-4 space-y-3 border border-indigo-500/30">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-indigo-500" />
            <span className="text-[13px] font-semibold">连接器配置与强制 VPN 预检</span>
          </div>
          <span className="text-[11px] font-mono text-[var(--text-muted)]">
            token: {config?.token_masked || config?.token_source || '未配置'}
          </span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <div className="md:col-span-2">
            <label className="block text-[11px] text-[var(--text-secondary)] mb-1">BENCHMARK_BASE_URL</label>
            <input
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
              placeholder="http://benchmark.example"
              className="xf-input w-full rounded-md px-3 py-1.5 text-[12px] font-mono"
            />
          </div>
          <div>
            <label className="block text-[11px] text-[var(--text-secondary)] mb-1">BENCHMARK_TOKEN</label>
            <input
              type="password"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="留空保持不变"
              className="xf-input w-full rounded-md px-3 py-1.5 text-[12px] font-mono"
            />
          </div>
          <div>
            <label className="block text-[11px] text-[var(--text-secondary)] mb-1">VPN 健康检查 URL</label>
            <input
              value={vpnUrl}
              onChange={(e) => setVpnUrl(e.target.value)}
              className="xf-input w-full rounded-md px-3 py-1.5 text-[12px] font-mono"
            />
          </div>
          <div>
            <label className="block text-[11px] text-[var(--text-secondary)] mb-1">默认 Harness</label>
            <select
              value={harness}
              onChange={(e) => setHarness(e.target.value)}
              className="xf-input w-full rounded-md px-2.5 py-1.5 text-[12px]"
            >
              <option value="native">native（确定性基线）</option>
              <option value="pi">pi</option>
              <option value="dsh">dsh</option>
              <option value="claude">claude</option>
            </select>
          </div>
          <div className="md:col-span-2">
            <label className="block text-[11px] text-[var(--text-secondary)] mb-1">Flag Regex</label>
            <input
              value={flagRegex}
              onChange={(e) => setFlagRegex(e.target.value)}
              className="xf-input w-full rounded-md px-3 py-1.5 text-[12px] font-mono"
            />
          </div>
          <div>
            <label className="block text-[11px] text-[var(--text-secondary)] mb-1">提交策略</label>
            <select
              value={submitPolicy}
              onChange={(e) => setSubmitPolicy(e.target.value)}
              className="xf-input w-full rounded-md px-2.5 py-1.5 text-[12px]"
            >
              <option value="verified">verified（仅独立验证）</option>
              <option value="evidence">evidence（证据命中）</option>
              <option value="all">all（全证据扫描）</option>
            </select>
          </div>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label className="inline-flex items-center gap-2 text-[12px] cursor-pointer">
            <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
            <span>显式启用平台连接（真实跑分）</span>
          </label>
          <div className="flex items-center gap-2">
            <button
              onClick={saveConfig}
              disabled={busy}
              className="xf-btn-secondary px-3 py-1.5 rounded-md text-[12px] cursor-pointer disabled:opacity-50"
            >
              保存配置
            </button>
            <button
              onClick={preflight}
              disabled={busy}
              className="xf-btn-secondary px-3 py-1.5 rounded-md text-[12px] cursor-pointer disabled:opacity-50"
            >
              VPN 预检
            </button>
            <button
              onClick={syncChallenges}
              disabled={busy || !config?.configured}
              className="xf-btn-primary inline-flex items-center gap-1 px-3 py-1.5 rounded-md text-[12px] cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>同步题目</span>
            </button>
          </div>
        </div>
      </div>

      {/* KPI strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="xf-surface rounded-xl p-3.5">
          <div className="text-[11px] text-[var(--text-secondary)]">题目总数</div>
          <div className="text-[22px] font-bold font-mono mt-1">{counts?.challenges ?? challenges.length}</div>
        </div>
        <div className="xf-surface rounded-xl p-3.5">
          <div className="text-[11px] text-[var(--text-secondary)]">平台已通关</div>
          <div className="text-[22px] font-bold font-mono text-emerald-600 dark:text-emerald-400 mt-1">
            {counts?.completed ?? 0}
          </div>
        </div>
        <div className="xf-surface rounded-xl p-3.5">
          <div className="text-[11px] text-[var(--text-secondary)]">当前已启动靶场</div>
          <div className="text-[22px] font-bold font-mono text-indigo-600 dark:text-indigo-400 mt-1">
            {counts?.started ?? 0} / 3
          </div>
        </div>
        <div className="xf-surface rounded-xl p-3.5">
          <div className="text-[11px] text-[var(--text-secondary)]">本地记录得分 / 剩余满分</div>
          <div className="text-[22px] font-bold font-mono mt-1">
            {counts?.awarded_score ?? 0} / {totalPossible}
          </div>
        </div>
      </div>

      {/* Run controls */}
      <div className="xf-surface rounded-xl p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Flag className="h-4 w-4 text-emerald-500" />
            <span className="text-[13px] font-semibold">跑分策略</span>
            <span className="text-[11px] text-[var(--text-muted)]">已选择 {selectedCount} 道</span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={order}
              onChange={(e) => setOrder(e.target.value)}
              className="xf-input rounded-md px-2.5 py-1 text-[12px]"
            >
              <option value="score">score（收益优先）</option>
              <option value="difficulty">difficulty</option>
              <option value="level">level</option>
              <option value="as-listed">平台顺序</option>
            </select>
            <input
              type="number"
              value={maxChallenges}
              onChange={(e) => setMaxChallenges(Number(e.target.value) || 0)}
              className="xf-input w-20 rounded-md px-2 py-1 text-[12px] font-mono"
              title="最大题目数，0=全部"
            />
            <input
              type="number"
              value={maxRounds}
              onChange={(e) => setMaxRounds(Number(e.target.value) || 1)}
              className="xf-input w-20 rounded-md px-2 py-1 text-[12px] font-mono"
              title="每段最大轮次"
            />
            <input
              type="number"
              value={maxRuntime}
              onChange={(e) => setMaxRuntime(Number(e.target.value) || 600)}
              className="xf-input w-24 rounded-md px-2 py-1 text-[12px] font-mono"
              title="全局时限（秒）"
            />
            <select
              value={hintPolicy}
              onChange={(e) => setHintPolicy(e.target.value)}
              className="xf-input rounded-md px-2.5 py-1 text-[12px]"
            >
              <option value="none">hints: none</option>
              <option value="once_on_stall">hints: once_on_stall</option>
            </select>
            <button
              onClick={launchRun}
              disabled={busy || Boolean(activeRunId) || !config?.enabled}
              className="xf-btn-primary inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md text-[12px] font-semibold cursor-pointer disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              <span>{activeRunId ? '运行中…' : '开始跑分'}</span>
            </button>
            <button
              onClick={cleanup}
              disabled={busy}
              className="xf-btn-secondary inline-flex items-center gap-1 px-3 py-1.5 rounded-md text-[12px] cursor-pointer disabled:opacity-50"
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>释放容器</span>
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-[11.5px]">
            <thead>
              <tr className="border-b xf-border bg-[var(--bg-subtle)]/50 text-[10.5px] text-[var(--text-muted)]">
                <th className="text-left px-3 py-2 font-medium">选择</th>
                <th className="text-left px-3 py-2 font-medium">Unique Code</th>
                <th className="text-left px-3 py-2 font-medium">难度</th>
                <th className="text-left px-3 py-2 font-medium">Level</th>
                <th className="text-right px-3 py-2 font-medium">得分</th>
                <th className="text-left px-3 py-2 font-medium">Flags</th>
                <th className="text-left px-3 py-2 font-medium">容器</th>
                <th className="text-left px-3 py-2 font-medium">本地状态</th>
              </tr>
            </thead>
            <tbody className="divide-y xf-border">
              {challenges.map((ch) => (
                <tr key={ch.unique_code} className={ch.is_completed ? 'opacity-60' : ''}>
                  <td className="px-3 py-2">
                    <input
                      type="checkbox"
                      checked={selected.includes(ch.unique_code)}
                      disabled={ch.is_completed}
                      onChange={() => toggleSelected(ch.unique_code)}
                    />
                  </td>
                  <td className="px-3 py-2 font-mono font-medium" title={ch.description}>
                    {ch.unique_code}
                  </td>
                  <td className="px-3 py-2">{ch.difficulty || '-'}</td>
                  <td className="px-3 py-2 font-mono">{ch.level}</td>
                  <td className="px-3 py-2 text-right font-mono tabular-nums">
                    {ch.awarded_score || 0} / {ch.total_score}
                  </td>
                  <td className="px-3 py-2 font-mono">
                    {ch.correct_flag_count} / {ch.flag_count}
                  </td>
                  <td className="px-3 py-2 font-mono text-[10.5px]">
                    {ch.container_status}
                    {ch.container_addr?.length ? ` · ${ch.container_addr[0]}` : ''}
                  </td>
                  <td className={`px-3 py-2 font-mono ${runTone(ch.status)}`}>
                    {ch.is_completed ? 'solved' : ch.status || 'idle'}
                  </td>
                </tr>
              ))}
              {challenges.length === 0 && (
                <tr>
                  <td colSpan={8} className="px-3 py-6 text-center text-[var(--text-muted)]">
                    暂无题目。保存配置并完成 VPN 预检后点击「同步题目」。
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Active / last report */}
      {report && (
        <div className="xf-surface rounded-xl p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              {report.status === 'completed' ? (
                <CheckCircle2 className="h-4 w-4 text-emerald-500" />
              ) : (
                <XCircle className="h-4 w-4 text-amber-500" />
              )}
              <span className="text-[13px] font-semibold">最近一次运行报告</span>
              <span className="text-[11px] font-mono text-[var(--text-muted)]">
                {activeRunId || '已结束'}
              </span>
            </div>
            <div className="flex flex-wrap gap-3 text-[11px] font-mono">
              <span>solved {report.totals?.solved ?? 0}</span>
              <span>flags {report.totals?.correct_flag_count ?? 0}/{report.totals?.flag_count ?? 0}</span>
              <span>awarded {report.totals?.awarded_score ?? 0}</span>
              <span>accepted {report.totals?.accepted_flags ?? 0}</span>
              <span>rejected {report.totals?.rejected_flags ?? 0}</span>
              <span>duplicate {report.totals?.duplicate_flags ?? 0}</span>
            </div>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-[11.5px]">
              <thead>
                <tr className="border-b xf-border text-[10.5px] text-[var(--text-muted)]">
                  <th className="text-left px-3 py-2 font-medium">Challenge</th>
                  <th className="text-left px-3 py-2 font-medium">Category</th>
                  <th className="text-left px-3 py-2 font-medium">Status</th>
                  <th className="text-left px-3 py-2 font-medium">Flags</th>
                  <th className="text-right px-3 py-2 font-medium">Awarded</th>
                  <th className="text-left px-3 py-2 font-medium">Task</th>
                  <th className="text-left px-3 py-2 font-medium">Closed</th>
                </tr>
              </thead>
              <tbody className="divide-y xf-border">
                {(report.challenges ?? []).map((item, idx) => {
                  const code = String(item.unique_code ?? `item_${idx}`);
                  return (
                    <tr key={code}>
                      <td className="px-3 py-2 font-mono font-medium">{code}</td>
                      <td className="px-3 py-2">{String(item.category ?? '-')}</td>
                      <td className={`px-3 py-2 font-mono ${runTone(String(item.status ?? ''))}`}>
                        {String(item.status ?? '-')}
                      </td>
                      <td className="px-3 py-2 font-mono">
                        {String(item.correct_flag_count_after ?? 0)} / {String(item.flag_count ?? 0)}
                      </td>
                      <td className="px-3 py-2 text-right font-mono tabular-nums">
                        {String(item.awarded_score ?? 0)}
                      </td>
                      <td className="px-3 py-2 font-mono text-[10.5px]">{String(item.task_id ?? '')}</td>
                      <td className="px-3 py-2 font-mono">{item.closed ? 'Y' : 'N'}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {(report.warnings?.length ?? 0) > 0 && (
            <div className="text-[11px] font-mono text-amber-600 dark:text-amber-400">
              {(report.warnings ?? []).slice(0, 8).map((w) => (
                <div key={w}>{w}</div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Recent runs */}
      <div className="xf-surface rounded-xl p-4 space-y-2">
        <div className="text-[13px] font-semibold">最近运行</div>
        <div className="flex flex-wrap gap-2">
          {runs.slice(0, 10).map((run) => (
            <span
              key={run.run_id}
              className="inline-flex items-center gap-2 px-2.5 py-1 rounded-md border xf-border bg-[var(--bg-canvas)] text-[11px] font-mono"
            >
              <span>{run.run_id}</span>
              <span className={runTone(run.status)}>{run.status}</span>
              <span className="text-[var(--text-muted)]">
                {changeLabel(run.totals?.awarded_score)}
              </span>
            </span>
          ))}
          {runs.length === 0 && (
            <span className="text-[11.5px] text-[var(--text-muted)]">尚无运行记录。</span>
          )}
        </div>
      </div>
    </div>
  );
}