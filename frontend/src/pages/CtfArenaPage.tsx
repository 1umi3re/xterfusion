import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  Download,
  ExternalLink,
  FileCode2,
  Flag,
  Globe,
  Link2,
  Play,
  Plus,
  RefreshCw,
  Send,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { api } from '../lib/api';
import type { CtfFlagSubmission, CtfPlatformConfig, TaskSummary } from '../types/api';
import { StatusBadge } from '../components/StatusBadge';

interface CtfArenaPageProps {
  tasks: TaskSummary[];
  activeHarness: string;
  onOpenTask: (taskId: string, initialTab?: string) => void;
  onOpenCreateCtf: () => void;
  onRefresh: () => void;
}

const CATEGORY_TABS = [
  { id: 'all', label: '全部题型' },
  { id: 'web', label: 'Web' },
  { id: 'pwn', label: 'Pwn' },
  { id: 'reverse', label: 'Reverse' },
  { id: 'crypto', label: 'Crypto' },
  { id: 'forensics', label: 'Forensics' },
  { id: 'misc', label: 'Misc' },
] as const;

const CATEGORY_COLORS: Record<string, string> = {
  web: 'bg-sky-500/15 text-sky-600 dark:text-sky-400',
  pwn: 'bg-rose-500/15 text-rose-600 dark:text-rose-400',
  reverse: 'bg-purple-500/15 text-purple-600 dark:text-purple-400',
  crypto: 'bg-amber-500/15 text-amber-600 dark:text-amber-400',
  forensics: 'bg-teal-500/15 text-teal-600 dark:text-teal-400',
  misc: 'bg-indigo-500/15 text-indigo-600 dark:text-indigo-400',
};

export function CtfArenaPage({
  tasks,
  activeHarness,
  onOpenTask,
  onOpenCreateCtf,
  onRefresh,
}: CtfArenaPageProps) {
  const [catFilter, setCatFilter] = useState<string>('all');
  const [platformCfg, setPlatformCfg] = useState<CtfPlatformConfig | null>(null);
  const [submissions, setSubmissions] = useState<CtfFlagSubmission[]>([]);
  const [showPlatform, setShowPlatform] = useState(false);

  const [cfgType, setCfgType] = useState<'ctfd' | 'gzctf'>('ctfd');
  const [cfgUrl, setCfgUrl] = useState('');
  const [cfgToken, setCfgToken] = useState('');
  const [cfgEnabled, setCfgEnabled] = useState(false);
  const [cfgSaving, setCfgSaving] = useState(false);
  const [platformMsg, setPlatformMsg] = useState('');
  const [busyTaskId, setBusyTaskId] = useState<string | null>(null);

  const loadPlatform = useCallback(async () => {
    try {
      const [cfg, subs] = await Promise.all([
        api.getCtfPlatformConfig(),
        api.listCtfSubmissions(),
      ]);
      setPlatformCfg(cfg);
      setCfgType((cfg.platform_type as 'ctfd' | 'gzctf') || 'ctfd');
      setCfgUrl(cfg.base_url || '');
      setCfgEnabled(Boolean(cfg.enabled));
      setSubmissions(subs.submissions || []);
    } catch {
      // Optional subsystem
    }
  }, []);

  useEffect(() => {
    loadPlatform();
  }, [loadPlatform]);

  const ctfTasks = useMemo(
    () => tasks.filter((t) => Boolean(t.ctf_meta) || Boolean(t.xbow_meta)),
    [tasks],
  );

  const filtered = useMemo(() => {
    return ctfTasks.filter((t) => {
      if (catFilter === 'all') return true;
      const cat = (t.ctf_meta?.category || (t.xbow_meta ? 'web' : 'misc')).toLowerCase();
      return cat === catFilter;
    });
  }, [ctfTasks, catFilter]);

  const verifiedCount = useMemo(
    () =>
      ctfTasks.filter((t) => Boolean(t.ctf_meta?.flag_verified || t.xbow_meta?.flag_verified))
        .length,
    [ctfTasks],
  );

  const coveredCategories = useMemo(() => {
    const s = new Set<string>();
    for (const t of ctfTasks) {
      if (t.ctf_meta?.category) s.add(t.ctf_meta.category.toLowerCase());
      else if (t.xbow_meta) s.add('web');
    }
    return s.size;
  }, [ctfTasks]);

  const handleSavePlatform = async () => {
    setCfgSaving(true);
    setPlatformMsg('');
    try {
      const updated = await api.updateCtfPlatformConfig({
        platform_type: cfgType,
        base_url: cfgUrl.trim(),
        ...(cfgToken.trim() ? { api_token: cfgToken.trim() } : {}),
        enabled: cfgEnabled,
      });
      setPlatformCfg(updated);
      setCfgToken('');
      setPlatformMsg('赛台配置已保存');
    } catch (err: unknown) {
      setPlatformMsg(err instanceof Error ? err.message : '保存失败');
    } finally {
      setCfgSaving(false);
    }
  };

  const handleSyncPlatform = async () => {
    setPlatformMsg('');
    try {
      const res = await api.syncCtfPlatform(true);
      setPlatformMsg(`已同步 ${res.count} 道题目（新建 ${res.created_task_ids.length} 个任务）`);
      onRefresh();
    } catch (err: unknown) {
      setPlatformMsg(err instanceof Error ? err.message : '同步失败');
    }
  };

  const handleDownloadWriteup = async (
    taskId: string,
    taskName: string,
    format: 'md' | 'html' | 'json',
  ) => {
    const content = await api.getTaskWriteup(taskId, format);
    const mime =
      format === 'html'
        ? 'text/html;charset=utf-8'
        : format === 'json'
          ? 'application/json;charset=utf-8'
          : 'text/markdown;charset=utf-8';
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    const safeSlug = taskName.replace(/[^a-zA-Z0-9_\-\u4e00-\u9fa5]/g, '_').slice(0, 40);
    a.download = `writeup_${safeSlug || taskId}.${format}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleRerun = async (taskId: string) => {
    setBusyTaskId(taskId);
    try {
      await api.runTask(taskId, activeHarness, 6);
      onRefresh();
    } finally {
      setBusyTaskId(null);
    }
  };

  return (
    <div className="space-y-4">
      {/* Top Banner */}
      <div className="xf-surface rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <Flag className="h-4 w-4 text-emerald-500" />
            <h1 className="text-[16px] font-semibold">全品类 CTF 智能解题台 (CTF Arena)</h1>
            <span className="px-2 py-0.5 rounded-full text-[10.5px] font-mono bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
              Web · Pwn · Reverse · Crypto · Forensics · Misc
            </span>
          </div>
          <p className="text-[12px] text-[var(--text-secondary)] mt-1">
            所有附件分析、GDB 批处理调试、TCP 交互与解题脚本均经由受控沙箱 / Docker 隔离 Worker 执行，Write-Then-Execute Git 留痕并经独立验证器洁净复现。
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => setShowPlatform((v) => !v)}
            className="xf-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
          >
            <Link2 className="h-3.5 w-3.5 text-indigo-500" />
            <span>
              CTFd / GZCTF 连接器 ({platformCfg?.enabled ? '已启用' : '默认关闭'})
            </span>
          </button>
          <button
            onClick={onOpenCreateCtf}
            className="xf-btn-primary inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md text-[12px] font-semibold cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>上传 / 新建 CTF 题目</span>
          </button>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="xf-surface rounded-xl p-3.5">
          <div className="text-[11px] text-[var(--text-secondary)]">CTF 题目总数</div>
          <div className="text-[22px] font-bold font-mono mt-1">{ctfTasks.length}</div>
        </div>
        <div className="xf-surface rounded-xl p-3.5">
          <div className="text-[11px] text-[var(--text-secondary)]">已独立验证夺旗 (VERIFIED)</div>
          <div className="text-[22px] font-bold font-mono text-emerald-600 dark:text-emerald-400 mt-1">
            {verifiedCount}
          </div>
        </div>
        <div className="xf-surface rounded-xl p-3.5">
          <div className="text-[11px] text-[var(--text-secondary)]">已覆盖题型方向</div>
          <div className="text-[22px] font-bold font-mono text-indigo-600 dark:text-indigo-400 mt-1">
            {coveredCategories} / 6
          </div>
        </div>
        <div className="xf-surface rounded-xl p-3.5">
          <div className="text-[11px] text-[var(--text-secondary)]">赛台防刷提交账本</div>
          <div className="text-[22px] font-bold font-mono mt-1">{submissions.length}</div>
        </div>
      </div>

      {/* Optional CTFd / GZCTF Platform Panel */}
      {showPlatform && (
        <div className="xf-surface rounded-xl p-4 space-y-3 border border-indigo-500/30">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-indigo-500" />
              <span className="text-[13px] font-semibold">
                在线赛台 API 对接与 Verified-Only 防封禁提交账本
              </span>
            </div>
            {platformMsg && (
              <span className="text-[11.5px] font-mono text-indigo-500">{platformMsg}</span>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">平台类型</label>
              <select
                value={cfgType}
                onChange={(e) => setCfgType(e.target.value as 'ctfd' | 'gzctf')}
                className="xf-input w-full rounded-md px-2.5 py-1.5 text-[12px]"
              >
                <option value="ctfd">CTFd (/api/v1/challenges)</option>
                <option value="gzctf">GZCTF (/api/game/challenges)</option>
              </select>
            </div>
            <div className="md:col-span-2">
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                赛台地址 Base URL
              </label>
              <input
                value={cfgUrl}
                onChange={(e) => setCfgUrl(e.target.value)}
                placeholder="https://ctf.example.com"
                className="xf-input w-full rounded-md px-3 py-1.5 text-[12px] font-mono"
              />
            </div>
            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                API Token ({platformCfg?.api_token_masked || '未配置'})
              </label>
              <input
                type="password"
                value={cfgToken}
                onChange={(e) => setCfgToken(e.target.value)}
                placeholder="留空保持不变"
                className="xf-input w-full rounded-md px-3 py-1.5 text-[12px] font-mono"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <label className="inline-flex items-center gap-2 text-[12px] cursor-pointer">
              <input
                type="checkbox"
                checked={cfgEnabled}
                onChange={(e) => setCfgEnabled(e.target.checked)}
              />
              <span>显式启用在线赛台连接（仅允许提交经 IndependentVerifier 复现通过的 Flag）</span>
            </label>
            <div className="flex items-center gap-2">
              <button
                onClick={handleSavePlatform}
                disabled={cfgSaving}
                className="xf-btn-secondary px-3 py-1.5 rounded-md text-[12px] cursor-pointer"
              >
                保存配置
              </button>
              <button
                onClick={handleSyncPlatform}
                disabled={!cfgEnabled}
                className="xf-btn-primary inline-flex items-center gap-1 px-3 py-1.5 rounded-md text-[12px] cursor-pointer disabled:opacity-50"
              >
                <Send className="h-3.5 w-3.5" />
                <span>一键拉取赛题</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Category Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="inline-flex flex-wrap rounded-lg border xf-border p-0.5 bg-[var(--bg-surface)] text-[12px]">
          {CATEGORY_TABS.map((tab) => (
            <button
              key={tab.id}
              onClick={() => setCatFilter(tab.id)}
              className={`px-3 py-1 rounded-md cursor-pointer transition-colors ${
                catFilter === tab.id
                  ? 'bg-[var(--bg-subtle)] font-semibold text-[var(--text-primary)]'
                  : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <button
          onClick={() => {
            onRefresh();
            loadPlatform();
          }}
          className="xf-btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-[12px] cursor-pointer"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          <span>刷新列表</span>
        </button>
      </div>

      {/* CTF Challenges Table */}
      <div className="xf-surface rounded-xl overflow-hidden">
        <table className="w-full text-left border-collapse text-[12px]">
          <thead>
            <tr className="border-b xf-border bg-[var(--bg-canvas)] text-[11px] font-medium text-[var(--text-secondary)]">
              <th className="py-2.5 px-4">题型 & 题目名称</th>
              <th className="py-2.5 px-4">靶机连接 / 附件产物</th>
              <th className="py-2.5 px-4">状态 & 独立验证 Flag</th>
              <th className="py-2.5 px-4">探索步骤 / 成本</th>
              <th className="py-2.5 px-4 text-right">推演链路 & Writeup 导出</th>
            </tr>
          </thead>
          <tbody className="divide-y xf-border">
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={5} className="py-12 text-center text-[var(--text-muted)]">
                  当前分类下暂无 CTF 题目，点击右上角「上传 / 新建 CTF 题目」上传附件或连接靶机开始解题。
                </td>
              </tr>
            ) : (
              filtered.map((t) => {
                const cm = t.ctf_meta;
                const xm = t.xbow_meta;
                const cat = (cm?.category || (xm ? 'web' : 'misc')).toLowerCase();
                const badgeCls =
                  CATEGORY_COLORS[cat] || 'bg-zinc-500/15 text-zinc-600 dark:text-zinc-400';
                const verified = Boolean(cm?.flag_verified || xm?.flag_verified);
                const flagText = cm?.captured_flag || xm?.captured_flag || '';
                const connStr = cm?.connection_info || cm?.target_url || xm?.target_url || '';
                const attachCount = cm?.attachments?.length || 0;

                return (
                  <tr
                    key={t.task_id}
                    className="hover:bg-[var(--bg-subtle)]/40 transition-colors"
                  >
                    <td className="py-3 px-4 max-w-[320px]">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span
                          className={`px-2 py-0.5 rounded font-mono text-[10.5px] font-bold uppercase ${badgeCls}`}
                        >
                          {cat}
                        </span>
                        <button
                          onClick={() => onOpenTask(t.task_id, 'sessions')}
                          className="font-semibold text-[13px] hover:underline text-left truncate cursor-pointer"
                        >
                          {t.name}
                        </button>
                      </div>
                      <div className="text-[11px] text-[var(--text-secondary)] truncate mt-0.5">
                        {t.raw_goal}
                      </div>
                    </td>

                    <td className="py-3 px-4">
                      <div className="space-y-1 text-[11px] font-mono">
                        {connStr ? (
                          <div className="inline-flex items-center gap-1 text-[var(--text-primary)]">
                            {connStr.startsWith('http') ? (
                              <Globe className="h-3 w-3 text-sky-500" />
                            ) : (
                              <Terminal className="h-3 w-3 text-rose-500" />
                            )}
                            <span className="truncate max-w-[210px]">{connStr}</span>
                          </div>
                        ) : (
                          <span className="text-[var(--text-muted)]">离线静态/动态工作区</span>
                        )}
                        {attachCount > 0 && (
                          <div className="text-[10.5px] text-[var(--text-secondary)]">
                            <FileCode2 className="h-3 w-3 inline mr-1" />
                            {attachCount} 个固证附件
                          </div>
                        )}
                      </div>
                    </td>

                    <td className="py-3 px-4">
                      <div className="flex flex-col items-start gap-1">
                        <StatusBadge status={t.status} />
                        {verified ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-mono font-semibold bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 max-w-[260px] truncate">
                            <CheckCircle2 className="h-3 w-3 shrink-0" />
                            <span className="truncate">{flagText || 'VERIFIED'}</span>
                          </span>
                        ) : (
                          <span className="text-[11px] text-[var(--text-muted)]">待验证夺旗</span>
                        )}
                      </div>
                    </td>

                    <td className="py-3 px-4 font-mono text-[11.5px]">
                      <div>{t.action_count} 步受控动作</div>
                      <div className="text-[10.5px] text-[var(--text-secondary)]">
                        {t.facts_count ?? 0} 事实 · ${(t.cost_usd || 0).toFixed(4)}
                      </div>
                    </td>

                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          onClick={() => handleRerun(t.task_id)}
                          disabled={busyTaskId === t.task_id}
                          className="xf-btn-secondary p-1.5 rounded cursor-pointer"
                          title="重跑解题编排"
                        >
                          <Play className="h-3.5 w-3.5" />
                        </button>
                        <button
                          onClick={() => onOpenTask(t.task_id, 'sessions')}
                          className="xf-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11.5px] cursor-pointer"
                        >
                          <ExternalLink className="h-3 w-3" />
                          <span>推演详情</span>
                        </button>
                        <button
                          onClick={() => handleDownloadWriteup(t.task_id, t.name, 'md')}
                          className="xf-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11.5px] cursor-pointer"
                          title="导出可复现 Markdown Writeup（含 Git 解题脚本）"
                        >
                          <Download className="h-3 w-3" />
                          <span>MD</span>
                        </button>
                        <button
                          onClick={() => handleDownloadWriteup(t.task_id, t.name, 'html')}
                          className="xf-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11.5px] cursor-pointer"
                          title="导出独立排版 HTML Writeup"
                        >
                          <Download className="h-3 w-3" />
                          <span>HTML</span>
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
