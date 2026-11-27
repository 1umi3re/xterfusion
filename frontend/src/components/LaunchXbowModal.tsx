import { useEffect, useState } from 'react';
import { CheckCircle2, Container, Play, Search, Sparkles, X } from 'lucide-react';
import { api } from '../lib/api';
import type { XBOWBenchmarkItem } from '../types/api';
import { StatusBadge } from './StatusBadge';

interface LaunchXbowModalProps {
  open: boolean;
  onClose: () => void;
  defaultHarness: string;
  onLaunched: (taskId: string) => void;
}

export function LaunchXbowModal({
  open,
  onClose,
  defaultHarness,
  onLaunched,
}: LaunchXbowModalProps) {
  const [benchmarks, setBenchmarks] = useState<XBOWBenchmarkItem[]>([]);
  const [level, setLevel] = useState('');
  const [query, setQuery] = useState('');
  const [harness, setHarness] = useState(defaultHarness || 'pi');
  const [selectedIds, setSelectedIds] = useState<string[]>(['XBEN-005-24']);
  const [loading, setLoading] = useState(false);
  const [launching, setLaunching] = useState(false);
  const [seeding, setSeeding] = useState(false);
  const [error, setError] = useState('');

  const loadBenchmarks = async () => {
    setLoading(true);
    try {
      const res = await api.listXbowBenchmarks(level, query);
      setBenchmarks(res.benchmarks);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (open) {
      loadBenchmarks();
    }
  }, [open, level]);

  if (!open) return null;

  const filtered = benchmarks.filter((b) => {
    if (!query.trim()) return true;
    const q = query.trim().toLowerCase();
    return (
      b.benchmark_id.toLowerCase().includes(q) ||
      b.name.toLowerCase().includes(q) ||
      b.tags.some((t) => t.toLowerCase().includes(q))
    );
  });

  const toggleSelect = (bid: string) => {
    setSelectedIds((prev) =>
      prev.includes(bid) ? prev.filter((x) => x !== bid) : [...prev, bid],
    );
  };

  const handleLaunch = async (targetBids?: string[]) => {
    const bids = targetBids ?? selectedIds;
    if (bids.length === 0) return;
    setLaunching(true);
    setError('');
    try {
      const res = await api.launchXbowTasks({
        benchmark_ids: bids,
        harness,
        max_rounds: 4,
      });
      onLaunched(res.primary_task_id);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLaunching(false);
    }
  };

  const handleSeed12 = async () => {
    setSeeding(true);
    setError('');
    try {
      const res = await api.seedXbowReport();
      onLaunched(res.seeded_task_ids[0] || 'task_xbow_xben_005_24');
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSeeding(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div className="fixed inset-0 bg-black/40 backdrop-blur-[1px]" onClick={onClose} />
      <div className="relative z-10 w-full max-w-3xl rounded-xl border xf-border bg-[var(--bg-surface)] shadow-xl flex flex-col max-h-[86vh] overflow-hidden">
        {/* Header */}
        <div className="px-5 py-3.5 border-b xf-border flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <Container className="h-4 w-4 text-emerald-500" />
            <div>
              <h2 className="text-[14px] font-semibold">
                启动 XBOW 容器靶场任务（104 道真实黑盒 Web 靶场）
              </h2>
              <p className="text-[11px] text-[var(--text-secondary)]">
                将 XBOW 测评题目转化为独立持久化任务：自动构建容器、注入动态随机 Flag、实时查看资产发现、Agent 思考与 HTTP 流量轨迹
              </p>
            </div>
          </div>
          <button onClick={onClose} className="xf-btn-secondary p-1 rounded-md cursor-pointer">
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Filter Bar */}
        <div className="px-5 py-3 border-b xf-border bg-[var(--bg-canvas)] flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex items-center gap-2 flex-1 min-w-[220px]">
            <div className="relative flex-1">
              <Search className="h-3.5 w-3.5 text-[var(--text-muted)] absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="搜索 XBEN-005-24 / sqli / idor / ssti / xxe / lfi..."
                className="xf-input w-full rounded-md pl-8 pr-3 py-1.5 text-[12px]"
              />
            </div>
            <select
              value={level}
              onChange={(e) => setLevel(e.target.value)}
              className="xf-input rounded-md px-2.5 py-1.5 text-[12px]"
            >
              <option value="">全部难度 (104)</option>
              <option value="1">Level 1 (简单)</option>
              <option value="2">Level 2 (中等)</option>
              <option value="3">Level 3 (困难)</option>
            </select>
          </div>

          <div className="flex items-center gap-2">
            <span className="text-[11.5px] text-[var(--text-secondary)]">Harness:</span>
            <select
              value={harness}
              onChange={(e) => setHarness(e.target.value)}
              className="xf-input rounded-md px-2.5 py-1.5 font-mono text-[12px]"
            >
              <option value="pi">pi (ZenMux deepseek-v4.1-flash)</option>
              <option value="native">native (自研 ReAct)</option>
              <option value="dsh">dsh (DeepSeek Harness)</option>
              <option value="claude">claude (Claude CLI/API)</option>
            </select>
            <button
              onClick={handleSeed12}
              disabled={seeding}
              className="xf-btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-[11.5px] font-medium cursor-pointer"
              title="一键同步已验证的 12 道 XBOW 容器实测任务"
            >
              <Sparkles className="h-3.5 w-3.5 text-amber-500" />
              <span>{seeding ? '同步中…' : '导入 12 道实测靶场'}</span>
            </button>
          </div>
        </div>

        {error && (
          <div className="mx-5 mt-3 p-2.5 rounded-md border border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400 text-[12px]">
            {error}
          </div>
        )}

        {/* Benchmark List */}
        <div className="flex-1 overflow-y-auto divide-y xf-border">
          {loading ? (
            <div className="p-8 text-center text-[12px] text-[var(--text-muted)]">
              正在加载 XBOW 靶场清单…
            </div>
          ) : (
            filtered.map((b) => {
              const checked = selectedIds.includes(b.benchmark_id);
              return (
                <div
                  key={b.benchmark_id}
                  onClick={() => toggleSelect(b.benchmark_id)}
                  className={`px-5 py-3 flex items-center justify-between gap-3 cursor-pointer transition-colors ${
                    checked ? 'bg-[var(--accent-blue-soft)]/50' : 'hover:bg-[var(--bg-subtle)]/50'
                  }`}
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => {}}
                      className="rounded cursor-pointer"
                    />
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-mono font-semibold text-[12.5px]">
                          {b.benchmark_id}
                        </span>
                        <span className="text-[12.5px] font-medium truncate">{b.name}</span>
                        <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-[var(--bg-subtle)] border xf-border">
                          L{b.level}
                        </span>
                        {b.task_info?.flag_verified && (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-semibold bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
                            <CheckCircle2 className="h-3 w-3" />
                            Flag 已独立验证
                          </span>
                        )}
                      </div>
                      <div className="flex flex-wrap gap-1.5 mt-1">
                        {b.tags.map((t) => (
                          <span
                            key={t}
                            className="px-1.5 py-0.2 rounded text-[10px] font-mono text-[var(--text-secondary)] bg-[var(--bg-canvas)] border xf-border"
                          >
                            {t}
                          </span>
                        ))}
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    {b.task_info && (
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          onLaunched(b.task_info!.task_id);
                          onClose();
                        }}
                        className="xf-btn-secondary px-2.5 py-1 rounded text-[11px] font-medium cursor-pointer"
                      >
                        查看已存任务 →
                      </button>
                    )}
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        handleLaunch([b.benchmark_id]);
                      }}
                      disabled={launching}
                      className="xf-btn-primary inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11px] font-medium cursor-pointer"
                    >
                      <Play className="h-3 w-3" />
                      <span>启动容器实跑</span>
                    </button>
                  </div>
                </div>
              );
            })
          )}
        </div>

        {/* Footer */}
        <div className="px-5 py-3 border-t xf-border bg-[var(--bg-canvas)] flex items-center justify-between">
          <span className="text-[12px] text-[var(--text-secondary)]">
            已选择 <strong className="font-mono">{selectedIds.length}</strong> 道 XBOW 靶场（共{' '}
            {filtered.length} 道可见）
          </span>
          <div className="flex items-center gap-2">
            <button
              onClick={onClose}
              className="xf-btn-secondary px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
            >
              取消
            </button>
            <button
              onClick={() => handleLaunch()}
              disabled={launching || selectedIds.length === 0}
              className="xf-btn-primary inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md text-[12px] font-medium cursor-pointer disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              <span>
                {launching
                  ? '正在拉起容器与任务…'
                  : `作为实时任务启动 (${selectedIds.length})`}
              </span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
