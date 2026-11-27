import { useEffect, useMemo, useState } from 'react';
import { Pause, Play, RefreshCw, Search, Trash2 } from 'lucide-react';
import { api } from '../lib/api';
import type { LogEntryItem } from '../types/api';

export function LogsPage() {
  const [logs, setLogs] = useState<LogEntryItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [paused, setPaused] = useState(false);
  const [clearedAt, setClearedAt] = useState<string>('');
  const [query, setQuery] = useState('');
  const [tagFilter, setTagFilter] = useState('');
  const [levelFilter, setLevelFilter] = useState<'all' | 'info' | 'warn' | 'error'>('all');

  const load = async () => {
    if (paused) return;
    setLoading(true);
    try {
      const res = await api.listLogs();
      setLogs(res.logs);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [paused]);

  const tags = useMemo(() => {
    const s = new Set<string>();
    for (const l of logs) {
      if (l.tag) s.add(l.tag);
    }
    return Array.from(s);
  }, [logs]);

  const filtered = useMemo(() => {
    return logs.filter((l) => {
      if (clearedAt && l.created_at <= clearedAt) return false;
      if (levelFilter !== 'all' && l.level !== levelFilter) return false;
      if (tagFilter && l.tag !== tagFilter) return false;
      if (query.trim()) {
        const q = query.trim().toLowerCase();
        return (
          l.event_type.toLowerCase().includes(q) ||
          l.actor.toLowerCase().includes(q) ||
          l.task_name.toLowerCase().includes(q) ||
          JSON.stringify(l.payload).toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [logs, clearedAt, levelFilter, tagFilter, query]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[16px] font-semibold tracking-tight">系统日志</h1>
          <p className="text-[12px] text-[var(--text-secondary)]">
            全链路审计日志流（Orchestrator / Worker / IndependentVerifier / Guardrail / XBOW 容器通道）
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => setPaused((p) => !p)}
            className="xf-btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-[12px] cursor-pointer"
          >
            {paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
            <span>{paused ? '继续' : '暂停'}</span>
          </button>
          <button
            onClick={() => setClearedAt(new Date().toISOString())}
            className="xf-btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-[12px] cursor-pointer"
          >
            <Trash2 className="h-3.5 w-3.5" />
            <span>清空视图</span>
          </button>
          <button
            onClick={load}
            className="xf-btn-secondary p-1.5 rounded-md cursor-pointer"
            title="刷新日志"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Filter Bar (matching logs.png) */}
      <div className="xf-surface rounded-xl p-3 flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex items-center gap-2 flex-1 min-w-[240px]">
          <div className="relative flex-1">
            <Search className="h-3.5 w-3.5 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="过滤日志文本、事件类型、任务 ID..."
              className="xf-input w-full rounded-md pl-8 pr-3 py-1.5 text-[12px] font-mono"
            />
          </div>
          <select
            value={tagFilter}
            onChange={(e) => setTagFilter(e.target.value)}
            className="xf-input rounded-md px-2.5 py-1.5 text-[12px] font-mono"
          >
            <option value="">全部标签 ({tags.length})</option>
            {tags.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
        </div>

        <div className="inline-flex rounded-md border xf-border p-0.5 bg-[var(--bg-canvas)] text-[11.5px]">
          {(['all', 'info', 'warn', 'error'] as const).map((lvl) => (
            <button
              key={lvl}
              onClick={() => setLevelFilter(lvl)}
              className={`px-2.5 py-1 rounded font-mono cursor-pointer ${
                levelFilter === lvl
                  ? 'bg-[var(--bg-surface)] font-semibold shadow-xs'
                  : 'text-[var(--text-secondary)]'
              }`}
            >
              {lvl === 'all' ? '全部' : lvl}
            </button>
          ))}
        </div>
      </div>

      {/* Monospace Log Stream */}
      <div className="xf-surface rounded-xl overflow-hidden">
        <div className="max-h-[600px] overflow-y-auto divide-y xf-border font-mono text-[11.5px]">
          {filtered.length === 0 ? (
            <div className="p-10 text-center font-sans text-[12px] text-[var(--text-muted)]">
              暂无日志输出
            </div>
          ) : (
            filtered.map((item) => (
              <div
                key={item.event_id}
                className="px-4 py-2 hover:bg-[var(--bg-subtle)]/40 flex items-start gap-3"
              >
                <span className="text-[var(--text-muted)] shrink-0">
                  {item.created_at.slice(11, 19)}
                </span>
                <span
                  className={`px-1.5 py-0.2 rounded text-[10px] uppercase font-bold shrink-0 ${
                    item.level === 'error'
                      ? 'bg-rose-500/15 text-rose-500'
                      : item.level === 'warn'
                        ? 'bg-amber-500/15 text-amber-500'
                        : 'bg-blue-500/15 text-blue-500'
                  }`}
                >
                  {item.level}
                </span>
                <span className="px-1.5 py-0.2 rounded text-[10px] bg-[var(--bg-subtle)] text-[var(--text-secondary)] shrink-0">
                  {item.tag}
                </span>
                <div className="min-w-0 flex-1 break-all">
                  <span className="font-semibold text-[var(--text-primary)] mr-2">
                    {item.event_type}
                  </span>
                  <span className="text-[var(--text-secondary)]">
                    [{item.task_name}] {JSON.stringify(item.payload)}
                  </span>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
