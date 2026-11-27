import { useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  ExternalLink,
  FileCode2,
  RefreshCw,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { api } from '../lib/api';
import type { GlobalFindingItem, GlobalOverview } from '../types/api';

interface FindingsPageProps {
  onOpenTask: (taskId: string, initialTab?: string) => void;
  onOpenEvidence: (hash: string) => void;
}

export function FindingsPage({ onOpenTask, onOpenEvidence }: FindingsPageProps) {
  const [overview, setOverview] = useState<GlobalOverview | null>(null);
  const [loading, setLoading] = useState(false);
  const [query, setQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('');
  const [vulnTypeFilter, setVulnTypeFilter] = useState<string>('');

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

  const vulnTypes = useMemo(() => {
    const s = new Set<string>();
    for (const f of overview?.findings ?? []) {
      if (f.vuln_type) s.add(f.vuln_type);
    }
    return Array.from(s);
  }, [overview]);

  const filtered = useMemo(() => {
    return (overview?.findings ?? []).filter((f) => {
      if (severityFilter && f.severity !== severityFilter) return false;
      if (vulnTypeFilter && f.vuln_type !== vulnTypeFilter) return false;
      if (query.trim()) {
        const q = query.trim().toLowerCase();
        return (
          f.title.toLowerCase().includes(q) ||
          f.summary.toLowerCase().includes(q) ||
          f.task_name.toLowerCase().includes(q) ||
          f.vuln_type.toLowerCase().includes(q) ||
          f.captured_flag.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [overview, severityFilter, vulnTypeFilter, query]);

  const renderSeverity = (sev: GlobalFindingItem['severity']) => {
    if (sev === 'high') {
      return (
        <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold bg-rose-500/15 text-rose-600 dark:text-rose-400">
          高危
        </span>
      );
    }
    if (sev === 'medium') {
      return (
        <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold bg-amber-500/15 text-amber-600 dark:text-amber-400">
          中危
        </span>
      );
    }
    return (
      <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold bg-blue-500/15 text-blue-600 dark:text-blue-400">
        低危
      </span>
    );
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-[16px] font-semibold tracking-tight">发现汇总</h1>
          <p className="text-[12px] text-[var(--text-secondary)]">
            跨任务独立验证漏洞、动态 Flag 捕获证据链与 SHA-256 原始报文回放
          </p>
        </div>
        <button
          onClick={load}
          className="xf-btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-[12px] cursor-pointer"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>刷新</span>
        </button>
      </div>

      {/* Top 5 Summary Cards (matching findings.png) */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
        <div className="xf-surface rounded-xl p-4">
          <div className="text-[12px] text-[var(--text-secondary)]">发现总数</div>
          <div className="text-2xl font-bold mt-1 tabular-nums">
            {overview?.findings_summary.total ?? 0}
          </div>
        </div>
        <div className="xf-surface rounded-xl p-4">
          <div className="text-[12px] text-[var(--text-secondary)]">高危</div>
          <div className="text-2xl font-bold mt-1 text-rose-600 dark:text-rose-400 tabular-nums">
            {overview?.findings_summary.high ?? 0}
          </div>
        </div>
        <div className="xf-surface rounded-xl p-4">
          <div className="text-[12px] text-[var(--text-secondary)]">中危</div>
          <div className="text-2xl font-bold mt-1 text-amber-600 dark:text-amber-400 tabular-nums">
            {overview?.findings_summary.medium ?? 0}
          </div>
        </div>
        <div className="xf-surface rounded-xl p-4">
          <div className="text-[12px] text-[var(--text-secondary)]">低危</div>
          <div className="text-2xl font-bold mt-1 text-blue-600 dark:text-blue-400 tabular-nums">
            {overview?.findings_summary.low ?? 0}
          </div>
        </div>
        <div className="xf-surface rounded-xl p-4">
          <div className="text-[12px] text-[var(--text-secondary)]">涉及任务</div>
          <div className="text-2xl font-bold mt-1 tabular-nums">
            {overview?.findings_summary.tasks_count ?? 0}
          </div>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="xf-surface rounded-xl p-3 flex flex-wrap items-center justify-between gap-2.5">
        <div className="relative flex-1 min-w-[240px]">
          <Search className="h-3.5 w-3.5 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜索发现标题、任务名称、漏洞类型、FLAG{...}..."
            className="xf-input w-full rounded-md pl-8 pr-3 py-1.5 text-[12px]"
          />
        </div>
        <div className="flex items-center gap-2">
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="xf-input rounded-md px-2.5 py-1.5 text-[12px]"
          >
            <option value="">全部级别</option>
            <option value="high">高危</option>
            <option value="medium">中危</option>
            <option value="low">低危</option>
          </select>
          <select
            value={vulnTypeFilter}
            onChange={(e) => setVulnTypeFilter(e.target.value)}
            className="xf-input rounded-md px-2.5 py-1.5 text-[12px]"
          >
            <option value="">全部漏洞类型</option>
            {vulnTypes.map((vt) => (
              <option key={vt} value={vt}>
                {vt}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Findings Table */}
      <div className="xf-surface rounded-xl overflow-hidden">
        <table className="w-full text-left border-collapse text-[12px]">
          <thead>
            <tr className="border-b xf-border bg-[var(--bg-canvas)] text-[11px] font-medium text-[var(--text-secondary)]">
              <th className="py-2.5 px-4">级别</th>
              <th className="py-2.5 px-4">漏洞发现 & 验证摘要</th>
              <th className="py-2.5 px-4">漏洞类型</th>
              <th className="py-2.5 px-4">捕获 Flag / 目标端点</th>
              <th className="py-2.5 px-4">所属任务</th>
              <th className="py-2.5 px-4 text-right">独立验证 & 证据</th>
            </tr>
          </thead>
          <tbody className="divide-y xf-border">
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-10 text-center text-[var(--text-muted)]">
                  没有符合筛选条件的漏洞发现
                </td>
              </tr>
            ) : (
              filtered.map((f) => (
                <tr key={f.node_id} className="hover:bg-[var(--bg-subtle)]/40">
                  <td className="py-3 px-4 whitespace-nowrap">{renderSeverity(f.severity)}</td>
                  <td className="py-3 px-4 max-w-[340px]">
                    <div className="font-semibold text-[12.5px] flex items-center gap-1.5">
                      <ShieldAlert className="h-3.5 w-3.5 text-rose-500 shrink-0" />
                      <span className="truncate">{f.title}</span>
                    </div>
                    <div className="text-[11px] text-[var(--text-secondary)] line-clamp-2 mt-0.5">
                      {f.summary}
                    </div>
                  </td>
                  <td className="py-3 px-4 whitespace-nowrap">
                    <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-[var(--bg-subtle)] border xf-border">
                      {f.vuln_type}
                    </span>
                  </td>
                  <td className="py-3 px-4 max-w-[260px]">
                    {f.captured_flag ? (
                      <div className="font-mono text-[11px] text-emerald-600 dark:text-emerald-400 truncate">
                        {f.captured_flag}
                      </div>
                    ) : null}
                    <div className="font-mono text-[10.5px] text-[var(--text-muted)] truncate">
                      {f.url || '—'}
                    </div>
                  </td>
                  <td className="py-3 px-4 whitespace-nowrap">
                    <button
                      onClick={() => onOpenTask(f.task_id, 'findings')}
                      className="inline-flex items-center gap-1 text-[12px] font-medium text-[var(--accent-blue)] hover:underline cursor-pointer"
                    >
                      <span>{f.task_name}</span>
                      <ExternalLink className="h-3 w-3" />
                    </button>
                  </td>
                  <td className="py-3 px-4 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-2">
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10.5px] font-semibold bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
                        <CheckCircle2 className="h-3 w-3" />
                        {f.status === 'verified' ? '已独立验证' : f.status}
                      </span>
                      {f.evidence?.evidence_hashes?.[0] && (
                        <button
                          onClick={() => onOpenEvidence(f.evidence!.evidence_hashes[0])}
                          className="xf-btn-secondary inline-flex items-center gap-1 px-2 py-1 rounded text-[11px] font-mono cursor-pointer"
                        >
                          <FileCode2 className="h-3 w-3" />
                          <span>证据</span>
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
