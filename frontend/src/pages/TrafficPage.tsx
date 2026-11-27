import { useEffect, useMemo, useState } from 'react';
import {
  Download,
  ExternalLink,
  FileCode2,
  Lock,
  Pause,
  Play,
  Radio,
  RefreshCw,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react';
import { api } from '../lib/api';
import type { HttpTrafficItem, ProxyStatusItem } from '../types/api';

interface TrafficPageProps {
  onOpenTask: (taskId: string, initialTab?: string) => void;
  onOpenEvidence: (hash: string) => void;
}

export function TrafficPage({ onOpenTask, onOpenEvidence }: TrafficPageProps) {
  const [traffic, setTraffic] = useState<HttpTrafficItem[]>([]);
  const [proxyStatus, setProxyStatus] = useState<ProxyStatusItem | null>(null);
  const [loading, setLoading] = useState(false);
  const [hostFilter, setHostFilter] = useState('');
  const [methodFilter, setMethodFilter] = useState('');
  const [blockFilter, setBlockFilter] = useState<'all' | 'allowed' | 'blocked'>('all');
  const [query, setQuery] = useState('');
  const [selectedItem, setSelectedItem] = useState<HttpTrafficItem | null>(null);

  const load = async () => {
    setLoading(true);
    try {
      const [ov, pStat] = await Promise.all([api.globalOverview(), api.getProxyStatus()]);
      setTraffic(ov.traffic);
      setProxyStatus(pStat);
      if (!selectedItem && ov.traffic.length > 0) {
        setSelectedItem(ov.traffic[0]);
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const toggleRecording = async () => {
    if (!proxyStatus) return;
    const updated = await api.updateProxyStatus({
      recording_enabled: !proxyStatus.recording_enabled,
    });
    setProxyStatus(updated);
  };

  const hosts = useMemo(() => {
    const s = new Set<string>();
    for (const t of traffic) {
      if (t.host) s.add(t.host);
    }
    return Array.from(s);
  }, [traffic]);

  const filtered = useMemo(() => {
    return traffic.filter((t) => {
      if (hostFilter && t.host !== hostFilter) return false;
      if (methodFilter && t.method.toUpperCase() !== methodFilter) return false;
      if (blockFilter === 'blocked' && !t.blocked) return false;
      if (blockFilter === 'allowed' && t.blocked) return false;
      if (query.trim()) {
        const q = query.trim().toLowerCase();
        return (
          t.url.toLowerCase().includes(q) ||
          t.path.toLowerCase().includes(q) ||
          t.body_preview.toLowerCase().includes(q) ||
          t.rationale.toLowerCase().includes(q) ||
          (t.block_reason || '').toLowerCase().includes(q) ||
          t.task_name.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [traffic, hostFilter, methodFilter, blockFilter, query]);

  const blockedCount = traffic.filter((t) => t.blocked).length;

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[16px] font-semibold tracking-tight">流量</h1>
          <p className="text-[12px] text-[var(--text-secondary)]">
            全局录制代理（方案 B 全流量 HTTPS 明文解密）· 所有 HTTP/HTTPS 往来（含 DNS 反重绑定、Scope 范围复核、RPS 限流与违规阻断审计）
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Live Proxy Badge */}
          <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg border xf-border bg-[var(--bg-surface)] text-[12px]">
            <span
              className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-semibold ${
                proxyStatus?.egress_frozen
                  ? 'bg-rose-500/15 text-rose-500'
                  : proxyStatus?.recording_enabled
                    ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                    : 'bg-zinc-500/15 text-zinc-500'
              }`}
            >
              <Radio className="h-3 w-3 animate-pulse" />
              <span>
                {proxyStatus?.egress_frozen
                  ? '外发已冻结'
                  : proxyStatus?.recording_enabled
                    ? '录制中'
                    : '已暂停'}
              </span>
            </span>
            <span className="font-mono font-semibold">:{proxyStatus?.port ?? 8788}</span>
            <span className="text-[var(--text-muted)]">·</span>
            <span className="text-[var(--text-secondary)]">共 {filtered.length} 条</span>
            {proxyStatus && (
              <>
                <span className="text-[var(--text-muted)]">·</span>
                <span className="font-mono text-[11px] text-[var(--text-muted)]">
                  限速 {proxyStatus.max_rps_per_host} RPS
                </span>
              </>
            )}
            {proxyStatus?.mitm_https && (
              <>
                <span className="text-[var(--text-muted)]">·</span>
                <span className="inline-flex items-center gap-1 text-[11px] font-medium text-indigo-600 dark:text-indigo-400">
                  <Lock className="h-3 w-3" />
                  <span>HTTPS 明文解密 ({proxyStatus.https_decrypted_count ?? 0})</span>
                </span>
              </>
            )}
          </div>

          {proxyStatus?.ca_available && (
            <a
              href="/api/proxy/ca-cert"
              download="xterfusion_root_ca.pem"
              className="xf-btn-secondary inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md text-[12px]"
              title={`Root CA SHA-256: ${proxyStatus.ca_fingerprint_sha256 || ''}`}
            >
              <Download className="h-3.5 w-3.5" />
              <span>下载 Root CA</span>
            </a>
          )}

          <button
            onClick={toggleRecording}
            className="xf-btn-secondary inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md text-[12px] cursor-pointer"
          >
            {proxyStatus?.recording_enabled ? (
              <>
                <Pause className="h-3.5 w-3.5" />
                <span>暂停录制</span>
              </>
            ) : (
              <>
                <Play className="h-3.5 w-3.5" />
                <span>恢复录制</span>
              </>
            )}
          </button>

          <button
            onClick={load}
            className="xf-btn-secondary p-1.5 rounded-md cursor-pointer"
            title="刷新流量"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="xf-surface rounded-xl p-3 flex flex-wrap items-center gap-2.5">
        <select
          value={hostFilter}
          onChange={(e) => setHostFilter(e.target.value)}
          className="xf-input rounded-md px-2.5 py-1.5 text-[12px] font-mono"
        >
          <option value="">host... ({hosts.length})</option>
          {hosts.map((h) => (
            <option key={h} value={h}>
              {h}
            </option>
          ))}
        </select>

        <div className="relative flex-1 min-w-[220px]">
          <Search className="h-3.5 w-3.5 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜索全部 (URL / 方法 / 类型 / 状态码 / 阻断原因)..."
            className="xf-input w-full rounded-md pl-8 pr-3 py-1.5 text-[12px]"
          />
        </div>

        <select
          value={methodFilter}
          onChange={(e) => setMethodFilter(e.target.value)}
          className="xf-input rounded-md px-2.5 py-1.5 text-[12px] font-mono"
        >
          <option value="">全部方法</option>
          <option value="GET">GET</option>
          <option value="POST">POST</option>
          <option value="PUT">PUT</option>
          <option value="DELETE">DELETE</option>
        </select>

        <div className="inline-flex rounded-md border xf-border p-0.5 bg-[var(--bg-canvas)] text-[11.5px]">
          {(
            [
              { id: 'all', label: `全部 (${traffic.length})` },
              { id: 'allowed', label: '已放行' },
              { id: 'blocked', label: `代理阻断 (${blockedCount})` },
            ] as const
          ).map((f) => (
            <button
              key={f.id}
              onClick={() => setBlockFilter(f.id)}
              className={`px-2.5 py-1 rounded cursor-pointer ${
                blockFilter === f.id
                  ? 'bg-[var(--bg-surface)] font-semibold shadow-xs'
                  : 'text-[var(--text-secondary)]'
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>
      </div>

      {/* Split Layout: Traffic Table + Request/Response Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div
          className={`${
            selectedItem ? 'lg:col-span-7' : 'lg:col-span-12'
          } xf-surface rounded-xl overflow-hidden`}
        >
          <div className="max-h-[600px] overflow-y-auto">
            <table className="w-full text-left border-collapse text-[12px]">
              <thead className="sticky top-0 bg-[var(--bg-canvas)] border-b xf-border text-[11px] text-[var(--text-secondary)]">
                <tr>
                  <th className="py-2.5 px-3">时间</th>
                  <th className="py-2.5 px-3">host</th>
                  <th className="py-2.5 px-3">方法</th>
                  <th className="py-2.5 px-3">URL</th>
                  <th className="py-2.5 px-3">状态码</th>
                  <th className="py-2.5 px-3">content-type</th>
                  <th className="py-2.5 px-3 text-right">响应长度</th>
                </tr>
              </thead>
              <tbody className="divide-y xf-border font-mono text-[11.5px]">
                {filtered.length === 0 ? (
                  <tr>
                    <td
                      colSpan={7}
                      className="py-12 text-center font-sans text-[var(--text-muted)]"
                    >
                      暂无匹配的 HTTP/HTTPS 流量记录
                    </td>
                  </tr>
                ) : (
                  filtered.map((item) => {
                    const active = selectedItem?.action_id === item.action_id;
                    const isHttps = item.url.startsWith('https://');
                    return (
                      <tr
                        key={item.action_id}
                        onClick={() => setSelectedItem(item)}
                        className={`cursor-pointer transition-colors ${
                          item.blocked
                            ? active
                              ? 'bg-rose-500/15'
                              : 'bg-rose-500/5 hover:bg-rose-500/10'
                            : active
                              ? 'bg-[var(--accent-blue-soft)]'
                              : 'hover:bg-[var(--bg-subtle)]/50'
                        }`}
                      >
                        <td className="py-2 px-3 text-[var(--text-muted)] whitespace-nowrap">
                          {item.created_at.slice(11, 19)}
                        </td>
                        <td className="py-2 px-3 whitespace-nowrap">{item.host}</td>
                        <td className="py-2 px-3 whitespace-nowrap">
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                              item.blocked
                                ? 'bg-rose-500/20 text-rose-600 dark:text-rose-400'
                                : item.method === 'POST'
                                  ? 'bg-amber-500/15 text-amber-600 dark:text-amber-400'
                                  : 'bg-blue-500/15 text-blue-600 dark:text-blue-400'
                            }`}
                          >
                            {item.method}
                          </span>
                        </td>
                        <td className="py-2 px-3 max-w-[240px] truncate" title={item.url}>
                          {item.blocked && (
                            <span className="mr-1.5 px-1 py-0.2 rounded text-[9.5px] font-sans font-semibold bg-rose-500 text-white">
                              拦截
                            </span>
                          )}
                          {isHttps && (
                            <span className="mr-1.5 px-1 py-0.2 rounded text-[9.5px] font-sans font-semibold bg-indigo-500/15 text-indigo-600 dark:text-indigo-400">
                              TLS解密
                            </span>
                          )}
                          {item.url}
                        </td>
                        <td className="py-2 px-3 whitespace-nowrap">
                          <span
                            className={
                              item.blocked
                                ? 'text-rose-600 dark:text-rose-400 font-bold'
                                : item.status_code >= 200 && item.status_code < 300
                                  ? 'text-emerald-600 dark:text-emerald-400 font-semibold'
                                  : item.status_code >= 300 && item.status_code < 400
                                    ? 'text-blue-500 font-semibold'
                                    : 'text-amber-500 font-semibold'
                            }
                          >
                            {item.status_code || '—'}
                          </span>
                        </td>
                        <td className="py-2 px-3 max-w-[130px] truncate text-[var(--text-secondary)]">
                          {item.content_type.split(';')[0]}
                        </td>
                        <td className="py-2 px-3 text-right tabular-nums text-[var(--text-secondary)]">
                          {item.response_bytes >= 1024
                            ? `${(item.response_bytes / 1024).toFixed(1)} KB`
                            : `${item.response_bytes} B`}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right Traffic Inspector Pane */}
        {selectedItem && (
          <div className="lg:col-span-5 xf-surface rounded-xl flex flex-col overflow-hidden max-h-[600px]">
            <div className="px-4 py-3 border-b xf-border flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="font-mono text-[12px] font-semibold truncate">
                  {selectedItem.method} {selectedItem.url}
                </div>
                <div className="text-[11px] text-[var(--text-secondary)] flex items-center gap-2">
                  {selectedItem.task_id ? (
                    <button
                      onClick={() => onOpenTask(selectedItem.task_id, 'traffic')}
                      className="text-[var(--accent-blue)] hover:underline inline-flex items-center gap-1 cursor-pointer"
                    >
                      <span>{selectedItem.task_name}</span>
                      <ExternalLink className="h-3 w-3" />
                    </button>
                  ) : (
                    <span>{selectedItem.task_name}</span>
                  )}
                  <span>·</span>
                  <span className="font-mono">{selectedItem.duration_ms} ms</span>
                </div>
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                {selectedItem.evidence_hash && (
                  <button
                    onClick={() => onOpenEvidence(selectedItem.evidence_hash)}
                    className="xf-btn-secondary inline-flex items-center gap-1 px-2 py-1 rounded text-[11px] font-mono cursor-pointer"
                  >
                    <FileCode2 className="h-3 w-3" />
                    <span>SHA-256</span>
                  </button>
                )}
                <button
                  onClick={() => setSelectedItem(null)}
                  className="xf-btn-secondary p-1 rounded cursor-pointer"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>

            <div className="p-4 overflow-y-auto space-y-3 text-[12px]">
              {selectedItem.blocked && (
                <div className="p-3 rounded-lg border border-rose-500/40 bg-rose-500/10 text-rose-600 dark:text-rose-400 space-y-1">
                  <div className="font-semibold flex items-center gap-1.5">
                    <ShieldAlert className="h-4 w-4" />
                    <span>已被全局录制代理阻断 ({selectedItem.matched_rule_id})</span>
                  </div>
                  <div className="text-[11.5px]">{selectedItem.block_reason}</div>
                </div>
              )}

              {selectedItem.rationale && (
                <div className="p-2.5 rounded-lg bg-[var(--bg-canvas)] border xf-border">
                  <div className="text-[10.5px] font-medium text-[var(--text-muted)] uppercase">
                    Agent 调用说明 / 代理备注
                  </div>
                  <div className="mt-0.5 text-[12px]">{selectedItem.rationale}</div>
                </div>
              )}

              <div>
                <div className="text-[11px] font-semibold text-[var(--text-secondary)] mb-1">
                  请求参数与请求头
                </div>
                <pre className="p-2.5 rounded-lg border xf-border bg-[var(--bg-subtle)] font-mono text-[11px] overflow-x-auto whitespace-pre-wrap max-h-[160px]">
                  {JSON.stringify(selectedItem.request_params, null, 2)}
                </pre>
              </div>

              <div>
                <div className="text-[11px] font-semibold text-[var(--text-secondary)] mb-1">
                  响应报文预览 (HTTP {selectedItem.status_code} · {selectedItem.response_bytes} bytes)
                </div>
                <pre className="p-2.5 rounded-lg border xf-border bg-[var(--bg-subtle)] font-mono text-[11px] overflow-x-auto whitespace-pre-wrap max-h-[220px]">
                  {selectedItem.body_preview || '(Empty Body)'}
                </pre>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
