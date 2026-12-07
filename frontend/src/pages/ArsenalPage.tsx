import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Boxes,
  KeyRound,
  ListChecks,
  Plug,
  Plus,
  Radar,
  RefreshCw,
  ShieldAlert,
  Trash2,
  X,
} from 'lucide-react';
import { api } from '../lib/api';
import type {
  AsyncJobItem,
  McpPresetItem,
  McpServerItem,
  McpToolItem,
  OsintKeyItem,
  ToolAdapterItem,
  ToolAdapterListResponse,
} from '../types/api';
import { StatusBadge } from '../components/StatusBadge';

type ArsenalTab = 'adapters' | 'mcp' | 'jobs' | 'osint';

const errText = (err: unknown) => (err instanceof Error ? err.message : String(err));

const shortTime = (value?: string) =>
  value ? value.replace('T', ' ').replace('Z', '').slice(0, 19) : '—';

const asJsonText = (value: unknown) => {
  try {
    return JSON.stringify(value ?? {}, null, 2);
  } catch {
    return '{}';
  }
};

/** Parse a JSON object textarea; throws a Chinese message that is safe to show inline. */
function parseJsonObject(text: string, label: string): Record<string, unknown> {
  const trimmed = text.trim();
  if (!trimmed) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    throw new Error(`${label} 不是合法 JSON：${errText(err)}`);
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${label} 必须是 JSON 对象（{...}）`);
  }
  return parsed as Record<string, unknown>;
}

function parseJsonStringArray(text: string, label: string): string[] {
  const trimmed = text.trim();
  if (!trimmed) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    throw new Error(`${label} 不是合法 JSON：${errText(err)}`);
  }
  if (!Array.isArray(parsed)) {
    throw new Error(`${label} 必须是 JSON 数组（["a","b"]）`);
  }
  return parsed.map((item) => String(item));
}

function parseStringMap(text: string, label: string): Record<string, string> {
  const obj = parseJsonObject(text, label);
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(obj)) out[key] = String(value);
  return out;
}

function RiskBadge({ value }: { value: string }) {
  const level = (value || 'unknown').toLowerCase();
  const cls =
    level === 'critical' || level === 'high'
      ? 'bg-rose-500/15 text-rose-600 dark:text-rose-400'
      : level === 'medium'
        ? 'bg-amber-500/15 text-amber-600 dark:text-amber-400'
        : level === 'low'
          ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
          : 'bg-zinc-500/15 text-zinc-500';
  return (
    <span className={`px-2 py-0.5 rounded-full text-[10.5px] font-semibold ${cls}`}>
      {level.toUpperCase()}
    </span>
  );
}

function AvailabilityBadge({ adapter }: { adapter: ToolAdapterItem }) {
  if (adapter.available === 1) {
    return (
      <span className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
        可用{adapter.version ? ` · ${adapter.version}` : ''}
      </span>
    );
  }
  if (adapter.available === 0) {
    return (
      <span
        className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold bg-rose-500/15 text-rose-600 dark:text-rose-400"
        title={adapter.last_probe_error || undefined}
      >
        不可用
      </span>
    );
  }
  return (
    <span className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold bg-fuchsia-500/15 text-fuchsia-600 dark:text-fuchsia-400">
      未知
    </span>
  );
}

function TabButton({
  active,
  onClick,
  icon: Icon,
  label,
}: {
  active: boolean;
  onClick: () => void;
  icon: typeof Boxes;
  label: string;
}) {
  return (
    <button
      onClick={onClick}
      className={`px-3.5 py-2 text-[12.5px] font-medium border-b-2 cursor-pointer inline-flex items-center gap-1.5 ${
        active
          ? 'border-[var(--accent-blue)] text-[var(--text-primary)] font-semibold'
          : 'border-transparent text-[var(--text-secondary)]'
      }`}
    >
      <Icon className="h-3.5 w-3.5" />
      <span>{label}</span>
    </button>
  );
}

export function ArsenalPage() {
  const [subTab, setSubTab] = useState<ArsenalTab>('adapters');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const refreshRef = useRef<() => Promise<void>>(async () => undefined);

  // --- Adapters ---
  const [adapters, setAdapters] = useState<ToolAdapterItem[]>([]);
  const [adapterMeta, setAdapterMeta] = useState<ToolAdapterListResponse | null>(null);
  const [adapterSearch, setAdapterSearch] = useState('');
  const [adapterCategory, setAdapterCategory] = useState('');
  const [selectedAdapters, setSelectedAdapters] = useState<string[]>([]);
  const [probing, setProbing] = useState(false);

  // --- MCP ---
  const [servers, setServers] = useState<McpServerItem[]>([]);
  const [presets, setPresets] = useState<McpPresetItem[]>([]);
  const [mcpTools, setMcpTools] = useState<McpToolItem[]>([]);
  const [mcpServerFilter, setMcpServerFilter] = useState('');
  const [mcpBusyId, setMcpBusyId] = useState('');
  const [showServerForm, setShowServerForm] = useState(false);
  const [mcpPreset, setMcpPreset] = useState('');
  const [mcpName, setMcpName] = useState('');
  const [mcpTransport, setMcpTransport] = useState<'stdio' | 'http' | 'sse'>('stdio');
  const [mcpCommand, setMcpCommand] = useState('');
  const [mcpArgsText, setMcpArgsText] = useState('[]');
  const [mcpUrl, setMcpUrl] = useState('');
  const [mcpHeadersText, setMcpHeadersText] = useState('{}');
  const [mcpRisk, setMcpRisk] = useState('high');
  const [mcpDecision, setMcpDecision] = useState('ask');

  // --- Async jobs ---
  const [jobs, setJobs] = useState<AsyncJobItem[]>([]);
  const [jobTaskFilter, setJobTaskFilter] = useState('');
  const [jobBusyId, setJobBusyId] = useState('');

  // --- OSINT keys ---
  const [osintKeys, setOsintKeys] = useState<OsintKeyItem[]>([]);
  const [osintProvider, setOsintProvider] = useState('shodan');
  const [osintKey, setOsintKey] = useState('');
  const [osintRpm, setOsintRpm] = useState('30');

  const flash = (message: string) => {
    setNotice(message);
    setError('');
  };
  const fail = (err: unknown) => {
    setError(errText(err));
    setNotice('');
  };

  const loadAdapters = async () => {
    setLoading(true);
    try {
      const res = await api.listToolAdapters();
      setAdapters(res.adapters);
      setAdapterMeta(res);
    } catch (err) {
      setAdapters([]);
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  const loadMcp = async () => {
    setLoading(true);
    try {
      const [serverRes, toolRes, presetRes] = await Promise.all([
        api.listMcpServers(),
        api.listMcpTools(mcpServerFilter),
        api.listMcpPresets(),
      ]);
      setServers(serverRes.servers);
      setMcpTools(toolRes.tools);
      setPresets(presetRes.presets.length ? presetRes.presets : serverRes.presets);
    } catch (err) {
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  const loadJobs = async () => {
    setLoading(true);
    try {
      const res = await api.listAsyncJobs(jobTaskFilter.trim());
      setJobs(res.jobs);
    } catch (err) {
      setJobs([]);
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  const loadOsint = async () => {
    setLoading(true);
    try {
      const res = await api.listOsintKeys();
      setOsintKeys(res.providers);
    } catch (err) {
      setOsintKeys([]);
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    setError('');
    setNotice('');
    if (subTab === 'adapters') {
      refreshRef.current = loadAdapters;
      loadAdapters();
    } else if (subTab === 'mcp') {
      refreshRef.current = loadMcp;
      loadMcp();
    } else if (subTab === 'jobs') {
      refreshRef.current = loadJobs;
      loadJobs();
    } else {
      refreshRef.current = loadOsint;
      loadOsint();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [subTab]);

  const refresh = async () => {
    setError('');
    setNotice('');
    await refreshRef.current();
  };

  // ------------------------------------------------------------- adapters
  const categories = useMemo(() => {
    const set = new Set<string>();
    for (const row of adapters) if (row.category) set.add(row.category);
    return Array.from(set).sort();
  }, [adapters]);

  const visibleAdapters = useMemo(() => {
    const query = adapterSearch.trim().toLowerCase();
    return adapters.filter((row) => {
      if (adapterCategory && row.category !== adapterCategory) return false;
      if (!query) return true;
      return (
        row.adapter_name.toLowerCase().includes(query) ||
        row.display_name.toLowerCase().includes(query) ||
        row.binary.toLowerCase().includes(query) ||
        row.install_hint.toLowerCase().includes(query)
      );
    });
  }, [adapters, adapterCategory, adapterSearch]);

  const availableCount = useMemo(
    () => adapters.filter((row) => row.available === 1).length,
    [adapters],
  );
  const unknownCount = useMemo(
    () => adapters.filter((row) => row.available === null || row.available === undefined).length,
    [adapters],
  );

  const toggleAdapter = (name: string) => {
    setSelectedAdapters((prev) =>
      prev.includes(name) ? prev.filter((item) => item !== name) : [...prev, name],
    );
  };

  const handleProbe = async () => {
    const source = selectedAdapters.length
      ? selectedAdapters
      : visibleAdapters.map((row) => row.adapter_name);
    const names = source.slice(0, 10);
    if (!names.length) {
      fail(new Error('没有可探测的适配器（请先勾选或加载列表）'));
      return;
    }
    setProbing(true);
    setError('');
    setNotice('');
    try {
      const res = await api.probeToolAdapters(names);
      const okNames = Object.entries(res.results)
        .filter(([, value]) => value.available)
        .map(([name]) => name);
      const failedNames = Object.entries(res.results)
        .filter(([, value]) => !value.available)
        .map(([name]) => name);
      setNotice(
        `探测完成：共 ${res.probed} 个适配器，可用 ${okNames.length} 个${
          okNames.length ? `（${okNames.slice(0, 8).join(', ')}）` : ''
        }${failedNames.length ? `；不可用 ${failedNames.length} 个（${failedNames.slice(0, 8).join(', ')}）` : ''}`,
      );
      setSelectedAdapters([]);
      await loadAdapters();
    } catch (err) {
      fail(err);
    } finally {
      setProbing(false);
    }
  };

  // ------------------------------------------------------------- MCP
  const applyPreset = (presetKey: string) => {
    setMcpPreset(presetKey);
    const preset = presets.find((item) => item.preset === presetKey);
    if (!preset) return;
    setMcpName(preset.name || '');
    setMcpTransport(
      preset.transport === 'http' ? 'http' : preset.transport === 'sse' ? 'sse' : 'stdio',
    );
    setMcpCommand(preset.command || '');
    setMcpArgsText(asJsonText(preset.args || []));
    setMcpUrl(preset.url || '');
    setMcpHeadersText(asJsonText(preset.headers || {}));
    setMcpRisk(preset.risk_level || 'high');
    setMcpDecision(preset.default_decision || 'ask');
  };

  const resetServerForm = () => {
    setMcpPreset('');
    setMcpName('');
    setMcpTransport('stdio');
    setMcpCommand('');
    setMcpArgsText('[]');
    setMcpUrl('');
    setMcpHeadersText('{}');
    setMcpRisk('high');
    setMcpDecision('ask');
  };

  const handleAddServer = async () => {
    setError('');
    setNotice('');
    if (!mcpName.trim()) {
      fail(new Error('MCP 服务器名称不能为空'));
      return;
    }
    let args: string[] = [];
    let headers: Record<string, string> = {};
    try {
      args = parseJsonStringArray(mcpArgsText, 'args');
      headers = parseStringMap(mcpHeadersText, 'headers');
    } catch (err) {
      fail(err);
      return;
    }
    setLoading(true);
    try {
      const res = await api.addMcpServer({
        name: mcpName.trim(),
        transport: mcpTransport,
        command: mcpTransport === 'stdio' ? mcpCommand.trim() : '',
        args: mcpTransport === 'stdio' ? args : [],
        url: mcpTransport === 'stdio' ? '' : mcpUrl.trim(),
        headers: mcpTransport === 'stdio' ? {} : headers,
        risk_level: mcpRisk,
        default_decision: mcpDecision,
      });
      if (res.discover_error) {
        setError(`服务器已注册，但工具发现失败：${res.discover_error}`);
      } else {
        flash(`MCP 服务器「${res.server.name}」已注册，工具已发现`);
      }
      setShowServerForm(false);
      resetServerForm();
      await loadMcp();
    } catch (err) {
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  const mcpAction = async (
    server: McpServerItem,
    action: 'test' | 'refresh' | 'delete',
  ) => {
    if (action === 'delete' && !window.confirm(`确认删除 MCP 服务器「${server.name}」及其工具？`)) {
      return;
    }
    setMcpBusyId(server.server_id);
    setError('');
    setNotice('');
    try {
      if (action === 'test') {
        const res = await api.testMcpServer(server.server_id);
        if (res.ok) {
          flash(`测试通过：${server.name} 返回 ${res.tools} 个工具，耗时 ${res.latency_ms}ms`);
        } else {
          setError(`测试失败：${res.error || '未知错误'}`);
        }
      } else if (action === 'refresh') {
        const res = await api.refreshMcpServer(server.server_id);
        flash(`刷新完成：发现 ${res.discovered} 个工具，耗时 ${res.latency_ms}ms`);
      } else {
        await api.deleteMcpServer(server.server_id);
        flash(`已删除 MCP 服务器「${server.name}」`);
      }
      await loadMcp();
    } catch (err) {
      fail(err);
    } finally {
      setMcpBusyId('');
    }
  };

  const patchTool = async (
    tool: McpToolItem,
    patch: { enabled?: boolean; risk_level?: string; default_decision?: string },
  ) => {
    setError('');
    try {
      await api.updateMcpTool(tool.tool_name, patch);
      flash(`已更新 MCP 工具 ${tool.tool_name}`);
      await loadMcp();
    } catch (err) {
      fail(err);
    }
  };

  // ------------------------------------------------------------- jobs
  const handleCancelJob = async (job: AsyncJobItem) => {
    setJobBusyId(job.job_id);
    setError('');
    setNotice('');
    try {
      const res = await api.cancelAsyncJob(job.job_id);
      if (res.cancelled) {
        flash(`已取消异步任务 ${job.job_id}`);
      } else {
        setError(
          `未能取消 ${job.job_id}：${res.error || res.status || '任务已结束或正在执行'}`,
        );
      }
      await loadJobs();
    } catch (err) {
      fail(err);
    } finally {
      setJobBusyId('');
    }
  };

  // ------------------------------------------------------------- OSINT
  const handleSetOsintKey = async () => {
    setError('');
    setNotice('');
    if (!osintProvider.trim() || !osintKey.trim()) {
      fail(new Error('provider 与 key 均为必填'));
      return;
    }
    const rpm = Number.parseInt(osintRpm, 10);
    if (!Number.isFinite(rpm) || rpm <= 0) {
      fail(new Error('rpm 必须是正整数'));
      return;
    }
    setLoading(true);
    try {
      const res = await api.setOsintKey({ provider: osintProvider.trim(), key: osintKey.trim(), rpm });
      flash(`已保存 ${res.provider} 密钥：${res.masked}`);
      setOsintKey('');
      await loadOsint();
    } catch (err) {
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <Boxes className="h-5 w-5 text-indigo-500" />
          <div>
            <h1 className="text-[16px] font-semibold tracking-tight">武器库（Adapters / MCP / Jobs / OSINT）</h1>
            <p className="text-[12px] text-[var(--text-secondary)]">
              声明式工具适配器探活、MCP 联邦服务器与工具治理、异步任务队列与 OSINT 密钥保管库
            </p>
          </div>
        </div>
        <button
          onClick={refresh}
          className="xf-btn-secondary p-1.5 rounded-md cursor-pointer"
          title="刷新当前分区"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
        </button>
      </div>

      {/* Tab bar */}
      <div className="flex items-center gap-1 border-b xf-border flex-wrap">
        <TabButton
          active={subTab === 'adapters'}
          onClick={() => setSubTab('adapters')}
          icon={Radar}
          label="工具适配器"
        />
        <TabButton active={subTab === 'mcp'} onClick={() => setSubTab('mcp')} icon={Plug} label="MCP 联邦" />
        <TabButton
          active={subTab === 'jobs'}
          onClick={() => setSubTab('jobs')}
          icon={ListChecks}
          label="异步任务"
        />
        <TabButton
          active={subTab === 'osint'}
          onClick={() => setSubTab('osint')}
          icon={KeyRound}
          label="OSINT 密钥"
        />
      </div>

      {(error || notice) && (
        <div
          className={`p-2.5 rounded-md border text-[12px] flex items-start gap-2 ${
            error
              ? 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400'
              : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
          }`}
        >
          {error ? <ShieldAlert className="h-4 w-4 shrink-0" /> : <ListChecks className="h-4 w-4 shrink-0" />}
          <span className="break-all">{error || notice}</span>
        </div>
      )}

      {/* ---------------- Adapters ---------------- */}
      {subTab === 'adapters' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <input
              value={adapterSearch}
              onChange={(e) => setAdapterSearch(e.target.value)}
              placeholder="搜索 adapter / binary / install_hint..."
              className="xf-input rounded-md px-3 py-1.5 text-[12px] w-[260px]"
            />
            <select
              value={adapterCategory}
              onChange={(e) => setAdapterCategory(e.target.value)}
              className="xf-input rounded-md px-2.5 py-1.5 text-[12px]"
            >
              <option value="">全部分类 ({categories.length})</option>
              {categories.map((category) => (
                <option key={category} value={category}>
                  {category}
                </option>
              ))}
            </select>
            <div className="text-[11.5px] text-[var(--text-secondary)] font-mono">
              目录 {adapterMeta?.catalog_size ?? 0} · 已登记 {adapters.length} · 可用 {availableCount} · 未知 {unknownCount}
            </div>
            <div className="flex-1" />
            <button
              onClick={handleProbe}
              disabled={probing}
              className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer disabled:opacity-50"
            >
              <Radar className={`h-3.5 w-3.5 ${probing ? 'animate-spin' : ''}`} />
              <span>{probing ? '探测中…' : `探测（${Math.min(selectedAdapters.length || visibleAdapters.length, 10)}）`}</span>
            </button>
          </div>

          {adapterMeta?.image && (
            <div className="text-[11.5px] text-[var(--text-secondary)]">
              执行通道探针：{adapterMeta.image.channel || 'pentest'} ·{' '}
              {adapterMeta.image.available ? '可用' : '不可用'}
              {adapterMeta.image.server_version ? ` · ${adapterMeta.image.server_version}` : ''}
              {adapterMeta.image.details ? ` · ${adapterMeta.image.details}` : ''}
              {adapterMeta.sync && (
                <span className="ml-2 font-mono">
                  （spec sync: +{adapterMeta.sync.inserted} ~{adapterMeta.sync.updated} ={adapterMeta.sync.skipped}）
                </span>
              )}
            </div>
          )}
          {adapterMeta?.catalog_errors && adapterMeta.catalog_errors.length > 0 && (
            <div className="p-2 rounded-md border border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-400 text-[11.5px]">
              适配器目录加载告警：{adapterMeta.catalog_errors.join('；')}
            </div>
          )}

          <div className="xf-surface rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-[11.5px]">
                <thead>
                  <tr className="border-b xf-border bg-[var(--bg-subtle)]/50 text-[10.5px] text-[var(--text-muted)]">
                    <th className="px-2 py-2 w-8"></th>
                    <th className="text-left px-3 py-2 font-medium">适配器</th>
                    <th className="text-left px-3 py-2 font-medium">分类</th>
                    <th className="text-left px-3 py-2 font-medium">风险</th>
                    <th className="text-left px-3 py-2 font-medium">默认策略</th>
                    <th className="text-left px-3 py-2 font-medium">执行模式</th>
                    <th className="text-left px-3 py-2 font-medium">二进制</th>
                    <th className="text-left px-3 py-2 font-medium">可用性</th>
                    <th className="text-left px-3 py-2 font-medium">安装提示</th>
                  </tr>
                </thead>
                <tbody className="divide-y xf-border">
                  {visibleAdapters.length === 0 ? (
                    <tr>
                      <td colSpan={9} className="px-3 py-8 text-center text-[12px] text-[var(--text-muted)]">
                        {loading ? '加载中…' : '暂无适配器（后端目录可能为空）'}
                      </td>
                    </tr>
                  ) : (
                    visibleAdapters.map((adapter) => (
                      <tr key={adapter.adapter_name} className="hover:bg-[var(--bg-subtle)]/40">
                        <td className="px-2 py-1.5 text-center">
                          <input
                            type="checkbox"
                            checked={selectedAdapters.includes(adapter.adapter_name)}
                            onChange={() => toggleAdapter(adapter.adapter_name)}
                            aria-label={`选择 ${adapter.adapter_name}`}
                          />
                        </td>
                        <td className="px-3 py-1.5">
                          <div className="font-mono font-semibold">{adapter.adapter_name}</div>
                          <div className="text-[11px] text-[var(--text-secondary)]">{adapter.display_name}</div>
                        </td>
                        <td className="px-3 py-1.5 font-mono text-[var(--text-secondary)]">{adapter.category}</td>
                        <td className="px-3 py-1.5">
                          <RiskBadge value={adapter.risk_level} />
                        </td>
                        <td className="px-3 py-1.5">
                          <StatusBadge status={adapter.default_decision} size="xs" />
                        </td>
                        <td className="px-3 py-1.5 font-mono text-[var(--text-secondary)]">{adapter.execution_mode}</td>
                        <td className="px-3 py-1.5 font-mono text-[var(--text-secondary)]">{adapter.binary || '—'}</td>
                        <td className="px-3 py-1.5">
                          <AvailabilityBadge adapter={adapter} />
                          {adapter.last_probe_at && (
                            <div className="text-[10px] text-[var(--text-muted)] mt-0.5">
                              探测于 {shortTime(adapter.last_probe_at)}
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-1.5 text-[var(--text-secondary)] max-w-[260px]">
                          <span className="line-clamp-2" title={adapter.install_hint || ''}>
                            {adapter.install_hint || '—'}
                          </span>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
          <p className="text-[11px] text-[var(--text-muted)]">
            提示：勾选后点击「探测」最多一次探测 10 个；未勾选时探测当前可见列表前 10 个。探测结果会写回适配器可用性。
          </p>
        </div>
      )}

      {/* ---------------- MCP ---------------- */}
      {subTab === 'mcp' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <h2 className="text-[13.5px] font-semibold">MCP 联邦服务器（{servers.length}）</h2>
              <select
                value={mcpServerFilter}
                onChange={(e) => setMcpServerFilter(e.target.value)}
                className="xf-input rounded-md px-2 py-1 text-[11.5px]"
              >
                <option value="">工具过滤：全部服务器</option>
                {servers.map((server) => (
                  <option key={server.server_id} value={server.server_id}>
                    {server.name}
                  </option>
                ))}
              </select>
              <button
                onClick={() => loadMcp()}
                className="xf-btn-secondary px-2.5 py-1 rounded-md text-[11.5px] cursor-pointer"
              >
                刷新工具
              </button>
            </div>
            <button
              onClick={() => setShowServerForm((open) => !open)}
              className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>{showServerForm ? '收起表单' : '新增 MCP 服务器'}</span>
            </button>
          </div>

          {showServerForm && (
            <div className="xf-surface rounded-xl p-4 space-y-3 text-[12px]">
              <div className="flex items-center justify-between">
                <div className="font-semibold text-[13px]">注册 MCP 服务器</div>
                <button
                  onClick={() => {
                    setShowServerForm(false);
                    resetServerForm();
                  }}
                  className="xf-btn-secondary p-1 rounded cursor-pointer"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">预设快速填充</label>
                  <select
                    value={mcpPreset}
                    onChange={(e) => applyPreset(e.target.value)}
                    className="xf-input w-full rounded-md px-2.5 py-1.5"
                  >
                    <option value="">— 手动填写 —</option>
                    {presets.map((preset) => (
                      <option key={preset.preset} value={preset.preset}>
                        {preset.preset} · {preset.name}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">名称 *</label>
                  <input
                    value={mcpName}
                    onChange={(e) => setMcpName(e.target.value)}
                    placeholder="ScopeSentry"
                    className="xf-input w-full rounded-md px-2.5 py-1.5"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">传输方式</label>
                  <select
                    value={mcpTransport}
                    onChange={(e) => setMcpTransport(e.target.value as 'stdio' | 'http' | 'sse')}
                    className="xf-input w-full rounded-md px-2.5 py-1.5"
                  >
                    <option value="stdio">stdio</option>
                    <option value="http">http</option>
                    <option value="sse">sse</option>
                  </select>
                </div>
              </div>
              {mcpTransport !== 'stdio' ? (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-[11px] text-[var(--text-secondary)] mb-1">URL *</label>
                    <input
                      value={mcpUrl}
                      onChange={(e) => setMcpUrl(e.target.value)}
                      placeholder="http://127.0.0.1:8082/mcp"
                      className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] text-[var(--text-secondary)] mb-1">headers（JSON 对象）</label>
                    <textarea
                      value={mcpHeadersText}
                      onChange={(e) => setMcpHeadersText(e.target.value)}
                      rows={3}
                      className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono text-[11px]"
                    />
                  </div>
                </div>
              ) : (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-[11px] text-[var(--text-secondary)] mb-1">command *</label>
                    <input
                      value={mcpCommand}
                      onChange={(e) => setMcpCommand(e.target.value)}
                      placeholder="npx / node / python3"
                      className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] text-[var(--text-secondary)] mb-1">args（JSON 数组）</label>
                    <textarea
                      value={mcpArgsText}
                      onChange={(e) => setMcpArgsText(e.target.value)}
                      rows={3}
                      className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono text-[11px]"
                    />
                  </div>
                </div>
              )}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">风险等级</label>
                  <select
                    value={mcpRisk}
                    onChange={(e) => setMcpRisk(e.target.value)}
                    className="xf-input w-full rounded-md px-2.5 py-1.5"
                  >
                    {['low', 'medium', 'high', 'critical'].map((level) => (
                      <option key={level} value={level}>
                        {level}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">默认策略</label>
                  <select
                    value={mcpDecision}
                    onChange={(e) => setMcpDecision(e.target.value)}
                    className="xf-input w-full rounded-md px-2.5 py-1.5"
                  >
                    <option value="allow">allow</option>
                    <option value="ask">ask</option>
                    <option value="deny">deny</option>
                  </select>
                </div>
                <div className="col-span-2 flex items-end justify-end">
                  <button
                    onClick={handleAddServer}
                    disabled={loading}
                    className="xf-btn-primary px-3.5 py-1.5 rounded-md font-medium cursor-pointer disabled:opacity-50"
                  >
                    注册并发现工具
                  </button>
                </div>
              </div>
              <p className="text-[11px] text-[var(--text-muted)]">
                注册成功后会自动连接服务器并发现工具（discover）；失败时会回显错误但不影响服务器记录。
              </p>
            </div>
          )}

          <div className="xf-surface rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-[11.5px]">
                <thead>
                  <tr className="border-b xf-border bg-[var(--bg-subtle)]/50 text-[10.5px] text-[var(--text-muted)]">
                    <th className="text-left px-3 py-2 font-medium">服务器</th>
                    <th className="text-left px-3 py-2 font-medium">传输 / 命令</th>
                    <th className="text-left px-3 py-2 font-medium">风险 / 策略</th>
                    <th className="text-left px-3 py-2 font-medium">工具数</th>
                    <th className="text-left px-3 py-2 font-medium">状态</th>
                    <th className="text-left px-3 py-2 font-medium">最近发现</th>
                    <th className="text-right px-3 py-2 font-medium">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y xf-border">
                  {servers.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="px-3 py-8 text-center text-[12px] text-[var(--text-muted)]">
                        暂无 MCP 服务器，可使用上方预设快速注册 ScopeSentry / filesystem / browser。
                      </td>
                    </tr>
                  ) : (
                    servers.map((server) => (
                      <tr key={server.server_id} className="hover:bg-[var(--bg-subtle)]/40">
                        <td className="px-3 py-1.5">
                          <div className="font-semibold">{server.name}</div>
                          <div className="font-mono text-[10.5px] text-[var(--text-muted)]">{server.server_id}</div>
                        </td>
                        <td className="px-3 py-1.5 font-mono text-[11px] text-[var(--text-secondary)] max-w-[260px]">
                          <div>{server.transport}</div>
                          <div className="truncate" title={server.transport !== 'stdio' ? server.url : `${server.command} ${server.args.join(' ')}`}>
                            {server.transport !== 'stdio' ? server.url || '—' : `${server.command} ${server.args.join(' ')}` || '—'}
                          </div>
                        </td>
                        <td className="px-3 py-1.5">
                          <div className="flex items-center gap-1.5">
                            <RiskBadge value={server.risk_level} />
                            <StatusBadge status={server.default_decision} size="xs" />
                          </div>
                        </td>
                        <td className="px-3 py-1.5 font-mono tabular-nums">{server.tool_count ?? 0}</td>
                        <td className="px-3 py-1.5">
                          {server.last_status ? (
                            <StatusBadge status={server.last_status} size="xs" />
                          ) : (
                            <span className="text-[10.5px] text-[var(--text-muted)]">未探测</span>
                          )}
                          {server.last_error && (
                            <div className="text-[10px] text-rose-500 max-w-[220px] truncate" title={server.last_error}>
                              {server.last_error}
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-1.5 text-[10.5px] text-[var(--text-muted)]">{shortTime(server.last_discovered_at)}</td>
                        <td className="px-3 py-1.5">
                          <div className="flex items-center justify-end gap-1.5">
                            <button
                              onClick={() => mcpAction(server, 'test')}
                              disabled={mcpBusyId === server.server_id}
                              className="xf-btn-secondary px-2 py-0.5 rounded text-[11px] cursor-pointer disabled:opacity-50"
                            >
                              测试
                            </button>
                            <button
                              onClick={() => mcpAction(server, 'refresh')}
                              disabled={mcpBusyId === server.server_id}
                              className="xf-btn-secondary px-2 py-0.5 rounded text-[11px] cursor-pointer disabled:opacity-50"
                            >
                              刷新
                            </button>
                            <button
                              onClick={() => mcpAction(server, 'delete')}
                              disabled={mcpBusyId === server.server_id}
                              className="p-1 rounded hover:bg-rose-500/10 text-rose-500 cursor-pointer disabled:opacity-50"
                              title="删除服务器"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          <div className="flex items-center justify-between">
            <h2 className="text-[13.5px] font-semibold">MCP 工具治理（{mcpTools.length}）</h2>
            <span className="text-[11px] text-[var(--text-muted)]">
              修改 enabled / risk_level / default_decision 会同步写入工具规范
            </span>
          </div>
          <div className="xf-surface rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-[11.5px]">
                <thead>
                  <tr className="border-b xf-border bg-[var(--bg-subtle)]/50 text-[10.5px] text-[var(--text-muted)]">
                    <th className="text-left px-3 py-2 font-medium">tool_name</th>
                    <th className="text-left px-3 py-2 font-medium">所属服务器</th>
                    <th className="text-left px-3 py-2 font-medium">描述</th>
                    <th className="text-left px-3 py-2 font-medium">风险</th>
                    <th className="text-left px-3 py-2 font-medium">默认策略</th>
                    <th className="text-left px-3 py-2 font-medium">启用</th>
                  </tr>
                </thead>
                <tbody className="divide-y xf-border">
                  {mcpTools.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-3 py-8 text-center text-[12px] text-[var(--text-muted)]">
                        尚无已发现的 MCP 工具；注册服务器并刷新后会自动出现。
                      </td>
                    </tr>
                  ) : (
                    mcpTools.map((tool) => (
                      <tr key={tool.tool_name} className="hover:bg-[var(--bg-subtle)]/40">
                        <td className="px-3 py-1.5 font-mono font-medium">{tool.tool_name}</td>
                        <td className="px-3 py-1.5 text-[var(--text-secondary)]">{tool.server_name || tool.server_id}</td>
                        <td className="px-3 py-1.5 text-[var(--text-secondary)] max-w-[320px]">
                          <span className="line-clamp-2" title={tool.description}>
                            {tool.description || '—'}
                          </span>
                        </td>
                        <td className="px-3 py-1.5">
                          <select
                            value={tool.risk_level}
                            onChange={(e) => patchTool(tool, { risk_level: e.target.value })}
                            className="xf-input rounded px-2 py-0.5 text-[11px] font-mono"
                          >
                            {['low', 'medium', 'high', 'critical'].map((level) => (
                              <option key={level} value={level}>
                                {level}
                              </option>
                            ))}
                          </select>
                        </td>
                        <td className="px-3 py-1.5">
                          <select
                            value={tool.default_decision}
                            onChange={(e) => patchTool(tool, { default_decision: e.target.value })}
                            className="xf-input rounded px-2 py-0.5 text-[11px] font-mono"
                          >
                            <option value="allow">allow</option>
                            <option value="ask">ask</option>
                            <option value="deny">deny</option>
                          </select>
                        </td>
                        <td className="px-3 py-1.5">
                          <button
                            onClick={() => patchTool(tool, { enabled: !tool.enabled })}
                            className={`px-2.5 py-0.5 rounded-full text-[11px] font-medium cursor-pointer ${
                              tool.enabled
                                ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                                : 'bg-zinc-500/20 text-zinc-500'
                            }`}
                          >
                            {tool.enabled ? '已启用' : '已禁用'}
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* ---------------- Async jobs ---------------- */}
      {subTab === 'jobs' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <input
              value={jobTaskFilter}
              onChange={(e) => setJobTaskFilter(e.target.value)}
              placeholder="按 task_id 过滤（留空 = 最近 50 条）"
              className="xf-input rounded-md px-3 py-1.5 text-[12px] font-mono w-[320px]"
            />
            <button
              onClick={() => loadJobs()}
              className="xf-btn-secondary px-3 py-1.5 rounded-md text-[12px] cursor-pointer"
            >
              查询
            </button>
            <div className="text-[11.5px] text-[var(--text-muted)] font-mono">共 {jobs.length} 条</div>
          </div>
          <div className="xf-surface rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-[11.5px]">
                <thead>
                  <tr className="border-b xf-border bg-[var(--bg-subtle)]/50 text-[10.5px] text-[var(--text-muted)]">
                    <th className="text-left px-3 py-2 font-medium">job_id</th>
                    <th className="text-left px-3 py-2 font-medium">task_id</th>
                    <th className="text-left px-3 py-2 font-medium">工具 / 目标</th>
                    <th className="text-left px-3 py-2 font-medium">状态</th>
                    <th className="text-left px-3 py-2 font-medium">创建</th>
                    <th className="text-left px-3 py-2 font-medium">结束</th>
                    <th className="text-left px-3 py-2 font-medium">错误</th>
                    <th className="text-right px-3 py-2 font-medium">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y xf-border">
                  {jobs.length === 0 ? (
                    <tr>
                      <td colSpan={8} className="px-3 py-8 text-center text-[12px] text-[var(--text-muted)]">
                        暂无异步任务（Agent 通过 async 工具提交后会出现在这里）。
                      </td>
                    </tr>
                  ) : (
                    jobs.map((job) => (
                      <tr key={job.job_id} className="hover:bg-[var(--bg-subtle)]/40">
                        <td className="px-3 py-1.5 font-mono">{job.job_id}</td>
                        <td className="px-3 py-1.5 font-mono text-[var(--text-secondary)]">{job.task_id}</td>
                        <td className="px-3 py-1.5">
                          <div className="font-mono">{job.tool_name}</div>
                          <div className="text-[10.5px] text-[var(--text-muted)] truncate max-w-[220px]" title={job.target}>
                            {job.target || '—'}
                          </div>
                        </td>
                        <td className="px-3 py-1.5">
                          <StatusBadge status={job.status} size="xs" />
                          {job.exit_code !== null && job.exit_code !== undefined && (
                            <span className="ml-1.5 font-mono text-[10.5px] text-[var(--text-muted)]">exit {job.exit_code}</span>
                          )}
                        </td>
                        <td className="px-3 py-1.5 text-[10.5px] text-[var(--text-muted)]">{shortTime(job.created_at)}</td>
                        <td className="px-3 py-1.5 text-[10.5px] text-[var(--text-muted)]">{shortTime(job.finished_at)}</td>
                        <td className="px-3 py-1.5 text-rose-500 text-[10.5px] max-w-[220px]">
                          <span className="line-clamp-2" title={job.error}>
                            {job.error || '—'}
                          </span>
                        </td>
                        <td className="px-3 py-1.5 text-right">
                          <button
                            onClick={() => handleCancelJob(job)}
                            disabled={job.terminal || jobBusyId === job.job_id}
                            className="xf-btn-secondary px-2 py-0.5 rounded text-[11px] cursor-pointer disabled:opacity-40"
                          >
                            取消
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* ---------------- OSINT keys ---------------- */}
      {subTab === 'osint' && (
        <div className="space-y-4">
          <div className="xf-surface rounded-xl p-4 space-y-3 text-[12px]">
            <div className="font-semibold text-[13px]">设置 OSINT 提供方密钥（掩码存储）</div>
            <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">provider *</label>
                <input
                  value={osintProvider}
                  onChange={(e) => setOsintProvider(e.target.value)}
                  list="osint-providers"
                  placeholder="shodan / fofa / quake / zoomeye / virustotal"
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                />
                <datalist id="osint-providers">
                  {['shodan', 'fofa', 'quake', 'zoomeye', 'virustotal'].map((provider) => (
                    <option key={provider} value={provider} />
                  ))}
                </datalist>
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">key *</label>
                <input
                  type="password"
                  value={osintKey}
                  onChange={(e) => setOsintKey(e.target.value)}
                  placeholder="仅写入，不回显"
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">rpm（1-600）</label>
                <input
                  value={osintRpm}
                  onChange={(e) => setOsintRpm(e.target.value)}
                  inputMode="numeric"
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                />
              </div>
              <div className="flex items-end">
                <button
                  onClick={handleSetOsintKey}
                  disabled={loading}
                  className="xf-btn-primary px-3.5 py-1.5 rounded-md font-medium cursor-pointer disabled:opacity-50"
                >
                  保存密钥
                </button>
              </div>
            </div>
          </div>

          <div className="xf-surface rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-[11.5px]">
                <thead>
                  <tr className="border-b xf-border bg-[var(--bg-subtle)]/50 text-[10.5px] text-[var(--text-muted)]">
                    <th className="text-left px-3 py-2 font-medium">provider</th>
                    <th className="text-left px-3 py-2 font-medium">掩码密钥</th>
                    <th className="text-left px-3 py-2 font-medium">启用</th>
                    <th className="text-left px-3 py-2 font-medium">RPM</th>
                    <th className="text-left px-3 py-2 font-medium">更新时间</th>
                  </tr>
                </thead>
                <tbody className="divide-y xf-border">
                  {osintKeys.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="px-3 py-8 text-center text-[12px] text-[var(--text-muted)]">
                        尚未配置 OSINT 提供方密钥。
                      </td>
                    </tr>
                  ) : (
                    osintKeys.map((item) => (
                      <tr key={item.provider}>
                        <td className="px-3 py-1.5 font-mono font-semibold">{item.provider}</td>
                        <td className="px-3 py-1.5 font-mono text-[var(--text-secondary)]">{item.masked || '—'}</td>
                        <td className="px-3 py-1.5">
                          <span
                            className={`px-2 py-0.5 rounded-full text-[10.5px] font-semibold ${
                              item.enabled
                                ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                                : 'bg-zinc-500/15 text-zinc-500'
                            }`}
                          >
                            {item.enabled ? '已启用' : '已禁用'}
                          </span>
                        </td>
                        <td className="px-3 py-1.5 font-mono tabular-nums">{item.rpm}</td>
                        <td className="px-3 py-1.5 text-[10.5px] text-[var(--text-muted)]">{shortTime(item.updated_at)}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
