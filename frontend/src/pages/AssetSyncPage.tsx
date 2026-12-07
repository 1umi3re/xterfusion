import { useEffect, useState } from 'react';
import {
  CloudDownload,
  Database,
  FileUp,
  Globe,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  Trash2,
  Wand2,
  X,
} from 'lucide-react';
import { api } from '../lib/api';
import type {
  AssetCounts,
  AssetImportResult,
  AssetListItem,
  AssetSourceItem,
  EnrichStats,
  EnrichSubmitResult,
  ScopeSentrySyncResult,
} from '../types/api';

type SyncTab = 'sources' | 'import' | 'query' | 'sync';

const errText = (err: unknown) => (err instanceof Error ? err.message : String(err));

const shortTime = (value?: string) =>
  value ? value.replace('T', ' ').replace('Z', '').slice(0, 19) : '—';

const stringValue = (value: unknown): string => {
  if (value === null || value === undefined) return '—';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
};

/** Parse an optional JSON object textarea. Empty text => undefined. */
function parseOptionalJsonObject(
  text: string,
  label: string,
): Record<string, unknown> | undefined {
  const trimmed = text.trim();
  if (!trimmed) return undefined;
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

function parseCommaList(text: string): string[] {
  return text
    .split(/[,，\n]/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function TabButton({
  active,
  onClick,
  icon: Icon,
  label,
}: {
  active: boolean;
  onClick: () => void;
  icon: typeof Database;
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

export function AssetSyncPage() {
  const [subTab, setSubTab] = useState<SyncTab>('sources');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const [counts, setCounts] = useState<AssetCounts | null>(null);
  const [enrichStats, setEnrichStats] = useState<EnrichStats | null>(null);

  // Sources
  const [sources, setSources] = useState<AssetSourceItem[]>([]);
  const [showSourceForm, setShowSourceForm] = useState(false);
  const [sourceKind, setSourceKind] = useState('manual');
  const [sourceName, setSourceName] = useState('');
  const [sourceConfigText, setSourceConfigText] = useState('{}');

  // Import
  const [importText, setImportText] = useState('');
  const [importFormat, setImportFormat] = useState<'csv' | 'json'>('csv');
  const [importTaskId, setImportTaskId] = useState('');
  const [importSource, setImportSource] = useState('');
  const [importResult, setImportResult] = useState<AssetImportResult | null>(null);

  // DSL query
  const [dsl, setDsl] = useState('value contains corp');
  const [queryResult, setQueryResult] = useState<AssetListItem[]>([]);
  const [queryCount, setQueryCount] = useState<number | null>(null);
  const [queryBusy, setQueryBusy] = useState(false);

  // ScopeSentry sync
  const [scopeProjectId, setScopeProjectId] = useState('');
  const [scopeTypes, setScopeTypes] = useState('');
  const [syncResult, setSyncResult] = useState<ScopeSentrySyncResult | null>(null);
  const [syncError, setSyncError] = useState('');
  const [syncBusy, setSyncBusy] = useState(false);

  // Enrich
  const [enrichHost, setEnrichHost] = useState('');
  const [enrichAssetId, setEnrichAssetId] = useState('');
  const [enrichKind, setEnrichKind] = useState('auto');
  const [enrichScopeText, setEnrichScopeText] = useState('{}');
  const [enrichResult, setEnrichResult] = useState<EnrichSubmitResult | null>(null);
  const [enrichBusy, setEnrichBusy] = useState(false);

  const flash = (message: string) => {
    setNotice(message);
    setError('');
  };
  const fail = (err: unknown) => {
    setError(errText(err));
    setNotice('');
  };

  const loadCounts = async () => {
    try {
      setCounts(await api.getAssetCounts());
    } catch (err) {
      fail(err);
    }
  };

  const loadEnrichStats = async () => {
    try {
      setEnrichStats(await api.getEnrichStats());
    } catch (err) {
      fail(err);
    }
  };

  const loadSources = async () => {
    setLoading(true);
    try {
      const res = await api.listAssetSources();
      setSources(res.sources);
    } catch (err) {
      setSources([]);
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadCounts();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    setError('');
    setNotice('');
    if (subTab === 'sources') loadSources();
    else if (subTab === 'sync') {
      loadEnrichStats();
      loadCounts();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [subTab]);

  const refresh = async () => {
    setError('');
    setNotice('');
    await loadCounts();
    if (subTab === 'sources') await loadSources();
    if (subTab === 'sync') await loadEnrichStats();
  };

  // ------------------------------------------------------------- sources
  const handleAddSource = async () => {
    setError('');
    setNotice('');
    if (!sourceName.trim()) {
      fail(new Error('资产源名称不能为空'));
      return;
    }
    let config: Record<string, unknown>;
    try {
      config = parseOptionalJsonObject(sourceConfigText, 'config') ?? {};
    } catch (err) {
      fail(err);
      return;
    }
    setLoading(true);
    try {
      await api.addAssetSource({ kind: sourceKind.trim() || 'manual', name: sourceName.trim(), config });
      flash(`资产源「${sourceName.trim()}」已注册`);
      setSourceName('');
      setSourceConfigText('{}');
      setShowSourceForm(false);
      await loadSources();
    } catch (err) {
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  const handleToggleSource = async (source: AssetSourceItem) => {
    setError('');
    setNotice('');
    try {
      await api.updateAssetSource(source.source_id, { enabled: !source.enabled });
      flash(`资产源「${source.name}」已${source.enabled ? '停用' : '启用'}`);
      await loadSources();
    } catch (err) {
      fail(err);
    }
  };

  const handleDeleteSource = async (source: AssetSourceItem) => {
    if (!window.confirm(`确认删除资产源「${source.name || source.source_id}」？`)) return;
    setError('');
    setNotice('');
    try {
      await api.deleteAssetSource(source.source_id);
      flash(`已删除资产源 ${source.source_id}`);
      await loadSources();
    } catch (err) {
      fail(err);
    }
  };

  // ------------------------------------------------------------- import
  const handleImport = async () => {
    setError('');
    setNotice('');
    setImportResult(null);
    if (!importText.trim()) {
      fail(new Error('导入内容不能为空'));
      return;
    }
    setLoading(true);
    try {
      const res = await api.importAssets({
        text: importText,
        format: importFormat,
        task_id: importTaskId.trim(),
        source: importSource.trim(),
      });
      setImportResult(res);
      if (res.status === 'completed') {
        flash(`导入完成：成功 ${res.imported}，跳过 ${res.skipped}，失败 ${res.failed}`);
        await loadCounts();
      } else {
        setError(`导入失败：${res.error || res.status}`);
      }
    } catch (err) {
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  // ------------------------------------------------------------- query
  const handleQuery = async () => {
    setQueryBusy(true);
    setError('');
    setNotice('');
    try {
      const res = await api.queryAssets(dsl);
      setQueryResult(res.assets);
      setQueryCount(res.count);
      flash(`DSL 查询命中 ${res.count} 个资产`);
    } catch (err) {
      setQueryResult([]);
      setQueryCount(null);
      fail(err);
    } finally {
      setQueryBusy(false);
    }
  };

  // ------------------------------------------------------------- sync
  const handleScopeSentrySync = async () => {
    setSyncBusy(true);
    setError('');
    setNotice('');
    setSyncResult(null);
    setSyncError('');
    try {
      const res = await api.syncScopeSentry({
        project_id: scopeProjectId.trim(),
        types: parseCommaList(scopeTypes),
      });
      setSyncResult(res);
      flash(
        `ScopeSentry 同步完成：拉取 ${res.fetched ?? 0}，导入 ${res.imported}，失败 ${res.failed}${res.status !== 'completed' ? `（${res.status}）` : ''}`,
      );
      await loadCounts();
    } catch (err) {
      // 502/400 (e.g. MCP not configured) surfaces the backend message verbatim.
      setSyncError(errText(err));
      fail(err);
    } finally {
      setSyncBusy(false);
    }
  };

  const handleEnrich = async () => {
    setEnrichBusy(true);
    setError('');
    setNotice('');
    setEnrichResult(null);
    let scope: Record<string, unknown> | undefined;
    try {
      scope = parseOptionalJsonObject(enrichScopeText, 'scope');
    } catch (err) {
      setEnrichBusy(false);
      fail(err);
      return;
    }
    if (!enrichHost.trim() && !enrichAssetId.trim()) {
      setEnrichBusy(false);
      fail(new Error('host 与 asset_id 至少填写一个'));
      return;
    }
    try {
      const res = await api.enrichAsset({
        host: enrichHost.trim() || undefined,
        asset_id: enrichAssetId.trim() || undefined,
        kind: enrichKind,
        scope,
      });
      setEnrichResult(res);
      flash(`富化任务已提交：asset_id=${res.asset_id ?? '—'} accepted=${String(res.accepted ?? '—')}`);
      await loadEnrichStats();
    } catch (err) {
      fail(err);
    } finally {
      setEnrichBusy(false);
    }
  };

  const typeEntries = counts ? Object.entries(counts.by_type) : [];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <CloudDownload className="h-5 w-5 text-indigo-500" />
          <div>
            <h1 className="text-[16px] font-semibold tracking-tight">资产同步（Sources / Import / DSL / Enrich）</h1>
            <p className="text-[12px] text-[var(--text-secondary)]">
              外部资产源登记、CSV/JSON 批量导入、资产图 DSL 查询、ScopeSentry MCP 同步与 DNS/HTTP 富化
            </p>
          </div>
        </div>
        <button onClick={refresh} className="xf-btn-secondary p-1.5 rounded-md cursor-pointer" title="刷新">
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
        </button>
      </div>

      {/* Counts summary */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <div className="xf-surface rounded-xl p-3">
          <div className="text-[10.5px] uppercase tracking-wider text-[var(--text-muted)]">资产总数</div>
          <div className="text-[18px] font-semibold font-mono tabular-nums">{counts?.total ?? '—'}</div>
        </div>
        <div className="xf-surface rounded-xl p-3">
          <div className="text-[10.5px] uppercase tracking-wider text-[var(--text-muted)]">图版本</div>
          <div className="text-[18px] font-semibold font-mono tabular-nums">{counts?.asset_graph_version ?? '—'}</div>
        </div>
        <div className="xf-surface rounded-xl p-3 col-span-2">
          <div className="text-[10.5px] uppercase tracking-wider text-[var(--text-muted)] mb-1">按类型</div>
          <div className="flex flex-wrap gap-1.5">
            {typeEntries.length === 0 ? (
              <span className="text-[11.5px] text-[var(--text-muted)]">暂无资产</span>
            ) : (
              typeEntries.map(([type, count]) => (
                <span
                  key={type}
                  className="px-1.5 py-0.5 rounded text-[10.5px] font-mono bg-[var(--bg-canvas)] border xf-border"
                >
                  {type}: {count}
                </span>
              ))
            )}
          </div>
        </div>
      </div>

      <div className="flex items-center gap-1 border-b xf-border flex-wrap">
        <TabButton
          active={subTab === 'sources'}
          onClick={() => setSubTab('sources')}
          icon={Globe}
          label={`资产源 (${sources.length})`}
        />
        <TabButton active={subTab === 'import'} onClick={() => setSubTab('import')} icon={FileUp} label="批量导入" />
        <TabButton active={subTab === 'query'} onClick={() => setSubTab('query')} icon={Search} label="DSL 查询" />
        <TabButton active={subTab === 'sync'} onClick={() => setSubTab('sync')} icon={Wand2} label="同步与富化" />
      </div>

      {(error || notice) && (
        <div
          className={`p-2.5 rounded-md border text-[12px] flex items-start gap-2 ${
            error
              ? 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400'
              : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
          }`}
        >
          {error ? <ShieldAlert className="h-4 w-4 shrink-0" /> : <CloudDownload className="h-4 w-4 shrink-0" />}
          <span className="break-all">{error || notice}</span>
        </div>
      )}

      {/* ---------------- Sources ---------------- */}
      {subTab === 'sources' && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-[13.5px] font-semibold">资产导入源（{sources.length}）</h2>
            <button
              onClick={() => setShowSourceForm((open) => !open)}
              className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>{showSourceForm ? '收起表单' : '新增资产源'}</span>
            </button>
          </div>

          {showSourceForm && (
            <div className="xf-surface rounded-xl p-4 space-y-3 text-[12px]">
              <div className="flex items-center justify-between">
                <div className="font-semibold text-[13px]">注册资产源</div>
                <button
                  onClick={() => setShowSourceForm(false)}
                  className="xf-btn-secondary p-1 rounded cursor-pointer"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">kind *</label>
                  <input
                    value={sourceKind}
                    onChange={(e) => setSourceKind(e.target.value)}
                    list="asset-source-kinds"
                    className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                  />
                  <datalist id="asset-source-kinds">
                    {['manual', 'csv', 'json', 'scopesentry', 'cmdb', 'cloud'].map((kind) => (
                      <option key={kind} value={kind} />
                    ))}
                  </datalist>
                </div>
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">名称 *</label>
                  <input
                    value={sourceName}
                    onChange={(e) => setSourceName(e.target.value)}
                    placeholder="如：集团 CMDB 导出"
                    className="xf-input w-full rounded-md px-2.5 py-1.5"
                  />
                </div>
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">config（JSON 对象）</label>
                <textarea
                  value={sourceConfigText}
                  onChange={(e) => setSourceConfigText(e.target.value)}
                  rows={4}
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono text-[11px]"
                />
              </div>
              <div className="flex justify-end gap-2">
                <button
                  onClick={() => setShowSourceForm(false)}
                  className="xf-btn-secondary px-3 py-1.5 rounded-md cursor-pointer"
                >
                  取消
                </button>
                <button
                  onClick={handleAddSource}
                  disabled={loading}
                  className="xf-btn-primary px-3.5 py-1.5 rounded-md font-medium cursor-pointer disabled:opacity-50"
                >
                  注册资产源
                </button>
              </div>
            </div>
          )}

          <div className="xf-surface rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-[11.5px]">
                <thead>
                  <tr className="border-b xf-border bg-[var(--bg-subtle)]/50 text-[10.5px] text-[var(--text-muted)]">
                    <th className="text-left px-3 py-2 font-medium">source_id</th>
                    <th className="text-left px-3 py-2 font-medium">kind / 名称</th>
                    <th className="text-left px-3 py-2 font-medium">config（掩码）</th>
                    <th className="text-left px-3 py-2 font-medium">启用</th>
                    <th className="text-left px-3 py-2 font-medium">最近同步</th>
                    <th className="text-right px-3 py-2 font-medium">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y xf-border">
                  {sources.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-3 py-8 text-center text-[12px] text-[var(--text-muted)]">
                        {loading ? '加载中…' : '暂无资产源'}
                      </td>
                    </tr>
                  ) : (
                    sources.map((source) => (
                      <tr key={source.source_id} className="hover:bg-[var(--bg-subtle)]/40">
                        <td className="px-3 py-1.5 font-mono">{source.source_id}</td>
                        <td className="px-3 py-1.5">
                          <div className="font-mono text-[11px] text-[var(--text-secondary)]">{source.kind}</div>
                          <div className="font-medium">{source.name || '—'}</div>
                        </td>
                        <td className="px-3 py-1.5 font-mono text-[10.5px] text-[var(--text-secondary)] max-w-[320px]">
                          <span className="line-clamp-2" title={JSON.stringify(source.config)}>
                            {JSON.stringify(source.config)}
                          </span>
                        </td>
                        <td className="px-3 py-1.5">
                          <button
                            onClick={() => handleToggleSource(source)}
                            className={`px-2.5 py-0.5 rounded-full text-[11px] font-medium cursor-pointer ${
                              source.enabled
                                ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                                : 'bg-zinc-500/20 text-zinc-500'
                            }`}
                          >
                            {source.enabled ? '已启用' : '已停用'}
                          </button>
                        </td>
                        <td className="px-3 py-1.5 text-[10.5px] text-[var(--text-muted)]">{shortTime(source.last_sync)}</td>
                        <td className="px-3 py-1.5 text-right">
                          <button
                            onClick={() => handleDeleteSource(source)}
                            className="p-1 rounded hover:bg-rose-500/10 text-rose-500 cursor-pointer"
                            title="删除资产源"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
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

      {/* ---------------- Import ---------------- */}
      {subTab === 'import' && (
        <div className="space-y-3">
          <div className="xf-surface rounded-xl p-4 space-y-3 text-[12px]">
            <div className="font-semibold text-[13px]">CSV / JSON 批量导入资产图</div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">格式</label>
                <select
                  value={importFormat}
                  onChange={(e) => setImportFormat(e.target.value as 'csv' | 'json')}
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                >
                  <option value="csv">csv</option>
                  <option value="json">json</option>
                </select>
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">归属 task_id（可选）</label>
                <input
                  value={importTaskId}
                  onChange={(e) => setImportTaskId(e.target.value)}
                  placeholder="留空 = global"
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">来源 source（可选）</label>
                <input
                  value={importSource}
                  onChange={(e) => setImportSource(e.target.value)}
                  placeholder="manual / 资产源 id"
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                />
              </div>
            </div>
            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">导入内容 *</label>
              <textarea
                value={importText}
                onChange={(e) => setImportText(e.target.value)}
                rows={10}
                placeholder={
                  importFormat === 'csv'
                    ? 'host,ip,port,type\napp.corp.local,10.0.0.5,443,subdomain'
                    : '[{"host":"app.corp.local","ip":"10.0.0.5","port":443,"type":"subdomain"}]'
                }
                className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono text-[11.5px]"
              />
            </div>
            <div className="flex justify-end">
              <button
                onClick={handleImport}
                disabled={loading}
                className="xf-btn-primary inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md font-medium cursor-pointer disabled:opacity-50"
              >
                <FileUp className="h-3.5 w-3.5" />
                <span>导入资产</span>
              </button>
            </div>
          </div>

          {importResult && (
            <div className="xf-surface rounded-xl p-4 space-y-2 text-[12px]">
              <div className="flex items-center gap-2">
                <span className="font-semibold">导入结果</span>
                <span className="font-mono text-[11px] text-[var(--text-muted)]">{importResult.run_id}</span>
              </div>
              <div className="grid grid-cols-2 md:grid-cols-5 gap-2 font-mono text-[11.5px]">
                <div className="p-2 rounded border xf-border bg-[var(--bg-canvas)]">status: {importResult.status}</div>
                <div className="p-2 rounded border xf-border bg-[var(--bg-canvas)]">imported: {importResult.imported}</div>
                <div className="p-2 rounded border xf-border bg-[var(--bg-canvas)]">skipped: {importResult.skipped}</div>
                <div className="p-2 rounded border xf-border bg-[var(--bg-canvas)]">failed: {importResult.failed}</div>
                <div className="p-2 rounded border xf-border bg-[var(--bg-canvas)]">graph: v{importResult.asset_graph_version}</div>
              </div>
              {importResult.error && (
                <div className="text-rose-500 break-all">error: {importResult.error}</div>
              )}
              {importResult.errors && importResult.errors.length > 0 && (
                <div className="space-y-1 max-h-[200px] overflow-y-auto">
                  {importResult.errors.map((item, index) => (
                    <div key={index} className="font-mono text-[10.5px] text-amber-600 dark:text-amber-400">
                      {stringValue(item)}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* ---------------- DSL query ---------------- */}
      {subTab === 'query' && (
        <div className="space-y-3">
          <div className="xf-surface rounded-xl p-3 flex flex-wrap items-center gap-2">
            <input
              value={dsl}
              onChange={(e) => setDsl(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') handleQuery();
              }}
              placeholder='DSL 示例：value contains corp / type = subdomain and port = 443'
              className="xf-input rounded-md px-3 py-1.5 text-[12px] font-mono flex-1 min-w-[300px]"
            />
            <button
              onClick={handleQuery}
              disabled={queryBusy}
              className="xf-btn-primary inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md text-[12px] font-medium cursor-pointer disabled:opacity-50"
            >
              <Search className="h-3.5 w-3.5" />
              <span>{queryBusy ? '查询中…' : '执行查询'}</span>
            </button>
            <span className="text-[11.5px] text-[var(--text-muted)] font-mono">
              {queryCount === null ? '未查询' : `命中 ${queryCount}`}
            </span>
          </div>

          <div className="xf-surface rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-[11.5px]">
                <thead>
                  <tr className="border-b xf-border bg-[var(--bg-subtle)]/50 text-[10.5px] text-[var(--text-muted)]">
                    <th className="text-left px-3 py-2 font-medium">display_value</th>
                    <th className="text-left px-3 py-2 font-medium">type</th>
                    <th className="text-left px-3 py-2 font-medium">canonical_key</th>
                    <th className="text-left px-3 py-2 font-medium">origins</th>
                    <th className="text-left px-3 py-2 font-medium">owner</th>
                    <th className="text-left px-3 py-2 font-medium">attributes</th>
                    <th className="text-right px-3 py-2 font-medium">version</th>
                  </tr>
                </thead>
                <tbody className="divide-y xf-border">
                  {queryResult.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="px-3 py-8 text-center text-[12px] text-[var(--text-muted)]">
                        暂无结果，输入 DSL 后点击「执行查询」
                      </td>
                    </tr>
                  ) : (
                    queryResult.map((asset) => (
                      <tr key={asset.asset_id} className="hover:bg-[var(--bg-subtle)]/40">
                        <td className="px-3 py-1.5 font-mono font-medium">{asset.display_value}</td>
                        <td className="px-3 py-1.5 font-mono text-[var(--text-secondary)]">{asset.asset_type}</td>
                        <td className="px-3 py-1.5 font-mono text-[10.5px] text-[var(--text-muted)]">{asset.canonical_key}</td>
                        <td className="px-3 py-1.5 text-[10.5px] text-[var(--text-secondary)]">
                          <span className="line-clamp-1" title={(asset.origins || []).join(', ')}>
                            {(asset.origins || []).join(', ') || '—'}
                          </span>
                        </td>
                        <td className="px-3 py-1.5 text-[var(--text-secondary)]">{asset.owner || '—'}</td>
                        <td className="px-3 py-1.5 font-mono text-[10.5px] text-[var(--text-muted)] max-w-[240px]">
                          <span className="line-clamp-1" title={JSON.stringify(asset.attributes)}>
                            {JSON.stringify(asset.attributes)}
                          </span>
                        </td>
                        <td className="px-3 py-1.5 text-right font-mono tabular-nums">{asset.version}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* ---------------- Sync + Enrich ---------------- */}
      {subTab === 'sync' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {/* ScopeSentry */}
          <div className="xf-surface rounded-xl p-4 space-y-3 text-[12px]">
            <div className="font-semibold text-[13px]">ScopeSentry 资产同步（经 MCP）</div>
            <p className="text-[11px] text-[var(--text-muted)]">
              从已注册的 ScopeSentry MCP 服务器拉取资产并写入资产图；未配置服务器或远端失败时会回显后端错误。
            </p>
            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">project_id（留空 = 枚举全部项目）</label>
              <input
                value={scopeProjectId}
                onChange={(e) => setScopeProjectId(e.target.value)}
                placeholder="project id"
                className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
              />
            </div>
            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">资产类型过滤（逗号分隔，留空 = 全部）</label>
              <input
                value={scopeTypes}
                onChange={(e) => setScopeTypes(e.target.value)}
                placeholder="domain, subdomain, ip, endpoint"
                className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
              />
            </div>
            <div className="flex justify-end">
              <button
                onClick={handleScopeSentrySync}
                disabled={syncBusy}
                className="xf-btn-primary inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md font-medium cursor-pointer disabled:opacity-50"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${syncBusy ? 'animate-spin' : ''}`} />
                <span>{syncBusy ? '同步中…' : '开始同步'}</span>
              </button>
            </div>
            {syncError && (
              <div className="p-2 rounded-lg border border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400 text-[11px] break-all">
                ScopeSentry 同步失败：{syncError}
              </div>
            )}
            {syncResult && (
              <div className="p-2.5 rounded-lg border xf-border bg-[var(--bg-canvas)] space-y-1 font-mono text-[10.5px]">
                <div>
                  status: {syncResult.status} · fetched: {syncResult.fetched ?? 0} · imported: {syncResult.imported} · skipped:{' '}
                  {syncResult.skipped} · failed: {syncResult.failed}
                </div>
                {syncResult.projects && syncResult.projects.length > 0 && (
                  <div className="break-all">projects: {syncResult.projects.join(', ')}</div>
                )}
                {syncResult.by_type && Object.keys(syncResult.by_type).length > 0 && (
                  <div className="break-all">by_type: {JSON.stringify(syncResult.by_type)}</div>
                )}
                {syncResult.error && <div className="text-rose-500 break-all">error: {syncResult.error}</div>}
                {(syncResult.warnings || []).slice(0, 5).map((warning, index) => (
                  <div key={index} className="text-amber-600 dark:text-amber-400 break-all">
                    warning: {stringValue(warning)}
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Enrich */}
          <div className="xf-surface rounded-xl p-4 space-y-3 text-[12px]">
            <div className="font-semibold text-[13px]">资产富化（DNS / HTTP）</div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">host（按 canonical key 查找）</label>
                <input
                  value={enrichHost}
                  onChange={(e) => setEnrichHost(e.target.value)}
                  placeholder="app.corp.local"
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">asset_id（优先使用）</label>
                <input
                  value={enrichAssetId}
                  onChange={(e) => setEnrichAssetId(e.target.value)}
                  placeholder="asset_xxx"
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                />
              </div>
            </div>
            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">富化类型 kind</label>
              <select
                value={enrichKind}
                onChange={(e) => setEnrichKind(e.target.value)}
                className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
              >
                <option value="auto">auto（按资产类型自动选择）</option>
                <option value="dns">dns</option>
                <option value="http">http</option>
              </select>
            </div>
            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                scope（JSON 对象，可选；HTTP 富化需在授权范围内）
              </label>
              <textarea
                value={enrichScopeText}
                onChange={(e) => setEnrichScopeText(e.target.value)}
                rows={3}
                className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono text-[11px]"
              />
            </div>
            <div className="flex justify-end">
              <button
                onClick={handleEnrich}
                disabled={enrichBusy}
                className="xf-btn-primary inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md font-medium cursor-pointer disabled:opacity-50"
              >
                <Wand2 className="h-3.5 w-3.5" />
                <span>{enrichBusy ? '提交中…' : '提交富化'}</span>
              </button>
            </div>
            {enrichResult && (
              <div className="p-2.5 rounded-lg border xf-border bg-[var(--bg-canvas)] font-mono text-[10.5px] space-y-1">
                <div>
                  asset_id: {enrichResult.asset_id ?? '—'} · accepted: {String(enrichResult.accepted ?? '—')}
                </div>
                {Object.entries(enrichResult)
                  .filter(([key]) => key !== 'asset_id' && key !== 'accepted' && key !== 'errors')
                  .map(([key, value]) => (
                    <div key={key} className="break-all">
                      {key}: {stringValue(value)}
                    </div>
                  ))}
                {Array.isArray(enrichResult.errors) &&
                  (enrichResult.errors as unknown[]).slice(-3).map((item, index) => (
                    <div key={index} className="text-amber-600 dark:text-amber-400 break-all">
                      error: {stringValue(item)}
                    </div>
                  ))}
              </div>
            )}
          </div>

          {/* Enrich stats */}
          <div className="xf-surface rounded-xl p-4 space-y-2 lg:col-span-2">
            <div className="flex items-center gap-2">
              <span className="font-semibold text-[13px]">富化引擎统计</span>
              <button
                onClick={loadEnrichStats}
                className="xf-btn-secondary px-2 py-0.5 rounded text-[11px] cursor-pointer"
              >
                刷新
              </button>
            </div>
            {enrichStats ? (
              <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-[11px] font-mono">
                {Object.entries(enrichStats)
                  .filter(([key]) => key !== 'errors')
                  .map(([key, value]) => (
                    <div key={key} className="p-1.5 rounded border xf-border bg-[var(--bg-canvas)] break-all">
                      <span className="text-[var(--text-muted)]">{key}: </span>
                      {stringValue(value)}
                    </div>
                  ))}
              </div>
            ) : (
              <div className="text-[11.5px] text-[var(--text-muted)]">暂无统计数据</div>
            )}
            {enrichStats && Array.isArray(enrichStats.errors) && (enrichStats.errors as unknown[]).length > 0 && (
              <div className="mt-2 space-y-1 max-h-[120px] overflow-y-auto">
                {(enrichStats.errors as unknown[]).slice(-5).map((item, index) => (
                  <div key={index} className="font-mono text-[10.5px] text-rose-500 break-all">
                    {stringValue(item)}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
