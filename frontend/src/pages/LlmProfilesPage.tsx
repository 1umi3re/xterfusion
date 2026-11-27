import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  Cpu,
  PlugZap,
  Plus,
  RefreshCw,
  Save,
  Trash2,
  Zap,
} from 'lucide-react';
import { api } from '../lib/api';
import type {
  LlmProfileItem,
  LlmProfileTestResult,
  LlmRuntimeStatus,
} from '../types/api';

const PROVIDER_FORMATS = [
  { value: 'openai', label: 'OpenAI Chat Completions' },
  { value: 'anthropic', label: 'Anthropic Messages' },
  { value: 'openai_responses', label: 'OpenAI Responses API' },
];

function sourceLabel(source?: string): string {
  if (!source) return '未知';
  if (source === 'profile') return 'Web Console 激活 Profile';
  if (source.startsWith('env:')) return `环境变量 (${source.slice(4)})`;
  if (source === 'deterministic') return '确定性离线引擎（未接入真实 LLM）';
  if (source === 'override') return '代码注入 Provider';
  return source;
}

function keySourceLabel(source?: string): string {
  if (!source) return '—';
  if (source === 'profile') return 'Profile 内已保存密钥';
  if (source.startsWith('env:')) return `环境变量 ${source.slice(4)}`;
  if (source === 'repo:.config') return '仓库 .config 本地令牌';
  return '未配置';
}

function RuntimePanel({
  runtime,
  onReload,
  reloading,
}: {
  runtime: LlmRuntimeStatus | null;
  onReload: () => void;
  reloading: boolean;
}) {
  if (!runtime) {
    return (
      <div className="xf-surface rounded-xl p-4 text-[12px] text-[var(--text-muted)]">
        正在读取运行时 LLM 绑定状态…
      </div>
    );
  }
  const bound = Boolean(runtime.runtime_bound) || (runtime.source === 'profile' && !runtime.is_deterministic);
  const tone = bound
    ? 'border-emerald-500/40 bg-emerald-500/8'
    : runtime.is_deterministic
      ? 'border-amber-500/40 bg-amber-500/10'
      : 'border-rose-500/40 bg-rose-500/10';
  const badge = bound ? (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10.5px] font-semibold bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
      <Check className="h-3 w-3" /> 运行时已生效
    </span>
  ) : runtime.is_deterministic ? (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10.5px] font-semibold bg-amber-500/15 text-amber-600 dark:text-amber-400">
      <AlertTriangle className="h-3 w-3" /> 回退：确定性离线引擎
    </span>
  ) : (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10.5px] font-semibold bg-rose-500/15 text-rose-500">
      <AlertTriangle className="h-3 w-3" /> 未绑定
    </span>
  );

  const cells: Array<[string, string]> = [
    ['生效来源', sourceLabel(runtime.source)],
    ['Provider 类', runtime.provider_class || '—'],
    ['接口格式', runtime.provider_format_label || runtime.provider_format || '—'],
    ['模型', runtime.model_id || '—'],
    ['Base URL', runtime.api_base || '—'],
    ['密钥来源', keySourceLabel(runtime.key_source)],
    [
      'Thinking',
      `${runtime.thinking_mode || '—'}${runtime.thinking_effort ? ` / ${runtime.thinking_effort}` : ''}`,
    ],
    [
      '限速 RPS/RPM',
      `${runtime.rate_limit_rps ?? 0} / ${runtime.rate_limit_rpm ?? 0}`,
    ],
    ['上下文窗口', runtime.context_window_k ? `${runtime.context_window_k}K` : '—'],
    ['生效时间', runtime.applied_at || '—'],
  ];

  return (
    <div className={`rounded-xl border p-4 space-y-3 ${tone}`}>
      <div className="flex items-center justify-between gap-3 flex-wrap">
        <div className="flex items-center gap-2">
          <Activity className="h-4 w-4 text-indigo-500" />
          <span className="text-[13px] font-semibold">运行时 LLM 绑定</span>
          {badge}
        </div>
        <button
          onClick={onReload}
          disabled={reloading}
          className="xf-btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-[11.5px] cursor-pointer"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${reloading ? 'animate-spin' : ''}`} />
          <span>重新加载运行时</span>
        </button>
      </div>
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-5 gap-x-4 gap-y-2 text-[11px]">
        {cells.map(([label, value]) => (
          <div key={label} className="min-w-0">
            <div className="text-[10px] uppercase tracking-wide text-[var(--text-muted)]">{label}</div>
            <div className="font-mono truncate" title={value}>
              {value}
            </div>
          </div>
        ))}
      </div>
      {runtime.error && (
        <div className="text-[11.5px] text-amber-600 dark:text-amber-400 flex items-start gap-1.5">
          <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" />
          <span>{runtime.error}</span>
        </div>
      )}
    </div>
  );
}

export function LlmProfilesPage() {
  const [profiles, setProfiles] = useState<LlmProfileItem[]>([]);
  const [runtime, setRuntime] = useState<LlmRuntimeStatus | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [form, setForm] = useState<Partial<LlmProfileItem>>({});
  const [apiKeyInput, setApiKeyInput] = useState('');
  const [apiKeyDirty, setApiKeyDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [reloading, setReloading] = useState(false);
  const [testResult, setTestResult] = useState<LlmProfileTestResult | null>(null);
  const [toast, setToast] = useState('');
  const [error, setError] = useState('');

  const selected = useMemo(
    () => profiles.find((p) => p.profile_id === selectedId) ?? null,
    [profiles, selectedId],
  );

  const flash = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(''), 1800);
  };

  const load = useCallback(async () => {
    const res = await api.listLlmProfiles();
    setProfiles(res.profiles);
    setRuntime(res.runtime);
    setSelectedId((prev) => {
      if (prev && res.profiles.some((p) => p.profile_id === prev)) return prev;
      return (res.profiles.find((p) => p.is_active) ?? res.profiles[0])?.profile_id ?? null;
    });
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  useEffect(() => {
    if (!selected) return;
    setForm({ ...selected });
    setApiKeyInput('');
    setApiKeyDirty(false);
    setTestResult(null);
  }, [selected?.profile_id]);

  const handleSelect = (p: LlmProfileItem) => {
    setSelectedId(p.profile_id);
    setForm({ ...p });
    setApiKeyInput('');
    setApiKeyDirty(false);
    setTestResult(null);
  };

  const buildPayload = (): Record<string, unknown> => {
    const payload: Record<string, unknown> = {
      name: form.name,
      provider_format: form.provider_format,
      model_id: form.model_id,
      base_url: form.base_url,
      proxy_url: form.proxy_url,
      rate_limit_rps: Number(form.rate_limit_rps ?? 0),
      rate_limit_rpm: Number(form.rate_limit_rpm ?? 0),
      context_window_k: Number(form.context_window_k ?? 200),
      thinking_mode: form.thinking_mode,
      thinking_effort: form.thinking_effort,
    };
    if (apiKeyDirty && apiKeyInput.trim()) payload.api_key = apiKeyInput.trim();
    return payload;
  };

  const persist = async (activate = false): Promise<LlmRuntimeStatus | null> => {
    if (!selectedId) return null;
    setSaving(true);
    setError('');
    try {
      const payload = buildPayload();
      if (activate) payload.is_active = true;
      const res = await api.updateLlmProfile(selectedId, payload);
      if (res.runtime) setRuntime(res.runtime);
      setApiKeyInput('');
      setApiKeyDirty(false);
      await load();
      flash(activate ? '已保存并应用到运行时' : '已保存');
      return res.runtime;
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      return null;
    } finally {
      setSaving(false);
    }
  };

  const handleCreate = async () => {
    setError('');
    try {
      const res = await api.createLlmProfile({
        name: `自定义 LLM 配置 #${profiles.length + 1}`,
        provider_format: 'openai',
        model_id: 'deepseek/deepseek-v4.1-flash',
        base_url: 'https://zenmux.ai/api/v1',
        proxy_url: '',
        api_key: '',
        rate_limit_rps: 0,
        rate_limit_rpm: 60,
        context_window_k: 200,
        thinking_mode: 'enabled',
        thinking_effort: 'medium',
        is_active: false,
      });
      const listRes = await api.listLlmProfiles();
      setProfiles(listRes.profiles);
      setRuntime(listRes.runtime);
      setSelectedId(res.profile_id);
      flash('已新建配置');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleTest = async () => {
    if (!selectedId) return;
    setTesting(true);
    setError('');
    setTestResult(null);
    try {
      // Persist first so the test exercises exactly what the runtime will use.
      await persist(false);
      const res = await api.testLlmProfile(selectedId);
      setTestResult(res);
      await load();
    } catch (err) {
      setTestResult({
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setTesting(false);
    }
  };

  const handleActivate = async (profileId: string) => {
    setError('');
    try {
      const res = await api.applyLlmProfile(profileId);
      if (res.runtime) setRuntime(res.runtime);
      await load();
      flash('已激活并应用到运行时');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleReloadRuntime = async () => {
    setReloading(true);
    setError('');
    try {
      const active = profiles.find((p) => p.is_active);
      if (active) {
        const res = await api.applyLlmProfile(active.profile_id);
        if (res.runtime) setRuntime(res.runtime);
      }
      const res = await api.listLlmProfiles();
      setProfiles(res.profiles);
      setRuntime(res.runtime);
      flash('运行时已重新加载');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setReloading(false);
    }
  };

  const handleDelete = async (profileId: string) => {
    setError('');
    try {
      const res = await api.deleteLlmProfile(profileId);
      if (res.runtime) setRuntime(res.runtime);
      setSelectedId(null);
      await load();
      flash('已删除配置');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-[16px] font-semibold tracking-tight">LLM 配置</h1>
          <p className="text-[12px] text-[var(--text-secondary)]">
            激活的 Profile 会实时落入 Agent 运行时（GoalAgent / PlannerAgent / NativeHarness），无需重启服务
          </p>
        </div>
        <button
          onClick={handleCreate}
          className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
        >
          <Plus className="h-3.5 w-3.5" />
          <span>新建配置</span>
        </button>
      </div>

      <RuntimePanel runtime={runtime} onReload={handleReloadRuntime} reloading={reloading} />

      {(error || toast) && (
        <div
          className={`p-2.5 rounded-md border text-[12px] ${
            error
              ? 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400'
              : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
          }`}
        >
          {error || toast}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Left List */}
        <div className="lg:col-span-4 space-y-2.5">
          {profiles.map((p) => {
            const isSelected = p.profile_id === selectedId;
            return (
              <div
                key={p.profile_id}
                onClick={() => handleSelect(p)}
                className={`xf-surface rounded-xl p-3.5 cursor-pointer transition-all space-y-2 ${
                  isSelected ? 'ring-2 ring-[var(--accent-blue)]' : 'hover:bg-[var(--bg-subtle)]/40'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <Cpu className="h-4 w-4 text-indigo-500 shrink-0" />
                    <span className="font-semibold text-[13px] truncate">{p.name}</span>
                  </div>
                  {p.is_active ? (
                    <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 shrink-0">
                      当前激活
                    </span>
                  ) : (
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        handleActivate(p.profile_id);
                      }}
                      className="xf-btn-secondary px-2 py-0.5 rounded text-[10.5px] cursor-pointer"
                    >
                      激活
                    </button>
                  )}
                </div>
                <div className="font-mono text-[11px] text-[var(--text-secondary)] truncate">
                  {p.model_id}
                </div>
                <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
                  <span>{p.provider_format_label || p.provider_format}</span>
                  <span className="font-mono">{p.context_window_k}K ctx</span>
                </div>
                <div className="flex items-center justify-between text-[10.5px] text-[var(--text-muted)]">
                  <span className="font-mono truncate">{p.api_key_masked || '未配置密钥'}</span>
                  {p.last_test_ok ? (
                    <span className="text-emerald-600 dark:text-emerald-400 shrink-0">
                      测试通过 {p.last_test_latency_ms || 0}ms
                    </span>
                  ) : p.last_test_at ? (
                    <span className="text-rose-500 shrink-0">测试失败</span>
                  ) : (
                    <span className="shrink-0">未测试</span>
                  )}
                </div>
              </div>
            );
          })}
          {profiles.length === 0 && (
            <div className="xf-surface rounded-xl p-4 text-[12px] text-[var(--text-muted)]">
              暂无 Profile，点击右上角新建。
            </div>
          )}
        </div>

        {/* Right Form */}
        <div className="lg:col-span-8 xf-surface rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between pb-3 border-b xf-border gap-2 flex-wrap">
            <div className="text-[14px] font-semibold">
              {form.name || '选择左侧配置'}
              {selected?.is_active && (
                <span className="ml-2 text-[10.5px] font-medium text-emerald-600 dark:text-emerald-400">
                  激活中 · 保存后立即生效
                </span>
              )}
            </div>
            <div className="flex items-center gap-2">
              {selectedId && profiles.length > 1 && (
                <button
                  onClick={() => handleDelete(selectedId)}
                  className="xf-btn-secondary inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md text-[12px] text-rose-500 cursor-pointer"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  <span>删除</span>
                </button>
              )}
              <button
                onClick={handleTest}
                disabled={!selectedId || testing || saving}
                className="xf-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
              >
                {testing ? (
                  <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <PlugZap className="h-3.5 w-3.5" />
                )}
                <span>{testing ? '测试中…' : '测试连接'}</span>
              </button>
              <button
                onClick={() => persist(false)}
                disabled={!selectedId || saving}
                className="xf-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
              >
                <Save className="h-3.5 w-3.5" />
                <span>{saving ? '保存中…' : '保存配置'}</span>
              </button>
              <button
                onClick={() => persist(true)}
                disabled={!selectedId || saving}
                className="xf-btn-primary inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
              >
                <Zap className="h-3.5 w-3.5" />
                <span>{saving ? '应用中…' : '保存并激活'}</span>
              </button>
            </div>
          </div>

          {testResult && (
            <div
              className={`p-3 rounded-md border text-[12px] space-y-1 ${
                testResult.ok
                  ? 'border-emerald-500/30 bg-emerald-500/10'
                  : 'border-rose-500/30 bg-rose-500/10'
              }`}
            >
              <div className="flex items-center gap-1.5 font-semibold">
                {testResult.ok ? (
                  <Check className="h-3.5 w-3.5 text-emerald-500" />
                ) : (
                  <AlertTriangle className="h-3.5 w-3.5 text-rose-500" />
                )}
                {testResult.ok ? '连接测试通过' : '连接测试失败'}
                {testResult.ok && (
                  <span className="font-normal text-[11px] text-[var(--text-secondary)]">
                    {testResult.latency_ms}ms · model={testResult.model_name} · in/out=
                    {testResult.tokens_in}/{testResult.tokens_out} tokens
                  </span>
                )}
              </div>
              {testResult.ok ? (
                <div className="font-mono text-[11px] text-[var(--text-secondary)] break-all">
                  {testResult.response_preview || '(空响应)'}
                </div>
              ) : (
                <div className="font-mono text-[11px] text-rose-500 break-all">{testResult.error}</div>
              )}
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5 text-[12px]">
            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">配置名称</label>
              <input
                value={form.name || ''}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                className="xf-input w-full rounded-md px-3 py-1.5"
              />
            </div>

            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                接口格式 (Provider Format)
              </label>
              <select
                value={form.provider_format || 'openai'}
                onChange={(e) => setForm({ ...form, provider_format: e.target.value })}
                className="xf-input w-full rounded-md px-3 py-1.5"
              >
                {PROVIDER_FORMATS.map((f) => (
                  <option key={f.value} value={f.value}>
                    {f.label}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                模型名称 (Model ID)
              </label>
              <input
                value={form.model_id || ''}
                onChange={(e) => setForm({ ...form, model_id: e.target.value })}
                className="xf-input w-full rounded-md px-3 py-1.5 font-mono"
              />
            </div>

            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">API Key</label>
              <input
                type="password"
                autoComplete="new-password"
                value={apiKeyInput}
                onChange={(e) => {
                  setApiKeyInput(e.target.value);
                  setApiKeyDirty(true);
                }}
                placeholder={
                  selected?.api_key_masked
                    ? `已配置 ${selected.api_key_masked} · 留空保持不变`
                    : '输入 API Key'
                }
                className="xf-input w-full rounded-md px-3 py-1.5 font-mono"
              />
              <div className="text-[10.5px] text-[var(--text-muted)] mt-1">
                {selected?.has_api_key
                  ? `当前密钥来源：${keySourceLabel(selected.api_key_source)}；原始密钥不会通过 API 返回。`
                  : '当前 Profile 无可用密钥，运行时将回退。'}
              </div>
            </div>

            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">Base URL</label>
              <input
                value={form.base_url || ''}
                onChange={(e) => setForm({ ...form, base_url: e.target.value })}
                className="xf-input w-full rounded-md px-3 py-1.5 font-mono"
              />
            </div>

            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                HTTP 代理 (可选)
              </label>
              <input
                value={form.proxy_url || ''}
                onChange={(e) => setForm({ ...form, proxy_url: e.target.value })}
                placeholder="http://127.0.0.1:7890"
                className="xf-input w-full rounded-md px-3 py-1.5 font-mono"
              />
            </div>

            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                每秒请求上限 (RPS)
              </label>
              <input
                type="number"
                value={form.rate_limit_rps ?? 0}
                onChange={(e) => setForm({ ...form, rate_limit_rps: Number(e.target.value) })}
                className="xf-input w-full rounded-md px-3 py-1.5 font-mono"
              />
            </div>

            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                每分钟请求上限 (RPM)
              </label>
              <input
                type="number"
                value={form.rate_limit_rpm ?? 0}
                onChange={(e) => setForm({ ...form, rate_limit_rpm: Number(e.target.value) })}
                className="xf-input w-full rounded-md px-3 py-1.5 font-mono"
              />
            </div>

            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                上下文窗口 (K Tokens)
              </label>
              <input
                type="number"
                value={form.context_window_k ?? 200}
                onChange={(e) => setForm({ ...form, context_window_k: Number(e.target.value) })}
                className="xf-input w-full rounded-md px-3 py-1.5 font-mono"
              />
            </div>

            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                推理模式 (Extended Thinking)
              </label>
              <div className="grid grid-cols-2 gap-2">
                <select
                  value={form.thinking_mode || 'enabled'}
                  onChange={(e) => setForm({ ...form, thinking_mode: e.target.value })}
                  className="xf-input rounded-md px-2.5 py-1.5"
                >
                  <option value="enabled">开启 Thinking</option>
                  <option value="auto">自适应 Auto</option>
                  <option value="disabled">关闭</option>
                </select>
                <select
                  value={form.thinking_effort || 'medium'}
                  onChange={(e) => setForm({ ...form, thinking_effort: e.target.value })}
                  className="xf-input rounded-md px-2.5 py-1.5"
                >
                  <option value="high">高强度 (High)</option>
                  <option value="medium">中强度 (Medium)</option>
                  <option value="low">低强度 (Low)</option>
                </select>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
