import { useEffect, useState } from 'react';
import { Check, Cpu, Plus, Save, Trash2 } from 'lucide-react';
import { api } from '../lib/api';
import type { LlmProfileItem } from '../types/api';

export function LlmProfilesPage() {
  const [profiles, setProfiles] = useState<LlmProfileItem[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [form, setForm] = useState<Partial<LlmProfileItem> & { api_key?: string }>({});
  const [saving, setSaving] = useState(false);
  const [savedToast, setSavedToast] = useState(false);

  const load = async () => {
    const res = await api.listLlmProfiles();
    setProfiles(res.profiles);
    const active =
      res.profiles.find((p) => p.profile_id === selectedId) ??
      res.profiles.find((p) => p.is_active) ??
      res.profiles[0];
    if (active) {
      setSelectedId(active.profile_id);
      setForm({ ...active, api_key: active.api_key_masked });
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleSelect = (p: LlmProfileItem) => {
    setSelectedId(p.profile_id);
    setForm({ ...p, api_key: p.api_key_masked });
  };

  const handleCreate = async () => {
    const res = await api.createLlmProfile({
      name: `自定义 LLM 配置 #${profiles.length + 1}`,
      provider_format: 'OpenAI Chat Completions',
      model_id: 'deepseek/deepseek-v4.1-flash',
      base_url: 'https://zenmux.ai/api/v1',
      proxy_url: '',
      api_key: 'sk-***',
      rate_limit_rps: 5,
      rate_limit_rpm: 120,
      context_window_k: 128,
      thinking_mode: 'enabled',
      thinking_effort: 'high',
      is_active: false,
    });
    const listRes = await api.listLlmProfiles();
    setProfiles(listRes.profiles);
    const created = listRes.profiles.find((x) => x.profile_id === res.profile_id);
    if (created) handleSelect(created);
  };

  const handleSave = async () => {
    if (!selectedId) return;
    setSaving(true);
    try {
      await api.updateLlmProfile(selectedId, form);
      setSavedToast(true);
      setTimeout(() => setSavedToast(false), 1600);
      load();
    } finally {
      setSaving(false);
    }
  };

  const handleActivate = async (profileId: string) => {
    await api.updateLlmProfile(profileId, { is_active: true });
    load();
  };

  const handleDelete = async (profileId: string) => {
    await api.deleteLlmProfile(profileId);
    setSelectedId(null);
    load();
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-[16px] font-semibold tracking-tight">LLM 配置</h1>
          <p className="text-[12px] text-[var(--text-secondary)]">
            管理多模型供应商配置、限流阈值、上下文窗口与 Extended Thinking 推理策略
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

      {/* 2-Column Layout (matching llm.png) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Left List */}
        <div className="lg:col-span-4 space-y-2.5">
          {profiles.map((p) => {
            const selected = p.profile_id === selectedId;
            return (
              <div
                key={p.profile_id}
                onClick={() => handleSelect(p)}
                className={`xf-surface rounded-xl p-3.5 cursor-pointer transition-all space-y-2 ${
                  selected ? 'ring-2 ring-[var(--accent-blue)]' : 'hover:bg-[var(--bg-subtle)]/40'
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
                  <span>{p.provider_format}</span>
                  <span className="font-mono">{p.context_window_k}K ctx</span>
                </div>
              </div>
            );
          })}
        </div>

        {/* Right Form */}
        <div className="lg:col-span-8 xf-surface rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between pb-3 border-b xf-border">
            <div className="text-[14px] font-semibold">
              {form.name || '选择左侧配置'}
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
                onClick={handleSave}
                disabled={saving}
                className="xf-btn-primary inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
              >
                {savedToast ? <Check className="h-3.5 w-3.5" /> : <Save className="h-3.5 w-3.5" />}
                <span>{savedToast ? '已保存' : saving ? '保存中…' : '保存配置'}</span>
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5 text-[12px]">
            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                配置名称
              </label>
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
                value={form.provider_format || 'OpenAI Chat Completions'}
                onChange={(e) => setForm({ ...form, provider_format: e.target.value })}
                className="xf-input w-full rounded-md px-3 py-1.5"
              >
                <option value="OpenAI Chat Completions">OpenAI Chat Completions</option>
                <option value="Anthropic Messages">Anthropic Messages</option>
                <option value="OpenAI Responses API">OpenAI Responses API</option>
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
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                API Key
              </label>
              <input
                value={form.api_key || ''}
                onChange={(e) => setForm({ ...form, api_key: e.target.value })}
                className="xf-input w-full rounded-md px-3 py-1.5 font-mono"
              />
            </div>

            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                Base URL
              </label>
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
                value={form.rate_limit_rps ?? 5}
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
                value={form.rate_limit_rpm ?? 120}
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
                value={form.context_window_k ?? 128}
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
                  value={form.thinking_effort || 'high'}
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
