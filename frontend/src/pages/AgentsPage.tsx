import { useEffect, useMemo, useState } from 'react';
import { Bot, Check, MessageSquare, Plus, RotateCcw, Save, Trash2, Wrench, X } from 'lucide-react';
import { api } from '../lib/api';
import type { AgentConfigItem } from '../types/api';

function runtimeBadge(agent: AgentConfigItem) {
  if (agent.runtime_bound && agent.llm_agent) {
    return (
      <span className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
        运行时生效
      </span>
    );
  }
  if (agent.llm_agent) {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10.5px] font-semibold bg-indigo-500/15 text-indigo-600 dark:text-indigo-400">
        <MessageSquare className="h-2.5 w-2.5" />
        对话可用
      </span>
    );
  }
  return (
    <span className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold bg-zinc-500/15 text-zinc-500">
      确定性核验
    </span>
  );
}

export function AgentsPage() {
  const [agents, setAgents] = useState<AgentConfigItem[]>([]);
  const [editing, setEditing] = useState<AgentConfigItem | null>(null);
  const [showCreate, setShowCreate] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  // Create form
  const [name, setName] = useState('');
  const [slug, setSlug] = useState('');
  const [description, setDescription] = useState('');
  const [systemPrompt, setSystemPrompt] = useState('');
  const [toolsText, setToolsText] = useState('http_probe, port_check, repo_inspect');

  // Edit form
  const [editName, setEditName] = useState('');
  const [editDescription, setEditDescription] = useState('');
  const [editPrompt, setEditPrompt] = useState('');
  const [editTools, setEditTools] = useState('');
  const [saving, setSaving] = useState(false);

  const flash = (msg: string) => {
    setMessage(msg);
    setTimeout(() => setMessage(''), 2000);
  };

  const load = async () => {
    const res = await api.listAgents();
    setAgents(res.agents);
  };

  useEffect(() => {
    load();
  }, []);

  useEffect(() => {
    if (!editing) return;
    setEditName(editing.name);
    setEditDescription(editing.description);
    setEditPrompt(editing.effective_system_prompt || editing.system_prompt || '');
    setEditTools(editing.tools.join(', '));
  }, [editing?.agent_id]);

  const selected = useMemo(
    () => agents.find((a) => a.agent_id === editing?.agent_id) ?? null,
    [agents, editing?.agent_id],
  );

  const handleCreate = async () => {
    if (!name.trim()) return;
    setError('');
    try {
      await api.createAgent({
        name: name.trim(),
        slug: slug.trim() || undefined,
        description: description.trim() || '自定义安全专项 Agent',
        system_prompt:
          systemPrompt.trim() ||
          '你是专项安全验证 Agent，严格遵循 Scope Guardrail 并输出可复现 HTTP 证据。',
        tools: toolsText
          .split(/[,\n]/)
          .map((s) => s.trim())
          .filter(Boolean),
      });
      setName('');
      setSlug('');
      setDescription('');
      setSystemPrompt('');
      setShowCreate(false);
      await load();
      flash('自定义 Agent 已创建，可在「对话」页选择它进行实时分析');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleSaveEdit = async () => {
    if (!selected) return;
    setSaving(true);
    setError('');
    try {
      const res = await api.updateAgent(selected.agent_id, {
        name: editName.trim() || selected.name,
        description: editDescription,
        system_prompt: editPrompt,
        tools: editTools
          .split(/[,\n]/)
          .map((s) => s.trim())
          .filter(Boolean),
      });
      setEditing(res.agent);
      await load();
      flash(
        res.agent.runtime_bound
          ? '已保存：下一次 Agent 调用即使用新提示词/工具白名单（无需重启）'
          : '已保存：该 Agent 在「对话」页使用新提示词',
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  const handleReset = async () => {
    if (!selected) return;
    setError('');
    try {
      const res = await api.resetAgent(selected.agent_id);
      setEditing(res.agent);
      await load();
      flash('已恢复内置默认提示词与工具白名单');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDelete = async (agentId: string) => {
    setError('');
    try {
      await api.deleteAgent(agentId);
      if (editing?.agent_id === agentId) setEditing(null);
      await load();
      flash('自定义 Agent 已删除');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h1 className="text-[16px] font-semibold tracking-tight">Agent 管理</h1>
          <p className="text-[12px] text-[var(--text-secondary)]">
            编辑内置 Agent 的系统提示词与工具白名单会立即影响 GoalAgent / PlannerAgent / NativeHarness（无需重启）；自定义 Agent
            可直接在「对话」页作为分析角色使用
          </p>
        </div>
        <button
          onClick={() => setShowCreate(true)}
          className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
        >
          <Plus className="h-3.5 w-3.5" />
          <span>新建 Agent</span>
        </button>
      </div>

      {(error || message) && (
        <div
          className={`p-2.5 rounded-md border text-[12px] ${
            error
              ? 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400'
              : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
          }`}
        >
          {error || message}
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {agents.map((ag) => (
          <div
            key={ag.agent_id}
            onClick={() => setEditing(ag)}
            className="xf-surface rounded-xl p-4 flex flex-col justify-between gap-3 cursor-pointer hover:border-[var(--accent-blue)] transition-colors"
          >
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <div className="h-8 w-8 rounded-lg bg-[var(--accent-blue-soft)] text-[var(--accent-blue)] flex items-center justify-center shrink-0">
                    <Bot className="h-4 w-4" />
                  </div>
                  <div className="min-w-0">
                    <div className="text-[13.5px] font-semibold truncate">{ag.name}</div>
                    <div className="font-mono text-[11px] text-[var(--text-muted)]">@{ag.slug}</div>
                  </div>
                </div>
                {runtimeBadge(ag)}
              </div>

              <p className="text-[12px] text-[var(--text-secondary)] line-clamp-2">{ag.description}</p>

              <div className="text-[11px] text-[var(--text-muted)]">{ag.runtime_role}</div>

              <div className="flex flex-wrap gap-1 pt-1">
                {ag.tools.slice(0, 6).map((t) => (
                  <span
                    key={t}
                    className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10.5px] font-mono bg-[var(--bg-canvas)] border xf-border"
                  >
                    <Wrench className="h-2.5 w-2.5 text-[var(--text-muted)]" />
                    {t}
                  </span>
                ))}
                {ag.tools.length > 6 && (
                  <span className="px-1.5 py-0.5 rounded text-[10.5px] font-mono text-[var(--text-muted)]">
                    +{ag.tools.length - 6}
                  </span>
                )}
              </div>
            </div>

            <div className="pt-2.5 border-t xf-border flex items-center justify-between text-[11px] text-[var(--text-secondary)]">
              <div className="flex items-center gap-3 font-mono">
                <span>工具 {ag.tool_count}</span>
                <span>·</span>
                <span>Prompt {(ag.effective_system_prompt || '').length} 字</span>
                <span>·</span>
                <span>{ag.system_prompt_customized ? '已自定义' : '默认'}</span>
              </div>
              {ag.kind !== 'builtin' && (
                <button
                  onClick={(e) => {
                    e.stopPropagation();
                    handleDelete(ag.agent_id);
                  }}
                  className="p-1 rounded hover:bg-rose-500/10 text-rose-500 cursor-pointer"
                  title="删除自定义 Agent"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
          </div>
        ))}
      </div>

      {/* Edit modal */}
      {editing && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-black/40 backdrop-blur-[1px]" onClick={() => setEditing(null)} />
          <div className="relative z-10 w-full max-w-2xl xf-surface rounded-xl p-5 space-y-3 text-[12px]">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h3 className="text-[14px] font-semibold">
                  {editing.name} (@{editing.slug}) {runtimeBadge(editing)}
                </h3>
                <p className="text-[11.5px] text-[var(--text-secondary)]">{editing.runtime_role}</p>
              </div>
              <button onClick={() => setEditing(null)} className="xf-btn-secondary p-1 rounded cursor-pointer">
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">名称</label>
                <input
                  value={editName}
                  onChange={(e) => setEditName(e.target.value)}
                  className="xf-input w-full rounded-md px-3 py-1.5"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                  {editing.slug === 'worker' ? '工具白名单（* = 全部工具，逗号分隔）' : '绑定工具 / 能力'}
                </label>
                <input
                  value={editTools}
                  onChange={(e) => setEditTools(e.target.value)}
                  className="xf-input w-full rounded-md px-3 py-1.5 font-mono"
                />
              </div>
            </div>

            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">职责描述</label>
              <input
                value={editDescription}
                onChange={(e) => setEditDescription(e.target.value)}
                className="xf-input w-full rounded-md px-3 py-1.5"
              />
            </div>

            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="block text-[11px] text-[var(--text-secondary)]">
                  System Prompt（保存后下一次调用立即生效）
                </label>
                <span className="text-[10.5px] text-[var(--text-muted)]">
                  {editing.system_prompt_customized ? '当前为自定义提示词' : '当前为内置默认提示词'}
                </span>
              </div>
              <textarea
                value={editPrompt}
                onChange={(e) => setEditPrompt(e.target.value)}
                rows={8}
                className="xf-input w-full rounded-md px-3 py-1.5 font-mono text-[11.5px] leading-relaxed"
              />
            </div>

            <div className="flex items-center justify-between pt-2 border-t xf-border">
              <div>
                {editing.kind === 'builtin' && (
                  <button
                    onClick={handleReset}
                    className="xf-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] cursor-pointer"
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    <span>恢复默认</span>
                  </button>
                )}
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => setEditing(null)}
                  className="xf-btn-secondary px-3 py-1.5 rounded-md cursor-pointer"
                >
                  关闭
                </button>
                <button
                  onClick={handleSaveEdit}
                  disabled={saving}
                  className="xf-btn-primary inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md cursor-pointer disabled:opacity-50"
                >
                  {saving ? <Check className="h-3.5 w-3.5" /> : <Save className="h-3.5 w-3.5" />}
                  <span>{saving ? '保存中…' : '保存并生效'}</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Create modal */}
      {showCreate && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-black/40 backdrop-blur-[1px]" onClick={() => setShowCreate(false)} />
          <div className="relative z-10 w-full max-w-lg xf-surface rounded-xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-[14px] font-semibold">新建自定义 Agent（对话分析角色）</h3>
              <button onClick={() => setShowCreate(false)} className="xf-btn-secondary p-1 rounded cursor-pointer">
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="space-y-3 text-[12px]">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">Agent 名称</label>
                  <input
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="如：GraphQL 专项测试员"
                    className="xf-input w-full rounded-md px-3 py-1.5"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">标识符 (Slug)</label>
                  <input
                    value={slug}
                    onChange={(e) => setSlug(e.target.value)}
                    placeholder="graphql_auditor"
                    className="xf-input w-full rounded-md px-3 py-1.5 font-mono"
                  />
                </div>
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">角色职责描述</label>
                <input
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="负责 GraphQL Introspection 与越权查询验证"
                  className="xf-input w-full rounded-md px-3 py-1.5"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">绑定工具 (逗号分隔)</label>
                <input
                  value={toolsText}
                  onChange={(e) => setToolsText(e.target.value)}
                  className="xf-input w-full rounded-md px-3 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">System Prompt</label>
                <textarea
                  value={systemPrompt}
                  onChange={(e) => setSystemPrompt(e.target.value)}
                  rows={4}
                  className="xf-input w-full rounded-md px-3 py-1.5 font-mono"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  onClick={() => setShowCreate(false)}
                  className="xf-btn-secondary px-3 py-1.5 rounded-md cursor-pointer"
                >
                  取消
                </button>
                <button onClick={handleCreate} className="xf-btn-primary px-3.5 py-1.5 rounded-md cursor-pointer">
                  创建 Agent
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
