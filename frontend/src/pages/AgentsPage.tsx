import { useEffect, useState } from 'react';
import { Bot, Plus, Trash2, Wrench, X } from 'lucide-react';
import { api } from '../lib/api';
import type { AgentConfigItem } from '../types/api';

export function AgentsPage() {
  const [agents, setAgents] = useState<AgentConfigItem[]>([]);
  const [selectedAgent, setSelectedAgent] = useState<AgentConfigItem | null>(null);
  const [showCreate, setShowCreate] = useState(false);
  const [name, setName] = useState('');
  const [slug, setSlug] = useState('');
  const [description, setDescription] = useState('');
  const [systemPrompt, setSystemPrompt] = useState('');
  const [toolsText, setToolsText] = useState('http_probe, tcp_connect, banner_grab');

  const load = async () => {
    const res = await api.listAgents();
    setAgents(res.agents);
  };

  useEffect(() => {
    load();
  }, []);

  const handleCreate = async () => {
    if (!name.trim()) return;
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
    load();
  };

  const handleDelete = async (agentId: string) => {
    await api.deleteAgent(agentId);
    load();
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-[16px] font-semibold tracking-tight">Agent 管理</h1>
          <p className="text-[12px] text-[var(--text-secondary)]">
            内置与自定义渗透角色配置（主 Agent / Planner / Worker / 独立验证器 IndependentVerifier）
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

      {/* Agent Cards Grid (matching agents.png) */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {agents.map((ag) => (
          <div
            key={ag.agent_id}
            onClick={() => setSelectedAgent(ag)}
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
                    <div className="font-mono text-[11px] text-[var(--text-muted)]">
                      @{ag.slug}
                    </div>
                  </div>
                </div>
                <span
                  className={`px-2 py-0.5 rounded-full text-[10.5px] font-semibold ${
                    ag.kind === 'builtin'
                      ? 'bg-indigo-500/15 text-indigo-600 dark:text-indigo-400'
                      : 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                  }`}
                >
                  {ag.kind === 'builtin' ? '内置' : '自定义'}
                </span>
              </div>

              <p className="text-[12px] text-[var(--text-secondary)] line-clamp-2">
                {ag.description}
              </p>

              <div className="flex flex-wrap gap-1 pt-1">
                {ag.tools.map((t) => (
                  <span
                    key={t}
                    className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10.5px] font-mono bg-[var(--bg-canvas)] border xf-border"
                  >
                    <Wrench className="h-2.5 w-2.5 text-[var(--text-muted)]" />
                    {t}
                  </span>
                ))}
              </div>
            </div>

            <div className="pt-2.5 border-t xf-border flex items-center justify-between text-[11px] text-[var(--text-secondary)]">
              <div className="flex items-center gap-3 font-mono">
                <span>MCP {ag.mcp_count}</span>
                <span>·</span>
                <span>Skill {ag.skill_count}</span>
                <span>·</span>
                <span>工具 {ag.tool_count}</span>
              </div>
              {ag.kind !== 'builtin' && (
                <button
                  onClick={(e) => {
                    e.stopPropagation();
                    handleDelete(ag.agent_id);
                  }}
                  className="p-1 rounded hover:bg-rose-500/10 text-rose-500 cursor-pointer"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
          </div>
        ))}
      </div>

      {/* Inspect System Prompt Modal */}
      {selectedAgent && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div
            className="fixed inset-0 bg-black/40 backdrop-blur-[1px]"
            onClick={() => setSelectedAgent(null)}
          />
          <div className="relative z-10 w-full max-w-xl xf-surface rounded-xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-[14px] font-semibold">
                  {selectedAgent.name} (@{selectedAgent.slug})
                </h3>
                <p className="text-[11.5px] text-[var(--text-secondary)]">
                  {selectedAgent.description}
                </p>
              </div>
              <button
                onClick={() => setSelectedAgent(null)}
                className="xf-btn-secondary p-1 rounded cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div>
              <div className="text-[11px] font-semibold text-[var(--text-secondary)] mb-1">
                System Prompt (系统提示词)
              </div>
              <pre className="p-3 rounded-lg border xf-border bg-[var(--bg-subtle)] font-mono text-[11.5px] whitespace-pre-wrap leading-relaxed max-h-[300px] overflow-y-auto">
                {selectedAgent.system_prompt}
              </pre>
            </div>
          </div>
        </div>
      )}

      {/* Create Custom Agent Modal */}
      {showCreate && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div
            className="fixed inset-0 bg-black/40 backdrop-blur-[1px]"
            onClick={() => setShowCreate(false)}
          />
          <div className="relative z-10 w-full max-w-lg xf-surface rounded-xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-[14px] font-semibold">新建自定义 Agent</h3>
              <button
                onClick={() => setShowCreate(false)}
                className="xf-btn-secondary p-1 rounded cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="space-y-3 text-[12px]">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                    Agent 名称
                  </label>
                  <input
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="如：GraphQL 专项测试员"
                    className="xf-input w-full rounded-md px-3 py-1.5"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                    标识符 (Slug)
                  </label>
                  <input
                    value={slug}
                    onChange={(e) => setSlug(e.target.value)}
                    placeholder="graphql_auditor"
                    className="xf-input w-full rounded-md px-3 py-1.5 font-mono"
                  />
                </div>
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                  角色职责描述
                </label>
                <input
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="负责 GraphQL Introspection 与越权查询验证"
                  className="xf-input w-full rounded-md px-3 py-1.5"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                  绑定工具 (逗号分隔)
                </label>
                <input
                  value={toolsText}
                  onChange={(e) => setToolsText(e.target.value)}
                  className="xf-input w-full rounded-md px-3 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                  System Prompt
                </label>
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
                <button
                  onClick={handleCreate}
                  className="xf-btn-primary px-3.5 py-1.5 rounded-md cursor-pointer"
                >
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
