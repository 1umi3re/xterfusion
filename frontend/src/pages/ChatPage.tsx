import { useEffect, useRef, useState, type FormEvent } from 'react';
import {
  Activity,
  Bot,
  BrainCircuit,
  Cpu,
  MessageSquarePlus,
  RefreshCw,
  Send,
  Trash2,
  User,
} from 'lucide-react';
import { api } from '../lib/api';
import type {
  AgentConfigItem,
  ChatMessageItem,
  ChatSessionItem,
  LlmProfileItem,
  LlmRuntimeStatus,
} from '../types/api';

export function ChatPage() {
  const [sessions, setSessions] = useState<ChatSessionItem[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatMessageItem[]>([]);
  const [agents, setAgents] = useState<AgentConfigItem[]>([]);
  const [profiles, setProfiles] = useState<LlmProfileItem[]>([]);
  const [runtime, setRuntime] = useState<LlmRuntimeStatus | null>(null);
  const [selectedAgent, setSelectedAgent] = useState('mainagent');
  const [selectedModel, setSelectedModel] = useState('');
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const [error, setError] = useState('');
  const streamRef = useRef<HTMLDivElement | null>(null);

  const loadInitial = async () => {
    const [sessRes, agRes, profRes] = await Promise.all([
      api.listChatSessions(),
      api.listAgents(),
      api.listLlmProfiles(),
    ]);
    setSessions(sessRes.sessions);
    setAgents(agRes.agents);
    setProfiles(profRes.profiles);
    setRuntime(agRes.runtime ?? profRes.runtime ?? null);
    const activeProf =
      profRes.profiles.find((p) => p.is_active) ?? profRes.profiles[0] ?? null;
    const agentExists = agRes.agents.some((a) => a.slug === selectedAgent);
    if (!agentExists) {
      setSelectedAgent(
        agRes.agents.find((a) => a.slug === 'mainagent')?.slug ?? agRes.agents[0]?.slug ?? '',
      );
    }
    if (!selectedModel && activeProf) setSelectedModel(activeProf.model_id);
    if (sessRes.sessions.length > 0 && !selectedId) {
      setSelectedId(sessRes.sessions[0].session_id);
    }
  };

  useEffect(() => {
    loadInitial();
  }, []);

  useEffect(() => {
    if (!selectedId) {
      setMessages([]);
      return;
    }
    const sess = sessions.find((s) => s.session_id === selectedId);
    if (sess) {
      setSelectedAgent(sess.agent_slug);
      setSelectedModel(sess.model_name);
    }
    api.getChatSession(selectedId).then((res) => {
      setMessages(res.messages);
      api.listLlmProfiles().then((p) => {
        setRuntime(p.runtime);
        setProfiles(p.profiles);
      });
    });
  }, [selectedId]);

  useEffect(() => {
    if (streamRef.current) {
      streamRef.current.scrollTop = streamRef.current.scrollHeight;
    }
  }, [messages.length, sending]);

  const handleNewSession = async () => {
    setError('');
    try {
      const res = await api.createChatSession({
        title: `安全分析对话 #${sessions.length + 1}`,
        agent_slug: selectedAgent || 'mainagent',
        model_name: selectedModel,
      });
      const sessRes = await api.listChatSessions();
      setSessions(sessRes.sessions);
      setSelectedId(res.session_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDeleteSession = async (sessionId: string) => {
    await api.deleteChatSession(sessionId);
    const sessRes = await api.listChatSessions();
    setSessions(sessRes.sessions);
    setSelectedId(sessRes.sessions[0]?.session_id ?? null);
  };

  const handleAgentChange = async (slug: string) => {
    setSelectedAgent(slug);
    if (!selectedId) return;
    try {
      await api.updateChatSession(selectedId, { agent_slug: slug });
      const sessRes = await api.listChatSessions();
      setSessions(sessRes.sessions);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleModelChange = async (model: string) => {
    setSelectedModel(model);
    if (!selectedId) return;
    try {
      await api.updateChatSession(selectedId, { model_name: model });
      const sessRes = await api.listChatSessions();
      setSessions(sessRes.sessions);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleSend = async (e: FormEvent) => {
    e.preventDefault();
    if (!input.trim() || !selectedId) return;
    const text = input.trim();
    setInput('');
    setSending(true);
    setError('');
    try {
      const res = await api.sendChatMessage(selectedId, text);
      setMessages(res.messages);
      setRuntime(res.runtime);
      if (!res.reply.ok && res.reply.error) setError(`LLM 调用失败：${res.reply.error}`);
      const sessRes = await api.listChatSessions();
      setSessions(sessRes.sessions);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setInput(text);
    } finally {
      setSending(false);
    }
  };

  const refreshAll = async () => {
    await loadInitial();
    if (selectedId) {
      const res = await api.getChatSession(selectedId);
      setMessages(res.messages);
    }
  };

  const activeSession = sessions.find((s) => s.session_id === selectedId) ?? null;
  const agentLabel = agents.find((a) => a.slug === selectedAgent)?.name ?? selectedAgent;

  return (
    <div className="h-[calc(100vh-92px)] xf-surface rounded-xl overflow-hidden flex border xf-border">
      <aside className="w-64 shrink-0 border-r xf-border bg-[var(--bg-canvas)] flex flex-col">
        <div className="p-3 border-b xf-border">
          <button
            onClick={handleNewSession}
            className="xf-btn-primary w-full inline-flex items-center justify-center gap-1.5 py-2 rounded-lg text-[12.5px] font-medium cursor-pointer"
          >
            <MessageSquarePlus className="h-4 w-4" />
            <span>+ 新建对话</span>
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-2 space-y-1">
          {sessions.map((s) => {
            const active = s.session_id === selectedId;
            return (
              <div
                key={s.session_id}
                onClick={() => setSelectedId(s.session_id)}
                className={`group px-3 py-2.5 rounded-lg cursor-pointer flex items-center justify-between gap-2 text-[12px] ${
                  active
                    ? 'bg-[var(--bg-surface)] font-semibold shadow-xs border xf-border'
                    : 'text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]'
                }`}
              >
                <div className="min-w-0">
                  <div className="truncate">{s.title}</div>
                  <div className="font-mono text-[10px] text-[var(--text-muted)] truncate">
                    @{s.agent_slug} · {s.model_name.split('/').pop()}
                  </div>
                </div>
                <button
                  onClick={(e) => {
                    e.stopPropagation();
                    handleDeleteSession(s.session_id);
                  }}
                  className="opacity-0 group-hover:opacity-100 p-1 rounded hover:bg-rose-500/10 text-rose-500 cursor-pointer"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            );
          })}
          {sessions.length === 0 && (
            <div className="px-3 py-6 text-[11.5px] text-[var(--text-muted)] text-center">
              暂无对话，点击「新建对话」开始。
            </div>
          )}
        </div>
      </aside>

      <div className="flex-1 flex flex-col min-w-0">
        <div className="h-12 px-4 border-b xf-border flex items-center justify-between gap-3 bg-[var(--bg-surface)]">
          <div className="flex items-center gap-2 text-[12px] min-w-0">
            <span className="text-[var(--text-secondary)] shrink-0">Agent:</span>
            <select
              value={selectedAgent}
              onChange={(e) => handleAgentChange(e.target.value)}
              className="xf-input rounded-md px-2.5 py-1 text-[12px] font-medium max-w-[200px]"
            >
              {agents.map((a) => (
                <option key={a.agent_id} value={a.slug}>
                  {a.name} (@{a.slug})
                </option>
              ))}
            </select>
            <span className="text-[var(--text-secondary)] ml-2 shrink-0">模型:</span>
            <select
              value={selectedModel}
              onChange={(e) => handleModelChange(e.target.value)}
              className="xf-input rounded-md px-2.5 py-1 text-[12px] font-mono max-w-[260px]"
            >
              {profiles.map((p) => (
                <option key={p.profile_id} value={p.model_id}>
                  {p.name} ({p.model_id}){p.has_api_key ? '' : ' · 未配置密钥'}
                </option>
              ))}
            </select>
            <button
              onClick={refreshAll}
              className="xf-btn-secondary p-1.5 rounded-md cursor-pointer"
              title="刷新对话与运行时状态"
            >
              <RefreshCw className="h-3.5 w-3.5" />
            </button>
          </div>
          <div className="flex items-center gap-3 text-[11px] font-mono shrink-0">
            <span
              className={`inline-flex items-center gap-1 ${
                runtime?.runtime_bound
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : 'text-amber-600 dark:text-amber-400'
              }`}
              title={`${runtime?.provider_class || ''} · ${runtime?.api_base || ''}`}
            >
              <Cpu className="h-3.5 w-3.5" />
              {runtime?.runtime_bound
                ? `${runtime.provider_class} · ${runtime.model_id}`
                : runtime?.is_deterministic
                  ? '确定性离线引擎 · 未配置 LLM Profile'
                  : runtime?.source || 'runtime'}
            </span>
            <span className="inline-flex items-center gap-1 text-[var(--text-muted)]">
              <Activity className="h-3.5 w-3.5" />
              实时双图/证据/任务上下文已挂载
            </span>
          </div>
        </div>

        {error && (
          <div className="mx-4 mt-3 p-2.5 rounded-md border border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400 text-[12px]">
            {error}
          </div>
        )}

        <div ref={streamRef} className="flex-1 overflow-y-auto p-5 space-y-4">
          {messages.length === 0 && (
            <div className="h-full flex flex-col items-center justify-center text-center gap-2 text-[var(--text-muted)]">
              <Bot className="h-8 w-8 opacity-60" />
              <div className="text-[12.5px]">
                选择 Agent 与模型后直接提问。回答基于实时任务/发现/证据/预算上下文，由真实 LLM 生成。
              </div>
              <div className="text-[11.5px] max-w-[520px]">
                当前角色：{agentLabel}；模型：{selectedModel || '（未配置）'}。对话不能直接执行工具或修改 Scope，
                需要动作时请在「任务」页创建任务或发送转向提示。
              </div>
            </div>
          )}
          {messages.map((m) => (
            <div key={m.message_id} className={`flex items-start gap-3 ${m.role === 'user' ? 'justify-end' : ''}`}>
              {m.role === 'assistant' && (
                <div className="h-7 w-7 rounded-lg bg-[var(--accent-bg)] text-[var(--accent-fg)] flex items-center justify-center shrink-0">
                  <Bot className="h-4 w-4" />
                </div>
              )}

              <div className="max-w-2xl space-y-1.5">
                {m.role === 'assistant' && m.thinking && (
                  <div className="rounded-lg border border-purple-500/30 bg-purple-500/5 px-3.5 py-2.5 text-[11.5px]">
                    <div className="flex items-center gap-1.5 font-mono text-[10.5px] text-purple-600 dark:text-purple-400 font-semibold mb-1">
                      <BrainCircuit className="h-3.5 w-3.5" />
                      <span>[thinking] 模型真实推理过程</span>
                    </div>
                    <div className="text-[var(--text-secondary)] whitespace-pre-wrap">{m.thinking}</div>
                  </div>
                )}

                <div
                  className={`rounded-xl px-4 py-3 text-[12.5px] leading-relaxed whitespace-pre-wrap ${
                    m.role === 'user'
                      ? 'bg-[var(--accent-bg)] text-[var(--accent-fg)]'
                      : m.error
                        ? 'border border-rose-500/30 bg-rose-500/5'
                        : 'border xf-border bg-[var(--bg-canvas)]'
                  }`}
                >
                  {m.content}
                </div>
                {m.role === 'assistant' && (
                  <div className="text-[10.5px] font-mono text-[var(--text-muted)] px-1">
                    {m.model_name || '—'} · {m.tokens_in ?? 0} in / {m.tokens_out ?? 0} out tokens · $
                    {(m.cost_usd ?? 0).toFixed(6)} · {m.duration_ms ?? 0}ms
                    {m.error ? ' · 调用失败' : ''}
                  </div>
                )}
              </div>

              {m.role === 'user' && (
                <div className="h-7 w-7 rounded-lg bg-[var(--bg-subtle)] flex items-center justify-center shrink-0">
                  <User className="h-4 w-4" />
                </div>
              )}
            </div>
          ))}
          {sending && (
            <div className="flex items-center gap-2 text-[12px] text-[var(--text-secondary)]">
              <RefreshCw className="h-3.5 w-3.5 animate-spin" />
              <span>正在调用真实模型 `{selectedModel}` 生成分析…</span>
            </div>
          )}
        </div>

        <form
          onSubmit={handleSend}
          className="p-3.5 border-t xf-border bg-[var(--bg-surface)] flex items-center gap-2.5"
        >
          <input
            value={input}
            onChange={(e) => setInput(e.target.value)}
            disabled={!activeSession || sending}
            placeholder={
              activeSession
                ? '询问实时任务/发现/证据/覆盖度，或让 Agent 给出下一步验证建议…'
                : '请先新建或选择一个对话'
            }
            className="xf-input flex-1 rounded-lg px-3.5 py-2 text-[12.5px] disabled:opacity-60"
          />
          <button
            type="submit"
            disabled={sending || !input.trim() || !activeSession}
            className="xf-btn-primary inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-[12.5px] font-medium cursor-pointer disabled:opacity-50"
          >
            <Send className="h-3.5 w-3.5" />
            <span>{sending ? '思考中…' : '发送'}</span>
          </button>
        </form>
      </div>
    </div>
  );
}
