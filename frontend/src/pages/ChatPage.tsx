import { useEffect, useState, type FormEvent } from 'react';
import { Bot, BrainCircuit, MessageSquarePlus, Send, Trash2, User } from 'lucide-react';
import { api } from '../lib/api';
import type { AgentConfigItem, ChatMessageItem, ChatSessionItem, LlmProfileItem } from '../types/api';

export function ChatPage() {
  const [sessions, setSessions] = useState<ChatSessionItem[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatMessageItem[]>([]);
  const [agents, setAgents] = useState<AgentConfigItem[]>([]);
  const [profiles, setProfiles] = useState<LlmProfileItem[]>([]);
  const [selectedAgent, setSelectedAgent] = useState('pentester');
  const [selectedModel, setSelectedModel] = useState('deepseek/deepseek-v4.1-flash');
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);

  const loadInitial = async () => {
    const [sessRes, agRes, profRes] = await Promise.all([
      api.listChatSessions(),
      api.listAgents(),
      api.listLlmProfiles(),
    ]);
    setSessions(sessRes.sessions);
    setAgents(agRes.agents);
    setProfiles(profRes.profiles);
    const activeProf = profRes.profiles.find((p) => p.is_active) ?? profRes.profiles[0];
    if (activeProf) setSelectedModel(activeProf.model_id);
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
    api.getChatSession(selectedId).then((res) => {
      setMessages(res.messages);
    });
  }, [selectedId]);

  const handleNewSession = async () => {
    const res = await api.createChatSession({
      title: `安全分析对话 #${sessions.length + 1}`,
      agent_slug: selectedAgent,
      model_name: selectedModel,
    });
    const sessRes = await api.listChatSessions();
    setSessions(sessRes.sessions);
    setSelectedId(res.session_id);
  };

  const handleDeleteSession = async (sessionId: string) => {
    await api.deleteChatSession(sessionId);
    const sessRes = await api.listChatSessions();
    setSessions(sessRes.sessions);
    setSelectedId(sessRes.sessions[0]?.session_id ?? null);
  };

  const handleSend = async (e: FormEvent) => {
    e.preventDefault();
    if (!input.trim() || !selectedId) return;
    setSending(true);
    try {
      const res = await api.sendChatMessage(selectedId, input.trim());
      setMessages(res.messages);
      setInput('');
      const sessRes = await api.listChatSessions();
      setSessions(sessRes.sessions);
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="h-[calc(100vh-92px)] xf-surface rounded-xl overflow-hidden flex border xf-border">
      {/* Left Conversation Threads Sidebar (matching chat.png) */}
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
        </div>
      </aside>

      {/* Right Chat Stream */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar: Agent & Model Selector */}
        <div className="h-12 px-4 border-b xf-border flex items-center justify-between gap-3 bg-[var(--bg-surface)]">
          <div className="flex items-center gap-2 text-[12px]">
            <span className="text-[var(--text-secondary)]">Agent:</span>
            <select
              value={selectedAgent}
              onChange={(e) => setSelectedAgent(e.target.value)}
              className="xf-input rounded-md px-2.5 py-1 text-[12px] font-medium"
            >
              {agents.map((a) => (
                <option key={a.agent_id} value={a.slug}>
                  {a.name} (@{a.slug})
                </option>
              ))}
            </select>
            <span className="text-[var(--text-secondary)] ml-2">模型:</span>
            <select
              value={selectedModel}
              onChange={(e) => setSelectedModel(e.target.value)}
              className="xf-input rounded-md px-2.5 py-1 text-[12px] font-mono"
            >
              {profiles.map((p) => (
                <option key={p.profile_id} value={p.model_id}>
                  {p.name} ({p.model_id})
                </option>
              ))}
            </select>
          </div>
          <span className="text-[11px] text-[var(--text-muted)] font-mono">
            双图状态库与 XBOW 评测上下文已挂载
          </span>
        </div>

        {/* Messages */}
        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {messages.map((m) => (
            <div
              key={m.message_id}
              className={`flex items-start gap-3 ${m.role === 'user' ? 'justify-end' : ''}`}
            >
              {m.role === 'assistant' && (
                <div className="h-7 w-7 rounded-lg bg-[var(--accent-bg)] text-[var(--accent-fg)] flex items-center justify-center shrink-0">
                  <Bot className="h-4 w-4" />
                </div>
              )}

              <div className="max-w-2xl space-y-2">
                {m.thinking && (
                  <div className="rounded-lg border border-purple-500/30 bg-purple-500/5 px-3.5 py-2.5 text-[11.5px]">
                    <div className="flex items-center gap-1.5 font-mono text-[10.5px] text-purple-600 dark:text-purple-400 font-semibold mb-1">
                      <BrainCircuit className="h-3.5 w-3.5" />
                      <span>[thinking] 思考过程</span>
                    </div>
                    <div className="text-[var(--text-secondary)] whitespace-pre-wrap">
                      {m.thinking}
                    </div>
                  </div>
                )}

                <div
                  className={`rounded-xl px-4 py-3 text-[12.5px] leading-relaxed whitespace-pre-wrap ${
                    m.role === 'user'
                      ? 'bg-[var(--accent-bg)] text-[var(--accent-fg)]'
                      : 'border xf-border bg-[var(--bg-canvas)]'
                  }`}
                >
                  {m.content}
                </div>
              </div>

              {m.role === 'user' && (
                <div className="h-7 w-7 rounded-lg bg-[var(--bg-subtle)] flex items-center justify-center shrink-0">
                  <User className="h-4 w-4" />
                </div>
              )}
            </div>
          ))}
        </div>

        {/* Input Box */}
        <form
          onSubmit={handleSend}
          className="p-3.5 border-t xf-border bg-[var(--bg-surface)] flex items-center gap-2.5"
        >
          <input
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="询问当前 XBOW 任务发现、漏洞验证证据、未覆盖资产或下发渗透指令..."
            className="xf-input flex-1 rounded-lg px-3.5 py-2 text-[12.5px]"
          />
          <button
            type="submit"
            disabled={sending || !input.trim()}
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
