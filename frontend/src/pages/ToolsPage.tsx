import { useEffect, useState, type FormEvent } from 'react';
import {
  FileCode2,
  GitBranch,
  GitCommitHorizontal,
  Lock,
  Plus,
  RefreshCw,
  ShieldAlert,
  Wrench,
  X,
} from 'lucide-react';
import { api } from '../lib/api';
import type {
  SandboxScriptItem,
  SandboxScriptVersionItem,
  TaskSummary,
  ToolSpecItem,
} from '../types/api';
import { StatusBadge } from '../components/StatusBadge';

interface ToolsPageProps {
  tasks: TaskSummary[];
  onOpenEvidence: (hash: string) => void;
}

export function ToolsPage({ tasks, onOpenEvidence }: ToolsPageProps) {
  const [subTab, setSubTab] = useState<'specs' | 'scripts'>('specs');
  const [tools, setTools] = useState<ToolSpecItem[]>([]);
  const [selectedTool, setSelectedTool] = useState<ToolSpecItem | null>(null);
  const [scripts, setScripts] = useState<SandboxScriptItem[]>([]);
  const [selectedScript, setSelectedScript] = useState<SandboxScriptItem | null>(null);
  const [versions, setVersions] = useState<SandboxScriptVersionItem[]>([]);
  const [loading, setLoading] = useState(false);

  // Create/Commit Script Modal
  const [createOpen, setCreateOpen] = useState(false);
  const [scrTaskId, setScrTaskId] = useState('');
  const [scrPath, setScrPath] = useState('probes/check_service.py');
  const [scrLang, setScrLang] = useState('python');
  const [scrRationale, setScrRationale] = useState('验证目标接口响应头与安全策略');
  const [scrExpected, setScrExpected] = useState('输出 JSON 状态摘要');
  const [scrContent, setScrContent] = useState(
    'import json, sys\nprint(json.dumps({"ok": True, "args": sys.argv[1:]}))\n',
  );
  const [scrErr, setScrErr] = useState('');

  const load = async () => {
    setLoading(true);
    try {
      const [tRes, sRes] = await Promise.all([api.listTools(), api.listScripts()]);
      setTools(tRes.tools);
      setScripts(sRes.scripts);
      if (!selectedTool && tRes.tools.length > 0) setSelectedTool(tRes.tools[0]);
      if (sRes.scripts.length > 0 && !selectedScript) {
        setSelectedScript(sRes.scripts[0]);
      }
      if (!scrTaskId && tasks.length > 0) {
        setScrTaskId(tasks[0].task_id);
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [tasks.length]);

  useEffect(() => {
    if (!selectedScript) {
      setVersions([]);
      return;
    }
    api.listScriptVersions(selectedScript.script_id).then((res) => setVersions(res.versions));
  }, [selectedScript?.script_id, selectedScript?.current_version]);

  const handleToggleTool = async (t: ToolSpecItem) => {
    const updated = await api.updateTool(t.tool_name, { enabled: !t.enabled });
    setTools((prev) => prev.map((x) => (x.tool_name === t.tool_name ? updated : x)));
    if (selectedTool?.tool_name === t.tool_name) setSelectedTool(updated);
  };

  const handleUpdatePolicy = async (t: ToolSpecItem, decision: string) => {
    const updated = await api.updateTool(t.tool_name, { default_decision: decision });
    setTools((prev) => prev.map((x) => (x.tool_name === t.tool_name ? updated : x)));
    if (selectedTool?.tool_name === t.tool_name) setSelectedTool(updated);
  };

  const handleCommitScript = async (e: FormEvent) => {
    e.preventDefault();
    setScrErr('');
    try {
      await api.createScript({
        task_id: scrTaskId || 'global_manual',
        script_path: scrPath.trim(),
        language: scrLang,
        content: scrContent,
        rationale: scrRationale.trim(),
        expected_observation: scrExpected.trim(),
        cleanup_plan: '受 Git 版本库托管，可随时回滚或清理',
      });
      setCreateOpen(false);
      await load();
      setSubTab('scripts');
    } catch (err) {
      setScrErr(err instanceof Error ? err.message : String(err));
    }
  };

  const riskBadge = (risk: string) => {
    if (risk === 'high' || risk === 'critical') {
      return (
        <span className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold bg-rose-500/15 text-rose-600 dark:text-rose-400">
          {risk.toUpperCase()}
        </span>
      );
    }
    if (risk === 'medium') {
      return (
        <span className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold bg-amber-500/15 text-amber-600 dark:text-amber-400">
          MEDIUM
        </span>
      );
    }
    return (
      <span className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
        LOW
      </span>
    );
  };

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[16px] font-semibold tracking-tight">工具规范 &amp; 受控脚本版本库</h1>
          <p className="text-[12px] text-[var(--text-secondary)]">
            强制工具调用说明契约（Rationale / Expected Observation / Cleanup）、参数 Schema 约束与 Git 脚本版本控制
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => setCreateOpen(true)}
            className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>写入受控脚本 (Git)</span>
          </button>
          <button
            onClick={load}
            className="xf-btn-secondary p-1.5 rounded-md cursor-pointer"
            title="刷新"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Inline-Interpreter Ban Security Notice Banner */}
      <div className="rounded-xl border border-amber-500/35 bg-amber-500/5 px-4 py-3 flex items-start gap-3 text-[12px]">
        <Lock className="h-4 w-4 text-amber-500 shrink-0 mt-0.5" />
        <div className="space-y-0.5">
          <div className="font-semibold text-[var(--text-primary)]">
            命令执行铁律：禁止使用 bash/python/node 间接或内联执行代码（Write-Then-Execute + Git 版本控制）
          </div>
          <div className="text-[var(--text-secondary)]">
            系统在 <code className="font-mono">ToolRegistry</code>、<code className="font-mono">ApprovalEngine</code> 与 <code className="font-mono">LocalSandboxChannel</code> 三层同时拦截 <code className="font-mono">bash -c</code> / <code className="font-mono">python3 -c</code> / <code className="font-mono">node -e</code> 等内联执行。任何解释型脚本必须先经 <code className="font-mono">sandbox_write_script</code> 落盘并提交本地 Git 版本控制留痕，执行前自动核验磁盘 SHA-256 防篡改。
          </div>
        </div>
      </div>

      {/* Sub-Tabs */}
      <div className="flex items-center gap-2 border-b xf-border">
        <button
          onClick={() => setSubTab('specs')}
          className={`px-3.5 py-2 text-[12.5px] font-medium border-b-2 cursor-pointer flex items-center gap-1.5 ${
            subTab === 'specs'
              ? 'border-[var(--accent-blue)] text-[var(--text-primary)] font-semibold'
              : 'border-transparent text-[var(--text-secondary)]'
          }`}
        >
          <Wrench className="h-3.5 w-3.5" />
          <span>受控工具规范与调用说明 ({tools.length})</span>
        </button>
        <button
          onClick={() => setSubTab('scripts')}
          className={`px-3.5 py-2 text-[12.5px] font-medium border-b-2 cursor-pointer flex items-center gap-1.5 ${
            subTab === 'scripts'
              ? 'border-[var(--accent-blue)] text-[var(--text-primary)] font-semibold'
              : 'border-transparent text-[var(--text-secondary)]'
          }`}
        >
          <GitBranch className="h-3.5 w-3.5" />
          <span>受控脚本 Git 版本库 ({scripts.length})</span>
        </button>
      </div>

      {subTab === 'specs' ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          {/* Tool List */}
          <div className="lg:col-span-7 space-y-2.5">
            {tools.map((t) => {
              const active = selectedTool?.tool_name === t.tool_name;
              return (
                <div
                  key={t.tool_name}
                  onClick={() => setSelectedTool(t)}
                  className={`xf-surface rounded-xl p-4 cursor-pointer transition-all space-y-2 ${
                    active ? 'ring-2 ring-[var(--accent-blue)]' : 'hover:bg-[var(--bg-subtle)]/40'
                  } ${t.enabled ? '' : 'opacity-60'}`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="font-mono font-semibold text-[13px]">{t.tool_name}</span>
                      {riskBadge(t.risk_level)}
                      <StatusBadge status={t.default_decision} size="xs" />
                    </div>
                    <div className="flex items-center gap-2" onClick={(e) => e.stopPropagation()}>
                      <select
                        value={t.default_decision}
                        onChange={(e) => handleUpdatePolicy(t, e.target.value)}
                        className="xf-input rounded px-2 py-0.5 text-[11px] font-mono"
                      >
                        <option value="allow">默认放行 (ALLOW)</option>
                        <option value="ask">每次申请 (ASK)</option>
                        <option value="deny">全局禁止 (DENY)</option>
                      </select>
                      <button
                        onClick={() => handleToggleTool(t)}
                        className={`px-2.5 py-0.5 rounded-full text-[11px] font-medium cursor-pointer ${
                          t.enabled
                            ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                            : 'bg-zinc-500/20 text-zinc-500'
                        }`}
                      >
                        {t.enabled ? '已启用' : '已禁用'}
                      </button>
                    </div>
                  </div>

                  <div className="text-[12px] text-[var(--text-secondary)]">{t.description}</div>

                  <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono text-[var(--text-muted)]">
                    <span>超时上限: {t.max_timeout_sec}s</span>
                    <span>·</span>
                    <span>速率上限: {t.rate_limit_rpm} RPM</span>
                    <span>·</span>
                    <span>输出上限: {Math.round(t.max_output_bytes / 1024)} KB</span>
                    <span>·</span>
                    <span>{t.require_explanation ? '强制调用说明' : '说明可选'}</span>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Right Spec Inspector */}
          {selectedTool && (
            <div className="lg:col-span-5 xf-surface rounded-xl p-4 space-y-4 h-fit">
              <div className="pb-3 border-b xf-border">
                <div className="text-[14px] font-semibold">{selectedTool.display_name}</div>
                <div className="font-mono text-[11px] text-[var(--text-muted)] mt-0.5">
                  通道白名单: {selectedTool.allowed_channels.join(', ')}
                </div>
              </div>

              <div>
                <div className="text-[11.5px] font-semibold text-[var(--text-secondary)] mb-1.5">
                  参数 Schema 规范（调用前由 ToolRegistry 硬校验）
                </div>
                <div className="space-y-1.5 text-[11.5px]">
                  {Object.entries(selectedTool.param_schema.properties || {}).map(([k, desc]) => (
                    <div
                      key={k}
                      className="p-2 rounded-lg border xf-border bg-[var(--bg-canvas)] flex items-start justify-between gap-2"
                    >
                      <span className="font-mono font-semibold text-[var(--accent-blue)]">
                        {k}
                        {selectedTool.param_schema.required?.includes(k) ? ' *' : ''}
                      </span>
                      <span className="text-[var(--text-secondary)] text-right">{desc}</span>
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <div className="text-[11.5px] font-semibold text-[var(--text-secondary)] mb-1.5">
                  强制调用说明契约（写入 actions &amp; 审批单）
                </div>
                <div className="space-y-1.5 text-[11.5px]">
                  {Object.entries(selectedTool.explanation_template || {}).map(([k, v]) => (
                    <div key={k} className="p-2 rounded-lg border xf-border bg-[var(--bg-subtle)]/60">
                      <div className="font-mono text-[10.5px] text-[var(--text-muted)]">{k}</div>
                      <div className="mt-0.5">{v}</div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      ) : (
        /* Tab 2: Version-Controlled Sandbox Scripts */
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div className="lg:col-span-5 xf-surface rounded-xl overflow-hidden">
            <div className="px-4 py-3 border-b xf-border font-semibold text-[13px] flex items-center justify-between">
              <span>已纳入 Git 版本控制的脚本 ({scripts.length})</span>
            </div>
            <div className="divide-y xf-border max-h-[560px] overflow-y-auto">
              {scripts.length === 0 ? (
                <div className="p-10 text-center text-[12px] text-[var(--text-muted)]">
                  尚无受控脚本，点击右上角「写入受控脚本 (Git)」或等待 Agent 调用 <code className="font-mono">sandbox_write_script</code>。
                </div>
              ) : (
                scripts.map((s) => (
                  <div
                    key={s.script_id}
                    onClick={() => setSelectedScript(s)}
                    className={`p-3.5 cursor-pointer space-y-1.5 ${
                      selectedScript?.script_id === s.script_id
                        ? 'bg-[var(--accent-blue-soft)]'
                        : 'hover:bg-[var(--bg-subtle)]/40'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[12px] font-semibold truncate">
                        {s.rel_path}
                      </span>
                      <span className="px-2 py-0.5 rounded-full text-[10px] font-mono font-bold bg-indigo-500/15 text-indigo-600 dark:text-indigo-400">
                        v{s.current_version} · {s.language}
                      </span>
                    </div>
                    <div className="text-[11.5px] text-[var(--text-secondary)] truncate">
                      {s.latest_rationale || '—'}
                    </div>
                    <div className="flex items-center justify-between text-[10.5px] font-mono text-[var(--text-muted)]">
                      <span>git:{s.latest_git_commit.slice(0, 10)}</span>
                      <span>sha256:{s.latest_sha256.slice(0, 10)}</span>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="lg:col-span-7 xf-surface rounded-xl p-4 space-y-4">
            {selectedScript ? (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b xf-border">
                  <div>
                    <div className="font-mono text-[13.5px] font-semibold">
                      {selectedScript.rel_path}
                    </div>
                    <div className="text-[11px] font-mono text-[var(--text-muted)]">
                      Task: {selectedScript.task_id} · Latest Commit: {selectedScript.latest_git_commit}
                    </div>
                  </div>
                  {selectedScript.evidence_hash && (
                    <button
                      onClick={() => onOpenEvidence(selectedScript.evidence_hash!)}
                      className="xf-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11px] font-mono cursor-pointer"
                    >
                      <FileCode2 className="h-3.5 w-3.5" />
                      <span>SHA-256 证据</span>
                    </button>
                  )}
                </div>

                <div className="space-y-3 max-h-[500px] overflow-y-auto">
                  {versions.map((v) => (
                    <div
                      key={v.version_id}
                      className="rounded-xl border xf-border bg-[var(--bg-canvas)] p-3.5 space-y-2"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                        <span className="inline-flex items-center gap-1.5 font-semibold text-indigo-600 dark:text-indigo-400">
                          <GitCommitHorizontal className="h-3.5 w-3.5" />
                          <span>v{v.version}</span>
                          <span>· commit {v.git_commit.slice(0, 10)}</span>
                        </span>
                        <span className="text-[var(--text-muted)]">
                          sha256:{v.sha256.slice(0, 12)} · {v.created_at.slice(0, 19)}
                        </span>
                      </div>
                      <div className="text-[12px]">
                        <strong>编写说明：</strong>
                        {v.rationale}
                      </div>
                      <details open={v.version === selectedScript.current_version}>
                        <summary className="text-[11px] cursor-pointer text-[var(--text-secondary)] font-medium">
                          查看完整源码 ({v.content.length} chars)
                        </summary>
                        <pre className="mt-1.5 p-2.5 rounded-lg border xf-border bg-[var(--bg-subtle)] font-mono text-[11px] overflow-x-auto whitespace-pre-wrap">
                          {v.content}
                        </pre>
                      </details>
                      {v.diff_text && v.version > 1 && (
                        <details>
                          <summary className="text-[11px] cursor-pointer text-emerald-600 dark:text-emerald-400 font-medium">
                            查看相对 v{v.version - 1} 的 Unified Diff
                          </summary>
                          <pre className="mt-1.5 p-2.5 rounded-lg border xf-border bg-[var(--bg-subtle)] font-mono text-[11px] overflow-x-auto whitespace-pre-wrap">
                            {v.diff_text}
                          </pre>
                        </details>
                      )}
                    </div>
                  ))}
                </div>
              </>
            ) : (
              <div className="p-12 text-center text-[12px] text-[var(--text-muted)]">
                选择左侧受控脚本查看 Git 提交版本链、SHA-256 校验值与代码 Diff
              </div>
            )}
          </div>
        </div>
      )}

      {/* Commit Managed Script Modal */}
      {createOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-black/40 backdrop-blur-[1px]" onClick={() => setCreateOpen(false)} />
          <form
            onSubmit={handleCommitScript}
            className="relative z-10 w-full max-w-2xl xf-surface rounded-xl p-5 space-y-3.5"
          >
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <GitBranch className="h-4 w-4 text-indigo-500" />
                <h3 className="text-[14px] font-semibold">写入受控脚本并自动提交 Git 版本控制</h3>
              </div>
              <button
                type="button"
                onClick={() => setCreateOpen(false)}
                className="xf-btn-secondary p-1 rounded cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {scrErr && (
              <div className="p-2.5 rounded-md border border-rose-500/30 bg-rose-500/10 text-rose-500 text-[12px] flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 shrink-0" />
                <span>{scrErr}</span>
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-[12px]">
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">归属任务</label>
                <select
                  value={scrTaskId}
                  onChange={(e) => setScrTaskId(e.target.value)}
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono text-[11.5px]"
                >
                  <option value="global_manual">global_manual</option>
                  {tasks.map((t) => (
                    <option key={t.task_id} value={t.task_id}>
                      {t.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">脚本相对路径</label>
                <input
                  value={scrPath}
                  onChange={(e) => setScrPath(e.target.value)}
                  required
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">解释型语言</label>
                <select
                  value={scrLang}
                  onChange={(e) => setScrLang(e.target.value)}
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                >
                  <option value="python">python (.py)</option>
                  <option value="node">node (.js)</option>
                  <option value="sh">sh (.sh)</option>
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-[12px]">
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">调用与编写说明 (Rationale) *</label>
                <input
                  value={scrRationale}
                  onChange={(e) => setScrRationale(e.target.value)}
                  required
                  className="xf-input w-full rounded-md px-2.5 py-1.5"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">预期观测信号 (Expected)</label>
                <input
                  value={scrExpected}
                  onChange={(e) => setScrExpected(e.target.value)}
                  className="xf-input w-full rounded-md px-2.5 py-1.5"
                />
              </div>
            </div>

            <div className="text-[12px]">
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">脚本源码 (静态安全扫描 + Git Commit)</label>
              <textarea
                value={scrContent}
                onChange={(e) => setScrContent(e.target.value)}
                rows={7}
                required
                className="xf-input w-full rounded-md p-2.5 font-mono text-[11.5px]"
              />
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t xf-border">
              <button
                type="button"
                onClick={() => setCreateOpen(false)}
                className="xf-btn-secondary px-3 py-1.5 rounded-md text-[12px] cursor-pointer"
              >
                取消
              </button>
              <button
                type="submit"
                className="xf-btn-primary px-3.5 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
              >
                写入并提交 Git 版本
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
