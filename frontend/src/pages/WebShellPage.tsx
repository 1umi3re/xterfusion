import { useEffect, useState } from 'react';
import { Lock, RefreshCw, Search, ShieldAlert, Terminal } from 'lucide-react';
import { api } from '../lib/api';
import type { WebShellItem } from '../types/api';

const errText = (err: unknown) => (err instanceof Error ? err.message : String(err));

const shortTime = (value?: string) =>
  value ? value.replace('T', ' ').replace('Z', '').slice(0, 19) : '—';

export function WebShellPage() {
  const [taskId, setTaskId] = useState('');
  const [shells, setShells] = useState<WebShellItem[]>([]);
  const [filteredTaskId, setFilteredTaskId] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const load = async (filter: string) => {
    setLoading(true);
    setError('');
    try {
      const res = await api.listWebshells(filter.trim());
      setShells(res.webshells);
      setFilteredTaskId(res.task_id);
    } catch (err) {
      setShells([]);
      setError(errText(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load('');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const activeCount = shells.filter((shell) => shell.status === 'active').length;
  const withPassword = shells.filter((shell) => shell.has_password).length;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <Terminal className="h-5 w-5 text-indigo-500" />
          <div>
            <h1 className="text-[16px] font-semibold tracking-tight">WebShell 注册表（只读）</h1>
            <p className="text-[12px] text-[var(--text-secondary)]">
              受控 WebShell 会话登记、密码掩码与最近使用时间；实际执行仅由 Agent 通过受控工具发起
            </p>
          </div>
        </div>
        <button
          onClick={() => load(taskId)}
          className="xf-btn-secondary p-1.5 rounded-md cursor-pointer"
          title="刷新"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
        </button>
      </div>

      <div className="rounded-xl border border-indigo-500/30 bg-indigo-500/5 px-4 py-3 flex items-start gap-3 text-[12px]">
        <Lock className="h-4 w-4 text-indigo-500 shrink-0 mt-0.5" />
        <div className="space-y-0.5">
          <div className="font-semibold text-[var(--text-primary)]">只读视图 · 执行入口在 Agent 工具层</div>
          <div className="text-[var(--text-secondary)]">
            本页仅用于展示 WebShell 注册信息（URL 与密码均为掩码）。上传、执行、文件操作等需由 Agent 通过
            <code className="font-mono mx-1">webshell_*</code>
            受控工具发起，并走审批与 Scope 校验；Web 控制台不提供任意命令执行入口。
          </div>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <input
          value={taskId}
          onChange={(e) => setTaskId(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') load(taskId);
          }}
          placeholder="按 task_id 过滤（留空 = 全部任务）"
          className="xf-input rounded-md px-3 py-1.5 text-[12px] font-mono w-[340px]"
        />
        <button
          onClick={() => load(taskId)}
          disabled={loading}
          className="xf-btn-primary inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md text-[12px] font-medium cursor-pointer disabled:opacity-50"
        >
          <Search className="h-3.5 w-3.5" />
          <span>查询</span>
        </button>
        {filteredTaskId && (
          <button
            onClick={() => {
              setTaskId('');
              load('');
            }}
            className="xf-btn-secondary px-2.5 py-1.5 rounded-md text-[11.5px] cursor-pointer"
          >
            清除过滤
          </button>
        )}
        <span className="text-[11.5px] text-[var(--text-muted)] font-mono">
          共 {shells.length} 条 · active {activeCount} · 带口令 {withPassword}
        </span>
      </div>

      {error && (
        <div className="p-2.5 rounded-md border border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400 text-[12px] flex items-start gap-2">
          <ShieldAlert className="h-4 w-4 shrink-0" />
          <span className="break-all">{error}</span>
        </div>
      )}

      <div className="xf-surface rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-[11.5px]">
            <thead>
              <tr className="border-b xf-border bg-[var(--bg-subtle)]/50 text-[10.5px] text-[var(--text-muted)]">
                <th className="text-left px-3 py-2 font-medium">shell_id</th>
                <th className="text-left px-3 py-2 font-medium">task_id</th>
                <th className="text-left px-3 py-2 font-medium">URL</th>
                <th className="text-left px-3 py-2 font-medium">类型 / 方法</th>
                <th className="text-left px-3 py-2 font-medium">密码</th>
                <th className="text-left px-3 py-2 font-medium">状态</th>
                <th className="text-left px-3 py-2 font-medium">OS</th>
                <th className="text-left px-3 py-2 font-medium">最近使用</th>
                <th className="text-left px-3 py-2 font-medium">创建</th>
              </tr>
            </thead>
            <tbody className="divide-y xf-border">
              {shells.length === 0 ? (
                <tr>
                  <td colSpan={9} className="px-3 py-8 text-center text-[12px] text-[var(--text-muted)]">
                    {loading
                      ? '加载中…'
                      : '暂无 WebShell 记录。当 Agent 成功建立 WebShell 会话后会登记在这里（密码与 URL 掩码）。'}
                  </td>
                </tr>
              ) : (
                shells.map((shell) => (
                  <tr key={shell.shell_id} className="hover:bg-[var(--bg-subtle)]/40">
                    <td className="px-3 py-1.5 font-mono text-[11px]">{shell.shell_id}</td>
                    <td className="px-3 py-1.5 font-mono text-[10.5px] text-[var(--text-secondary)] max-w-[180px]">
                      <span className="truncate" title={shell.task_id}>
                        {shell.task_id}
                      </span>
                    </td>
                    <td className="px-3 py-1.5 font-mono text-[10.5px] text-[var(--text-secondary)] max-w-[260px]">
                      <span className="line-clamp-2 break-all" title={shell.url}>
                        {shell.url || '—'}
                      </span>
                    </td>
                    <td className="px-3 py-1.5">
                      <div className="font-mono text-[11px]">{shell.shell_type || '—'}</div>
                      <div className="font-mono text-[10px] text-[var(--text-muted)]">
                        {shell.method || '—'} · {shell.cmd_param || '—'}
                      </div>
                    </td>
                    <td className="px-3 py-1.5 font-mono text-[11px] text-[var(--text-muted)]">
                      {shell.password || '—'}
                    </td>
                    <td className="px-3 py-1.5">
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10.5px] font-semibold ${
                          shell.status === 'active'
                            ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                            : 'bg-zinc-500/15 text-zinc-500'
                        }`}
                      >
                        {shell.status || 'unknown'}
                      </span>
                    </td>
                    <td className="px-3 py-1.5 font-mono text-[10.5px] text-[var(--text-secondary)]">
                      {shell.os_info || '—'}
                    </td>
                    <td className="px-3 py-1.5 text-[10.5px] text-[var(--text-muted)]">{shortTime(shell.last_used_at)}</td>
                    <td className="px-3 py-1.5 text-[10.5px] text-[var(--text-muted)]">
                      {shortTime(shell.created_at)}
                      {shell.created_by ? ` · ${shell.created_by}` : ''}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
