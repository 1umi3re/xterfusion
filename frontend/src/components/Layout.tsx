import type { ReactNode } from 'react';
import {
  Activity,
  BarChart3,
  Bell,
  BookOpen,
  Bot,
  ClipboardCheck,
  Container,
  Cpu,
  Crosshair,
  FileText,
  Flag,
  FolderSync,
  Globe,
  LayoutDashboard,
  Layers,
  LogOut,
  MessageSquare,
  Moon,
  OctagonAlert,
  Plus,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldBan,
  Sun,
  Swords,
  Terminal,
  Trophy,
  UserCheck,
  Workflow,
  Wrench,
} from 'lucide-react';
import { useTheme } from '../lib/theme';
import type { SseState } from '../lib/sse';
import type { AuthUserItem, SystemInfo, TaskSummary } from '../types/api';

export type NavTab =
  | 'dashboard'
  | 'ctf'
  | 'campaigns'
  | 'chat'
  | 'tasks'
  | 'findings'
  | 'traffic'
  | 'assets'
  | 'assets-sync'
  | 'notifications'
  | 'webshells'
  | 'llm'
  | 'agents'
  | 'knowledge'
  | 'tools'
  | 'arsenal'
  | 'workflow'
  | 'nodes'
  | 'intercept'
  | 'approvals'
  | 'logs'
  | 'benchmarks'
  | 'tsecbench';

interface LayoutProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  tasks: TaskSummary[];
  selectedTaskId: string | null;
  onSelectTask: (taskId: string) => void;
  systemInfo: SystemInfo | null;
  sseState: SseState;
  totalPendingApprovals: number;
  emergencyStopped: boolean;
  onToggleEmergencyStop: () => void;
  loading: boolean;
  onRefresh: () => void;
  onOpenCreateTask: () => void;
  onOpenCreateCtf: () => void;
  onOpenLaunchXbow: () => void;
  onRunDemo: () => void;
  demoRunning: boolean;
  rbacEnabled?: boolean;
  currentUser?: AuthUserItem | null;
  onLogout?: () => void;
  children: ReactNode;
}

const FEATURE_NAV: Array<{ id: NavTab; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'dashboard', label: '仪表盘', icon: LayoutDashboard },
  { id: 'ctf', label: 'CTF 解题台', icon: Flag },
  { id: 'campaigns', label: '演练战役', icon: Swords },
  { id: 'chat', label: '对话', icon: MessageSquare },
  { id: 'tasks', label: '任务', icon: Layers },
  { id: 'findings', label: '发现', icon: ShieldAlert },
  { id: 'traffic', label: '流量', icon: Activity },
  { id: 'assets', label: '资产', icon: Globe },
  { id: 'assets-sync', label: '资产同步', icon: FolderSync },
  { id: 'notifications', label: '通知', icon: Bell },
  { id: 'webshells', label: 'WebShell', icon: Terminal },
];

const SYSTEM_NAV: Array<{ id: NavTab; label: string; icon: typeof Cpu }> = [
  { id: 'llm', label: 'LLM', icon: Cpu },
  { id: 'agents', label: 'Agent', icon: Bot },
  { id: 'knowledge', label: '知识与角色', icon: BookOpen },
  { id: 'tools', label: '工具 & 脚本库', icon: Wrench },
  { id: 'arsenal', label: '武器库', icon: Crosshair },
  { id: 'workflow', label: '模板与触发', icon: Workflow },
  { id: 'nodes', label: '跳板节点', icon: Server },
  { id: 'intercept', label: '拦截规则', icon: ShieldBan },
  { id: 'approvals', label: '审批记录', icon: ClipboardCheck },
  { id: 'logs', label: '日志', icon: FileText },
  { id: 'benchmarks', label: '测评与协同', icon: BarChart3 },
  { id: 'tsecbench', label: 'TSecBench 平台', icon: Trophy },
];

export function Layout({
  activeTab,
  onSelectTab,
  tasks,
  selectedTaskId,
  onSelectTask,
  systemInfo,
  sseState,
  totalPendingApprovals,
  emergencyStopped,
  onToggleEmergencyStop,
  loading,
  onRefresh,
  onOpenCreateTask,
  onOpenCreateCtf,
  onOpenLaunchXbow,
  rbacEnabled,
  currentUser,
  onLogout,
  children,
}: LayoutProps) {
  const { theme, toggleTheme } = useTheme();

  return (
    <div className="h-full flex overflow-hidden">
      {/* Left Sidebar */}
      <aside className="w-[220px] shrink-0 border-r xf-border bg-[var(--bg-surface)] flex flex-col justify-between">
        <div className="overflow-y-auto">
          {/* Brand */}
          <div className="h-12 px-4 border-b xf-border flex items-center justify-between">
            <div className="flex items-center gap-2.5">
              <div className="h-6 w-6 rounded-md bg-[var(--accent-bg)] text-[var(--accent-fg)] flex items-center justify-center font-mono text-xs font-bold">
                XF
              </div>
              <div className="leading-tight">
                <div className="text-[13px] font-semibold tracking-tight">XterFusion</div>
                <div className="text-[10px] text-[var(--text-muted)] font-mono">
                  v0.5 · Enterprise Red-Team
                </div>
              </div>
            </div>
          </div>

          {/* Primary Navigation: 功能 */}
          <nav className="p-2.5 space-y-0.5">
            <div className="px-2 pt-1 pb-1 text-[10px] font-medium uppercase tracking-wider text-[var(--text-muted)]">
              功能
            </div>
            {FEATURE_NAV.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => onSelectTab(item.id)}
                  className={`w-full flex items-center justify-between px-2.5 py-1.5 rounded-md text-[12.5px] font-medium transition-colors cursor-pointer ${
                    active
                      ? 'bg-[var(--bg-subtle)] text-[var(--text-primary)] font-semibold'
                      : 'text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]/70 hover:text-[var(--text-primary)]'
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon className="h-4 w-4 shrink-0" />
                    <span>{item.label}</span>
                  </span>
                  {item.id === 'tasks' && (
                    <span className="px-1.5 py-0.2 rounded-full text-[10px] font-mono bg-[var(--bg-canvas)] border xf-border text-[var(--text-secondary)]">
                      {tasks.length}
                    </span>
                  )}
                </button>
              );
            })}

            <div className="px-2 pt-3 pb-1 text-[10px] font-medium uppercase tracking-wider text-[var(--text-muted)]">
              系统
            </div>
            {SYSTEM_NAV.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => onSelectTab(item.id)}
                  className={`w-full flex items-center justify-between px-2.5 py-1.5 rounded-md text-[12.5px] font-medium transition-colors cursor-pointer ${
                    active
                      ? 'bg-[var(--bg-subtle)] text-[var(--text-primary)] font-semibold'
                      : 'text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]/70 hover:text-[var(--text-primary)]'
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon className="h-4 w-4 shrink-0" />
                    <span>{item.label}</span>
                  </span>
                  {item.id === 'approvals' && totalPendingApprovals > 0 && (
                    <span className="h-4 min-w-4 px-1 rounded-full text-[10px] font-bold bg-amber-500 text-white flex items-center justify-center tabular-nums">
                      {totalPendingApprovals}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          {/* Runtime & Harness Status Pill */}
          {systemInfo && (
            <div className="mx-2.5 mt-1 p-2.5 rounded-md border xf-border bg-[var(--bg-canvas)] space-y-1">
              <div className="text-[10px] font-medium uppercase tracking-wider text-[var(--text-muted)]">
                Active Runtime
              </div>
              <div className="flex items-center justify-between text-[11px]">
                <span className="text-[var(--text-secondary)]">Harness</span>
                <span className="font-mono font-medium">{systemInfo.active_harness}</span>
              </div>
              {systemInfo.llm_runtime && (
                <div className="flex items-center justify-between text-[11px] gap-2">
                  <span className="text-[var(--text-secondary)] shrink-0">LLM</span>
                  <span
                    className={`font-mono truncate ${
                      systemInfo.llm_runtime.is_deterministic
                        ? 'text-amber-600 dark:text-amber-400'
                        : 'text-emerald-600 dark:text-emerald-400'
                    }`}
                    title={`${systemInfo.llm_runtime.provider_class || ''} · ${
                      systemInfo.llm_runtime.model_id || ''
                    }`}
                  >
                    {systemInfo.llm_runtime.is_deterministic
                      ? 'deterministic'
                      : systemInfo.llm_runtime.model_id || systemInfo.llm_provider}
                  </span>
                </div>
              )}
              <div className="flex items-center justify-between text-[11px]">
                <span className="text-[var(--text-secondary)]">MITM Proxy</span>
                <span className="font-mono text-emerald-600 dark:text-emerald-400">:8788</span>
              </div>
              {currentUser && (
                <div className="flex items-center justify-between text-[11px] pt-1 border-t xf-border">
                  <span className="text-[var(--text-secondary)] inline-flex items-center gap-1 truncate">
                    <UserCheck className="h-3 w-3 text-indigo-500 shrink-0" />
                    <span className="truncate">{currentUser.username}</span>
                  </span>
                  <span className="font-mono text-[10px] px-1.5 py-0.2 rounded bg-indigo-500/15 text-indigo-600 dark:text-indigo-400">
                    {currentUser.role}
                  </span>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Sidebar Footer */}
        <div className="p-2.5 border-t xf-border flex items-center justify-between gap-1.5">
          <div className="flex items-center gap-1">
            <button
              onClick={toggleTheme}
              className="xf-btn-secondary flex items-center gap-1 px-2 py-1.5 rounded-md text-[11.5px] font-medium cursor-pointer"
              title="切换深浅色主题"
            >
              {theme === 'dark' ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
              <span>{theme === 'dark' ? '浅色' : '深色'}</span>
            </button>
            {rbacEnabled && onLogout && (
              <button
                onClick={onLogout}
                className="xf-btn-secondary p-1.5 rounded-md cursor-pointer"
                title="切换角色 / 退出登录"
              >
                <LogOut className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
          <span
            className="inline-flex items-center gap-1.5 text-[11px] text-[var(--text-muted)] font-mono"
            title={`SSE Stream: ${sseState}`}
          >
            <span
              className={`h-2 w-2 rounded-full ${
                sseState === 'live'
                  ? 'bg-emerald-500'
                  : sseState === 'connecting' || sseState === 'reconnecting'
                    ? 'bg-amber-500 animate-pulse'
                    : 'bg-zinc-400'
              }`}
            />
            {sseState === 'live' ? 'SSE' : sseState}
          </span>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top 48px Utility Header */}
        <header className="h-12 shrink-0 px-5 border-b xf-border bg-[var(--bg-surface)] flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <span className="text-[11px] text-[var(--text-secondary)] shrink-0">当前任务焦点:</span>
            <select
              value={selectedTaskId ?? ''}
              onChange={(e) => onSelectTask(e.target.value)}
              className="xf-input rounded-md px-2.5 py-1 text-[12px] font-medium max-w-[360px] truncate"
              aria-label="Select Task"
            >
              {tasks.length === 0 ? (
                <option value="">暂无任务 — 请启动 XBOW 靶场或新建任务</option>
              ) : (
                tasks.map((t) => (
                  <option key={t.task_id} value={t.task_id}>
                    {t.name} ({t.status})
                    {t.xbow_meta?.flag_verified || t.ctf_meta?.flag_verified ? ' · [Flag 已验证]' : ''}
                  </option>
                ))
              )}
            </select>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              onClick={onToggleEmergencyStop}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-[12px] font-semibold cursor-pointer transition-colors ${
                emergencyStopped
                  ? 'bg-rose-600 text-white animate-pulse'
                  : 'border border-rose-500/40 bg-rose-500/10 text-rose-600 dark:text-rose-400 hover:bg-rose-500/20'
              }`}
              title="一键全局紧急制动：暂停全部任务、冻结 :8788 代理外发并冻结全部内网跳板节点"
            >
              <OctagonAlert className="h-3.5 w-3.5" />
              <span>{emergencyStopped ? '解除紧急制动' : '紧急制动'}</span>
            </button>
            <button
              onClick={onOpenCreateCtf}
              className="xf-btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
            >
              <Flag className="h-3.5 w-3.5 text-emerald-500" />
              <span>CTF 题目</span>
            </button>
            <button
              onClick={onOpenLaunchXbow}
              className="xf-btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
            >
              <Container className="h-3.5 w-3.5 text-emerald-500" />
              <span>XBOW 靶场任务</span>
            </button>
            <button
              onClick={onOpenCreateTask}
              className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>新建任务</span>
            </button>
            <button
              onClick={onRefresh}
              className="xf-btn-secondary p-1.5 rounded-md cursor-pointer"
              title="刷新数据"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            </button>
          </div>
        </header>

        {/* Scrollable Workspace Body */}
        <main className="flex-1 overflow-y-auto p-5">{children}</main>
      </div>
    </div>
  );
}
