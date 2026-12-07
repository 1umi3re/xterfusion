import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { ShieldCheck } from 'lucide-react';
import { api, setAuthToken } from './lib/api';
import { useTaskStream } from './lib/sse';
import type {
  AuditEvent,
  AuthUserItem,
  ExplorationNode,
  SystemInfo,
  TaskObservation,
  TaskSummary,
} from './types/api';
import { Layout, type NavTab } from './components/Layout';
import { EvidenceDrawer } from './components/EvidenceDrawer';
import { CreateTaskModal } from './components/CreateTaskModal';
import { CreateCtfModal } from './components/CreateCtfModal';
import { LaunchXbowModal } from './components/LaunchXbowModal';
import { DashboardPage } from './pages/DashboardPage';
import { CtfArenaPage } from './pages/CtfArenaPage';
import { CampaignsPage } from './pages/CampaignsPage';
import { TasksPage, type TaskDetailTab } from './pages/TasksPage';
import { FindingsPage } from './pages/FindingsPage';
import { TrafficPage } from './pages/TrafficPage';
import { AssetsPage } from './pages/AssetsPage';
import { ChatPage } from './pages/ChatPage';
import { LlmProfilesPage } from './pages/LlmProfilesPage';
import { AgentsPage } from './pages/AgentsPage';
import { ToolsPage } from './pages/ToolsPage';
import { NodesPage } from './pages/NodesPage';
import { InterceptRulesPage } from './pages/InterceptRulesPage';
import { ApprovalsPage } from './pages/ApprovalsPage';
import { LogsPage } from './pages/LogsPage';
import { BenchmarksPage } from './pages/BenchmarksPage';
import { TSecBenchPage } from './pages/TSecBenchPage';
import { ArsenalPage } from './pages/ArsenalPage';
import { KnowledgePage } from './pages/KnowledgePage';
import { AssetSyncPage } from './pages/AssetSyncPage';
import { NotificationsPage } from './pages/NotificationsPage';
import { WorkflowPage } from './pages/WorkflowPage';
import { WebShellPage } from './pages/WebShellPage';

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('tasks');
  const [tasksViewMode, setTasksViewMode] = useState<'list' | 'detail'>('list');
  const [taskDetailTab, setTaskDetailTab] = useState<TaskDetailTab>('sessions');
  const [tasks, setTasks] = useState<TaskSummary[]>([]);
  const [selectedTaskId, setSelectedTaskId] = useState<string | null>(null);
  const [observation, setObservation] = useState<TaskObservation | null>(null);
  const [systemInfo, setSystemInfo] = useState<SystemInfo | null>(null);
  const [emergencyStopped, setEmergencyStopped] = useState(false);
  const [liveEvents, setLiveEvents] = useState<AuditEvent[]>([]);
  const [loading, setLoading] = useState(false);
  const [demoRunning, setDemoRunning] = useState(false);
  const [createOpen, setCreateOpen] = useState(false);
  const [ctfCreateOpen, setCtfCreateOpen] = useState(false);
  const [xbowOpen, setXbowOpen] = useState(false);
  const [drawerState, setDrawerState] = useState<{
    open: boolean;
    node?: ExplorationNode | null;
    hash?: string | null;
  }>({ open: false });

  // RBAC state (disabled by default when server runs --auth-mode off)
  const [rbacEnabled, setRbacEnabled] = useState(false);
  const [authenticated, setAuthenticated] = useState(true);
  const [currentUser, setCurrentUser] = useState<AuthUserItem | null>(null);
  const [loginUser, setLoginUser] = useState('director');
  const [loginPass, setLoginPass] = useState('director123');
  const [loginError, setLoginError] = useState('');

  const checkAuth = useCallback(async () => {
    try {
      const me = await api.authMe();
      setRbacEnabled(Boolean(me.rbac_enabled));
      setAuthenticated(Boolean(me.authenticated));
      setCurrentUser(me.user ?? null);
    } catch {
      setRbacEnabled(false);
      setAuthenticated(true);
    }
  }, []);

  const refreshTasks = useCallback(async (preferredTaskId?: string) => {
    setLoading(true);
    try {
      const [tasksRes, sysRes, polRes] = await Promise.all([
        api.listTasks(),
        api.harnesses(),
        api.getResourcePolicy().catch(() => null),
      ]);
      setTasks(tasksRes.tasks);
      setSystemInfo(sysRes);
      if (polRes) setEmergencyStopped(Boolean(polRes.policy.emergency_stopped));
      setSelectedTaskId((prev) => {
        if (preferredTaskId) return preferredTaskId;
        if (prev && tasksRes.tasks.some((t) => t.task_id === prev)) return prev;
        return tasksRes.tasks[0]?.task_id ?? null;
      });
    } finally {
      setLoading(false);
    }
  }, []);

  const refreshObservation = useCallback(async (taskId: string | null) => {
    if (!taskId) {
      setObservation(null);
      return;
    }
    try {
      const obs = await api.observeTask(taskId);
      setObservation(obs);
    } catch {
      setObservation(null);
    }
  }, []);

  useEffect(() => {
    checkAuth();
    refreshTasks();
  }, [checkAuth, refreshTasks]);

  useEffect(() => {
    setLiveEvents([]);
    refreshObservation(selectedTaskId);
  }, [selectedTaskId, refreshObservation]);

  const sseState = useTaskStream(
    selectedTaskId,
    (ev) => {
      setLiveEvents((prev) => {
        if (prev.some((x) => x.event_id === ev.event_id)) return prev;
        return [...prev.slice(-99), ev];
      });
      if (
        ev.event_type === 'task_status_changed' ||
        ev.event_type === 'approval_requested' ||
        ev.event_type === 'approval_decided' ||
        ev.event_type === 'exploration_node_status_updated'
      ) {
        refreshObservation(selectedTaskId);
        refreshTasks();
      }
    },
    () => {
      refreshObservation(selectedTaskId);
      refreshTasks();
    },
  );

  const totalPendingApprovals = useMemo(
    () => tasks.reduce((sum, t) => sum + t.pending_approvals_count, 0),
    [tasks],
  );

  const handleToggleEmergencyStop = async () => {
    const res = await api.emergencyStop(!emergencyStopped);
    setEmergencyStopped(res.emergency_stopped);
    refreshTasks();
    refreshObservation(selectedTaskId);
  };

  const handleRunDemo = async () => {
    setDemoRunning(true);
    try {
      const res = await api.runDemoTask(systemInfo?.active_harness || 'native');
      await refreshTasks(res.task_id);
      setSelectedTaskId(res.task_id);
      setActiveTab('tasks');
      setTasksViewMode('detail');
      setTaskDetailTab('sessions');
    } finally {
      setDemoRunning(false);
    }
  };

  const handleRefreshAll = () => {
    refreshTasks();
    refreshObservation(selectedTaskId);
  };

  const handleOpenTaskDetail = (taskId: string, initialTab?: string) => {
    setSelectedTaskId(taskId);
    refreshObservation(taskId);
    setActiveTab('tasks');
    setTasksViewMode('detail');
    if (initialTab) {
      setTaskDetailTab(initialTab as TaskDetailTab);
    } else {
      setTaskDetailTab('sessions');
    }
  };

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    setLoginError('');
    try {
      const res = await api.authLogin(loginUser.trim(), loginPass);
      setAuthToken(res.token);
      setAuthenticated(true);
      setCurrentUser(res);
      refreshTasks();
    } catch (err: any) {
      setLoginError(err?.message || '登录失败');
    }
  };

  const handleLogout = async () => {
    await api.authLogout().catch(() => undefined);
    setAuthToken('');
    await checkAuth();
  };

  return (
    <>
      <Layout
        activeTab={activeTab}
        onSelectTab={(tab) => {
          setActiveTab(tab);
          if (tab === 'tasks') {
            setTasksViewMode('list');
          }
        }}
        tasks={tasks}
        selectedTaskId={selectedTaskId}
        onSelectTask={(tid) => {
          setSelectedTaskId(tid);
          if (activeTab === 'tasks') {
            setTasksViewMode('detail');
          }
        }}
        systemInfo={systemInfo}
        sseState={sseState}
        totalPendingApprovals={totalPendingApprovals}
        emergencyStopped={emergencyStopped}
        onToggleEmergencyStop={handleToggleEmergencyStop}
        loading={loading}
        onRefresh={handleRefreshAll}
        onOpenCreateTask={() => setCreateOpen(true)}
        onOpenCreateCtf={() => setCtfCreateOpen(true)}
        onOpenLaunchXbow={() => setXbowOpen(true)}
        onRunDemo={handleRunDemo}
        demoRunning={demoRunning}
        rbacEnabled={rbacEnabled}
        currentUser={currentUser}
        onLogout={handleLogout}
      >
        {activeTab === 'dashboard' && (
          <DashboardPage
            onOpenTask={handleOpenTaskDetail}
            onOpenEvidence={(hash) => setDrawerState({ open: true, hash })}
            onOpenCreateTask={() => setCreateOpen(true)}
            onOpenLaunchXbow={() => setXbowOpen(true)}
          />
        )}

        {activeTab === 'ctf' && (
          <CtfArenaPage
            tasks={tasks}
            activeHarness={systemInfo?.active_harness || 'native'}
            onOpenTask={handleOpenTaskDetail}
            onOpenCreateCtf={() => setCtfCreateOpen(true)}
            onRefresh={handleRefreshAll}
          />
        )}

        {activeTab === 'campaigns' && (
          <CampaignsPage
            tasks={tasks}
            onOpenTask={handleOpenTaskDetail}
            onOpenEvidence={(hash) => setDrawerState({ open: true, hash })}
          />
        )}

        {activeTab === 'chat' && <ChatPage />}

        {activeTab === 'tasks' && (
          <TasksPage
            tasks={tasks}
            selectedTaskId={selectedTaskId}
            observation={observation}
            liveEvents={liveEvents}
            activeHarness={systemInfo?.active_harness || 'pi'}
            viewMode={tasksViewMode}
            detailTab={taskDetailTab}
            onChangeViewMode={setTasksViewMode}
            onChangeDetailTab={setTaskDetailTab}
            onSelectTask={setSelectedTaskId}
            onRefresh={handleRefreshAll}
            onOpenEvidence={(opts) =>
              setDrawerState({ open: true, node: opts.node ?? null, hash: opts.hash ?? null })
            }
            onOpenCreateTask={() => setCreateOpen(true)}
            onOpenLaunchXbow={() => setXbowOpen(true)}
          />
        )}

        {activeTab === 'findings' && (
          <FindingsPage
            onOpenTask={handleOpenTaskDetail}
            onOpenEvidence={(hash) => setDrawerState({ open: true, hash })}
          />
        )}

        {activeTab === 'traffic' && (
          <TrafficPage
            onOpenTask={handleOpenTaskDetail}
            onOpenEvidence={(hash) => setDrawerState({ open: true, hash })}
          />
        )}

        {activeTab === 'assets' && (
          <AssetsPage tasks={tasks} onOpenTask={handleOpenTaskDetail} />
        )}

        {activeTab === 'llm' && <LlmProfilesPage />}

        {activeTab === 'agents' && <AgentsPage />}

        {activeTab === 'tools' && (
          <ToolsPage
            tasks={tasks}
            onOpenEvidence={(hash) => setDrawerState({ open: true, hash })}
          />
        )}

        {activeTab === 'nodes' && <NodesPage />}

        {activeTab === 'intercept' && <InterceptRulesPage />}

        {activeTab === 'approvals' && (
          <ApprovalsPage
            onOpenTask={handleOpenTaskDetail}
            onRefreshGlobal={handleRefreshAll}
          />
        )}

        {activeTab === 'logs' && <LogsPage />}

        {activeTab === 'benchmarks' && <BenchmarksPage systemInfo={systemInfo} />}

        {activeTab === 'tsecbench' && <TSecBenchPage />}

        {activeTab === 'arsenal' && <ArsenalPage />}

        {activeTab === 'knowledge' && <KnowledgePage />}

        {activeTab === 'assets-sync' && <AssetSyncPage />}

        {activeTab === 'notifications' && <NotificationsPage />}

        {activeTab === 'workflow' && <WorkflowPage />}

        {activeTab === 'webshells' && <WebShellPage />}
      </Layout>

      <EvidenceDrawer
        open={drawerState.open}
        onClose={() => setDrawerState({ open: false })}
        node={drawerState.node}
        initialHash={drawerState.hash}
      />

      <CreateTaskModal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        defaultHarness={systemInfo?.active_harness || 'native'}
        onCreated={async (tid) => {
          await refreshTasks(tid);
          await refreshObservation(tid);
          setActiveTab('tasks');
          setTasksViewMode('detail');
          setTaskDetailTab('sessions');
        }}
      />

      <CreateCtfModal
        open={ctfCreateOpen}
        onClose={() => setCtfCreateOpen(false)}
        defaultHarness={systemInfo?.active_harness || 'native'}
        onCreated={async (tid) => {
          await refreshTasks(tid);
          await refreshObservation(tid);
          setSelectedTaskId(tid);
          setActiveTab('tasks');
          setTasksViewMode('detail');
          setTaskDetailTab('sessions');
        }}
      />

      <LaunchXbowModal
        open={xbowOpen}
        onClose={() => setXbowOpen(false)}
        defaultHarness={systemInfo?.active_harness || 'pi'}
        onLaunched={async (tid) => {
          await refreshTasks(tid);
          await refreshObservation(tid);
          setSelectedTaskId(tid);
          setActiveTab('tasks');
          setTasksViewMode('detail');
          setTaskDetailTab('sessions');
        }}
      />

      {/* RBAC Login Gate (only active when backend runs --auth-mode rbac) */}
      {rbacEnabled && !authenticated && (
        <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-xs flex items-center justify-center p-4">
          <form
            onSubmit={handleLogin}
            className="xf-surface rounded-xl w-full max-w-sm p-5 space-y-4 shadow-2xl border xf-border"
          >
            <div className="flex items-center gap-2.5">
              <div className="h-9 w-9 rounded-lg bg-indigo-500/15 text-indigo-500 flex items-center justify-center">
                <ShieldCheck className="h-5 w-5" />
              </div>
              <div>
                <div className="text-[14px] font-semibold">XterFusion 企业演练 RBAC 登录</div>
                <div className="text-[11px] text-[var(--text-secondary)]">
                  操作与审批职责分离（Director / Safety / RedOps）
                </div>
              </div>
            </div>

            {loginError && (
              <div className="p-2 rounded border border-rose-500/40 bg-rose-500/10 text-rose-500 text-[12px]">
                {loginError}
              </div>
            )}

            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                账号 (director / safety / redops / blueobs)
              </label>
              <input
                required
                value={loginUser}
                onChange={(e) => setLoginUser(e.target.value)}
                className="xf-input w-full rounded-md px-3 py-1.5 text-[12.5px] font-mono"
              />
            </div>

            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">口令</label>
              <input
                required
                type="password"
                value={loginPass}
                onChange={(e) => setLoginPass(e.target.value)}
                className="xf-input w-full rounded-md px-3 py-1.5 text-[12.5px] font-mono"
              />
            </div>

            <button
              type="submit"
              className="xf-btn-primary w-full py-2 rounded-md text-[12.5px] font-semibold cursor-pointer"
            >
              登录控制台
            </button>
          </form>
        </div>
      )}
    </>
  );
}
