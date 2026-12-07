import type {
  AgentConfigItem,
  ApprovalRecord,
  ApprovalRule,
  AssetACL,
  AssetCounts,
  AssetImportResult,
  AssetQueryResponse,
  AssetSourceItem,
  AsyncJobCancelResult,
  AsyncJobItem,
  AuditChainStatus,
  AuthUserItem,
  BackgroundJob,
  CampaignItem,
  ChatMessageItem,
  ChatSendResult,
  ChatSessionItem,
  CollabAdapterInfo,
  CollabJob,
  CtfCategoryType,
  CtfFlagSubmission,
  CtfMeta,
  CtfPlatformConfig,
  EnterpriseItem,
  EnrichStats,
  EnrichSubmitResult,
  EvidenceRecord,
  GlobalOverview,
  KnowledgeDocumentItem,
  KnowledgeIngestResult,
  KnowledgeSearchResponse,
  KnowledgeStats,
  LlmProfileItem,
  LlmProfileListResponse,
  LlmProfileTestResult,
  LlmRuntimeStatus,
  LogEntryItem,
  ManagedNodeItem,
  McpPresetItem,
  McpServerDiscoverResult,
  McpServerItem,
  McpServerTestResult,
  McpServerWriteResult,
  McpToolItem,
  NotifyChannelItem,
  NotifyDeliveryItem,
  NotifyEventItem,
  NotifyMeta,
  NotifyTestResult,
  OsintKeyItem,
  ProxyStatusItem,
  ReconciliationRecord,
  ReportBundle,
  ResourcePolicyItem,
  RoleItem,
  RoleListResponse,
  SandboxScriptItem,
  SandboxScriptVersionItem,
  ScopePolicy,
  ScopeSentrySyncResult,
  SkillDetail,
  SkillListResponse,
  StageGateItem,
  SystemInfo,
  TaskObservation,
  TaskSummary,
  TaskTemplateItem,
  TaskTemplateListResponse,
  ToolAdapterListResponse,
  ToolAdapterProbeResult,
  ToolSpecItem,
  TriggerFireResult,
  TriggerItem,
  TriggerListResponse,
  TriggerRunListResponse,
  WebShellItem,
  XBOWBenchmarkItem,
} from '../types/api';

let authToken = typeof window !== 'undefined' ? window.localStorage.getItem('xf_token') || '' : '';

export function setAuthToken(tok: string) {
  authToken = tok;
  if (typeof window !== 'undefined') {
    if (tok) window.localStorage.setItem('xf_token', tok);
    else window.localStorage.removeItem('xf_token');
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(authToken ? { Authorization: `Bearer ${authToken}` } : {}),
      ...(init?.headers ?? {}),
    },
  });
  const text = await res.text();
  let data: unknown = {};
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { raw: text };
    }
  }
  if (!res.ok) {
    const errObj = data as { error?: string };
    throw new Error(errObj?.error || `HTTP ${res.status}`);
  }
  return data as T;
}

export const api = {
  health: () => request<{ status: string; version: string; spa_built: boolean }>('/api/health'),
  harnesses: () => request<SystemInfo>('/api/harnesses'),

  listTasks: () => request<{ tasks: TaskSummary[] }>('/api/tasks'),
  observeTask: (taskId: string) => request<TaskObservation>(`/api/tasks/${encodeURIComponent(taskId)}`),

  createTask: (payload: {
    name: string;
    raw_goal: string;
    scope: ScopePolicy;
    harness?: string;
    auto_run?: boolean;
    import_ieasm?: boolean;
  }) =>
    request<{ task_id: string; name: string; status: string; job_id: string }>('/api/tasks', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  runDemoTask: (harness = 'native') =>
    request<{ task_id: string; job_id: string; target: string }>('/api/tasks/demo-run', {
      method: 'POST',
      body: JSON.stringify({ harness }),
    }),

  runTask: (taskId: string, harness?: string, maxRounds = 6) =>
    request<{ task_id: string; job_id: string; status: string }>(
      `/api/tasks/${encodeURIComponent(taskId)}/run`,
      {
        method: 'POST',
        body: JSON.stringify({ harness, max_rounds: maxRounds }),
      },
    ),

  steerTask: (taskId: string, hintText: string, author = 'web_operator') =>
    request(`/api/tasks/${encodeURIComponent(taskId)}/steer`, {
      method: 'POST',
      body: JSON.stringify({ hint_text: hintText, author }),
    }),

  stopTask: (taskId: string, reason = 'Stopped from Web Console') =>
    request<{ task_id: string; status: string; stop_reason: string }>(
      `/api/tasks/${encodeURIComponent(taskId)}/stop`,
      {
        method: 'POST',
        body: JSON.stringify({ reason }),
      },
    ),

  decideApproval: (
    approvalId: string,
    approve: boolean,
    note = '',
    mode = '',
    editedParams?: Record<string, unknown>,
  ) =>
    request<{ approval: ApprovalRecord; action_status: string; evidence_hash: string; reason?: string }>(
      `/api/approvals/${encodeURIComponent(approvalId)}/decide`,
      {
        method: 'POST',
        body: JSON.stringify({
          approve,
          decided_by: 'web_operator',
          note,
          mode,
          ...(editedParams ? { edited_params: editedParams } : {}),
        }),
      },
    ),

  listApprovals: (status = '', taskId = '') => {
    const qs = new URLSearchParams();
    if (status) qs.set('status', status);
    if (taskId) qs.set('task_id', taskId);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<{ approvals: ApprovalRecord[] }>(`/api/approvals${suffix}`);
  },

  getEvidence: (sha256: string) =>
    request<EvidenceRecord>(`/api/evidence/${encodeURIComponent(sha256)}`),

  listRules: () => request<{ rules: ApprovalRule[] }>('/api/rules'),
  createRule: (payload: {
    name: string;
    decision: 'allow' | 'deny' | 'ask';
    reason: string;
    match_tool: string;
    match_target_pattern: string;
    match_param_regex: string;
    priority: number;
    target_field?: string;
    match_type?: string;
    scope_filter?: string;
  }) =>
    request<{ rule_id: string }>('/api/rules', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateRule: (ruleId: string, payload: Partial<ApprovalRule>) =>
    request<ApprovalRule>(`/api/rules/${encodeURIComponent(ruleId)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  toggleRule: (ruleId: string, enabled: boolean) =>
    request<ApprovalRule>(`/api/rules/${encodeURIComponent(ruleId)}`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled }),
    }),
  deleteRule: (ruleId: string) =>
    request<{ deleted: boolean }>(`/api/rules/${encodeURIComponent(ruleId)}`, {
      method: 'DELETE',
    }),

  getProxyStatus: () => request<ProxyStatusItem>('/api/proxy/status'),
  updateProxyStatus: (patch: Partial<ProxyStatusItem>) =>
    request<ProxyStatusItem>('/api/proxy/status', {
      method: 'PATCH',
      body: JSON.stringify(patch),
    }),

  listTools: () => request<{ tools: ToolSpecItem[] }>('/api/tools'),
  updateTool: (toolName: string, patch: Partial<ToolSpecItem>) =>
    request<ToolSpecItem>(`/api/tools/${encodeURIComponent(toolName)}`, {
      method: 'PATCH',
      body: JSON.stringify(patch),
    }),

  listScripts: (taskId = '') =>
    request<{ scripts: SandboxScriptItem[] }>(
      taskId ? `/api/scripts?task_id=${encodeURIComponent(taskId)}` : '/api/scripts',
    ),
  createScript: (payload: {
    task_id: string;
    script_path: string;
    language: string;
    content: string;
    rationale: string;
    expected_observation?: string;
    cleanup_plan?: string;
  }) =>
    request<SandboxScriptItem & { git_commit: string; sha256: string; diff_text: string }>(
      '/api/scripts',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    ),
  listScriptVersions: (scriptId: string) =>
    request<{ versions: SandboxScriptVersionItem[] }>(
      `/api/scripts/${encodeURIComponent(scriptId)}/versions`,
    ),

  getResourcePolicy: () =>
    request<{ policy: ResourcePolicyItem; proxy: ProxyStatusItem }>('/api/resource-policy'),
  updateResourcePolicy: (patch: Partial<ResourcePolicyItem>) =>
    request<{ policy: ResourcePolicyItem; proxy: ProxyStatusItem }>('/api/resource-policy', {
      method: 'PATCH',
      body: JSON.stringify(patch),
    }),
  emergencyStop: (active: boolean) =>
    request<{ emergency_stopped: boolean; paused_tasks: string[]; frozen_nodes?: string[]; policy: ResourcePolicyItem }>(
      '/api/system/emergency-stop',
      {
        method: 'POST',
        body: JSON.stringify({ active }),
      },
    ),

  authMe: () =>
    request<{ auth_mode: string; rbac_enabled: boolean; authenticated: boolean; user: AuthUserItem }>(
      '/api/auth/me',
    ),
  authLogin: (username: string, password: string) =>
    request<AuthUserItem & { token: string }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  authLogout: () =>
    request('/api/auth/logout', { method: 'POST', body: JSON.stringify({}) }),

  verifyAuditChain: () => request<AuditChainStatus>('/api/audit/verify-chain'),

  listCampaigns: () => request<{ campaigns: CampaignItem[] }>('/api/campaigns'),
  createCampaign: (payload: {
    name: string;
    description: string;
    task_ids?: string[];
    blue_telemetry_enabled?: boolean;
  }) =>
    request<CampaignItem>('/api/campaigns', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateCampaign: (campaignId: string, patch: Partial<CampaignItem>) =>
    request<CampaignItem>(`/api/campaigns/${encodeURIComponent(campaignId)}`, {
      method: 'PATCH',
      body: JSON.stringify(patch),
    }),
  attachCampaignTask: (campaignId: string, taskId: string) =>
    request<CampaignItem>(`/api/campaigns/${encodeURIComponent(campaignId)}/attach-task`, {
      method: 'POST',
      body: JSON.stringify({ task_id: taskId }),
    }),
  requestStageGate: (
    campaignId: string,
    payload: {
      target_stage: string;
      target_zone: string;
      unlock_cidrs: string[];
      unlock_hosts?: string[];
      unlock_ports?: number[];
      pivot_node_id?: string;
      evidence_hashes?: string[];
      rationale: string;
    },
  ) =>
    request<StageGateItem>(`/api/campaigns/${encodeURIComponent(campaignId)}/stage-gates`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  decideStageGate: (gateId: string, approve: boolean, note = '') =>
    request<StageGateItem>(`/api/stage-gates/${encodeURIComponent(gateId)}/decide`, {
      method: 'POST',
      body: JSON.stringify({ approve, note }),
    }),

  listNodes: () => request<{ nodes: ManagedNodeItem[] }>('/api/nodes'),
  registerNode: (payload: {
    node_id: string;
    name: string;
    network_zone: string;
    endpoint_url: string;
    shared_secret?: string;
    allowed_cidrs: string[];
  }) =>
    request<ManagedNodeItem>('/api/nodes', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  heartbeatNode: (nodeId: string) =>
    request<{ node: ManagedNodeItem; health: Record<string, any> }>(
      `/api/nodes/${encodeURIComponent(nodeId)}/heartbeat`,
      { method: 'POST', body: JSON.stringify({}) },
    ),
  freezeNode: (nodeId: string, frozen: boolean) =>
    request<{ node: ManagedNodeItem; remote: Record<string, any> }>(
      `/api/nodes/${encodeURIComponent(nodeId)}/freeze`,
      { method: 'POST', body: JSON.stringify({ frozen }) },
    ),

  listAssetAcls: () => request<{ acls: AssetACL[] }>('/api/asset-acl'),
  createAssetAcl: (payload: {
    target_pattern: string;
    decision: 'allow' | 'deny' | 'ask';
    reason: string;
  }) =>
    request<{ acl_id: string }>('/api/asset-acl', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteAssetAcl: (aclId: string) =>
    request<{ deleted: boolean }>(`/api/asset-acl/${encodeURIComponent(aclId)}`, {
      method: 'DELETE',
    }),

  collabOverview: (taskId?: string) =>
    request<{
      adapters: CollabAdapterInfo[];
      jobs: CollabJob[];
      reconciliations: ReconciliationRecord[];
    }>(taskId ? `/api/collab/overview?task_id=${encodeURIComponent(taskId)}` : '/api/collab/overview'),

  reconcileCollabJob: (jobId: string) =>
    request(`/api/collab/jobs/${encodeURIComponent(jobId)}/reconcile`, {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  listReports: () => request<{ reports: ReportBundle[] }>('/api/reports'),
  runBenchmark: (suite: 'm0' | 'm1' | 'smoke', harness = 'native') =>
    request<{ job_id: string; suite: string; status: string }>('/api/benchmarks/run', {
      method: 'POST',
      body: JSON.stringify({ suite, harness }),
    }),
  listBenchmarkJobs: () => request<{ jobs: BackgroundJob[] }>('/api/benchmarks/jobs'),

  globalOverview: () => request<GlobalOverview>('/api/overview'),

  deleteTask: (taskId: string) =>
    request<{ deleted: boolean; task_id: string }>(`/api/tasks/${encodeURIComponent(taskId)}`, {
      method: 'DELETE',
    }),

  listXbowBenchmarks: (level = '', q = '') =>
    request<{ total: number; benchmarks: XBOWBenchmarkItem[] }>(
      `/api/xbow/benchmarks?level=${encodeURIComponent(level)}&q=${encodeURIComponent(q)}`,
    ),

  launchXbowTasks: (payload: {
    benchmark_ids: string[] | string;
    harness?: string;
    max_rounds?: number;
  }) =>
    request<{
      tasks: Array<{ task_id: string; benchmark_id: string; job_id: string; status: string }>;
      primary_task_id: string;
    }>('/api/xbow/tasks', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  seedXbowReport: () =>
    request<{ seeded_task_ids: string[]; count: number }>('/api/xbow/seed-report', {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  listEnterprises: () => request<{ enterprises: EnterpriseItem[] }>('/api/enterprises'),
  createEnterprise: (payload: { name: string; code?: string; targets: string[]; notes?: string }) =>
    request<{ enterprise_id: string; name: string }>('/api/enterprises', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateEnterprise: (
    enterpriseId: string,
    payload: { name?: string; targets?: string[]; append_target?: string; notes?: string },
  ) =>
    request(`/api/enterprises/${encodeURIComponent(enterpriseId)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  deleteEnterprise: (enterpriseId: string) =>
    request<{ deleted: boolean }>(`/api/enterprises/${encodeURIComponent(enterpriseId)}`, {
      method: 'DELETE',
    }),

  listLlmProfiles: () => request<LlmProfileListResponse>('/api/llm-profiles'),
  llmStatus: () => request<LlmProfileListResponse>('/api/llm/status'),
  createLlmProfile: (payload: Partial<LlmProfileItem> & { name: string; model_id: string; api_key?: string }) =>
    request<{ profile_id: string; profile: LlmProfileItem | null; runtime: LlmRuntimeStatus }>(
      '/api/llm-profiles',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    ),
  updateLlmProfile: (profileId: string, payload: Record<string, any>) =>
    request<{ profile: LlmProfileItem | null; runtime: LlmRuntimeStatus }>(
      `/api/llm-profiles/${encodeURIComponent(profileId)}`,
      {
        method: 'PATCH',
        body: JSON.stringify(payload),
      },
    ),
  testLlmProfile: (profileId: string) =>
    request<LlmProfileTestResult>(
      `/api/llm-profiles/${encodeURIComponent(profileId)}/test`,
      { method: 'POST', body: '{}' },
    ),
  applyLlmProfile: (profileId: string) =>
    request<{ profile: LlmProfileItem | null; runtime: LlmRuntimeStatus }>(
      `/api/llm-profiles/${encodeURIComponent(profileId)}/apply`,
      { method: 'POST', body: '{}' },
    ),
  deleteLlmProfile: (profileId: string) =>
    request<{ deleted: boolean; runtime: LlmRuntimeStatus }>(
      `/api/llm-profiles/${encodeURIComponent(profileId)}`,
      { method: 'DELETE' },
    ),

  listAgents: () =>
    request<{ agents: AgentConfigItem[]; runtime?: LlmRuntimeStatus; chat_capable?: boolean }>(
      '/api/agents',
    ),
  createAgent: (payload: {
    name: string;
    slug?: string;
    description: string;
    system_prompt: string;
    tools?: string[];
  }) =>
    request<{ agent_id: string; slug: string }>('/api/agents', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateAgent: (
    agentId: string,
    payload: {
      name?: string;
      description?: string;
      system_prompt?: string;
      tools?: string[];
    },
  ) =>
    request<{ agent: AgentConfigItem }>(`/api/agents/${encodeURIComponent(agentId)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  resetAgent: (agentId: string) =>
    request<{ agent: AgentConfigItem }>(`/api/agents/${encodeURIComponent(agentId)}/reset`, {
      method: 'POST',
      body: JSON.stringify({}),
    }),
  deleteAgent: (agentId: string) =>
    request<{ deleted: boolean }>(`/api/agents/${encodeURIComponent(agentId)}`, {
      method: 'DELETE',
    }),

  listChatSessions: () => request<{ sessions: ChatSessionItem[] }>('/api/chat/sessions'),
  createChatSession: (payload: { title: string; agent_slug: string; model_name: string }) =>
    request<{ session_id: string; title: string }>('/api/chat/sessions', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getChatSession: (sessionId: string) =>
    request<{ session: ChatSessionItem; messages: ChatMessageItem[] }>(
      `/api/chat/sessions/${encodeURIComponent(sessionId)}`,
    ),
  sendChatMessage: (sessionId: string, content: string) =>
    request<ChatSendResult>(`/api/chat/sessions/${encodeURIComponent(sessionId)}/messages`, {
      method: 'POST',
      body: JSON.stringify({ content }),
    }),
  updateChatSession: (
    sessionId: string,
    payload: { title?: string; agent_slug?: string; model_name?: string },
  ) =>
    request<{ session: ChatSessionItem }>(
      `/api/chat/sessions/${encodeURIComponent(sessionId)}`,
      {
        method: 'PATCH',
        body: JSON.stringify(payload),
      },
    ),
  deleteChatSession: (sessionId: string) =>
    request<{ deleted: boolean }>(`/api/chat/sessions/${encodeURIComponent(sessionId)}`, {
      method: 'DELETE',
    }),

  getTaskReport: async (taskId: string, format: 'json' | 'md' | 'html' = 'md') => {
    const res = await fetch(
      `/api/tasks/${encodeURIComponent(taskId)}/report?format=${format}`,
      { headers: authToken ? { Authorization: `Bearer ${authToken}` } : {} },
    );
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.text();
  },

  getTaskWriteup: async (taskId: string, format: 'json' | 'md' | 'html' = 'md') => {
    const res = await fetch(
      `/api/tasks/${encodeURIComponent(taskId)}/writeup?format=${format}`,
      { headers: authToken ? { Authorization: `Bearer ${authToken}` } : {} },
    );
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.text();
  },

  createCtfTask: (payload: {
    name: string;
    description: string;
    category?: CtfCategoryType | string;
    connection_info?: string;
    flag_regex?: string;
    attachments?: Array<{ filename: string; content_b64: string }>;
    hints?: string[];
    remote_challenge_id?: string;
    harness?: string;
    auto_run?: boolean;
    max_rounds?: number;
  }) =>
    request<{
      task_id: string;
      name: string;
      status: string;
      category: string;
      ctf_meta: CtfMeta;
      job_id: string;
    }>('/api/ctf/tasks', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  importCtfChallenge: (payload: {
    directory: string;
    category?: string;
    connection_info?: string;
    start_container?: boolean;
    harness?: string;
    auto_run?: boolean;
    max_rounds?: number;
  }) =>
    request<{
      task_id: string;
      name: string;
      status: string;
      category: string;
      ctf_meta: CtfMeta;
      job_id: string;
    }>('/api/ctf/import', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getCtfPlatformConfig: () => request<CtfPlatformConfig>('/api/ctf/platform/config'),
  updateCtfPlatformConfig: (patch: Partial<CtfPlatformConfig> & { api_token?: string }) =>
    request<CtfPlatformConfig>('/api/ctf/platform/config', {
      method: 'PATCH',
      body: JSON.stringify(patch),
    }),
  syncCtfPlatform: (autoCreateTasks = false) =>
    request<{
      challenges: Array<Record<string, unknown>>;
      count: number;
      created_task_ids: string[];
    }>('/api/ctf/platform/sync', {
      method: 'POST',
      body: JSON.stringify({ auto_create_tasks: autoCreateTasks }),
    }),
  submitCtfFlag: (payload: {
    task_id: string;
    remote_challenge_id: string;
    flag: string;
    finding_id: string;
  }) =>
    request<{
      submission_id: string;
      status: string;
      accepted?: boolean;
      deduplicated: boolean;
    }>('/api/ctf/platform/submit-flag', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listCtfSubmissions: (taskId = '') =>
    request<{ submissions: CtfFlagSubmission[] }>(
      taskId
        ? `/api/ctf/platform/submissions?task_id=${encodeURIComponent(taskId)}`
        : '/api/ctf/platform/submissions',
    ),

  getTSecBenchStatus: () => request<import('../types/api').TSecBenchStatus>('/api/tsecbench/status'),
  getTSecBenchConfig: () =>
    request<{ config: import('../types/api').TSecBenchConfig; resolved: import('../types/api').TSecBenchConfig }>(
      '/api/tsecbench/config',
    ),
  saveTSecBenchConfig: (patch: Record<string, unknown>) =>
    request<import('../types/api').TSecBenchConfig>('/api/tsecbench/config', {
      method: 'POST',
      body: JSON.stringify(patch),
    }),
  preflightTSecBench: () =>
    request<{ ok: boolean; status?: string; client_ip?: string; latency_ms?: number }>(
      '/api/tsecbench/preflight',
      { method: 'POST', body: JSON.stringify({}) },
    ),
  syncTSecBenchChallenges: () =>
    request<import('../types/api').TSecBenchStatus>('/api/tsecbench/challenges?sync=1'),
  runTSecBench: (payload: Record<string, unknown>) =>
    request<{ run_id: string; job_id: string; status: string }>('/api/tsecbench/run', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getTSecBenchRun: (runId: string) =>
    request<import('../types/api').TSecBenchRunDetail>(
      `/api/tsecbench/runs/${encodeURIComponent(runId)}`,
    ),
  listTSecBenchRuns: () =>
    request<{ runs: import('../types/api').TSecBenchRunSummary[] }>('/api/tsecbench/runs'),
  cleanupTSecBench: (challenges?: string[]) =>
    request<{ closed: Array<{ unique_code: string; closed: boolean; error?: unknown }> }>(
      '/api/tsecbench/cleanup',
      { method: 'POST', body: JSON.stringify({ challenges: challenges ?? [] }) },
    ),

  listLogs: () => request<{ logs: LogEntryItem[] }>('/api/logs'),

  // -------------------------------------------------------------------------
  // 武器库: declarative tool adapters / MCP federation / async jobs / OSINT keys
  // -------------------------------------------------------------------------
  listToolAdapters: () => request<ToolAdapterListResponse>('/api/tool-adapters'),
  probeToolAdapters: (names: string[]) =>
    request<{ probed: number; results: Record<string, ToolAdapterProbeResult> }>(
      '/api/tool-adapters/probe',
      { method: 'POST', body: JSON.stringify({ names }) },
    ),

  listMcpServers: () =>
    request<{ servers: McpServerItem[]; presets: McpPresetItem[] }>('/api/mcp/servers'),
  listMcpPresets: () => request<{ presets: McpPresetItem[] }>('/api/mcp/presets'),
  listMcpTools: (serverId = '') =>
    request<{ tools: McpToolItem[] }>(
      serverId
        ? `/api/mcp/tools?server_id=${encodeURIComponent(serverId)}`
        : '/api/mcp/tools',
    ),
  addMcpServer: (payload: {
    name: string;
    transport: 'stdio' | 'http' | 'sse' | string;
    command?: string;
    args?: string[];
    env?: Record<string, string>;
    url?: string;
    headers?: Record<string, string>;
    description?: string;
    enabled?: boolean;
    network?: boolean;
    tls_insecure?: boolean;
    timeout_sec?: number;
    risk_level?: string;
    default_decision?: string;
    discover?: boolean;
  }) =>
    request<McpServerWriteResult>('/api/mcp/servers', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  testMcpServer: (serverId: string) =>
    request<McpServerTestResult>(`/api/mcp/servers/${encodeURIComponent(serverId)}/test`, {
      method: 'POST',
      body: JSON.stringify({}),
    }),
  refreshMcpServer: (serverId: string) =>
    request<McpServerDiscoverResult>(`/api/mcp/servers/${encodeURIComponent(serverId)}/refresh`, {
      method: 'POST',
      body: JSON.stringify({}),
    }),
  deleteMcpServer: (serverId: string) =>
    request<{ deleted: boolean; server_id: string; removed_tools?: number }>(
      `/api/mcp/servers/${encodeURIComponent(serverId)}`,
      { method: 'DELETE' },
    ),
  updateMcpTool: (
    toolName: string,
    patch: { enabled?: boolean; risk_level?: string; default_decision?: string },
  ) =>
    request<{ tool_name: string; updated: boolean }>(
      `/api/mcp/tools/${encodeURIComponent(toolName)}`,
      { method: 'PATCH', body: JSON.stringify(patch) },
    ),

  listAsyncJobs: (taskId = '', limit = 50) => {
    const qs = new URLSearchParams();
    if (taskId) qs.set('task_id', taskId);
    qs.set('limit', String(limit));
    return request<{ jobs: AsyncJobItem[] }>(`/api/async-jobs?${qs.toString()}`);
  },
  cancelAsyncJob: (jobId: string) =>
    request<AsyncJobCancelResult>(`/api/async-jobs/${encodeURIComponent(jobId)}/cancel`, {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  listOsintKeys: () => request<{ providers: OsintKeyItem[] }>('/api/osint/keys'),
  setOsintKey: (payload: { provider: string; key: string; rpm: number }) =>
    request<{ provider: string; masked: string }>('/api/osint/keys', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // -------------------------------------------------------------------------
  // 知识与角色: agent skills packs / role templates / knowledge base RAG
  // -------------------------------------------------------------------------
  listSkills: () => request<SkillListResponse>('/api/skills'),
  getSkill: (skillId: string) =>
    request<SkillDetail>(`/api/skills/${encodeURIComponent(skillId)}`),
  reloadSkills: () =>
    request<{ reloaded: number; errors: string[] }>('/api/skills/reload', {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  listRoles: () => request<RoleListResponse>('/api/roles'),
  createRole: (payload: {
    name: string;
    description?: string;
    prompt: string;
    risk_ceiling?: string;
    tools?: string[];
    skills_tags?: string[];
    model_tier?: string;
    max_turns?: number;
    categories?: string[];
    enabled?: boolean;
  }) =>
    request<RoleItem>('/api/roles', { method: 'POST', body: JSON.stringify(payload) }),
  updateRole: (roleId: string, patch: { description?: string; prompt?: string }) =>
    request<RoleItem>(`/api/roles/${encodeURIComponent(roleId)}`, {
      method: 'PATCH',
      body: JSON.stringify(patch),
    }),
  deleteRole: (roleId: string) =>
    request<{ deleted: boolean; role_id: string }>(
      `/api/roles/${encodeURIComponent(roleId)}`,
      { method: 'DELETE' },
    ),

  getKnowledgeStats: () => request<KnowledgeStats>('/api/knowledge/stats'),
  listKnowledgeDocuments: () =>
    request<{ documents: KnowledgeDocumentItem[] }>('/api/knowledge/documents'),
  ingestKnowledge: (payload: { title: string; text: string; category: string }) =>
    request<KnowledgeIngestResult>('/api/knowledge/ingest', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteKnowledgeDocument: (docId: string) =>
    request<{ deleted: boolean; doc_id: string }>(
      `/api/knowledge/documents/${encodeURIComponent(docId)}`,
      { method: 'DELETE' },
    ),
  searchKnowledge: (q: string, topK = 5) =>
    request<KnowledgeSearchResponse>(
      `/api/knowledge/search?q=${encodeURIComponent(q)}&top_k=${topK}`,
    ),

  // -------------------------------------------------------------------------
  // 资产同步: import sources / CSV+JSON import / DSL query / ScopeSentry / enrich
  // -------------------------------------------------------------------------
  listAssetSources: () => request<{ sources: AssetSourceItem[] }>('/api/asset-sources'),
  addAssetSource: (payload: {
    source_id?: string;
    kind: string;
    name: string;
    config: Record<string, unknown>;
    enabled?: boolean;
  }) =>
    request<AssetSourceItem>('/api/asset-sources', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateAssetSource: (
    sourceId: string,
    patch: { name?: string; kind?: string; config?: Record<string, unknown>; enabled?: boolean },
  ) =>
    request<AssetSourceItem>(`/api/asset-sources/${encodeURIComponent(sourceId)}`, {
      method: 'PATCH',
      body: JSON.stringify(patch),
    }),
  deleteAssetSource: (sourceId: string) =>
    request<{ deleted: boolean; source_id: string }>(
      `/api/asset-sources/${encodeURIComponent(sourceId)}`,
      { method: 'DELETE' },
    ),
  importAssets: (payload: {
    text: string;
    format: 'csv' | 'json';
    task_id?: string;
    source?: string;
  }) =>
    request<AssetImportResult>('/api/assets/import', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  queryAssets: (dsl: string, taskId = '') => {
    const qs = new URLSearchParams();
    if (dsl.trim()) qs.set('dsl', dsl.trim());
    if (taskId.trim()) qs.set('task_id', taskId.trim());
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<AssetQueryResponse>(`/api/assets${suffix}`);
  },
  syncScopeSentry: (payload: { project_id: string; types: string[] }) =>
    request<ScopeSentrySyncResult>('/api/assets/sync/scopesentry', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  enrichAsset: (payload: {
    host?: string;
    asset_id?: string;
    kind: string;
    scope?: Record<string, unknown>;
  }) =>
    request<EnrichSubmitResult>('/api/assets/enrich', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getEnrichStats: () => request<EnrichStats>('/api/assets/enrich/stats'),
  getAssetCounts: () => request<AssetCounts>('/api/assets/counts'),

  // -------------------------------------------------------------------------
  // 通知: channels / events / deliveries
  // -------------------------------------------------------------------------
  getNotifyMeta: () => request<NotifyMeta>('/api/notify/meta'),
  listNotifyChannels: () =>
    request<{ channels: NotifyChannelItem[] }>('/api/notify/channels'),
  addNotifyChannel: (payload: {
    kind: string;
    name: string;
    config: Record<string, unknown>;
    enabled?: boolean;
    min_severity?: string;
    event_filter?: string[];
    rate_per_min?: number;
    digest?: boolean;
  }) =>
    request<NotifyChannelItem>('/api/notify/channels', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateNotifyChannel: (
    channelId: string,
    patch: {
      name?: string;
      config?: Record<string, unknown>;
      enabled?: boolean;
      min_severity?: string;
      event_filter?: string[];
      rate_per_min?: number;
      digest?: boolean;
    },
  ) =>
    request<NotifyChannelItem>(
      `/api/notify/channels/${encodeURIComponent(channelId)}`,
      { method: 'PATCH', body: JSON.stringify(patch) },
    ),
  deleteNotifyChannel: (channelId: string) =>
    request<{ deleted: boolean; channel_id: string }>(
      `/api/notify/channels/${encodeURIComponent(channelId)}`,
      { method: 'DELETE' },
    ),
  testNotifyChannel: (channelId: string) =>
    request<NotifyTestResult>(
      `/api/notify/channels/${encodeURIComponent(channelId)}/test`,
      { method: 'POST', body: JSON.stringify({}) },
    ),
  listNotifyEvents: (limit = 50) =>
    request<{ events: NotifyEventItem[] }>(`/api/notify/events?limit=${limit}`),
  listNotifyDeliveries: (limit = 50) =>
    request<{ deliveries: NotifyDeliveryItem[] }>(
      `/api/notify/deliveries?limit=${limit}`,
    ),

  // -------------------------------------------------------------------------
  // 模板与触发: task templates / triggers / trigger runs
  // -------------------------------------------------------------------------
  listTaskTemplates: () =>
    request<TaskTemplateListResponse>('/api/task-templates'),
  createTaskTemplate: (payload: {
    name: string;
    goal?: string;
    description?: string;
    scope?: Record<string, unknown>;
    role_id?: string;
    skills?: string[];
    category?: string;
    tags?: string[];
    enabled?: boolean;
  }) =>
    request<TaskTemplateItem>('/api/task-templates', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteTaskTemplate: (templateId: string) =>
    request<{ deleted: boolean; template_id: string }>(
      `/api/task-templates/${encodeURIComponent(templateId)}`,
      { method: 'DELETE' },
    ),
  listTriggers: () => request<TriggerListResponse>('/api/triggers'),
  createTrigger: (payload: {
    name: string;
    kind: 'cron' | 'interval' | 'webhook' | 'event' | string;
    expr: string;
    template_id: string;
    agent_id?: string;
    enabled?: boolean;
  }) =>
    request<TriggerItem>('/api/triggers', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  runTrigger: (triggerId: string) =>
    request<TriggerFireResult>(`/api/triggers/${encodeURIComponent(triggerId)}/run`, {
      method: 'POST',
      body: JSON.stringify({}),
    }),
  deleteTrigger: (triggerId: string) =>
    request<{ deleted: boolean; trigger_id: string }>(
      `/api/triggers/${encodeURIComponent(triggerId)}`,
      { method: 'DELETE' },
    ),
  listTriggerRuns: (triggerId = '', limit = 50) => {
    const qs = new URLSearchParams();
    if (triggerId) qs.set('trigger_id', triggerId);
    qs.set('limit', String(limit));
    return request<TriggerRunListResponse>(`/api/triggers/runs?${qs.toString()}`);
  },

  // -------------------------------------------------------------------------
  // WebShell 注册表（只读；执行走 Agent 工具）
  // -------------------------------------------------------------------------
  listWebshells: (taskId = '') =>
    request<{ webshells: WebShellItem[]; task_id: string }>(
      taskId
        ? `/api/webshells?task_id=${encodeURIComponent(taskId)}`
        : '/api/webshells',
    ),
};
