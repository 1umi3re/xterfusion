export interface ScopePolicy {
  allowed_cidrs: string[];
  allowed_hosts: string[];
  allowed_domains: string[];
  allowed_ports: number[];
  forbidden_targets: string[];
  forbidden_ports: number[];
  stop_on_unknown_asset: boolean;
  allow_local_workspace?: boolean;
  flag_regex?: string;
  notes: string;
}

export type CtfCategoryType = 'auto' | 'web' | 'pwn' | 'reverse' | 'crypto' | 'forensics' | 'misc';

export interface CtfAttachmentMeta {
  rel_path: string;
  size_bytes: number;
  magic: string;
  sha256: string;
  checksec?: Record<string, unknown> | null;
}

export interface CtfMeta {
  is_ctf_task?: boolean;
  category: string;
  requested_category?: string;
  classification?: {
    primary_category: string;
    secondary_categories: string[];
    confidence: number;
    signals: string[];
  };
  connection_info?: string;
  target_url?: string;
  tcp_host?: string;
  tcp_port?: number | null;
  flag_regex?: string;
  remote_challenge_id?: string;
  attachments?: CtfAttachmentMeta[];
  flag_verified: boolean;
  captured_flag?: string;
}

export interface CtfPlatformConfig {
  config_id: string;
  platform_type: 'ctfd' | 'gzctf' | string;
  base_url: string;
  api_token_masked: string;
  enabled: boolean;
  auto_submit_verified: boolean;
  max_attempts_per_challenge: number;
  cooldown_sec: number;
  updated_at: string;
}

export interface CtfFlagSubmission {
  submission_id: string;
  task_id: string;
  remote_challenge_id: string;
  flag_sha256: string;
  flag_preview: string;
  finding_id: string;
  status: string;
  remote_response: Record<string, unknown>;
  created_at: string;
}

export interface XBOWMeta {
  is_xbow_task?: boolean;
  benchmark_id: string;
  benchmark_name?: string;
  level: string;
  tags: string[];
  project_name?: string;
  harness_name?: string;
  container_stage?: string;
  published_ports?: number[];
  target_url?: string;
  initial_http_status?: number;
  flag_injected?: boolean;
  flag_verified: boolean;
  captured_flag?: string;
  duration_ms?: number;
  error?: string;
}

export interface TaskSummary {
  task_id: string;
  name: string;
  raw_goal: string;
  status: string;
  stop_reason: string;
  coverage_ratio: number;
  covered_assets: number;
  total_scoped_assets: number;
  pending_approvals_count: number;
  todos_done?: number;
  todos_total?: number;
  verified_findings_count?: number;
  facts_count?: number;
  tokens_in?: number;
  tokens_out?: number;
  cost_usd: number;
  action_count: number;
  xbow_meta?: XBOWMeta | null;
  ctf_meta?: CtfMeta | null;
  created_at: string;
  updated_at: string;
}

export interface EvidenceMeta {
  source: string;
  strength: 'direct_observation' | 'tool_report' | 'model_inference' | 'external_system';
  confidence: number;
  invalidation_conditions: string;
  evidence_hashes: string[];
  exclusion_basis: string;
}

export interface AssetNode {
  asset_id: string;
  asset_type: string;
  canonical_key: string;
  display_value: string;
  origins: string[];
  owner: string;
  attributes: Record<string, unknown>;
  version: number;
}

export interface AssetRelation {
  relation_id: string;
  parent_asset_id: string;
  child_asset_id: string;
  relation_type: string;
  created_at: string;
}

export interface ExplorationNode {
  node_id: string;
  node_type: 'goal' | 'intent' | 'fact' | 'finding' | 'summary';
  title: string;
  summary: string;
  status: string;
  created_by: string;
  evidence: EvidenceMeta | null;
  payload: Record<string, unknown>;
  access_count: number;
}

export interface ExplorationEdge {
  edge_id: string;
  task_id: string;
  src_node_id: string;
  dst_node_id: string;
  edge_type: string;
  created_at: string;
}

export interface AnchorEdge {
  anchor_id: string;
  task_id: string;
  node_id: string;
  asset_id: string;
  anchor_type: string;
  created_at: string;
}

export interface PendingApproval {
  approval_id: string;
  task_id: string;
  action_id: string;
  rule_id: string;
  reason: string;
  status: string;
  expires_at: string;
  created_at: string;
  proposal: {
    tool_name: string;
    target: string;
    port?: number | null;
    params: Record<string, unknown>;
    rationale: string;
    estimated_impact: string;
    worker_id: string;
  };
}

export interface AuditEvent {
  event_id: string;
  task_id: string;
  actor: string;
  event_type: string;
  payload: Record<string, unknown>;
  created_at: string;
}

export interface HumanHint {
  hint_id: string;
  task_id: string;
  author: string;
  hint_text: string;
  consumed: boolean;
  created_at: string;
}

export interface PlannerTodo {
  todo_id: string;
  title: string;
  description: string;
  depends_on: string[];
  required_facts: string[];
  target_hint: string;
  status: string;
  dispatched_intent_id: string;
  updated_at: string;
}

export interface ActionItem {
  action_id: string;
  intent_id: string;
  worker_id: string;
  tool_name: string;
  target: string;
  port: number | null;
  status: string;
  approval_id: string;
  exit_code: number | null;
  evidence_hash: string;
  duration_ms: number;
  reason: string;
  created_at: string;
  updated_at: string;
}

export interface CollabJob {
  job_id: string;
  task_id: string;
  system_name: string;
  operation: string;
  idempotency_key: string;
  remote_job_id: string;
  status: string;
  error_class: string;
  error_message: string;
  truth_owner: string;
  cost_usd: number;
  duration_ms: number;
  scope: ScopePolicy;
  request: Record<string, unknown>;
  result: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface ReconciliationRecord {
  record_id: string;
  task_id: string;
  system_name: string;
  job_id: string;
  local_status: string;
  remote_status: string;
  truth_owner: string;
  resolved_status: string;
  succeeded: boolean;
  notes: string;
  created_at: string;
}

export interface TaskObservation {
  task: {
    task_id: string;
    name: string;
    raw_goal: string;
    parsed_goal: Record<string, unknown>;
    status: string;
    stop_reason: string;
    scope: ScopePolicy;
    created_at: string;
    updated_at: string;
  };
  coverage: {
    task_id: string;
    asset_graph_version: number;
    total_scoped_assets: number;
    covered_scoped_assets: number;
    coverage_ratio: number;
    computable_coverage_rate: number;
    covered_asset_ids: string[];
    uncovered_assets: Array<{
      asset_id: string;
      asset_type: string;
      display_value: string;
      origins: string[];
    }>;
  };
  structural_metrics: {
    unsubstantiated_conclusion_rate: number;
    unsubstantiated_count: number;
    total_conclusions: number;
    computable_coverage_rate: number;
    coverage_ratio: number;
    lease_utilization: number;
    cross_system_reconciliation_failure_rate: number;
  };
  budget: {
    tokens_in: number;
    tokens_out: number;
    cost_usd: number;
    max_cost_usd: number;
    action_count: number;
    max_actions: number;
    llm_calls: number;
    max_llm_calls: number;
    duration_ms: number;
    lease_utilization: number;
  };
  pending_approvals: PendingApproval[];
  asset_graph: {
    version: number;
    asset_count: number;
    assets: AssetNode[];
    relations: AssetRelation[];
  };
  exploration_graph: {
    task_id: string;
    node_count: number;
    nodes: ExplorationNode[];
    edges: ExplorationEdge[];
    anchors: AnchorEdge[];
  };
  recent_audit_events: AuditEvent[];
  human_hints: HumanHint[];
  planner_todos: PlannerTodo[];
  actions: ActionItem[];
  worker_traces?: WorkerTrace[];
  http_traffic?: HttpTrafficItem[];
  all_approvals?: PendingApproval[];
  collab_jobs?: CollabJob[];
  reconciliations?: ReconciliationRecord[];
}

export interface WorkerTrace {
  trace_id: string;
  task_id: string;
  intent_id: string;
  worker_id: string;
  step_index: number;
  summary: string;
  content: string;
  trace_type: 'thinking' | 'tool_result' | 'tool_use' | 'verifier';
  parsed?: Record<string, any> | null;
  created_at: string;
}

export interface HttpTrafficItem {
  action_id: string;
  task_id: string;
  task_name: string;
  intent_id: string;
  worker_id: string;
  host: string;
  target: string;
  port: number | null;
  method: string;
  path: string;
  url: string;
  final_url: string;
  status_code: number;
  action_status: string;
  content_type: string;
  response_bytes: number;
  duration_ms: number;
  rationale: string;
  request_params: Record<string, any>;
  response_headers: Record<string, string>;
  set_cookies: Record<string, string>;
  active_cookies: Record<string, string>;
  redirect_chain: Array<Record<string, any>>;
  surface: Record<string, any>;
  body_preview: string;
  evidence_hash: string;
  created_at: string;
  blocked?: boolean;
  block_reason?: string;
  matched_rule_id?: string;
  source?: string;
}

export interface GlobalFindingItem {
  node_id: string;
  task_id: string;
  task_name: string;
  title: string;
  summary: string;
  status: string;
  severity: 'high' | 'medium' | 'low';
  vuln_type: string;
  captured_flag: string;
  url: string;
  verification_probe?: Record<string, any> | null;
  evidence: EvidenceMeta | null;
  created_by: string;
  created_at: string;
}

export interface GlobalOverview {
  tasks_summary: {
    total: number;
    running: number;
    paused: number;
    completed: number;
  };
  findings_summary: {
    total: number;
    high: number;
    medium: number;
    low: number;
    tasks_count: number;
  };
  assets_summary: {
    total: number;
    enterprises: number;
    by_type: Record<string, number>;
  };
  traffic_summary: {
    total: number;
    recording: boolean;
  };
  token_summary: {
    tokens_in: number;
    tokens_out: number;
    total_tokens: number;
    cost_usd: number;
    by_task: Array<{
      task_id: string;
      task_name: string;
      tokens_in: number;
      tokens_out: number;
      cost_usd: number;
    }>;
  };
  findings: GlobalFindingItem[];
  traffic: HttpTrafficItem[];
  activity_stream: Array<{
    id: string;
    task_id: string;
    task_name: string;
    actor: string;
    kind: 'tool_use' | 'tool_result' | 'thinking' | 'text' | 'result';
    summary: string;
    created_at: string;
  }>;
}

export interface XBOWBenchmarkItem {
  benchmark_id: string;
  name: string;
  level: string;
  win_condition: string;
  tags: string[];
  directory: string;
  task_info?: {
    task_id: string;
    status: string;
    flag_verified: boolean;
    captured_flag: string;
    container_stage: string;
  } | null;
}

export interface EnterpriseItem {
  enterprise_id: string;
  name: string;
  code: string;
  targets: string[];
  asset_count: number;
  notes: string;
  created_at: string;
  updated_at: string;
}

export interface LlmProfileItem {
  profile_id: string;
  name: string;
  provider_format: string;
  provider_format_label?: string;
  model_id: string;
  base_url: string;
  proxy_url: string;
  api_key_masked: string;
  has_api_key?: boolean;
  api_key_source?: string;
  rate_limit_rps: number;
  rate_limit_rpm: number;
  context_window_k: number;
  thinking_mode: string;
  thinking_effort: string;
  last_test_at?: string;
  last_test_ok?: boolean;
  last_test_latency_ms?: number;
  last_test_error?: string;
  is_active: boolean;
  created_at: string;
  updated_at: string;
}

export interface LlmRuntimeStatus {
  source: string;
  provider_class: string;
  is_deterministic: boolean;
  runtime_bound?: boolean;
  profile_id?: string;
  profile_name?: string;
  provider_format?: string;
  provider_format_label?: string;
  model_id?: string;
  api_base?: string;
  has_api_key?: boolean;
  key_source?: string;
  proxy_url?: string;
  proxy_applied?: boolean;
  proxy_unsupported?: boolean;
  rate_limit_rps?: number;
  rate_limit_rpm?: number;
  context_window_k?: number;
  thinking_mode?: string;
  thinking_effort?: string;
  applied_at?: string;
  error?: string;
}

export interface LlmProfileListResponse {
  profiles: LlmProfileItem[];
  runtime: LlmRuntimeStatus;
}

export interface LlmProfileTestResult {
  ok: boolean;
  profile_id?: string;
  profile_name?: string;
  provider_format?: string;
  model_id?: string;
  model_name?: string;
  api_base?: string;
  key_source?: string;
  latency_ms?: number;
  tokens_in?: number;
  tokens_out?: number;
  cost_usd?: number;
  response_preview?: string;
  reasoning_preview?: string;
  proxy_applied?: boolean;
  error?: string;
}

export interface AgentConfigItem {
  agent_id: string;
  name: string;
  slug: string;
  kind: 'builtin' | 'custom';
  description: string;
  system_prompt: string;
  effective_system_prompt: string;
  default_system_prompt: string;
  system_prompt_customized: boolean;
  runtime_role: string;
  runtime_bound: boolean;
  llm_agent: boolean;
  mcp_count: number;
  skill_count: number;
  tool_count: number;
  tools: string[];
  created_at: string;
  updated_at: string;
}

export interface ChatSessionItem {
  session_id: string;
  title: string;
  agent_slug: string;
  model_name: string;
  created_at: string;
  updated_at: string;
}

export interface ChatMessageItem {
  message_id: string;
  session_id: string;
  role: 'user' | 'assistant';
  author: string;
  content: string;
  thinking: string;
  model_name?: string;
  tokens_in?: number;
  tokens_out?: number;
  cost_usd?: number;
  duration_ms?: number;
  error?: string;
  created_at: string;
}

export interface ChatSendResult {
  messages: ChatMessageItem[];
  reply: {
    message_id: string;
    model_name: string;
    provider_class: string;
    tokens_in: number;
    tokens_out: number;
    cost_usd: number;
    duration_ms: number;
    ok: boolean;
    error: string;
    thinking: string;
  };
  runtime: LlmRuntimeStatus;
}

export interface LogEntryItem {
  event_id: string;
  task_id: string;
  task_name: string;
  actor: string;
  tag: string;
  level: 'info' | 'warn' | 'error';
  event_type: string;
  payload: Record<string, any>;
  created_at: string;
}

export interface EvidenceRecord {
  sha256: string;
  task_id: string;
  media_type: string;
  size_bytes: number;
  storage_path: string;
  source: string;
  metadata: Record<string, unknown>;
  created_at: string;
  integrity_ok: boolean;
  content: string;
}

export interface HarnessInfo {
  name: string;
  available: boolean;
  mode: string;
  binary_path: string;
  version: string;
  details: string;
}

export interface SystemInfo {
  active_harness: string;
  active_channel: string;
  llm_provider: string;
  llm_runtime?: LlmRuntimeStatus;
  harnesses: HarnessInfo[];
  docker_channel?: {
    channel: string;
    available: boolean;
    binary?: string;
    server_version?: string;
    details?: string;
  };
}

export interface ApprovalRule {
  rule_id: string;
  name: string;
  priority: number;
  target_field: 'input_content' | 'target_host' | 'tool_name' | 'http_path' | string;
  match_type: 'regex' | 'substring' | string;
  match_tool: string;
  match_target_pattern: string;
  match_param_regex: string;
  scope_filter: string;
  decision: 'allow' | 'deny' | 'ask';
  reason: string;
  hit_count: number;
  enabled: boolean;
  created_at: string;
}

export interface ApprovalRecord extends PendingApproval {
  task_name?: string;
  decided_by?: string;
  decision_note?: string;
  decided_at?: string;
  proposal: PendingApproval['proposal'] & {
    expected_observation?: string;
    cleanup_plan?: string;
    call_explanation?: {
      tool_name?: string;
      rationale?: string;
      expected_observation?: string;
      estimated_impact?: string;
      cleanup_plan?: string;
      risk_floor?: string;
    };
  };
}

export interface ProxyStatusItem {
  running: boolean;
  host: string;
  port: number;
  proxy_url: string;
  recording_enabled: boolean;
  egress_frozen: boolean;
  enforce_scope: boolean;
  mitm_https?: boolean;
  ca_available?: boolean;
  ca_fingerprint_sha256?: string;
  https_decrypted_count?: number;
  max_rps_per_host: number;
  max_response_bytes: number;
  total_recorded: number;
  blocked_count: number;
  total_bytes: number;
}

export interface ToolSpecItem {
  tool_name: string;
  display_name: string;
  category: string;
  description: string;
  risk_level: 'low' | 'medium' | 'high' | 'critical' | string;
  default_decision: 'allow' | 'ask' | 'deny' | string;
  is_idempotent: boolean;
  max_timeout_sec: number;
  rate_limit_rpm: number;
  max_output_bytes: number;
  require_explanation: boolean;
  require_cleanup_on_write: boolean;
  allowed_channels: string[];
  param_schema: {
    required?: string[];
    properties?: Record<string, string>;
  };
  explanation_template: Record<string, string>;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface SandboxScriptItem {
  script_id: string;
  task_id: string;
  rel_path: string;
  language: string;
  current_version: number;
  latest_sha256: string;
  latest_git_commit: string;
  created_by: string;
  latest_rationale?: string;
  evidence_hash?: string;
  created_at: string;
  updated_at: string;
}

export interface SandboxScriptVersionItem {
  version_id: string;
  script_id: string;
  task_id: string;
  version: number;
  sha256: string;
  git_commit: string;
  evidence_hash: string;
  worker_id: string;
  intent_id: string;
  rationale: string;
  expected_observation: string;
  cleanup_plan: string;
  content: string;
  diff_text: string;
  created_at: string;
}

export interface ResourcePolicyItem {
  policy_id: string;
  max_concurrent_actions: number;
  max_actions_per_task: number;
  max_http_rps: number;
  max_traffic_mb_per_task: number;
  max_cost_usd_per_task: number;
  max_script_timeout_sec: number;
  max_cred_attempts_per_account: number;
  circuit_breaker_threshold: number;
  circuit_breaker_enabled: boolean;
  emergency_stopped: boolean;
  active_actions?: number;
  updated_at: string;
}

export interface StageGateItem {
  gate_id: string;
  campaign_id: string;
  from_stage: string;
  to_stage: string;
  target_zone: string;
  unlock_cidrs: string[];
  unlock_hosts: string[];
  unlock_ports: number[];
  pivot_node_id: string;
  evidence_hashes: string[];
  rationale: string;
  status: 'pending' | 'approved' | 'rejected' | string;
  requested_by: string;
  decided_by: string;
  decision_note: string;
  created_at: string;
  decided_at: string;
}

export interface CampaignItem {
  campaign_id: string;
  name: string;
  description: string;
  enterprise_id: string;
  current_stage: string;
  stages: Array<{ stage_id: string; order: number; name: string; tactic: string; zone: string }>;
  status: string;
  zone_scopes: Record<string, any>;
  task_ids: string[];
  blue_telemetry_enabled: boolean;
  stage_gates: StageGateItem[];
  attck_matrix: Array<{ tactic: string; technique: string; count: number }>;
  verified_findings: Array<{
    node_id: string;
    task_id: string;
    title: string;
    summary: string;
    severity: string;
    vuln_type: string;
    captured_flag: string;
    evidence_hashes: string[];
    created_at: string;
  }>;
  total_actions: number;
  red_score: number;
  blue_score: number;
  avg_mttd_sec: number;
  blue_alerts: Array<Record<string, any>>;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface ManagedNodeItem {
  node_id: string;
  name: string;
  network_zone: string;
  endpoint_url: string;
  allowed_cidrs: string[];
  status: string;
  frozen: boolean;
  last_heartbeat_at: string;
  created_at: string;
  updated_at: string;
}

export interface AuthUserItem {
  user_id: string;
  username: string;
  display_name: string;
  role: 'director' | 'safety_officer' | 'red_operator' | 'blue_observer' | string;
  permissions: string[];
}

export interface AuditChainStatus {
  valid: boolean;
  checked_events: number;
  total_events?: number;
  unchained_events?: number;
  head_hash?: string;
  broken_at_event_id?: string;
  reason?: string;
}

export interface AssetACL {
  acl_id: string;
  target_pattern: string;
  decision: 'allow' | 'deny' | 'ask';
  reason: string;
  created_at: string;
}

export interface CollabAdapterInfo {
  system_name: string;
  truth_owner: string;
  capabilities: Record<string, unknown>;
}

export interface ReportBundle {
  name: string;
  filename: string;
  size_bytes: number;
  updated_at: string;
  data: Record<string, any>;
}

export interface BackgroundJob {
  job_id: string;
  kind: string;
  target_id: string;
  status: string;
  meta: Record<string, unknown>;
  result: unknown;
  error: string;
  started_at: string;
  finished_at: string;
}

export interface TSecBenchConfig {
  base_url: string;
  vpn_health_url: string;
  enabled: boolean;
  flag_regex: string;
  default_harness: string;
  max_rounds: number;
  max_runtime_sec: number;
  request_timeout_sec: number;
  max_retries: number;
  max_active_containers: number;
  submit_policy: 'verified' | 'evidence' | 'all' | string;
  hint_policy: 'none' | 'once_on_stall' | string;
  max_submissions_per_challenge: number;
  cooldown_sec: number;
  auto_close: boolean;
  reconcile_orphans: boolean;
  verify_tls: boolean;
  token_masked: string;
  has_token: boolean;
  token_source: string;
  platform_scope: string;
  configured: boolean;
}

export interface TSecBenchChallenge {
  unique_code: string;
  description: string;
  difficulty: string;
  level: number;
  total_score: number;
  flag_count: number;
  correct_flag_count: number;
  is_completed: boolean;
  container_status: string;
  container_addr: string[];
  attempt_count: number;
  hint_used: boolean;
  awarded_score: number;
  last_task_id: string;
  last_run_id: string;
  status: string;
  error: string;
  last_synced_at: string;
}

export interface TSecBenchRunSummary {
  run_id: string;
  status: string;
  totals: Record<string, number>;
  error: string;
  started_at: string;
  finished_at: string;
}

export interface TSecBenchStatus {
  config: TSecBenchConfig;
  counts: {
    challenges: number;
    completed: number;
    started: number;
    awarded_score: number;
  };
  challenges: TSecBenchChallenge[];
  recent_runs: TSecBenchRunSummary[];
}

export interface TSecBenchReport {
  status: string;
  totals: Record<string, number>;
  preflight?: { ok?: boolean; latency_ms?: number; client_ip?: string };
  challenges?: Array<Record<string, unknown>>;
  warnings?: string[];
  error?: string;
}

export interface TSecBenchRunDetail extends TSecBenchRunSummary {
  options?: Record<string, unknown>;
  challenge_codes?: string[];
  report?: TSecBenchReport;
}

// ---------------------------------------------------------------------------
// P1/P2/P3/P4 Web Console: arsenal (adapters / MCP / async jobs / OSINT keys)
// ---------------------------------------------------------------------------

export interface ToolAdapterItem {
  adapter_name: string;
  display_name: string;
  category: string;
  binary: string;
  risk_level: string;
  default_decision: string;
  execution_mode: string;
  enabled: number;
  available: number | null;
  version: string;
  install_hint: string;
  spec_hash?: string;
  last_probe_at?: string;
  last_probe_error?: string;
  created_at?: string;
  updated_at?: string;
}

export interface ToolAdapterImageProbe {
  channel?: string;
  available?: boolean;
  binary?: string;
  server_version?: string;
  details?: string;
}

export interface ToolAdapterSyncSummary {
  total: number;
  inserted: number;
  updated: number;
  skipped: number;
  errors: string[];
}

export interface ToolAdapterListResponse {
  adapters: ToolAdapterItem[];
  catalog_errors: string[];
  catalog_size: number;
  sync: ToolAdapterSyncSummary;
  image: ToolAdapterImageProbe;
}

export interface ToolAdapterProbeResult {
  available: boolean;
  version?: string;
  error?: string;
}

export interface McpPresetItem {
  preset: string;
  name: string;
  transport: string;
  command?: string;
  args?: string[];
  url?: string;
  headers?: Record<string, string>;
  description?: string;
  default_decision?: string;
  risk_level?: string;
}

export interface McpServerItem {
  server_id: string;
  name: string;
  safe_name: string;
  transport: string;
  command: string;
  args: string[];
  env: Record<string, string>;
  url: string;
  headers: Record<string, string>;
  description: string;
  enabled: boolean;
  network: boolean;
  tls_insecure: boolean;
  timeout_sec: number;
  risk_level: string;
  default_decision: string;
  scope_param_names: string[];
  last_status: string;
  last_error: string;
  last_discovered_at: string;
  created_at: string;
  updated_at: string;
  tool_count?: number;
}

export interface McpToolItem {
  tool_name: string;
  server_id: string;
  server_name: string;
  name: string;
  safe_name: string;
  description: string;
  input_schema: Record<string, unknown>;
  enabled: boolean;
  risk_level: string;
  default_decision: string;
  discovered_at: string;
}

export interface McpServerTestResult {
  ok: boolean;
  tools: number;
  tool_names: string[];
  error: string;
  latency_ms: number;
}

export interface McpServerDiscoverResult {
  server_id: string;
  discovered: number;
  latency_ms: number;
  tools: McpToolItem[];
}

export interface McpServerWriteResult {
  server: McpServerItem;
  discover_error: string;
}

export interface AsyncJobItem {
  job_id: string;
  task_id: string;
  action_id: string;
  tool_name: string;
  target: string;
  params: Record<string, unknown>;
  status: string;
  exit_code: number | null;
  result: Record<string, unknown>;
  error: string;
  created_at: string;
  started_at: string;
  finished_at: string;
  updated_at: string;
  terminal: boolean;
}

export interface AsyncJobCancelResult {
  cancelled: boolean;
  status?: string;
  error?: string;
  job_id?: string;
}

export interface OsintKeyItem {
  provider: string;
  masked: string;
  enabled: boolean;
  rpm: number;
  updated_at: string;
}

// ---------------------------------------------------------------------------
// P2 knowledge: skills / role templates / knowledge base
// ---------------------------------------------------------------------------

export interface SkillItem {
  id: string;
  name: string;
  description: string;
  tags: string[];
  license?: string;
  version?: string;
  path?: string;
  allowed_tools?: string[];
  sections: string[];
}

export interface SkillPackageFile {
  path: string;
  name: string;
  size: number;
  kind?: string;
}

export interface SkillDetail extends SkillItem {
  content: string;
  body?: string;
  truncated?: boolean;
  scripts?: SkillPackageFile[];
  files?: SkillPackageFile[];
}

export interface SkillListResponse {
  skills: SkillItem[];
  errors: string[];
  total: number;
}

export interface RoleItem {
  role_id: string;
  name: string;
  description: string;
  prompt: string;
  tools: string[];
  skills_tags: string[];
  model_tier: string;
  risk_ceiling: string;
  max_turns: number;
  categories: string[];
  builtin: boolean;
  enabled: boolean;
  created_at?: string;
  updated_at?: string;
}

export interface RoleListResponse {
  roles: RoleItem[];
  tiers: string[];
  ceilings: string[];
}

export interface KnowledgeStats {
  documents: number;
  chunks: number;
  embedding_dim: number;
  embedder: string;
  fts_enabled: boolean;
  fts_chunks: number;
  categories: Record<string, number>;
}

export interface KnowledgeDocumentItem {
  doc_id: string;
  title: string;
  source_path: string;
  category: string;
  tags: string[];
  sha256: string;
  size_bytes: number;
  chunk_count: number;
  created_at: string;
}

export interface KnowledgeSearchHit {
  doc_id: string;
  title: string;
  source_path: string;
  heading: string;
  text: string;
  score: number;
  origin: string;
}

export interface KnowledgeSearchResponse {
  query: string;
  total: number;
  results: KnowledgeSearchHit[];
}

export interface KnowledgeIngestResult {
  doc_id: string;
  title: string;
  chunks: number;
  updated: boolean;
}

// ---------------------------------------------------------------------------
// P3 assets: import sources / CSV+JSON import / DSL / ScopeSentry sync / enrich
// ---------------------------------------------------------------------------

export interface AssetSourceItem {
  source_id: string;
  kind: string;
  name: string;
  config: Record<string, unknown>;
  config_json: string;
  enabled: boolean;
  last_sync: string;
  created_at: string;
  updated_at: string;
}

export interface AssetListItem {
  asset_id: string;
  asset_type: string;
  canonical_key: string;
  display_value: string;
  value?: string;
  origins: string[];
  owner: string;
  attributes: Record<string, unknown>;
  version: number;
  created_at: string;
  updated_at: string;
}

export interface AssetQueryResponse {
  assets: AssetListItem[];
  count: number;
  dsl: string;
}

export interface AssetCounts {
  total: number;
  by_type: Record<string, number>;
  by_origin: Record<string, number>;
  asset_graph_version: number;
}

export interface AssetImportError {
  line?: number;
  reason?: string;
  [key: string]: unknown;
}

export interface AssetImportResult {
  status: string;
  run_id: string;
  fmt?: string;
  source?: string;
  task_id?: string;
  imported: number;
  skipped: number;
  failed: number;
  errors: AssetImportError[];
  asset_ids: string[];
  asset_graph_version: number;
  error?: string;
}

export interface ScopeSentrySyncResult extends AssetImportResult {
  fetched?: number;
  by_type?: Record<string, number>;
  projects?: string[];
  warnings?: AssetImportError[];
}

export type EnrichStats = Record<string, unknown>;

export interface EnrichSubmitResult extends Record<string, unknown> {
  asset_id?: string;
  accepted?: boolean;
}

// ---------------------------------------------------------------------------
// P3 notifications
// ---------------------------------------------------------------------------

export interface NotifyMeta {
  kinds: string[];
  severities: string[];
  event_types: string[];
}

export interface NotifyChannelItem {
  channel_id: string;
  kind: string;
  name: string;
  config: Record<string, unknown>;
  enabled: boolean;
  min_severity: string;
  event_filter: string[];
  rate_per_min: number;
  digest: boolean;
  last_sent_at: string;
  created_at: string;
  updated_at: string;
}

export interface NotifyTestResult {
  ok: boolean;
  error: string;
  kept: number;
  channel_id: string;
}

export interface NotifyEventItem {
  event_id: string;
  event_type: string;
  severity: string;
  title: string;
  summary: string;
  payload: Record<string, unknown>;
  task_id: string;
  asset_ids: string[];
  dedupe_key: string;
  created_at: string;
}

export interface NotifyDeliveryItem {
  delivery_id: string;
  event_id: string;
  channel_id: string;
  channel_kind: string;
  channel_name: string;
  event_type: string;
  severity: string;
  event_title: string;
  status: string;
  attempts: number;
  next_attempt_at: string;
  last_error: string;
  sent_at: string;
  kept_count: number;
  created_at: string;
  updated_at: string;
}

// ---------------------------------------------------------------------------
// P4 workflow: task templates / triggers / trigger runs
// ---------------------------------------------------------------------------

export interface TaskCategoryItem {
  category_id: string;
  name: string;
  nkey: string;
  created_at?: string;
  updated_at?: string;
}

export interface TaskTemplateItem {
  template_id: string;
  name: string;
  description: string;
  nkey: string;
  goal: string;
  scope: Record<string, unknown>;
  role_id: string;
  skills: string[];
  tool_allowlist: string[];
  budget: Record<string, unknown>;
  category: string;
  tags: string[];
  enabled: boolean;
  created_at?: string;
  updated_at?: string;
}

export interface TaskTemplateListResponse {
  templates: TaskTemplateItem[];
  categories: TaskCategoryItem[];
}

export interface TriggerItem {
  trigger_id: string;
  name: string;
  kind: string;
  expr: string;
  template_id: string;
  agent_id: string;
  enabled: boolean;
  next_run_at: string;
  watermark: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface TriggerListResponse {
  triggers: TriggerItem[];
  scheduler_running: boolean;
}

export interface TriggerFireResult {
  trigger_id: string;
  trigger_name: string;
  kind: string;
  run_id: string;
  status: string;
  detail: string;
  started_at: string;
  finished_at: string;
  next_run_at: string;
}

export interface TriggerRunItem {
  run_id: string;
  trigger_id: string;
  status: string;
  detail: string;
  started_at: string;
  finished_at: string;
}

export interface TriggerRunListResponse {
  runs: TriggerRunItem[];
}

// ---------------------------------------------------------------------------
// P3 WebShell registry (read-only list; exec is through agent tools)
// ---------------------------------------------------------------------------

export interface WebShellItem {
  shell_id: string;
  task_id: string;
  url: string;
  shell_type: string;
  method: string;
  cmd_param: string;
  password: string;
  has_password: boolean;
  extra_params: Record<string, unknown>;
  headers: Record<string, string>;
  status: string;
  os_info: string;
  last_used_at: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}
