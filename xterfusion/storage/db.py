"""SQLite WAL state persistence for XterFusion (externalized state layer)."""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Iterator

from xterfusion.models import new_id, utc_now_iso


SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    raw_goal TEXT NOT NULL,
    parsed_goal_json TEXT NOT NULL DEFAULT '{}',
    scope_json TEXT NOT NULL,
    status TEXT NOT NULL,
    stop_reason TEXT NOT NULL DEFAULT '',
    role_id TEXT NOT NULL DEFAULT '',
    skills_json TEXT NOT NULL DEFAULT '[]',
    tool_allowlist_json TEXT NOT NULL DEFAULT '[]',
    enterprise_id TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS asset_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assets (
    asset_id TEXT PRIMARY KEY,
    asset_type TEXT NOT NULL,
    canonical_key TEXT NOT NULL UNIQUE,
    display_value TEXT NOT NULL,
    origins_json TEXT NOT NULL,
    owner TEXT NOT NULL DEFAULT '',
    attributes_json TEXT NOT NULL DEFAULT '{}',
    version INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_assets_type ON assets(asset_type);

CREATE TABLE IF NOT EXISTS asset_relations (
    relation_id TEXT PRIMARY KEY,
    parent_asset_id TEXT NOT NULL,
    child_asset_id TEXT NOT NULL,
    relation_type TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(parent_asset_id, child_asset_id, relation_type),
    FOREIGN KEY(parent_asset_id) REFERENCES assets(asset_id),
    FOREIGN KEY(child_asset_id) REFERENCES assets(asset_id)
);

CREATE TABLE IF NOT EXISTS exploration_nodes (
    node_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    node_type TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    evidence_json TEXT,
    created_by TEXT NOT NULL,
    access_count INTEGER NOT NULL DEFAULT 0,
    last_accessed_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(task_id) REFERENCES tasks(task_id)
);

CREATE INDEX IF NOT EXISTS idx_exp_nodes_task_type ON exploration_nodes(task_id, node_type);

CREATE TABLE IF NOT EXISTS exploration_edges (
    edge_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    src_node_id TEXT NOT NULL,
    dst_node_id TEXT NOT NULL,
    edge_type TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(src_node_id, dst_node_id, edge_type),
    FOREIGN KEY(task_id) REFERENCES tasks(task_id)
);

CREATE TABLE IF NOT EXISTS anchors (
    anchor_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    anchor_type TEXT NOT NULL DEFAULT 'tested',
    created_at TEXT NOT NULL,
    UNIQUE(task_id, node_id, asset_id, anchor_type),
    FOREIGN KEY(task_id) REFERENCES tasks(task_id),
    FOREIGN KEY(node_id) REFERENCES exploration_nodes(node_id),
    FOREIGN KEY(asset_id) REFERENCES assets(asset_id)
);

CREATE INDEX IF NOT EXISTS idx_anchors_task_asset ON anchors(task_id, asset_id);

CREATE TABLE IF NOT EXISTS planner_todos (
    todo_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    depends_on_json TEXT NOT NULL DEFAULT '[]',
    required_facts_json TEXT NOT NULL DEFAULT '[]',
    target_hint TEXT NOT NULL DEFAULT '',
    intent_template_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL,
    dispatched_intent_id TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(task_id) REFERENCES tasks(task_id)
);

CREATE TABLE IF NOT EXISTS approval_rules (
    rule_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 100,
    target_field TEXT NOT NULL DEFAULT 'input_content',
    match_type TEXT NOT NULL DEFAULT 'regex',
    match_tool TEXT NOT NULL DEFAULT '*',
    match_target_pattern TEXT NOT NULL DEFAULT '*',
    match_param_regex TEXT NOT NULL DEFAULT '',
    scope_filter TEXT NOT NULL DEFAULT 'global',
    decision TEXT NOT NULL,
    reason TEXT NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS asset_acl (
    acl_id TEXT PRIMARY KEY,
    target_pattern TEXT NOT NULL UNIQUE,
    decision TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    rule_id TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL,
    proposal_json TEXT NOT NULL,
    status TEXT NOT NULL,
    decided_by TEXT NOT NULL DEFAULT '',
    decision_note TEXT NOT NULL DEFAULT '',
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    decided_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS actions (
    action_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    intent_id TEXT NOT NULL,
    worker_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    is_idempotent INTEGER NOT NULL DEFAULT 1,
    tool_name TEXT NOT NULL,
    target TEXT NOT NULL,
    port INTEGER,
    params_json TEXT NOT NULL,
    rationale TEXT NOT NULL,
    estimated_impact TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    status TEXT NOT NULL,
    approval_id TEXT NOT NULL DEFAULT '',
    exit_code INTEGER,
    stdout TEXT NOT NULL DEFAULT '',
    stderr TEXT NOT NULL DEFAULT '',
    evidence_hash TEXT NOT NULL DEFAULT '',
    node_audit_json TEXT NOT NULL DEFAULT '{}',
    duration_ms INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_actions_task ON actions(task_id);

CREATE TABLE IF NOT EXISTS evidence (
    sha256 TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    media_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    storage_path TEXT NOT NULL,
    source TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_task ON audit_events(task_id, created_at);

CREATE TABLE IF NOT EXISTS worker_traces (
    trace_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    intent_id TEXT NOT NULL,
    worker_id TEXT NOT NULL,
    step_index INTEGER NOT NULL,
    summary TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS harness_turns (
    turn_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    intent_id TEXT NOT NULL,
    worker_id TEXT NOT NULL,
    harness TEXT NOT NULL,
    turn_index INTEGER NOT NULL DEFAULT 0,
    provider TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    session_id TEXT NOT NULL DEFAULT '',
    tokens_in INTEGER NOT NULL DEFAULT 0,
    tokens_out INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    actions_planned INTEGER NOT NULL DEFAULT 0,
    actions_completed INTEGER NOT NULL DEFAULT 0,
    duplicates_skipped INTEGER NOT NULL DEFAULT 0,
    empty_plan INTEGER NOT NULL DEFAULT 0,
    task_actions_used INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_harness_turns_task ON harness_turns(task_id, created_at);

CREATE TABLE IF NOT EXISTS budget_ledger (
    entry_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    category TEXT NOT NULL,
    actor TEXT NOT NULL,
    model_tier TEXT NOT NULL DEFAULT '',
    tokens_in INTEGER NOT NULL DEFAULT 0,
    tokens_out INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    lease_active_ms INTEGER NOT NULL DEFAULT 0,
    lease_total_ms INTEGER NOT NULL DEFAULT 0,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS task_budgets (
    task_id TEXT PRIMARY KEY,
    max_actions INTEGER NOT NULL DEFAULT 100,
    max_wall_time_sec REAL NOT NULL DEFAULT 600.0,
    max_tokens_total INTEGER NOT NULL DEFAULT 2000000,
    max_cost_usd REAL NOT NULL DEFAULT 5.0,
    max_llm_calls INTEGER NOT NULL DEFAULT 80,
    max_transient_retries INTEGER NOT NULL DEFAULT 20,
    actions_used INTEGER NOT NULL DEFAULT 0,
    tokens_in_used INTEGER NOT NULL DEFAULT 0,
    tokens_out_used INTEGER NOT NULL DEFAULT 0,
    cost_used_usd REAL NOT NULL DEFAULT 0.0,
    llm_calls_used INTEGER NOT NULL DEFAULT 0,
    transient_retries_used INTEGER NOT NULL DEFAULT 0,
    unknown_cost_events INTEGER NOT NULL DEFAULT 0,
    started_epoch REAL NOT NULL DEFAULT 0.0,
    started_at TEXT NOT NULL DEFAULT '',
    exhausted_at TEXT NOT NULL DEFAULT '',
    exhausted_dimension TEXT NOT NULL DEFAULT '',
    exhaust_reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_task_budgets_exhausted ON task_budgets(exhausted_at);

CREATE TABLE IF NOT EXISTS human_hints (
    hint_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    author TEXT NOT NULL,
    hint_text TEXT NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS collab_jobs (
    job_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    system_name TEXT NOT NULL,
    operation TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    remote_job_id TEXT NOT NULL DEFAULT '',
    scope_json TEXT NOT NULL,
    request_json TEXT NOT NULL,
    status TEXT NOT NULL,
    error_class TEXT NOT NULL DEFAULT 'none',
    error_message TEXT NOT NULL DEFAULT '',
    result_json TEXT NOT NULL DEFAULT '{}',
    truth_owner TEXT NOT NULL DEFAULT '',
    cost_usd REAL NOT NULL DEFAULT 0.0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reconciliation_records (
    record_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    system_name TEXT NOT NULL,
    job_id TEXT NOT NULL,
    local_status TEXT NOT NULL,
    remote_status TEXT NOT NULL,
    truth_owner TEXT NOT NULL,
    resolved_status TEXT NOT NULL,
    succeeded INTEGER NOT NULL DEFAULT 1,
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS checkpoints (
    checkpoint_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    phase TEXT NOT NULL,
    state_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS transfer_briefs (
    brief_id TEXT PRIMARY KEY,
    source_task_id TEXT NOT NULL,
    target_signature TEXT NOT NULL,
    entry_points_json TEXT NOT NULL,
    techniques_json TEXT NOT NULL,
    caveats_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS enterprises (
    enterprise_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    code TEXT NOT NULL DEFAULT '',
    targets_json TEXT NOT NULL DEFAULT '[]',
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS llm_profiles (
    profile_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    provider_format TEXT NOT NULL DEFAULT 'openai',
    model_id TEXT NOT NULL,
    base_url TEXT NOT NULL DEFAULT '',
    proxy_url TEXT NOT NULL DEFAULT '',
    api_key TEXT NOT NULL DEFAULT '',
    api_key_masked TEXT NOT NULL DEFAULT '',
    rate_limit_rps INTEGER NOT NULL DEFAULT 0,
    rate_limit_rpm INTEGER NOT NULL DEFAULT 0,
    context_window_k INTEGER NOT NULL DEFAULT 200,
    thinking_mode TEXT NOT NULL DEFAULT 'enabled',
    thinking_effort TEXT NOT NULL DEFAULT 'medium',
    last_test_at TEXT NOT NULL DEFAULT '',
    last_test_ok INTEGER NOT NULL DEFAULT 0,
    last_test_latency_ms INTEGER NOT NULL DEFAULT 0,
    last_test_error TEXT NOT NULL DEFAULT '',
    is_active INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_configs (
    agent_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL DEFAULT 'builtin',
    description TEXT NOT NULL,
    system_prompt TEXT NOT NULL,
    mcp_count INTEGER NOT NULL DEFAULT 0,
    skill_count INTEGER NOT NULL DEFAULT 1,
    tool_count INTEGER NOT NULL DEFAULT 4,
    tools_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chat_sessions (
    session_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    agent_slug TEXT NOT NULL DEFAULT 'mainagent',
    model_name TEXT NOT NULL DEFAULT 'deepseek-v4.1-flash-1017',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chat_messages (
    message_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    role TEXT NOT NULL,
    author TEXT NOT NULL,
    content TEXT NOT NULL,
    thinking TEXT NOT NULL DEFAULT '',
    model_name TEXT NOT NULL DEFAULT '',
    tokens_in INTEGER NOT NULL DEFAULT 0,
    tokens_out INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY(session_id) REFERENCES chat_sessions(session_id)
);

CREATE TABLE IF NOT EXISTS sandbox_scripts (
    script_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    language TEXT NOT NULL,
    current_version INTEGER NOT NULL DEFAULT 1,
    latest_sha256 TEXT NOT NULL,
    latest_git_commit TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT 'worker',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(task_id, rel_path)
);

CREATE TABLE IF NOT EXISTS sandbox_script_versions (
    version_id TEXT PRIMARY KEY,
    script_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    git_commit TEXT NOT NULL DEFAULT '',
    evidence_hash TEXT NOT NULL DEFAULT '',
    worker_id TEXT NOT NULL DEFAULT '',
    intent_id TEXT NOT NULL DEFAULT '',
    rationale TEXT NOT NULL DEFAULT '',
    expected_observation TEXT NOT NULL DEFAULT '',
    cleanup_plan TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL,
    diff_text TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY(script_id) REFERENCES sandbox_scripts(script_id)
);

CREATE TABLE IF NOT EXISTS proxy_traffic (
    traffic_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL DEFAULT '',
    action_id TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'proxy:8788',
    host TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 80,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    url TEXT NOT NULL,
    status_code INTEGER NOT NULL DEFAULT 0,
    content_type TEXT NOT NULL DEFAULT 'text/plain',
    request_bytes INTEGER NOT NULL DEFAULT 0,
    response_bytes INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    blocked INTEGER NOT NULL DEFAULT 0,
    block_reason TEXT NOT NULL DEFAULT '',
    matched_rule_id TEXT NOT NULL DEFAULT '',
    request_headers_json TEXT NOT NULL DEFAULT '{}',
    request_body_preview TEXT NOT NULL DEFAULT '',
    response_headers_json TEXT NOT NULL DEFAULT '{}',
    response_body_preview TEXT NOT NULL DEFAULT '',
    evidence_hash TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_proxy_traffic_task ON proxy_traffic(task_id, created_at);

CREATE TABLE IF NOT EXISTS tool_specs (
    tool_name TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    category TEXT NOT NULL,
    description TEXT NOT NULL,
    risk_level TEXT NOT NULL DEFAULT 'low',
    default_decision TEXT NOT NULL DEFAULT 'allow',
    is_idempotent INTEGER NOT NULL DEFAULT 1,
    max_timeout_sec REAL NOT NULL DEFAULT 30.0,
    rate_limit_rpm INTEGER NOT NULL DEFAULT 120,
    max_output_bytes INTEGER NOT NULL DEFAULT 262144,
    require_explanation INTEGER NOT NULL DEFAULT 1,
    require_cleanup_on_write INTEGER NOT NULL DEFAULT 0,
    allowed_channels_json TEXT NOT NULL DEFAULT '["local"]',
    param_schema_json TEXT NOT NULL DEFAULT '{}',
    explanation_template_json TEXT NOT NULL DEFAULT '{}',
    enabled INTEGER NOT NULL DEFAULT 1,
    source TEXT NOT NULL DEFAULT 'builtin',
    spec_hash TEXT NOT NULL DEFAULT '',
    user_modified INTEGER NOT NULL DEFAULT 0,
    execution_mode TEXT NOT NULL DEFAULT 'sync',
    adapter_meta_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tool_adapters (
    adapter_name TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    category TEXT NOT NULL,
    binary TEXT NOT NULL,
    risk_level TEXT NOT NULL DEFAULT 'medium',
    default_decision TEXT NOT NULL DEFAULT 'ask',
    execution_mode TEXT NOT NULL DEFAULT 'sync',
    enabled INTEGER NOT NULL DEFAULT 1,
    available INTEGER,
    version TEXT NOT NULL DEFAULT '',
    install_hint TEXT NOT NULL DEFAULT '',
    spec_hash TEXT NOT NULL DEFAULT '',
    last_probe_at TEXT NOT NULL DEFAULT '',
    last_probe_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mcp_servers (
    server_id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    safe_name TEXT NOT NULL UNIQUE,
    transport TEXT NOT NULL DEFAULT 'stdio',
    command TEXT NOT NULL DEFAULT '',
    args_json TEXT NOT NULL DEFAULT '[]',
    env_json TEXT NOT NULL DEFAULT '{}',
    url TEXT NOT NULL DEFAULT '',
    headers_json TEXT NOT NULL DEFAULT '{}',
    description TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    network INTEGER NOT NULL DEFAULT 0,
    tls_insecure INTEGER NOT NULL DEFAULT 0,
    timeout_sec REAL NOT NULL DEFAULT 30.0,
    risk_level TEXT NOT NULL DEFAULT 'high',
    default_decision TEXT NOT NULL DEFAULT 'ask',
    scope_param_names_json TEXT NOT NULL DEFAULT '[]',
    last_status TEXT NOT NULL DEFAULT '',
    last_error TEXT NOT NULL DEFAULT '',
    last_discovered_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mcp_tools (
    tool_id TEXT PRIMARY KEY,
    server_id TEXT NOT NULL,
    name TEXT NOT NULL,
    safe_name TEXT NOT NULL,
    tool_name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    input_schema_json TEXT NOT NULL DEFAULT '{}',
    enabled INTEGER NOT NULL DEFAULT 1,
    risk_level TEXT NOT NULL DEFAULT 'high',
    default_decision TEXT NOT NULL DEFAULT 'ask',
    discovered_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(server_id, name),
    FOREIGN KEY(server_id) REFERENCES mcp_servers(server_id)
);

CREATE TABLE IF NOT EXISTS async_jobs (
    job_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    action_id TEXT NOT NULL DEFAULT '',
    tool_name TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    params_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'pending',
    exit_code INTEGER,
    result_json TEXT NOT NULL DEFAULT '{}',
    error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    started_at TEXT NOT NULL DEFAULT '',
    finished_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS resource_policies (
    policy_id TEXT PRIMARY KEY,
    max_concurrent_actions INTEGER NOT NULL DEFAULT 4,
    max_actions_per_task INTEGER NOT NULL DEFAULT 100,
    max_http_rps REAL NOT NULL DEFAULT 20.0,
    max_traffic_mb_per_task REAL NOT NULL DEFAULT 50.0,
    max_cost_usd_per_task REAL NOT NULL DEFAULT 5.0,
    max_script_timeout_sec REAL NOT NULL DEFAULT 30.0,
    max_cred_attempts_per_account INTEGER NOT NULL DEFAULT 3,
    circuit_breaker_threshold INTEGER NOT NULL DEFAULT 5,
    circuit_breaker_enabled INTEGER NOT NULL DEFAULT 1,
    emergency_stopped INTEGER NOT NULL DEFAULT 0,
    cleanup_enforced INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS campaigns (
    campaign_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    enterprise_id TEXT NOT NULL DEFAULT 'ent_acme_corp',
    current_stage TEXT NOT NULL DEFAULT 'stage_1_recon',
    status TEXT NOT NULL DEFAULT 'active',
    zone_scopes_json TEXT NOT NULL DEFAULT '{}',
    task_ids_json TEXT NOT NULL DEFAULT '[]',
    blue_telemetry_enabled INTEGER NOT NULL DEFAULT 0,
    red_score INTEGER NOT NULL DEFAULT 0,
    blue_score INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL DEFAULT 'director',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS campaign_stage_gates (
    gate_id TEXT PRIMARY KEY,
    campaign_id TEXT NOT NULL,
    from_stage TEXT NOT NULL,
    to_stage TEXT NOT NULL,
    target_zone TEXT NOT NULL,
    unlock_cidrs_json TEXT NOT NULL DEFAULT '[]',
    unlock_hosts_json TEXT NOT NULL DEFAULT '[]',
    unlock_ports_json TEXT NOT NULL DEFAULT '[]',
    pivot_node_id TEXT NOT NULL DEFAULT '',
    evidence_hashes_json TEXT NOT NULL DEFAULT '[]',
    rationale TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    requested_by TEXT NOT NULL DEFAULT '',
    decided_by TEXT NOT NULL DEFAULT '',
    decision_note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    decided_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS managed_nodes (
    node_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    network_zone TEXT NOT NULL DEFAULT 'intranet',
    endpoint_url TEXT NOT NULL,
    shared_secret TEXT NOT NULL DEFAULT '',
    allowed_cidrs_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'online',
    frozen INTEGER NOT NULL DEFAULT 0,
    last_heartbeat_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_profiles (
    profile_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    task_id TEXT NOT NULL DEFAULT '',
    target_pattern TEXT NOT NULL DEFAULT '*',
    auth_type TEXT NOT NULL DEFAULT 'bearer',
    header_name TEXT NOT NULL DEFAULT 'Authorization',
    secret_value TEXT NOT NULL,
    masked_preview TEXT NOT NULL DEFAULT '***',
    source_evidence_hash TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS credential_attempt_ledger (
    ledger_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    principal TEXT NOT NULL,
    target_key TEXT NOT NULL,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    mode TEXT NOT NULL DEFAULT 'captured',
    last_attempt_at TEXT NOT NULL,
    UNIQUE(task_id, principal, target_key)
);

CREATE TABLE IF NOT EXISTS blue_team_events (
    alert_id TEXT PRIMARY KEY,
    campaign_id TEXT NOT NULL,
    source_system TEXT NOT NULL DEFAULT 'siem',
    severity TEXT NOT NULL DEFAULT 'medium',
    src_ip TEXT NOT NULL DEFAULT '',
    dst_ip TEXT NOT NULL DEFAULT '',
    dst_port INTEGER NOT NULL DEFAULT 0,
    rule_name TEXT NOT NULL,
    matched_action_id TEXT NOT NULL DEFAULT '',
    mttd_sec REAL NOT NULL DEFAULT 0.0,
    mttr_sec REAL NOT NULL DEFAULT 0.0,
    status TEXT NOT NULL DEFAULT 'detected',
    raw_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_sessions (
    token TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    role TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ctf_platform_configs (
    config_id TEXT PRIMARY KEY,
    platform_type TEXT NOT NULL DEFAULT 'ctfd',
    base_url TEXT NOT NULL DEFAULT '',
    api_token TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 0,
    auto_submit_verified INTEGER NOT NULL DEFAULT 0,
    max_attempts_per_challenge INTEGER NOT NULL DEFAULT 3,
    cooldown_sec INTEGER NOT NULL DEFAULT 15,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ctf_flag_submissions (
    submission_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    remote_challenge_id TEXT NOT NULL,
    flag_sha256 TEXT NOT NULL,
    flag_preview TEXT NOT NULL DEFAULT '',
    finding_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    remote_response_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    UNIQUE(task_id, remote_challenge_id, flag_sha256)
);

CREATE TABLE IF NOT EXISTS tsecbench_configs (
    config_id TEXT PRIMARY KEY,
    base_url TEXT NOT NULL DEFAULT '',
    benchmark_token TEXT NOT NULL DEFAULT '',
    vpn_health_url TEXT NOT NULL DEFAULT 'http://10.0.100.58',
    enabled INTEGER NOT NULL DEFAULT 0,
    flag_regex TEXT NOT NULL DEFAULT '',
    default_harness TEXT NOT NULL DEFAULT 'native',
    max_rounds INTEGER NOT NULL DEFAULT 4,
    max_runtime_sec INTEGER NOT NULL DEFAULT 1800,
    request_timeout_sec REAL NOT NULL DEFAULT 20.0,
    max_retries INTEGER NOT NULL DEFAULT 4,
    max_active_containers INTEGER NOT NULL DEFAULT 3,
    submit_policy TEXT NOT NULL DEFAULT 'verified',
    hint_policy TEXT NOT NULL DEFAULT 'none',
    max_submissions_per_challenge INTEGER NOT NULL DEFAULT 6,
    cooldown_sec REAL NOT NULL DEFAULT 2.0,
    auto_close INTEGER NOT NULL DEFAULT 1,
    reconcile_orphans INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tsecbench_challenges (
    challenge_key TEXT PRIMARY KEY,
    platform_scope TEXT NOT NULL,
    unique_code TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    difficulty TEXT NOT NULL DEFAULT '',
    level INTEGER NOT NULL DEFAULT 0,
    total_score INTEGER NOT NULL DEFAULT 0,
    flag_count INTEGER NOT NULL DEFAULT 0,
    correct_flag_count INTEGER NOT NULL DEFAULT 0,
    is_completed INTEGER NOT NULL DEFAULT 0,
    container_status TEXT NOT NULL DEFAULT 'stopped',
    container_addr_json TEXT NOT NULL DEFAULT '[]',
    last_synced_at TEXT NOT NULL DEFAULT '',
    attempt_count INTEGER NOT NULL DEFAULT 0,
    hint_used INTEGER NOT NULL DEFAULT 0,
    awarded_score INTEGER NOT NULL DEFAULT 0,
    last_task_id TEXT NOT NULL DEFAULT '',
    last_run_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'idle',
    error TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    UNIQUE(platform_scope, unique_code)
);

CREATE TABLE IF NOT EXISTS tsecbench_runs (
    run_id TEXT PRIMARY KEY,
    platform_scope TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'running',
    options_json TEXT NOT NULL DEFAULT '{}',
    challenge_codes_json TEXT NOT NULL DEFAULT '[]',
    totals_json TEXT NOT NULL DEFAULT '{}',
    report_json TEXT NOT NULL DEFAULT '{}',
    error TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_ctf_flag_submissions_challenge_hash
ON ctf_flag_submissions(remote_challenge_id, flag_sha256);

CREATE INDEX IF NOT EXISTS idx_tsecbench_challenges_run
ON tsecbench_challenges(last_run_id);

CREATE INDEX IF NOT EXISTS idx_tsecbench_runs_started
ON tsecbench_runs(started_at DESC);
"""


class StateStore:
    """Thread-safe SQLite store backing all externalized state in XterFusion."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(SCHEMA_SQL)
            self._migrate_existing_tables()
            self._backfill_audit_chain()
            cur = self._conn.execute(
                "SELECT value FROM asset_meta WHERE key = 'asset_graph_version'"
            )
            if cur.fetchone() is None:
                self._conn.execute(
                    "INSERT INTO asset_meta (key, value) VALUES ('asset_graph_version', '0')"
                )
            self._seed_console_defaults()

    def _migrate_existing_tables(self) -> None:
        """Idempotently add Phase-8 columns to pre-existing SQLite databases without losing data."""
        migrations = [
            ("approval_rules", "target_field", "TEXT NOT NULL DEFAULT 'input_content'"),
            ("approval_rules", "match_type", "TEXT NOT NULL DEFAULT 'regex'"),
            ("approval_rules", "scope_filter", "TEXT NOT NULL DEFAULT 'global'"),
            ("approval_rules", "hit_count", "INTEGER NOT NULL DEFAULT 0"),
            ("actions", "explanation_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("resource_policies", "max_cred_attempts_per_account", "INTEGER NOT NULL DEFAULT 3"),
            ("audit_events", "prev_hash", "TEXT NOT NULL DEFAULT ''"),
            ("audit_events", "entry_hash", "TEXT NOT NULL DEFAULT ''"),
            ("llm_profiles", "api_key", "TEXT NOT NULL DEFAULT ''"),
            ("llm_profiles", "last_test_at", "TEXT NOT NULL DEFAULT ''"),
            ("llm_profiles", "last_test_ok", "INTEGER NOT NULL DEFAULT 0"),
            ("llm_profiles", "last_test_latency_ms", "INTEGER NOT NULL DEFAULT 0"),
            ("llm_profiles", "last_test_error", "TEXT NOT NULL DEFAULT ''"),
            ("chat_messages", "model_name", "TEXT NOT NULL DEFAULT ''"),
            ("chat_messages", "tokens_in", "INTEGER NOT NULL DEFAULT 0"),
            ("chat_messages", "tokens_out", "INTEGER NOT NULL DEFAULT 0"),
            ("chat_messages", "cost_usd", "REAL NOT NULL DEFAULT 0"),
            ("chat_messages", "duration_ms", "INTEGER NOT NULL DEFAULT 0"),
            ("chat_messages", "error", "TEXT NOT NULL DEFAULT ''"),
            ("harness_turns", "stop_reason", "TEXT NOT NULL DEFAULT ''"),
            ("harness_turns", "retry_attempts", "INTEGER NOT NULL DEFAULT 0"),
            ("harness_turns", "fallback_from", "TEXT NOT NULL DEFAULT ''"),
            ("harness_turns", "budget_remaining_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("tool_specs", "source", "TEXT NOT NULL DEFAULT 'builtin'"),
            ("tool_specs", "spec_hash", "TEXT NOT NULL DEFAULT ''"),
            ("tool_specs", "user_modified", "INTEGER NOT NULL DEFAULT 0"),
            ("tool_specs", "execution_mode", "TEXT NOT NULL DEFAULT 'sync'"),
            ("tool_specs", "adapter_meta_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("tasks", "role_id", "TEXT NOT NULL DEFAULT ''"),
            ("tasks", "skills_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("tasks", "tool_allowlist_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("tasks", "enterprise_id", "TEXT NOT NULL DEFAULT ''"),
            ("tasks", "category", "TEXT NOT NULL DEFAULT ''"),
            ("resource_policies", "cleanup_enforced", "INTEGER NOT NULL DEFAULT 0"),
        ]
        for table, col, col_def in migrations:
            cols = {
                r["name"]
                for r in self._conn.execute(f"PRAGMA table_info({table})").fetchall()
            }
            if col not in cols:
                self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {col_def}")

    def _backfill_audit_chain(self) -> None:
        """One-time migration: link legacy audit rows that predate the hash chain.

        Older databases acquired the ``prev_hash``/``entry_hash`` columns through
        :meth:`_migrate_existing_tables`, leaving legacy rows with empty hashes.
        :meth:`verify_audit_chain` only validates chained rows, so those legacy
        events were silently unprotected.  Rebuild the chain over every existing
        row in insertion order to establish a verified baseline, then record an
        explicit migration audit event.

        Pre-migration tampering cannot be attested retroactively; this method only
        guarantees the chain from this baseline forward.
        """
        rows = self.fetchall(
            "SELECT rowid AS rid, event_id, task_id, actor, event_type, payload_json, created_at, entry_hash "
            "FROM audit_events ORDER BY rowid ASC"
        )
        if not rows or all(r.get("entry_hash") for r in rows):
            return
        legacy_count = sum(1 for r in rows if not r.get("entry_hash"))
        expected_prev = "GENESIS"
        updates: list[tuple[str, str, int]] = []
        for r in rows:
            material = (
                f"{expected_prev}|{r['event_id']}|{r['task_id']}|{r['actor']}|"
                f"{r['event_type']}|{r['payload_json']}|{r['created_at']}"
            )
            entry_hash = hashlib.sha256(material.encode("utf-8")).hexdigest()
            updates.append((expected_prev, entry_hash, int(r["rid"])))
            expected_prev = entry_hash
        with self.transaction() as conn:
            for prev_hash, entry_hash, rid in updates:
                conn.execute(
                    "UPDATE audit_events SET prev_hash = ?, entry_hash = ? WHERE rowid = ?",
                    (prev_hash, entry_hash, rid),
                )
        self.record_audit(
            task_id="global_system",
            actor="audit_chain_migration",
            event_type="audit_chain_backfilled",
            payload={
                "backfilled_events": legacy_count,
                "total_events": len(rows),
                "note": (
                    "Legacy unchained audit events were linked into the SHA-256 chain; "
                    "the verified baseline is established at migration time."
                ),
            },
        )

    def _seed_console_defaults(self) -> None:
        now = utc_now_iso()
        # 1. Default Enterprises
        if self._conn.execute("SELECT COUNT(*) AS c FROM enterprises").fetchone()["c"] == 0:
            default_enterprises = [
                (
                    "ent_xbow_validation",
                    "XBOW Validation Benchmarks",
                    "XBEN",
                    json.dumps(["127.0.0.1", "localhost", "10.0.0.0/24"]),
                    "Containerized black-box validation targets (104 XBOW challenges)",
                ),
                (
                    "ent_acme_corp",
                    "Acme Corp",
                    "ACME",
                    json.dumps(["corp.local", "portal.corp.local", "127.0.0.1", "10.50.0.0/24"]),
                    "Authorized staging enterprise perimeter & internal pivot targets",
                ),
            ]
            for eid, name, code, tjson, notes in default_enterprises:
                self._conn.execute(
                    """
                    INSERT INTO enterprises (enterprise_id, name, code, targets_json, notes, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (eid, name, code, tjson, notes, now, now),
                )

        # 2. Default LLM Profiles
        if self._conn.execute("SELECT COUNT(*) AS c FROM llm_profiles").fetchone()["c"] == 0:
            default_profiles = [
                (
                    "llm_zenmux_deepseek",
                    "DeepSeek V4.1 Flash (ZenMux)",
                    "openai",
                    "deepseek/deepseek-v4.1-flash",
                    "https://zenmux.ai/api/v1",
                    "",
                    "sk-subs-...RwAs",
                    0,
                    60,
                    200,
                    "enabled",
                    "low",
                    1,
                ),
                (
                    "llm_claude_opus",
                    "Claude Opus 4.6",
                    "anthropic",
                    "claude-opus-4-6",
                    "https://api.anthropic.com",
                    "",
                    "sk-ant-...a3f2",
                    0,
                    0,
                    1000,
                    "enabled",
                    "high",
                    0,
                ),
            ]
            for row in default_profiles:
                self._conn.execute(
                    """
                    INSERT INTO llm_profiles
                    (profile_id, name, provider_format, model_id, base_url, proxy_url,
                     api_key_masked, rate_limit_rps, rate_limit_rpm, context_window_k,
                     thinking_mode, thinking_effort, is_active, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (*row, now, now),
                )

        # 3. Default Built-in Agents
        if self._conn.execute("SELECT COUNT(*) AS c FROM agent_configs").fetchone()["c"] == 0:
            default_agents = [
                (
                    "agt_goals",
                    "目标拆解器",
                    "goals",
                    "builtin",
                    "把模糊的授权测试目标拆解成明确的、不越界的子目标与初始 PlannerTodo DAG",
                    "",
                    0,
                    1,
                    3,
                    json.dumps(["scope_check", "todo_dag_seed", "asset_query"]),
                ),
                (
                    "agt_planner",
                    "规划者",
                    "planner",
                    "builtin",
                    "读取蒸馏后的探索图与跨轮待办 DAG，判断目标达成、动态派生待办并生成严格收窄范围的意图",
                    "",
                    1,
                    2,
                    9,
                    json.dumps(["distill_graph", "todo_dag_dispatch", "transfer_brief", "early_delivery_gate"]),
                ),
                (
                    "agt_main",
                    "主 Agent",
                    "mainagent",
                    "builtin",
                    "人在环路对话（Observe / Steer / Approve），注入攻击方向提示 hint 与高优意图编排",
                    "Coordinate Goal, Planner, Worker, and Independent Verifier with durable SQLite checkpoints.",
                    2,
                    3,
                    11,
                    json.dumps(["observe", "steer", "approve", "stop", "checkpoint_resume"]),
                ),
                (
                    "agt_worker",
                    "Work Agent",
                    "worker",
                    "builtin",
                    "领单条意图 → 驱动可插拔 Harness (pi/native/dsh/claude) 经 ToolBroker 跑受控工具 → 写回事实与候选发现即停",
                    "",
                    2,
                    3,
                    14,
                    json.dumps(["*"]),
                ),
                (
                    "agt_verifier",
                    "独立验证器",
                    "verifier",
                    "builtin",
                    "在隔离会话中核验 SHA-256 原始证据完整性并执行独立复测探针与补丁复测，严禁执行者自评",
                    "Independently verify candidate findings via SHA-256 evidence check and isolated re-probe.",
                    1,
                    2,
                    5,
                    json.dumps(["verify_finding", "verify_patch", "sha256_integrity", "isolated_reprobe"]),
                ),
            ]
            for row in default_agents:
                self._conn.execute(
                    """
                    INSERT INTO agent_configs
                    (agent_id, name, slug, kind, description, system_prompt,
                     mcp_count, skill_count, tool_count, tools_json, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (*row, now, now),
                )

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            in_tx = self._conn.in_transaction
            if not in_tx:
                self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
                if not in_tx:
                    self._conn.execute("COMMIT")
            except Exception:
                if not in_tx:
                    self._conn.execute("ROLLBACK")
                raise

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._conn.execute(sql, params)

    def fetchone(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(sql, params).fetchone()
            return dict(row) if row is not None else None

    def fetchall(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    def record_harness_turn(
        self,
        *,
        task_id: str,
        intent_id: str,
        worker_id: str,
        harness: str,
        turn_index: int,
        provider: str = "",
        model: str = "",
        session_id: str = "",
        tokens_in: int = 0,
        tokens_out: int = 0,
        cost_usd: float = 0.0,
        actions_planned: int = 0,
        actions_completed: int = 0,
        duplicates_skipped: int = 0,
        empty_plan: bool = False,
        task_actions_used: int = 0,
        stop_reason: str = "",
        retry_attempts: int = 0,
        fallback_from: str = "",
        budget_remaining_json: str = "{}",
    ) -> str:
        turn_id = new_id("hturn")
        now = utc_now_iso()
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO harness_turns
                (turn_id, task_id, intent_id, worker_id, harness, turn_index,
                 provider, model, session_id, tokens_in, tokens_out, cost_usd,
                 actions_planned, actions_completed, duplicates_skipped,
                 empty_plan, task_actions_used, stop_reason, retry_attempts,
                 fallback_from, budget_remaining_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    turn_id, task_id, intent_id, worker_id, harness, int(turn_index),
                    provider, model, session_id, int(tokens_in), int(tokens_out), float(cost_usd),
                    int(actions_planned), int(actions_completed), int(duplicates_skipped),
                    1 if empty_plan else 0, int(task_actions_used), str(stop_reason or ""),
                    int(retry_attempts), str(fallback_from or ""),
                    str(budget_remaining_json or "{}"), now,
                ),
            )
            return turn_id

    def record_audit(
        self,
        task_id: str,
        actor: str,
        event_type: str,
        payload: dict[str, Any],
    ) -> str:
        event_id = new_id("evt")
        now = utc_now_iso()
        payload_str = json.dumps(payload, ensure_ascii=False)
        with self.transaction() as conn:
            last_row = conn.execute(
                "SELECT entry_hash FROM audit_events ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(last_row["entry_hash"]) if last_row and last_row["entry_hash"] else "GENESIS"
            chain_material = f"{prev_hash}|{event_id}|{task_id}|{actor}|{event_type}|{payload_str}|{now}"
            entry_hash = hashlib.sha256(chain_material.encode("utf-8")).hexdigest()
            conn.execute(
                """
                INSERT INTO audit_events
                (event_id, task_id, actor, event_type, payload_json, prev_hash, entry_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (event_id, task_id, actor, event_type, payload_str, prev_hash, entry_hash, now),
            )
        return event_id

    def verify_audit_chain(self) -> dict[str, Any]:
        """Verify SHA-256 tamper-evident hash chain across all chained audit_events."""
        rows = self.fetchall(
            "SELECT event_id, task_id, actor, event_type, payload_json, prev_hash, entry_hash, created_at "
            "FROM audit_events ORDER BY rowid ASC"
        )
        chained = [r for r in rows if r.get("entry_hash")]
        unchained = len(rows) - len(chained)
        expected_prev = "GENESIS"
        for idx, r in enumerate(chained):
            if idx == 0 and r["prev_hash"]:
                expected_prev = r["prev_hash"]
            if r["prev_hash"] != expected_prev:
                return {
                    "valid": False,
                    "checked_events": len(chained),
                    "total_events": len(rows),
                    "unchained_events": unchained,
                    "broken_at_event_id": r["event_id"],
                    "reason": f"Hash chain link broken at {r['event_id']}.",
                }
            material = (
                f"{r['prev_hash']}|{r['event_id']}|{r['task_id']}|{r['actor']}|"
                f"{r['event_type']}|{r['payload_json']}|{r['created_at']}"
            )
            recomputed = hashlib.sha256(material.encode("utf-8")).hexdigest()
            if recomputed != r["entry_hash"]:
                return {
                    "valid": False,
                    "checked_events": len(chained),
                    "total_events": len(rows),
                    "unchained_events": unchained,
                    "broken_at_event_id": r["event_id"],
                    "reason": f"Tampered audit event payload detected at {r['event_id']}.",
                }
            expected_prev = r["entry_hash"]
        return {
            "valid": True,
            "checked_events": len(chained),
            "total_events": len(rows),
            "unchained_events": unchained,
            "head_hash": expected_prev,
        }

    def get_audit_events(self, task_id: str, limit: int = 200) -> list[dict[str, Any]]:
        rows = self.fetchall(
            """
            SELECT * FROM audit_events
            WHERE task_id = ?
            ORDER BY created_at ASC, rowid ASC
            LIMIT ?
            """,
            (task_id, limit),
        )
        for r in rows:
            r["payload"] = json.loads(r.pop("payload_json"))
        return rows

    def close(self) -> None:
        with self._lock:
            self._conn.close()
