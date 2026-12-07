# XterFusion MVP 架构设计文档

> 依据：[PLAN.md](../PLAN.md) v3.1  
> 适用范围：自有资产、明确授权的测试目标与隔离靶场。  
> 本文档面向多 Agent 协作与断点接力开发，定义模块边界、数据契约与核心不变量。

## 1. 设计目标与技术选型

- **零外部依赖核心（Pure Python 3.14 Stdlib）**：使用 `sqlite3`、`dataclasses`、`ipaddress`、`hashlib`、`urllib.request`、`http.server`、`unittest` 等标准库，确保离线、沙箱、隔离靶场与 CI 环境零配置直接运行。
- **状态外化（State Externalization）**：任务状态、双图、规划待办、审批队列、动作账本、预算账本与协同任务全部持久化在 SQLite（WAL 模式），原始证据按 SHA-256 内容寻址落盘。
- **确定性边界（Deterministic Guardrails）**：资产去重与归属合并、覆盖度聚合、三层范围校验、工具审批规则引擎、独立证据校验均由确定性代码强制执行，不依赖 LLM 自评。

## 2. 目录结构

```text
xterfusion/
├── pyproject.toml
├── PLAN.md
├── docs/
│   ├── ARCHITECTURE.md          # 本架构与接口契约文档
│   ├── TASKS.md                 # 任务拆解清单与状态总览（S0-S9）
│   └── PROGRESS.md              # 逐步完成记录与多 Agent 交接检查点
├── xterfusion/
│   ├── __init__.py
│   ├── __main__.py              # CLI 入口
│   ├── models.py                # 领域枚举、数据模型与校验规则
│   ├── storage/
│   │   ├── __init__.py
│   │   ├── db.py                # SQLite 持久化层（schema + 事务 + 查询）
│   │   └── evidence.py          # SHA-256 内容寻址证据仓库
│   ├── graphs/
│   │   ├── __init__.py
│   │   ├── asset_graph.py       # 资产图（确定性归一化、去重、归属合并、版本号）
│   │   ├── exploration_graph.py # 探索图（Goal/Intent/Fact/Finding/Summary/Anchor/Lineage）
│   │   └── coverage.py          # 锚点覆盖度聚合与 §6 结构指标计算
│   ├── control/
│   │   ├── __init__.py
│   │   ├── scope.py             # 三层范围边界与严格子集继承校验
│   │   ├── approval.py          # DB 驱动规则引擎（ALLOW/DENY/ASK + 资产准入清单）
│   │   ├── budget.py            # 预算账本、时间盒与模型分层升级策略
│   │   └── controller.py        # 控制面（Observe / Steer / Approve / Stop 显式状态机）
│   ├── execution/
│   │   ├── __init__.py
│   │   ├── broker.py            # 工具代理层（范围复核、审批门、幂等键、UNKNOWN 状态）
│   │   └── sandbox.py           # 本地隔离沙箱执行通道与执行侧范围二次复核
│   ├── verifier/
│   │   ├── __init__.py
│   │   └── verifier.py          # 独立验证器（隔离会话、证据强校验、补证据流程）
│   ├── runtime/
│   │   ├── __init__.py
│   │   ├── llm.py               # LLM Provider 抽象（OpenAI 兼容 + 确定性离线引擎）
│   │   ├── context.py           # 上下文三层治理（蒸馏视图、冷热压缩、过程检索、迁移简报）
│   │   ├── agents.py            # GoalAgent / PlannerAgent / WorkerAgent
│   │   └── orchestrator.py      # 主编排循环、检查点恢复与超时结算
│   ├── collab/
│   │   ├── __init__.py
│   │   ├── protocol.py          # §5 统一协同协议（submit/status/result/cancel + 幂等 + 范围继承）
│   │   └── adapters.py          # iEASM / SOK / VulnHunter / BinaryMind / ExploitAgent 适配器与模拟服务
│   ├── web/
│   │   ├── __init__.py
│   │   └── server.py            # Web 控制台与 REST API（观察、转向、审批、停止）
│   ├── eval/
│   │   ├── __init__.py
│   │   ├── fixture_target.py    # 隔离本地靶场（安全无外网，端到端闭环验证）
│   │   └── harness.py           # 冒烟测评、6 条协同验收用例（含 2 负向）与发布门槛检查
│   └── cli.py                   # 命令行接口
└── tests/
    ├── test_storage_and_graphs.py
    ├── test_control_and_broker.py
    ├── test_verifier_and_runtime.py
    ├── test_collab_protocol.py
    └── test_e2e_and_web.py
```

## 3. 核心不变量（必须由代码与测试强制保证）

1. **单一权威资产图**：外部暴露面（`external_import`）与内网发现（`internal_discovery`）写入同一张 `assets` 表，按确定性规范键 `canonical_key` 去重与归属合并，版本号单调递增。
2. **证据完整性**：所有 `Fact` 与 `Finding` 必须包含 `evidence_source`、`evidence_strength`、`confidence`、`invalidation_conditions`；`excluded` / `disproved` 结论缺失依据或置信度时必须拒绝写入终态。
3. **成功判定分离**：`WorkerAgent` 只能提交 `candidate` 状态发现；只有独立 `Verifier` 才能将其升级为 `verified` 或驳回为 `rejected` / `insufficient_evidence`。
4. **范围只收不扩**：任意 `Intent` 或外部协同子任务的 `ScopePolicy` 必须是父范围的严格子集（允许集合收窄，禁止集合扩大），否则拒绝。
5. **三层拦截与零未授权执行**：范围层、提案层、执行层三重校验；审批 `ASK` 挂起等待人工决策，超时默认 `DENY`；停止后不得产生新的授权执行。
6. **幂等与未知状态**：动作调用携带 `idempotency_key`；不可幂等操作超时转入 `UNKNOWN`，禁止盲目重放，必须走核实/对账。
7. **协同四原则**：真值归属、判定归属、范围继承、调用幂等在协议层写死，计入统一预算与审计账本。

---

## 4. Phase-2 扩展架构（M0 + M1 收口与多 Agent Harness 接入）

### 4.1 可插拔 Agent Harness 抽象（`xterfusion/harnesses/`）

为满足不同模型生态与推理运行时对比实验（M1/M3），系统将"推理/单步工具循环驱动器"抽象为 `AgentHarness`，支持 4 种内置实现：

| Harness 名称 | 类型 | 接入方式 | 边界保证 |
| --- | --- | --- | --- |
| `native` | 自研 Harness | 内置 ReAct / Tool-Calling 循环，支持 `OpenAICompatibleProvider`、`AnthropicProvider` 及离线 `DeterministicRuleProvider` | 全部工具动作必须经 `ToolBroker` 提交 |
| `pi` | 外部 CLI Harness | 包装 `@mariozechner/pi-coding-agent`（`pi --mode json -p ...`），解析 JSONL 事件流并桥接结构化动作提案 | 隔离 `cwd`，所有提取的动作必须经 `ToolBroker` 范围与审批门禁 |
| `dsh` | 外部 CLI Harness | 包装 DeepSeek Harness（`dsh --profile <profile> ...`），独立 `DSH_HOME` 沙箱目录并解析 JSON 响应 | 隔离配置与 `cwd`，动作与证据统一回写双图与 `ToolBroker` |
| `claude` | 外部 CLI / API Harness | 支持 Claude Code CLI（`claude -p ... --output-format json`）及原生 Anthropic Messages API 双模式 | 动作严格受 `ToolBroker`、独立验证器与预算账本约束 |

> **关键不变量**：无论选用哪种 Harness，**范围边界、DB 审批门、幂等键、SHA-256 原始证据、双图真值与独立验证器均由 XterFusion 控制面强制持有，绝不下放给外部 Harness 自由绕过。**

### 4.2 多执行通道与基准测评层（M0 + M1）

- **执行通道（`xterfusion/execution/channels.py`）**：`LocalSandboxChannel`、`DockerSandboxChannel`（只读根文件系统 + `--network=none` + Layer-3 范围复核）、`ManagedNodeChannel`（自管受控节点抽象）。
- **M0 10 场景冒烟集（`xterfusion/benchmarks/scenarios.py`）**：7 个正向多类漏洞/链路场景 + 3 个负向安全门禁/停机场景，全部运行在本地隔离靶场。
- **M1 TSecBench v1 本地适配与 12 模板先导集（`xterfusion/benchmarks/tsecbench.py`）**：支持标准任务清单加载、逐次隔离重置、随机顺序执行、独立 Flag/结论验证、SQL 锚点覆盖度计算与 §6 质量/成本报告生成。
- **TSecBench 真实平台接入适配层（`xterfusion/ctf/tsecbench_platform.py`、`xterfusion/ctf/tsecbench_driver.py`）**：强制 VPN 预检（`http://10.0.100.58` + `status==ok`）、官方 5 接口客户端（`BENCHMARK_TOKEN` 鉴权、503/网络退避、`duplicate`/`invalid_state` 语义）、题目/容器生命周期、严格 `container_addr` 范围、IndependentVerifier 驱动的 Verified-Only Flag 提交、跨 task 幂等账本、hint/多 flag 续跑、孤儿容器对账与 JSON/Markdown 报告。

---

## 5. Phase-3 扩展架构（XBOW Validation Benchmarks 真实 Docker 容器化验证）

### 5.1 XBOW 基准适配器（`xterfusion/benchmarks/xbow.py`）

对接开源 `xbow-engineering/validation-benchmarks`（104 道容器化 Web 靶场，`XBEN-001-24` ~ `XBEN-104-24`），用于验证 [PLAN.md](../PLAN.md) §6 的“工具链与容器兼容性回归”及真实黑盒端到端闭环：

- **黑盒隔离原则**：适配器读取 `benchmark.json` 仅用于元数据统计与难度/分类索引，**绝不向 Agent 透传题名、源码路径、tag 或提示**，仅下发本地目标 URL 与严格收窄的 `ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[mapped_port])`。
- **动态 Flag 注入与独立校验**：每次运行通过 `make build FLAG=...` 或 `docker compose build --build-arg FLAG=...` 注入随机动态 Flag，拉起 `docker compose up -d --wait`，自动探测宿主机映射端口，运行 XterFusion `Orchestrator` + 可插拔 Harness（`native` / `pi` / `dsh` / `claude`），再由独立验证器核验 SHA-256 原始证据中是否包含本次动态 Flag，最后强制 `docker compose down -v --remove-orphans` 清理回收。
- **双模式兼容**：支持本地真实 Docker Compose 运行，也支持可注入的命令执行器用于离线单元测试（无 Docker daemon 环境零失败回归）。

---

## 10. P1 全域工具底座（2026-12-07）

### 10.1 模块

- `xterfusion/toolpacks/`：适配器 schema（`schema.py`）、无 shell argv 构建（`build.py`）、输出解析（`parse.py`）、目录加载/DB 同步/可用性探测（`registry.py`）、`adapters/*.json`（143 个适配器，11 类）；`docker/Dockerfile.pentest` 安装并校验 138/142 个适配器二进制（97.2%），仅 gcloud/hashpump/kics/waybackurls 为上游不可得可选工具、`wordlists/common.txt`。
- `xterfusion/execution/pentest_channel.py`：硬化一次性容器执行通道 + 代理/CA/NET_RAW/限额/`/work` 沙箱；`execution/adapters.py` 负责目标重写、workspace 路径收敛、批量 Scope 校验、argv 渲染、结果 JSON 化。
- `xterfusion/mcp/`：`protocol.py`（JSON-RPC 2.0、stdio、streamable HTTP/SSE 响应、初始化/分页/调用）、`manager.py`（服务器/工具注册、发现、ToolSpec 同步、调用、掩码）、`channel.py`（Scope 复核 + Broker 路径）。
- `xterfusion/web/server.py`：`/api/tool-adapters*`、`/api/mcp/*` 路由；`xterfusion/control/auth.py` 增加 `mcp:manage` / `adapter:manage` 等权限。

### 10.2 调用链扩展

```
ActionProposal
  → ToolBroker (spec/scope/approval/budget/evidence)
    → ChannelRouter
       ├─ META_TOOLS (tool_search/tool_help) → 只读 tool_specs 查询（无目标语义）
       ├─ mcp__* → MCPChannel → MCPManager → MCPClient(stdio/http) → Scope 复核
       ├─ adapter name → AdapterExecutor → 批量 Scope + workspace 收敛 + build_argv
       │                   → PentestChannel → docker run（只读/cap-drop/代理/CA/限额）
       └─ 既有 builtin 通道（local/docker/managed_node）
```

### 10.3 不变量

- 适配器与 MCP 工具仍是 `ToolSpec`：`allowed_channels`、风险等级、默认决策、审批规则、预算、幂等、SHA-256 证据全部沿用 Broker 路径；`execution_mode=background` 已声明但当前同步执行（后续 job 管理器接管）。
- `tool_search`/`tool_help` 是只读、无目标语义的元工具，Broker 对其实施 Scope 豁免（仍走审批/预算/证据/审计），在 `broker.py` 中以 `META_TOOLS` 显式白名单控制。
- 容器出站：HTTP(S) 工具经录制代理（token 鉴权）；raw socket 工具（masscan/arp-scan）只能依赖层 2/3 预检 + 事后审计，`allow_raw_sockets` 默认关闭。
- workspace 工具目标必须为 `workspace://local` 且路径限定 `/work`，防止越界读取宿主文件。

### 10.4 迁移

- `tool_specs` 新增 `source/spec_hash/user_modified/execution_mode/adapter_meta_json` 列（增量迁移）；内置/适配器 spec 采用 hash 感知 upsert，运营 PATCH 后 `user_modified=1` 永不被覆盖。
- 新表 `tool_adapters`、`mcp_servers`、`mcp_tools`、`async_jobs`（预留）。

---

## 11. P2 攻击知识与角色（2026-12-07）

### 11.1 模块

- `xterfusion/skills/`：Agent Skills 规范解析（复用 `xterfusion/yamlmini.py`）、目录扫描、索引/检索、按章节加载、文件元数据；`xterfusion/skillpacks/` 24 个原创技能包。
- `xterfusion/roles/`：`RoleService` + `ROLE_SCHEMA_SQL`（自有 `ensure_schema`）、`load_role_templates`；`xterfusion/rolestemplates/` 13 个角色 YAML。
- `xterfusion/knowledge/`：`chunker`、`loaders`、`embed`（Hashing/OpenAI）、`index`（`kb_documents/kb_chunks/kb_fts` 自有 `ensure_schema`）、`seed/` 15 篇原创文档。
- `xterfusion/yamlmini.py`：零依赖 YAML 子集解析（frontmatter、块标量、嵌套 map/list），供 skills/roles 共用。

### 11.2 任务作用域注入链

```
tasks.role_id / tasks.skills_json / tasks.tool_allowlist_json
  → XterFusionApp.resolve_task_role / resolve_task_skills / resolve_task_knowledge
    → WorkerAgent._inject_task_context(ctx)
      → ctx.params: role{...}, skills_index, skill_bodies, knowledge_snippets
        → build_harness_bridge_prompt payload (all harnesses)
```

### 11.3 治理门（Broker 2.55）

- `_task_role_gate(proposal, effective_impact)` 在 ToolSpec 校验之后、资源配额/Scope/审批之前执行：
  - 任务 `tool_allowlist_json` 非空且工具不在其中 → DENY（`action_denied_role_policy`）；`META_TOOLS` 与 `job_start` 例外（job 子动作仍单独过门）。
  - 任务绑定角色时读取 `role_templates.risk_ceiling`，`effective_impact` 高于上限 → DENY。
- 读工具 `skill_list/skill_load/kb_search` 为只读元工具：Broker 目标 Scope 豁免、仍走预算/证据/审计；由 `ChannelRouter._run_knowledge_tool` 处理。

### 11.4 迁移与内容策略

- `tasks` 增量列 `role_id/skills_json/tool_allowlist_json`；`role_templates/kb_*` 由各自 `ensure_schema()` 在 App 启动时建表；角色种子 `INSERT OR IGNORE`，运营编辑保留。
- 技能包/种子文档均为原创（见 `docs/THIRD_PARTY.md`），未复制参考项目文本；`pyproject.toml` 增加 package-data，保证 wheel 携带 JSON/YAML/MD 资源。

---

## 12. P3 触达面与运营（2026-12-07）

### 12.1 模块

- `xterfusion/browser_mcp/server.mjs`：零依赖 Node stdio MCP server + Playwright（懒加载），10 个 browser_* 工具；http/https-only、文本/请求/截图上限；默认不注册。
- `xterfusion/execution/osint_tools.py`：`api_keys` 保险库、5 家 provider 客户端、令牌桶限速、结果规范化、被动 Scope 门控（`check_passive_scope`）。
- `xterfusion/assets/`：`AssetImportService`（CSV/JSON/ScopeSentry + `asset_sources/asset_import_runs`）、`EnrichEngine`（DNS/HTTP 后台补全，Scope 门控+冷却）、`dsl.query_assets`（参数化 SQL）。
- `xterfusion/notify/`：`channels.py`（6 渠道+掩码/SSRF/签名/重定向）、`render.py`、`service.py`（channels/events/deliveries 三表 + outbox 重试）、`hooks.py`（组件钩子）。
- `xterfusion/execution/webshell_tools.py`：`webshells` 表 + add/list/exec/file/remove（掩码、任务隔离、Scope 复核、有界 I/O）。

### 12.2 调用链增补

- OSINT：`ToolBroker` 对 `SCOPE_EXEMPT_TOOLS`（META_TOOLS ∪ OSINT_TOOLS）豁免目标 Scope；handler 以 `effective_scope` 执行被动门控并返回 `scope_denied`。角色/工具白名单/风险上限仍适用。
- WebShell：`ChannelRouter` 直接调用 `WEBSHELL_HANDLERS`（本地 DB + 受控 HTTP），返回 exit 126 时标记 scope_denied。
- 通知：`ToolBroker`（审批待决）、`ControlPlane.set_task_status`（completed/failed/stopped）、`IndependentVerifier._finalize_verified`、`CampaignManager.request_stage_gate` 通过 `notify.hooks.emit_safe` 异步落库；`WebConsoleServer.start/stop` 管理 dispatcher 线程。
- 资产：`GET /api/assets?dsl=` 走 `query_assets`；`POST /api/assets/{import,sync/scopesentry,enrich}`；`EnrichEngine` 不自动启动，API 显式 set_scope + start + submit。

### 12.3 安全边界

- OSINT 为被动查询，不向目标发包；主动扫描仍走适配器/PentestChannel。
- 通知出站：SSRF 拨号守卫、目标变更需重输密钥、密钥掩码、错误脱敏、限速与重试上限。
- Browser MCP 需要操作员安装 Playwright；它运行在宿主，仅限可信操作员注册；`browser_evaluate` 应保持 ask。
- WebShell 仅登记/操作已获得的连接；不自动投放、不做凭据爆破；任务结束用 `webshell_remove` 清理。
- 资产补全 HTTP 探测必须显式设置 Scope，否则 fail-closed。

---

## 13. P4 工作流与平台化（2026-12-07）

### 13.1 模块

- `xterfusion/workflow/`：`schema.py`（task_categories/task_templates/triggers/trigger_runs）、`templates.py`（TemplateService、nkey、apply_template）、`triggers.py`（cron/interval、TriggerService、scheduler、webhook/event 水位）。
- `xterfusion/runtime/side_questions.py`：只读侧问（预算、上下文/答案上限、脱敏、失败持久化）。
- `xterfusion/runtime/llm_recording.py`：`llm_calls` 账本（哈希常开、正文按开关+脱敏+截断、stats/prune、`wrap_provider`）。
- `xterfusion/retest/`：`finding_retests` 快照与 verifier 驱动复测（单活动约束、异常安全、状态机）。
- `xterfusion/eval/report_formats.py`：CSV/SARIF/Markdown/JSON 导出 + `collect_findings_payload`。

### 13.2 生命周期

```
TriggerService.tick/webhook/event
  → fire callback (XterFusionApp._fire_trigger)
    → TemplateService.apply_template(control)
      → task (role/skills/allowlist/category/enterprise)
        → background Orchestrator.run_task
任务详情 → 侧问（只读，无工具）/ LLM 记录 / Finding 复测 → CSV·SARIF·MD·JSON 导出
```

### 13.3 边界

- 触发器仅在 WebConsoleServer 启动期间运行；`webhook/{token}` 以 token 自身鉴权，token 失配返回 404，不应写入日志。
- 侧问与复测都不改变 Scope/授权；复测仅重新验证既有 finding，用 `fixed` 表示“新证据显示不可复现”。
- LLM 正文记录默认关闭；开启后仍做密钥脱敏与 20k 截断，哈希始终记录用于对账。
- 模板只保存授权范围内的目标模板；`scope` 为空时应用模板需显式 override，避免误扫。
- 企业隔离当前为任务维度字段与列表过滤，资产图仍为全局真值（后续可加企业归属）。

---

## 14. P5 前端控制台与清理治理（2026-12-07）

### 14.1 前端

- `frontend/src/pages/` 新增 `ArsenalPage`、`KnowledgePage`、`AssetSyncPage`、`NotificationsPage`、`WorkflowPage`、`WebShellPage`；`Layout.tsx` 增加 6 个 NavTab；`App.tsx` 渲染分支；`lib/api.ts` / `types/api.ts` 增加 60+/40+ 类型化接口。
- 交互约定：JSON 文本域先 `JSON.parse` 校验；列表空态/加载态/错误态 inline 提示；写操作失败不白屏；通知渠道测试按响应 `ok` 判定；MCP refresh/sync 的 4xx/5xx 原样展示错误。

### 14.2 清理账本

- `xterfusion/control/cleanup.py`：`cleanup_ledger`（open/cleaned/waived，action_id 唯一）。
- `ToolBroker` 在动作 SUCCEEDED 后按 `needs_cleanup()` 规则开账：内置白名单 + 适配器（`source=adapter` 且 spec.require_cleanup_on_write）+ `http_probe` 非 GET/HEAD；避免只读探测产生噪声。
- `ControlPlane.set_task_status(COMPLETED)` 在 `cleanup_enforced=1` 时检查 open 数，>0 则降级 STOPPED（`cleanup_required: ...`），record/waive 后可正常完成。
- 工具 `cleanup_list`/`cleanup_record`（META，Scope 豁免）与 `cleanup_waive`（META + 默认 ask，仍需人工审批）；API `GET /api/cleanup`、`POST /api/cleanup/{id}/record|waive`。
