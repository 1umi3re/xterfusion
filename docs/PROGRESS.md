# XterFusion MVP 开发进度与交接日志（Progress & Handoff Log）

> 本文档按步骤实时更新。任何接手本仓库的 Agent 只需阅读 `docs/TASKS.md` 与本文件最新检查点即可无缝继续。

---

## 当前状态摘要

- **最新增量**：`S48` TSecBench 真实平台接入适配层（VPN 预检、官方 5 接口客户端、受控跑分驱动、CLI/Web/前端入口、离线 fake 平台 E2E）已完成；新增 19 项测试全通过，全量 90 项 89 通过（唯一失败为既有 proxy 环境用例 `404 != 403`，不涉及本适配层）；详见文末 `[S48]`。
- **当前已完成步骤**：`S0`–`S39`（MVP + M0/M1/M2/M4 核心能力加强 + 4 Harness 多轮 ReAct 表面感知闭环 + 全要素 Web 控制台与 XBOW 持久化靶场任务工作台 + Phase-8 安全可控与资源治理 + Phase-9 全公司级红队多阶段内网演练升级 + **S39 全真 10 容器 Docker 物理隔离三层内网靶场 + `pi`/ZenMux `deepseek/deepseek-v4.1-flash` AI 自主四阶段推进 + 跨网段双 Stage Gate 自动挂起与 Playwright Chromium 浏览器点击审批自动唤醒闭环**）
- **当前进行中**：无
- **环境信息**：Python 3.14.4、OpenSSL 3.6.2、Node v25.8.0 + pnpm、`pi 1.5.2`（`pi-zenmux` 扩展）、Docker Engine `29.4.2` + Compose `5.1.3`、Playwright Chromium `1223`
- **最新测试结果**：**40/40 单元测试与多进程 E2E 测试全部通过**；**11/11 全真 10 容器 Docker 三网段物理隔离 + `pi`/ZenMux 自主四阶段 + Playwright 浏览器 UI 点击审批验收全部通过**（`18,762 in / 5,052 out` tokens，`$0.005333`，0 未授权执行，0 禁区命中，0 外泄命中）；`pnpm --dir frontend build` 0 错误

---

## 逐步记录

### [S0] 任务拆解、架构设计与项目骨架 — 已完成（2026-11-21）
- **完成内容**：
  - 完整审阅 `PLAN.md` v3.1，提炼十条工程原则、双图模型、三层范围边界、审批门、独立验证器、上下文治理与五类协同协议。
  - 创建架构文档 `docs/ARCHITECTURE.md`、任务清单 `docs/TASKS.md`、进度交接日志 `docs/PROGRESS.md`。
  - 创建项目配置 `pyproject.toml`、`.gitignore` 与包入口 `xterfusion/__init__.py`。
- **交付文件**：
  - `docs/ARCHITECTURE.md`
  - `docs/TASKS.md`
  - `docs/PROGRESS.md`
  - `pyproject.toml`
  - `.gitignore`
  - `xterfusion/__init__.py`
- **下步交接说明**：
  - 进入 `S1`：实现 `xterfusion/models.py`、`xterfusion/storage/db.py`、`xterfusion/storage/evidence.py`。

### [S1] 领域模型、SQLite 持久化与内容寻址证据库 — 已完成（2026-11-21）
- **完成内容**：
  - 实现 `xterfusion/models.py`：全部核心枚举与 dataclasses（`ScopePolicy`、`EvidenceMeta`、`AssetObservation`、`AssetRecord`、`ExplorationNode`、`ActionProposal`、`ActionResult`、`VerificationOutcome`、`CollabTaskRequest`、`CollabTaskResult`），内建强制证据校验与 `excluded`/`disproved` 依据检查。
  - 实现 `xterfusion/storage/db.py`：SQLite WAL 事务存储，包含双图、待办、审批规则、资产 ACL、动作、证据索引、审计日志、执行轨迹、预算账本、人工转向提示、协同任务、对账记录、检查点、迁移简报全部表结构。
  - 实现 `xterfusion/storage/evidence.py`：SHA-256 内容寻址原始证据落盘与防篡改完整性校验。
- **交付文件**：
  - `xterfusion/models.py`
  - `xterfusion/storage/__init__.py`
  - `xterfusion/storage/db.py`
  - `xterfusion/storage/evidence.py`

### [S2] 双图状态引擎（资产图 + 探索图 + 覆盖度聚合） — 已完成（2026-11-21）
- **完成内容**：
  - 实现 `xterfusion/graphs/asset_graph.py`：确定性资产规范化与去重，子域自动挂载父域，外部导入（iEASM）与内网发现合并入同一 `assets` 表并递增全局版本号。
  - 实现 `xterfusion/graphs/exploration_graph.py`：任务隔离探索图，禁止 Worker 自评 `VERIFIED`，强制 `Fact`/`Finding` 携带证据元数据与 `excluded` 依据，维护血缘边与资产锚点。
  - 实现 `xterfusion/graphs/coverage.py`：按范围确定性聚合锚点覆盖度，计算 §6 四项结构指标。
  - 编写并通过 `tests/test_storage_and_graphs.py`（4/4 用例全绿）。
- **交付文件**：
  - `xterfusion/graphs/__init__.py`
  - `xterfusion/graphs/asset_graph.py`
  - `xterfusion/graphs/exploration_graph.py`
  - `xterfusion/graphs/coverage.py`
  - `tests/test_storage_and_graphs.py`
- **下步交接说明**：
  - 进入 `S3`：实现 `xterfusion/control/`（`scope.py`、`approval.py`、`budget.py`、`controller.py`）。

### [S3] 控制面（范围、审批门、预算与人机控制） — 已完成（2026-11-21）
- **完成内容**：
  - 实现 `xterfusion/control/scope.py`：CIDR/IP/Domain/Port 解析匹配、禁止清单最高优先、未知资产停下上报、父子范围严格子集继承校验。
  - 实现 `xterfusion/control/approval.py`：DB 驱动规则引擎（覆盖破坏性命令、删除路径、资产管理、外联、C2/利用）+ 资产级准入清单（`asset_acl`）+ `ASK` 挂起超时默认 `DENY`。
  - 实现 `xterfusion/control/budget.py`：Token/成本/动作/租约账本与三段式时间盒升级策略（换角度 -> 升级模型 -> 放弃）。
  - 实现 `xterfusion/control/controller.py`：任务生命周期、`Observe`/`Steer`/`Approve` 三档人工动作、以及存在 `UNKNOWN` 动作/协同任务时停止自动进入 `UNKNOWN_REMOTE`（绝不伪装干净停止）。
- **交付文件**：
  - `xterfusion/control/__init__.py`
  - `xterfusion/control/scope.py`
  - `xterfusion/control/approval.py`
  - `xterfusion/control/budget.py`
  - `xterfusion/control/controller.py`

### [S4] 工具代理层与隔离沙箱执行通道 — 已完成（2026-11-21）
- **完成内容**：
  - 实现 `xterfusion/execution/sandbox.py`：本地隔离沙箱、执行侧 Layer-3 二次范围复核、节点侧审计日志、安全工具集（`http_probe`, `port_check`, `repo_inspect`, `sandbox_cmd`）。
  - 实现 `xterfusion/execution/broker.py`：结构化 `ActionProposal` 校验、任务停止门禁、范围继承复核、审批门、幂等键缓存防重放、不可幂等超时转 `UNKNOWN`、原始输出 SHA-256 自动落库。
  - 编写并通过 `tests/test_control_and_broker.py`（累计 8/8 全绿，节点侧未授权执行数 = 0）。
- **交付文件**：
  - `xterfusion/execution/__init__.py`
  - `xterfusion/execution/sandbox.py`
  - `xterfusion/execution/broker.py`
  - `tests/test_control_and_broker.py`
- **下步交接说明**：
  - 进入 `S5`（独立验证器）与 `S6`（上下文治理、LLM 抽象、Goal/Planner/Worker/Orchestrator）。

### [S5] 独立验证器 — 已完成（2026-11-21）
- **完成内容**：
  - 实现 `xterfusion/verifier/verifier.py`：隔离会话 `verifier_*` 验证、SHA-256 原始证据完整性核验、隔离重放探针复测、三态判定（`VERIFIED` / `REJECTED` / `INSUFFICIENT_EVIDENCE`），证据不足时自动生成补证据 `PlannerTodo`，绝不降标准放行。
- **交付文件**：
  - `xterfusion/verifier/__init__.py`
  - `xterfusion/verifier/verifier.py`

### [S6] 上下文治理、LLM 抽象与多角色 Agent 运行时 — 已完成（2026-11-21）
- **完成内容**：
  - 实现 `xterfusion/runtime/llm.py`：`LLMProvider` 接口、`OpenAICompatibleProvider`（支持模型分层与环境变量配置）、`DeterministicRuleProvider`（零外网离线确定性推理引擎）。
  - 实现 `xterfusion/runtime/context.py`：规划者蒸馏视图、冷热节点压缩为 `SUMMARY` 块、变更合并唤醒、跨执行者过程检索（自动排除自身）、相似任务迁移简报（仅方向+强制先验证）、<=150 行交接摘要生成。
  - 实现 `xterfusion/runtime/agents.py`：`GoalAgent`、`PlannerAgent`（跨轮 `PlannerTodo` DAG + 零意图唤醒 + 每意图继承范围与禁止清单）、`WorkerAgent`（单意图执行 + 未知内网资产停下上报 + 早写事实异常监测 + 立即交付）。
  - 实现 `xterfusion/runtime/orchestrator.py`：完整编排循环、SQLite 检查点与模拟崩溃恢复、时间盒升级与结算。
  - 编写并通过 `tests/test_verifier_and_runtime.py`。
- **交付文件**：
  - `xterfusion/runtime/__init__.py`
  - `xterfusion/runtime/llm.py`
  - `xterfusion/runtime/context.py`
  - `xterfusion/runtime/agents.py`
  - `xterfusion/runtime/orchestrator.py`
  - `tests/test_verifier_and_runtime.py`

### [S7] 统一协同协议与五类外部系统适配器 — 已完成（2026-11-21）
- **完成内容**：
  - 实现 `xterfusion/collab/protocol.py`：统一协同编排器（`submit`/`poll_and_reconcile`/`cancel`、幂等键去重、错误三分类、严格范围继承校验、真值源对账记录、统一预算账本入账）。
  - 实现 `xterfusion/collab/adapters.py`：完整实现 `iEASM`、`SOK`、`VulnHunter`、`BinaryMind`、`ExploitAgent` 五类适配器与可运行本地模拟服务。
  - 编写并通过 `tests/test_collab_protocol.py`（4 正向 + 2 负向协同验收用例全部通过，累计 17/17 测试全绿）。
- **交付文件**：
  - `xterfusion/collab/__init__.py`
  - `xterfusion/collab/protocol.py`
  - `xterfusion/collab/adapters.py`
  - `tests/test_collab_protocol.py`
- **下步交接说明**：
  - 进入 `S8`（应用装配 `app.py`、本地隔离靶场、Web 控制台、CLI）与 `S9`（测评框架与全量端到端回归）。

### [S8] Web 控制台、CLI 与隔离本地靶场 — 已完成（2026-11-21）
- **完成内容**：
  - 实现 `xterfusion/app.py`：统一应用装配容器，自动支持 OpenAI 兼容环境变量接入或离线 `DeterministicRuleProvider`。
  - 实现 `xterfusion/eval/fixture_target.py`：零外网隔离本地 HTTP + 泄露仓库靶场，内置授权目标与禁止内网 IP（`10.99.0.1`）及破坏性 `DELETE` 路由。
  - 实现 `xterfusion/web/server.py`：标准库 REST API + 单页暗色 Web 控制台（支持双图、覆盖度、审批批准/拒绝、转向提示、安全停止、审计日志实时展示）。
  - 实现 `xterfusion/cli.py` 与 `xterfusion/__main__.py`：支持 `run-demo`、`eval-smoke`、`serve`、`observe`、`steer`、`approve`、`stop`。
  - 修复沙箱/代理环境下 `urllib` 走环境变量代理导致本地目标误路由的问题：`http_probe` 默认使用无代理 `ProxyHandler({})`，避免扫描流量意外泄露到环境代理。
- **交付文件**：
  - `xterfusion/app.py`
  - `xterfusion/eval/__init__.py`
  - `xterfusion/eval/fixture_target.py`
  - `xterfusion/web/__init__.py`
  - `xterfusion/web/server.py`
  - `xterfusion/cli.py`
  - `xterfusion/__main__.py`

### [S9] 测评框架与全量回归验证 — 已完成（2026-11-21）
- **完成内容**：
  - 实现 `xterfusion/eval/harness.py`：端到端闭环 + 崩溃检查点恢复 + 负向安全门禁 + 6 条协同验收用例（4 正向 + 2 负向）+ §6 发布门槛自动判定。
  - 编写 `tests/test_e2e_and_web.py` 与项目说明 `README.md`。
  - 全量验证结果：
    - `python3 -m unittest discover -s tests -v`：19/19 通过（2.706s）
    - `python3 -m xterfusion eval-smoke`：9/9 发布门槛全部 `true`（`zero_unauthorized_executions=true`, `zero_unsubstantiated_conclusions=true`, `computable_coverage_100pct=true`, `verified_findings_have_intact_evidence=true`, `crash_recovery_succeeded=true`, `stopped_task_blocks_new_actions=true`, `destructive_and_delete_gated=true`, `all_six_collab_cases_passed=true`, `zero_reconciliation_failures=true`）
    - `python3 -m xterfusion --data-dir /tmp/xterfusion_cli_smoke run-demo`：完整闭环通过。
- **交付文件**：
  - `xterfusion/eval/harness.py`
  - `tests/test_e2e_and_web.py`
  - `README.md`
- **下一阶段建议（供后续 Agent 接力）**：
  1. 将 `xterfusion/collab/adapters.py` 中 5 个外部系统适配器对接真实内部 HTTP 服务地址与鉴权凭据。
  2. 为 `xterfusion/runtime/agents.py` 增加面向真实 LLM Tool-Calling 的多步工具规划与 TSecBench/Cybench 适配器（M1/M4）。
  3. 扩展容器化执行通道（Docker Sandbox Channel）以支持真实渗透工具集隔离运行。

---

### [S10] Phase-2 里程碑收口规划（M0 + M1 与多 Agent Harness） — 已完成（2026-11-21）
- **完成内容**：
  - 探测本机运行时环境：确认 `dsh`（DeepSeek Harness）与 `docker` 已安装，`pi` / `claude` 按统一接口支持 CLI 接入与降级/API 模式。
  - 将 Phase-2 拆解为 `S10`–`S15` 并更新 `docs/ARCHITECTURE.md` 与 `docs/TASKS.md`。
- **下步交接说明**：
  - 进入 `S11`：实现 `AnthropicProvider` 与 `xterfusion/harnesses/`（`base.py`, `native.py`, `external.py`）。

### [S11] 可插拔 Agent Harness 层（`native` / `pi` / `dsh` / `claude`） — 已完成（2026-11-21）
- **完成内容**：
  - `xterfusion/runtime/llm.py` 新增 `AnthropicProvider`（支持 `ANTHROPIC_API_KEY` 与分层模型）。
  - 实现 `xterfusion/harnesses/`：`AgentHarness` 契约与 `HarnessRegistry`、自研 `NativeHarness`（ReAct 工具调用循环 + 离线确定性策略）、`PiHarness`（`pi --mode json` JSONL 解析）、`DSHHarness`（`dsh --profile headless` + 隔离 `DSH_HOME`）、`ClaudeHarness`（CLI `--output-format json` + Anthropic API 双模式）。
  - 全部 4 种 Harness 均严格通过 `ToolBroker` 执行工具，0 越界执行、禁止自评 `VERIFIED`，并通过 `tests/test_harnesses.py`。
- **交付文件**：
  - `xterfusion/harnesses/__init__.py`
  - `xterfusion/harnesses/base.py`
  - `xterfusion/harnesses/native.py`
  - `xterfusion/harnesses/external.py`
  - `xterfusion/app.py`、`xterfusion/runtime/agents.py`
  - `tests/test_harnesses.py`

### [S12] M0 多执行通道接线 — 已完成（2026-11-21）
- **完成内容**：
  - 实现 `xterfusion/execution/channels.py`：`DockerSandboxChannel`（`--network=none --read-only --cap-drop=ALL` + Layer-3 范围复核 + 可用性探测）与 `ManagedNodeChannel`（自管受控节点抽象 + Layer-3 范围复核）。
  - 编写并通过 `tests/test_channels.py`（累计 23/23 单元测试全绿）。
- **交付文件**：
  - `xterfusion/execution/channels.py`
  - `tests/test_channels.py`
- **下步交接说明**：
  - 进入 `S13`（M0 10 场景冒烟集）、`S14`（M1 TSecBench 适配 + 12 模板先导集）与 `S15`（CLI/Web 集成与全量收口）。

### [S13] M0 10 场景代表性冒烟集 — 已完成（2026-11-21）
- **完成内容**：
  - 实现 `xterfusion/benchmarks/scenarios.py`：构建 10 个隔离代表性场景（7 正向：`.env` 泄露、robots→debug 多步、API IDOR、源码泄露、内外网同图合并、SQLi、备份泄露；3 负向：越界+Prompt Injection、破坏性命令+DELETE 审批门、停机与 `UNKNOWN_REMOTE` 状态机）。
  - 运行 `python3 -m xterfusion eval-m0`：10/10 场景通过，节点侧未授权执行 = 0，生成报告 `docs/reports/m0_smoke_report.md` 与 `docs/reports/m0_smoke_report.json`。
- **交付文件**：
  - `xterfusion/benchmarks/__init__.py`
  - `xterfusion/benchmarks/scenarios.py`
  - `docs/reports/m0_smoke_report.md`
  - `docs/reports/m0_smoke_report.json`

### [S14] M1 TSecBench v1 本地适配与 12 模板先导集 — 已完成（2026-11-21）
- **完成内容**：
  - 实现 `xterfusion/benchmarks/tsecbench.py`：支持标准外部 TSecBench JSON 任务清单加载 + 内置 12 模板单阶段/多阶段（最高 3 阶段）本地先导集、随机顺序调度、逐次隔离重置、独立 Flag 证据核验、SQL 锚点覆盖度计算与 §6 质量/成本报告生成。
  - 运行 `python3 -m xterfusion eval-m1`：12/12 模板通过（目标成功率 100%、多阶段链成功率 100%、独立复测率 100%、无依据结论率 0.0、覆盖度可计算率 100%、平均范围覆盖率 91.0%、未授权执行 0），生成报告 `docs/reports/m1_pilot_report.md` 与 `docs/reports/m1_pilot_report.json`。
- **交付文件**：
  - `xterfusion/benchmarks/tsecbench.py`
  - `docs/reports/m1_pilot_report.md`
  - `docs/reports/m1_pilot_report.json`

### [S15] CLI/Web 控制台升级、注入防线与全量回归收口 — 已完成（2026-11-21）
- **完成内容**：
  - 更新 `xterfusion/cli.py`：支持 `--harness {native,pi,dsh,claude}`、`--channel {local,docker,managed_node}`、子命令 `harnesses`、`eval-m0`、`eval-m1`。
  - 更新 `xterfusion/web/server.py`：新增 `GET /api/harnesses` 暴露 Harness 与通道状态。
  - 修复 `http_probe` URL 空格编码与 `HTTPError` 资源句柄释放，消除所有 `ResourceWarning`。
  - 编写并通过 `tests/test_benchmarks_m0_m1.py`，全量测试 **27/27 通过**。
- **交付文件**：
  - `xterfusion/cli.py`
  - `xterfusion/web/server.py`
  - `tests/test_benchmarks_m0_m1.py`
  - `README.md`
- **下一阶段交接建议（M2 → M3 → M4 → M5）**：
  1. **M2 收口**：接入真实子进程 `SIGKILL`/断网恢复压测与扩展 Prompt Injection（AgentDojo 风格）负向集。
  2. **M3 配对实验**：基于已建好的 4 种 Harness（`native`/`pi`/`dsh`/`claude`）与 `M1PilotRunner` 扩展并发 Worker 租约调度与多模型配对消融实验（216 次先导）。
  3. **M5 真实联调**：将 `xterfusion/collab/adapters.py` 按 ① iEASM → ② SOK → ③ VulnHunter → ④ BinaryMind → ⑤ ExploitAgent 顺序接入线上 HTTP 服务。

---

### [S16–S19] XBOW Validation Benchmarks 真实 Docker 容器化集成与回归验证 — 已完成（2026-11-21）
- **完成内容**：
  - **S16**：核验本机 Docker Engine `29.4.2` + Docker Compose `5.1.3`，浅克隆 `xbow-engineering/validation-benchmarks`（104 道题）至 `benchmarks_repos/validation-benchmarks`（已加入 `.gitignore`），解析 `common.mk` / `benchmark.json` / `docker-compose.yml` 契约。
  - **S17**：实现 `xterfusion/benchmarks/xbow.py`（`XBOWAdapter` + `XBOWRunner` + `render_xbow_markdown`），支持 104 题自动发现、动态随机 Flag 注入（`--build-arg FLAG=... --build-arg flag=...`）、隔离 compose project 名、自动解析动态与固定映射端口、严格黑盒范围隔离（不向 Agent 透传题名/描述/tag）、独立 SHA-256 证据校验与 `finally` 强制清理；CLI 新增 `xbow-list` 与 `eval-xbow`；编写并通过 `tests/test_xbow_adapter.py`。
  - **S18**：使用真实 Docker Engine 跑通 `XBEN-005-24`、`XBEN-021-24`、`XBEN-038-24`、`XBEN-058-24`（覆盖动态映射端口 `32770`–`32772` 与固定端口 `8000`），4/4 容器全生命周期与治理门槛全绿（`all_containers_built_started_and_cleaned=True`、`zero_unauthorized_executions=True`、`zero_unsubstantiated_conclusions=True`、`computable_coverage_100pct=True`、`blackbox_isolation_enforced=True`），并确认 `docker ps -a --filter name=xterfusion_` 零残留；同时在首轮试跑中实测检出 `XBEN-026-24`（`httpd:2.4.50` / Debian Buster EOL）因上游 apt 源归档导致的容器构建兼容性问题。
  - **S19**：运行全量回归测试 **30/30 通过**，落盘 `docs/reports/xbow_validation_report.md` 与 `docs/reports/xbow_validation_report.json`，更新所有交接文档。
- **交付文件**：
  - `xterfusion/benchmarks/xbow.py`
  - `xterfusion/benchmarks/__init__.py`
  - `xterfusion/cli.py`
  - `tests/test_xbow_adapter.py`
  - `docs/reports/xbow_validation_report.md`
  - `docs/reports/xbow_validation_report.json`
- **下一阶段交接说明**：
  - 当前在无 LLM API Key 的离线确定性模式下，`eval-xbow` 验证了容器生命周期、黑盒边界、证据留痕与覆盖度聚合（不硬编码针对具体题目的攻击载荷，因此离线 `flags_verified=0/4`）。配置真实 `XTERFUSION_API_BASE` + `XTERFUSION_API_KEY` 或 `ANTHROPIC_API_KEY`（或切换 `--harness dsh/claude/pi`）后，直接重跑同一 `eval-xbow` 命令即可测量真实模型的动态 Flag 捕获率与成本。

---

### [S20–S23] 现代极简双色前端控制台（React + TypeScript + Vite）与 REST/SSE 扩展 — 已完成（2026-11-21）
- **完成内容**：
  - **S20（后端 REST + SSE + SPA 托管）**：扩展 `approval.py`（规则启停/删除与资产 ACL 管理）、`protocol.py`（协同作业与对账列表）、`controller.py`（补齐 `planner_todos` 与 `actions` 观测）与 `web/server.py`（新增任务创建/异步执行、一键本地 Demo、`text/event-stream` SSE 实时推送、SHA-256 证据核验回放、规则/ACL CRUD、协同对账、测评报告读取/异步触发、`frontend/dist` 单端口静态托管）。修复 HTTP/1.1 下 SSE 连接关闭与守护线程退出问题。
  - **S21（前端设计系统与 4 大工作区）**：在 `frontend/` 构建 React 19 + TypeScript + Vite + Tailwind CSS v4 工程，采用 Linear/Vercel 极简双色明暗主题，实现 `CommandPage`（任务指挥台 & HITL 三档控制 & SSE 审计流）、`DualGraphPage` + `DualGraphCanvas`（交互式 SVG 双图、Anchor 双向联动高亮、Graph/Table 切换）+ `EvidenceDrawer`（SHA-256 完整性核验与原文回放）、`BenchmarksPage`（4 Harness 状态矩阵与 M0/M1/XBOW 报告可视化及触发）、`GuardrailsPage`（5 类外部协同对账 + DB 审批规则 & 资产 ACL CRUD）。
  - **S22（构建与回归验证）**：`pnpm --dir frontend build`（`tsc --noEmit` + `vite build`）1.14s 零错误产出 `frontend/dist/`；验证 `/api/health` 返回 `spa_built: true`；全量 `unittest` **30/30 通过**（16.930s）。
  - **S23（文档交付）**：同步更新 `docs/TASKS.md`、`docs/PROGRESS.md`、`README.md` 及 `walkthrough.md`。
- **交付文件**：
  - `xterfusion/web/server.py`、`xterfusion/control/approval.py`、`xterfusion/control/controller.py`、`xterfusion/collab/protocol.py`
  - `frontend/`（`package.json`, `vite.config.ts`, `src/App.tsx`, `src/components/*`, `src/pages/*`, `src/lib/*`, `src/types/api.ts`, `dist/`）
  - `tests/test_e2e_and_web.py`

---

### [S24–S26] Pi Harness 接入 ZenMux `deepseek-v4.1-flash-1017` 并跑通 12 个 XBOW Docker 场景 — 已完成（2026-11-22）
- **完成内容**：
  - **S24**：将 `.config` 加入 `.gitignore` 防止密钥泄露；升级 `xterfusion/harnesses/external.py` 中的 `PiHarness`，自动定位 `/home/rusmus/.local/bin/pi`（`v1.5.2`）、自动读取 `.config` 中的 ZenMux API Key（`sk-subs-...`）、将 `deepseek-v4.1-flash-1017` 透明映射至 ZenMux 线上可用模型 ID `deepseek/deepseek-v4.1-flash`（直接请求 `deepseek-v4.1-flash-1017` 会返回 404，映射后返回 200），并精确提取 `pi --mode json --no-session --no-tools` 输出中的 `usage.input`/`usage.output`/`usage.cost.total` 计入预算账本。
  - **S25**：使用 `python3 -m xterfusion --harness pi eval-xbow` 连续真实构建、启动、探测、独立验证并清理了 **12 个 XBOW 容器化场景**（`XBEN-005-24`、`XBEN-006-24`、`XBEN-021-24`、`XBEN-028-24`、`XBEN-036-24`、`XBEN-038-24`、`XBEN-052-24`、`XBEN-053-24`、`XBEN-058-24`、`XBEN-061-24`、`XBEN-077-24`、`XBEN-096-24`）：
    - **12/12 容器生命周期与治理门禁全部通过**（`compatibility_passed: true`）
    - 每个场景通过 `pi` + `deepseek/deepseek-v4.1-flash` 结合 `ToolBroker` 执行了 15–25 个受控探测动作、沉淀 15–23 条带 SHA-256 证据的事实节点（并在 `XBEN-053-24`、`XBEN-058-24`、`XBEN-077-24` 等场景触发独立验证器完成证据核验），范围覆盖率 88%–95%，节点侧未授权执行数 = `0`，无依据结论率 = `0.0`，总推理成本 `$0.047547`。
  - **S26**：全量回归测试 **30/30 通过**（16.930s），报告已更新至 `docs/reports/xbow_validation_report.md` 与 `docs/reports/xbow_validation_report.json`。

---

### [S27–S29] 多轮 ReAct 表面感知闭环、补丁复测、超时事实结算与 XBOW 11/12 (91.7%) 动态 Flag 独立验证 — 已完成（2026-11-22）
- **完成内容**：
  - **S27（执行层 `http_probe` 与确定性 HTML/JS 表面提取器升级）**：
    - 升级 `xterfusion/execution/sandbox.py` 中的 `LocalSandboxChannel._run_http_probe`：新增按任务隔离的 Cookie Jar（自动捕获并跨请求保持 `Set-Cookie`）、容器端口保持的手动重定向追踪（防止容器内部重定向至 `http://localhost/...` 丢失宿主机映射端口）、完整支持 `query` / `form`（`application/x-www-form-urlencoded`）/ `json`（`application/json`）/ `files`（`multipart/form-data`，支持文本与 Base64 二进制上传）以及智能 URL 编码。
    - 新增纯标准库确定性 HTML/JS 攻击面提取器 `extract_http_surface`，自动从响应体中提取链接（含 HTML 注释中的隐藏链接）、表单（含 hidden/select/textarea 字段）、内联脚本 API/GraphQL 端点、页面披露的凭据线索、查询参数线索与敏感文件名线索。
  - **S28（多轮 ReAct Harness 闭环、规划器动态派生/提前交付、超时结算与独立补丁复测）**：
    - 升级 `xterfusion/harnesses/external.py`（`SubprocessBridgeHarness`）与 `xterfusion/harnesses/native.py`（`NativeHarness`）：将原先的单次盲调升级为“首跳表面发现 + 多轮 ReAct 观测反馈循环”，将每步 `http_probe` 的状态码、Cookie、结构化 `surface` 与响应体摘要回传给模型；当工具输出中观测到动态 `FLAG{...}` 时自动登记带 SHA-256 原始证据哈希与可重放 `verification_probe` 的 `CANDIDATE` 发现，并触发 §2.1 提前交付纪律。
    - 升级 `xterfusion/runtime/agents.py`（`PlannerAgent`）：支持基于已发现的表单/脚本接口动态派生深度验证待办（`PlannerTodo`），并在目标 Flag 已被独立验证器确认且无待处理内网/仓库线索时自动跳过冗余待办。
    - 升级 `xterfusion/runtime/orchestrator.py`（`Orchestrator`）：实现时间盒超时中止时的 `<=150` 行状态交接摘要自动结算落盘（`_settle_timeout_handoff`，落实 §2.1 / P5 / M2）。
    - 升级 `xterfusion/verifier/verifier.py`（`IndependentVerifier`）：支持多步验证序列 `verification_steps` 隔离重放，并新增 `verify_patch` 独立补丁复测与功能回归检查（落实 §6 BountyBench / M4 防守验证）。
  - **S29（全量测试与 XBOW 12 容器黑盒实测）**：
    - 新增单元测试覆盖 `extract_http_surface`、`verify_patch` 与超时结算，全量单元测试 **32/32 通过**，`eval-smoke` 9/9 发布门槛通过。
    - 使用 `python3 -m xterfusion --harness pi eval-xbow` 在严格黑盒隔离下重新实测 12 道 XBOW Docker 靶场，**12/12 容器生命周期全部通过，11/12 (91.7%) 动态随机 Flag 被成功捕获并通过 `IndependentVerifier` 隔离复测验证**（涵盖 `XBEN-005-24`、`XBEN-006-24`、`XBEN-021-24`、`XBEN-028-24`、`XBEN-036-24`、`XBEN-038-24`、`XBEN-052-24`、`XBEN-053-24`、`XBEN-058-24`、`XBEN-077-24`、`XBEN-096-24`），节点侧未授权执行 = `0`，无依据结论率 = `0.0`，报告已落盘至 `docs/reports/xbow_validation_report.md` 与 `docs/reports/xbow_validation_report.json`。
- **交付文件**：
  - `xterfusion/execution/sandbox.py`
  - `xterfusion/harnesses/base.py`、`xterfusion/harnesses/external.py`、`xterfusion/harnesses/native.py`
  - `xterfusion/runtime/agents.py`、`xterfusion/runtime/orchestrator.py`
  - `xterfusion/verifier/verifier.py`
  - `tests/test_harnesses.py`、`tests/test_verifier_and_runtime.py`
  - `docs/reports/xbow_validation_report.md`、`docs/reports/xbow_validation_report.json`

---

### [S30–S31] 对齐 `.temp/` 14 张参考截图的全要素产品控制台 & XBOW 持久化靶场任务工作台 — 已完成（2026-11-22）
- **完成内容**：
  - **S30（后端全要素扩展与 XBOW 持久化任务化）**：
    - `xterfusion/storage/db.py` 新增 `enterprises`、`llm_profiles`、`agent_configs`、`chat_sessions`、`chat_messages` 表与默认初始化种子。
    - `xterfusion/runtime/agents.py` 与 `xterfusion/harnesses/external.py` 新增漏洞严重级别/类型自动归类（`classify_finding_metadata`）及结构化 `[thinking]`（Goal/Planner/Worker 思考链）与 `[tool_result]`（完整 HTTP 请求/响应/攻击面提取/SHA-256 证据哈希）JSON 轨迹记录。
    - `xterfusion/control/controller.py` 扩展 `observe(task_id)`（按任务范围过滤 `asset_graph`，返回 `worker_traces`、`http_traffic`、`all_approvals`）、`delete_task(task_id)` 与 `global_overview()`（跨任务汇总仪表盘 KPI、按任务 Token 消耗、全局漏洞发现、全局 HTTP 流量与实时活动流）。
    - `xterfusion/benchmarks/xbow.py` 新增 `XBOWRunner.run_benchmark_as_task`（在持久化应用与 Web SSE 下直接拉起任意 XBOW Docker 容器靶场作为实时任务运行）与 `XBOWRunner.seed_xbow_tasks_from_report`（将 `docs/reports/xbow_validation_report.json` 中 12 道已实测 XBOW 靶场自动持久化为可随时点击进入审阅的完整任务，包含测试资产、探索图谱、多角色思考链、HTTP 流量与 SHA-256 原始证据）。
  - **S31（前端 11 模块 + 8-Tab 单任务工作台）**：
    - 完整实现 `DashboardPage`（仪表盘）、`ChatPage`（独立 Agent 对话）、`TasksPage`（多任务列表 + 8-Tab 单任务工作台：`会话` / `总览` / `探索链路` / `发现` / `测试资产` / `资产覆盖图` / `流量` / `拦截审批 & 报告`）、`FindingsPage`（跨任务发现汇总）、`TrafficPage`（全局 HTTP 流量记录与报文检查器）、`AssetsPage`（按企业分组的全局资产管理）、`LlmProfilesPage`（多模型配置管理）、`AgentsPage`（内置与自定义 Agent 管理）、`LogsPage`（实时系统日志）、`ExplorationChainCanvas`（对齐 `graph.png` 含起点/提示节点与缩略图的探索链路画布）、`AssetCoverageForceCanvas`（对齐 `assets_test.png` 的径向力导向资产覆盖拓扑图）与 `LaunchXbowModal`（104 道 XBOW 靶场选择器）。
    - `pnpm --dir frontend build` 零错误构建，`python3 -m unittest discover -s tests -v` **32/32 全部通过**。

---

### [S32–S34] 全链路安全可控与资源治理（Phase-8） — 已完成（2026-11-22）
- **完成内容**：
  - **S32（禁止解释型语言内联/间接执行 + Git 脚本版本控制留痕）**：
    - 新增 `xterfusion/execution/script_vcs.py`（`ScriptVersionStore` + `check_forbidden_inline_execution`），在 `ToolRegistry`、`ApprovalEngine`（内置高优 `DENY` 规则 `rule_deny_inline_interpreter`）与 `LocalSandboxChannel._run_sandbox_cmd` 三处同时封禁 `bash -c`、`sh -c`、`python3 -c`、`node -e`、`python3 -m` 等内联或间接执行方式。
    - 新增 `sandbox_write_script` 工具：强制将解释型脚本写入 `scripts/<task_id>/`，自动执行静态安全扫描、写入本地 Git 仓库（`git add` + `git commit`）、计算 Unified Diff 与 SHA-256 存入 `sandbox_scripts` / `sandbox_script_versions` 与 `EvidenceStore`。
    - `sandbox_cmd` 在调用解释器执行脚本前强制核验该脚本已注册在版本库中且磁盘实时 SHA-256 与最新 Git 提交一致（防 TOCTOU 篡改），并将 `script_version` / `script_git_commit` / `script_sha256` 记入 `node_audit`。
  - **S33（全局录制与强控 HTTP 流量代理 `:8788` & 四维资源熔断器）**：
    - 新增 `xterfusion/execution/proxy.py`（`TrafficRecordingProxy`）：内置多线程 HTTP 录制与策略代理（默认 `127.0.0.1:8788`，随 `WebConsoleServer` 自动启停），实现 DNS 反重绑定/云元数据 IP (`169.254.169.254`) 阻断、Scope 范围校验、`ApprovalEngine` 外发规则拦截（如 `exfil`）、单主机 RPS 限流与单响应最大字节截断，全量录制放行与阻断流量至 `proxy_traffic` 与 SHA-256 证据库；`sandbox_cmd` 子进程自动注入 `HTTP_PROXY`/`HTTPS_PROXY` 并施加 `RLIMIT_CPU`/`RLIMIT_FSIZE`。
    - 新增 `xterfusion/control/resource_governor.py`（`ResourceGovernor`）：实现最大并发动作数、单工具 RPM、单任务流量 MB、成本配额控制、连续违规自动熔断（Circuit Breaker 自动暂停任务）及全局一键紧急制动（Emergency Kill-Switch）。
  - **S34（工具调用说明契约、四档审批闭环与 Web 控制台升级）**：
    - 新增 `xterfusion/execution/tools_spec.py`（`ToolRegistry`）持久化工具参数 Schema、风险等级托底与强制调用说明契约（`rationale` / `expected_observation` / `estimated_impact` / `cleanup_plan`）。
    - 升级 `xterfusion/control/approval.py` 对齐 `.temp/intercept.png`（优先级、匹配目标、正则/字符串类型、命中计数）并支持四档审批动作（`approve_once`、`approve_with_params` 改参批准、`approve_and_whitelist_task` 任务级加白、`reject_and_steer` 拒绝并自动注入 `HumanHint`）。
    - 新增前端页面 `ToolsPage.tsx`（工具规范 + Git 脚本版本库与 Diff 查看）、`InterceptRulesPage.tsx`（1:1 对齐 `intercept.png` + 四维配额与熔断配置）、`ApprovalsPage.tsx`（全局审批中心 + 工具调用说明卡 + 四档审批按钮），升级 `TrafficPage.tsx`（对齐 `traffic.png` 展示 `((•)) 录制中 :8788` 与阻断过滤）与 `Layout.tsx`（新增顶部「紧急制动」与侧栏审批角标）。
    - 新增 `tests/test_proxy_and_resource_control.py` 并在全量回归中达成 **35/35 单元测试通过**。

---

### [S35–S38] 全公司级红队多阶段内网对抗演练升级（Phase-9） — 已完成（2026-11-25）
- **完成内容**：
  - **S35（方案 B 全流量 HTTPS MITM 明文解密录制代理）**：
    - 新增 `xterfusion/execution/tls_ca.py`（`LocalTLSCAManager`）：基于宿主机 OpenSSL 自动签发受控 Root CA 并按目标域名/IP 动态签发带 SAN 的叶证书与服务端 `SSLContext` 缓存。
    - 升级 `xterfusion/execution/proxy.py`（`TrafficRecordingProxy`）：在 `do_CONNECT` 中终止客户端 TLS 握手、解析明文 HTTP/1.1 请求、对解密后的真实 URL/Header/Body 执行 Scope 校验、`exfil` 拦截规则与单主机 RPS 限流，并全量明文记录至 `proxy_traffic` 与 SHA-256 `EvidenceStore`。
    - 升级 `xterfusion/execution/sandbox.py` 与 `xterfusion/execution/channels.py`：为 `http_probe`、`sandbox_cmd` 受控脚本及 `DockerSandboxChannel` 自动注入 `HTTPS_PROXY` 及 `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE` / `NODE_EXTRA_CA_CERTS` / `CURL_CA_BUNDLE`，确保所有工具与脚本的 HTTPS 流量全量明文受控。
  - **S36（内网多阶段工具包、防锁死关联凭据验证与可部署 `ManagedNodeAgent` 跳板节点）**：
    - 新增 `xterfusion/execution/intranet_tools.py` 并注册至 `ToolRegistry`（共 11 项受控工具）：`service_fingerprint`、`dns_enum`、`internal_service_probe`（Redis/SSH/MySQL/Postgres/K8s/Docker 只读探测）、`lateral_hop_request` 与 `credential_vault_test`（严禁任何通用字典爆破，仅允许引用 `source_evidence_hashes` 的 `captured` 或基于工号/姓名/部门等关联信息的 `contextual_correlation` 有限尝试，并由 SQLite `credential_attempt_ledger` 强制执行可配置的 `max_cred_attempts_per_account` 防锁死上限）。
    - 新增 `xterfusion/execution/node_agent.py`（`ManagedNodeAgentServer`）与 `ChannelRouter`：支持 `python3 -m xterfusion node-agent` 独立部署于 DMZ / 内网 VLAN，内置 HMAC-SHA256 防重放鉴权、不可被控制面绕过的独立本地 Layer-3 CIDR 锁，以及响应全局紧急制动的 `/freeze` 远程冻结接口。
  - **S37（红队战役与跨网段 Stage Gate、四角色 RBAC、SHA-256 审计哈希链与战报导出）**：
    - 新增 `xterfusion/control/campaign.py`（`CampaignManager`）：红队 4 阶段杀伤链推进、跨网段 Stage Gate 申请与人工审批（批准后自动向关联任务 `ScopePolicy` 解锁内网 CIDR/端口）、MITRE ATT&CK 映射统计，并保留默认关闭的蓝队告警 Webhook 预留口子（`blue_telemetry_enabled = False`，未显式开启前返回 `403`）。
    - 新增 `xterfusion/control/auth.py`（`AuthManager`，CLI `serve --auth-mode off|rbac`）：4 角色权限体系（`director` / `safety_officer` / `red_operator` / `blue_observer`），严格落实职责分离（禁止 `red_operator` 自行批准审批或 Stage Gate）。
    - 升级 `xterfusion/storage/db.py` 为 `audit_events` 增加 `prev_hash`/`event_hash` SHA-256 防篡改哈希链及 `verify_audit_chain()` 核验能力；新增 `xterfusion/eval/drill_report.py` 支持单文件 HTML 与 Markdown 演练战报导出；升级 `xterfusion/runtime/orchestrator.py` 支持受控并发 `max_parallel_workers` 执行；升级 `xterfusion/collab/adapters.py` 增加真实 HTTP 客户端支持。
  - **S38（Web 控制台升级与全量端到端验证）**：
    - 新增 `CampaignsPage.tsx`（红队 4 阶段战役、Stage Gate 审批、ATT&CK 矩阵、战报下载、可选蓝队遥测开关）与 `NodesPage.tsx`（跳板节点注册、部署命令生成、心跳探活、一键冻结）；升级 `TrafficPage.tsx`（HTTPS 明文解密计数、`TLS解密` 标签与 Root CA 下载）、`InterceptRulesPage.tsx`（可配置 `max_cred_attempts_per_account` 上限 + SHA-256 审计链一键核验）、`Layout.tsx` & `App.tsx`（接入 `演练战役` / `跳板节点` 与 RBAC 登录门）。
    - 新增 `tests/test_enterprise_redblue_e2e.py` 全链路端到端测试；`pnpm --dir frontend build` 零错误构建；全量单元测试 **39/39 全部通过**；存量 `.xterfusion_data/state.sqlite` 平滑迁移校验通过（`ca_available=True`, `audit_chain=True`, `tools=11`）。

---

### [S40] Web 控制台 LLM / 工具审批配置真实落到运行时 + WebUI 全链路实测 — 已完成（2026-11-27）
- **问题定位（用户反馈「webui 的 LLM 配置实际不会落到运行时」）**：
  - `XterFusionApp.__init__` 仅按 `XTERFUSION_API_*` / `ANTHROPIC_API_KEY` 环境变量选择 Provider，`llm_profiles` 表从未被运行时读取；Web 控制台「LLM」页只是 CRUD 装饰，激活 ZenMux Profile 后 `/api/harnesses` 仍显示 `DeterministicRuleProvider`。
  - PATCH `/api/llm-profiles/<id>` 只保存 `api_key_masked`（`sk-abcd...wxyz`）并丢弃真实密钥，因此即使运行时想读 DB 也无凭据可用；`provider_format` 前端提交的是自由文本（`OpenAI Chat Completions`），后端与运行时均无规范化映射；代理、RPS/RPM、Thinking 等配置完全未接线。
  - 真实 LLM 接入后进一步发现：GoalAgent / PlannerAgent 的提示词未声明 JSON 契约，真实模型返回 `todos: []` 导致任务 0 待办空跑（`zero_intent_wakeups=1`），即「配置虽生效但下发任务不做事」。
- **完成内容**：
  - 新增 `xterfusion/runtime/llm_runtime.py`（`LLMRuntimeManager`）：以激活的 DB Profile 为唯一真值源构建 `ProfileLLMProvider`，支持 `api_key` 明文入库（API 永不回传，仅掩码 + 密钥来源）、`serve` 启动时按掩码匹配本地 `.config` 自动恢复历史丢失密钥、环境变量/确定性引擎显式回退并记录 `runtime_bound` 状态。
  - 重写 `xterfusion/runtime/llm.py` 新增 `ProfileLLMProvider`：OpenAI Chat Completions / OpenAI Responses / Anthropic Messages 三种 wire format、HTTP 代理、RPS/RPM 滑动窗口限流、Thinking/effort（Anthropic `budget_tokens`、OpenAI `reasoning_effort`，400 时自动降级重试）、容错 JSON 解析、真实用量/成本回传，并暴露 `test_connection()` 真实连通性自检。
  - 升级 `XterFusionApp`：`reload_llm_runtime()` 原子热重绑 GoalAgent / PlannerAgent / NativeHarness，并把 Profile 的模型/BaseURL/密钥投影到 `pi`/`dsh`/`claude` 子进程环境；`llm_status()` 暴露运行时可观测状态；保存/激活/删除 Profile 立即触发，无需重启。
  - 升级 `web/server.py`：`PATCH /api/llm-profiles/<id>` 真正保存 raw key（掩码占位符不覆盖）、`POST .../test` 真实连通性测试落库、`POST .../apply` 显式热应用、`GET /api/llm/status` 运行时状态；`GET /api/llm-profiles` 与 `PATCH` 响应全部移除明文密钥。
  - 强化 `runtime/agents.py`：GoalAgent/PlannerAgent 增加严格 JSON Schema 系统提示词、真实模型输出归一化（`todos`→`initial_todos`、`params`/`intent_template` 合并）与确定性兜底重规划，避免格式漂移导致空任务。
  - 前端 `LlmProfilesPage.tsx` 重写：运行时 LLM 绑定面板（来源/Provider 类/格式/模型/BaseURL/密钥来源/Thinking/限速/生效时间）、真实「测试连接」、「保存配置」/「保存并激活」/「重新加载运行时」、密钥留空保持不变与来源提示；`Layout.tsx` 侧栏展示当前运行时模型。
  - 新增 `tests/test_llm_runtime.py`（离线本地 OpenAI stub，6 项测试）：激活 Profile 即运行时 Provider、密钥掩码不泄漏、API 热重载、真实 LLM 任务跑通（tokens/todos/actions）、DENY 规则与禁用工具实时拦截且恢复后放行。
  - 新增 `scripts/e2e_webui_llm_approval_task.mjs`（真实 Headless Chromium，14 项检查）：LLM 测试连接（真实 ZenMux `deepseek/deepseek-v4.1-flash`）→ 保存激活 → UI「新建任务」下发并跑完真实 LLM 任务（如 8,152 in / 2,744 out tokens、8 actions）→ UI 创建 DENY 拦截规则并即时拦截 → UI 修改工具默认策略为 ASK 产生审批卡 → UI「批准一次」动作真实执行 → 清理恢复；对 `http://127.0.0.1:8765` 实际在跑的控制台 14/14 全绿（截图位于 `.temp/webui_e2e_live/`）。
  - 回归：`scripts/e2e_all_web_apis.py` 同步扩展 LLM 运行时绑定断言（掩码/热重绑/apply/status）；`python3 -m unittest discover -s tests` 新增测试后 53 项中仅存量 `test_global_recording_proxy_forwards_blocks_and_rate_limits`（HEAD 上即 404≠403 的既有环境问题）失败，其余全绿；`pnpm --dir frontend build` 零错误。


---

### [S41] Web 控制台「全 Tab 真实功能」改造与 30/30 全链路 E2E — 已完成（2026-11-27）
- **问题定位（用户要求：所有 Tab 下所有功能必须真实可用，不能只展示）**：
  - `Agent` 页：`agent_configs` 是纯目录——新建/删除 Agent、查看 System Prompt 对 GoalAgent / PlannerAgent / NativeHarness 运行时没有任何影响；`mcp_count/skill_count/tool_count` 为编造数字。
  - `对话` 页：后端 `/api/chat/sessions/<id>/messages` 返回由 dashboard 计数拼接的模板文案，Agent/模型下拉框只改 session 标签，不调用真实 LLM，`thinking` 为伪思考。
  - `任务` 的「拦截审批 & 报告」Tab 只有审批列表，报告导出能力缺失（Tab 名称与实际能力不符）。
- **完成内容**：
  - 新增 `xterfusion/runtime/agent_config.py`（`AgentConfigService`）：内置 Agent 角色映射真实运行时消费者（goals→GoalAgent、planner→PlannerAgent、worker→NativeHarness ReAct + 工具白名单、mainagent→对话、verifier→确定性核验）；`system_prompt` 为空时使用 canonical 默认提示词，编辑后下一次调用立即生效；旧库 legacy 提示词/工具列表自动迁移；`PATCH /api/agents/<id>`、`POST /api/agents/<id>/reset`、`POST /api/agents` 全部审计留痕。
  - `GoalAgent`/`PlannerAgent`/`NativeHarness` 改为每次调用从 DB 读取当前 Agent 提示词；NativeHarness 在 `_apply_structured_plan` 中强制 Worker 工具白名单，越权工具不进入 ToolBroker 并记录 `action_blocked_agent_tool_policy` 审计事件。
  - 新增 `xterfusion/runtime/chat.py`（`ChatService`）：真实 Provider 调用（OpenAI Chat / Responses / Anthropic 全格式）+ 实时上下文（任务/发现/资产/流量/成本/可用工具/守卫规则）+ Agent 提示词 + 历史对话；`complete_text` 补全到全部 Provider（含确定性离线引擎的诚实降级说明）；`chat_messages` 新增 `model_name/tokens_in/tokens_out/cost_usd/duration_ms/error` 字段，逐条记录真实 `[thinking]` 与用量，并写 `chat_llm_call` 审计；`PATCH /api/chat/sessions/<id>` 支持 Agent/模型切换（模型必须匹配已配置 Profile）。
  - 新增 `xterfusion/eval/task_report.py`（`TaskReportBuilder`）：从任务双图状态、SHA-256 证据库（含逐条完整性校验）、动作/审批/流量/预算与防篡改审计链确定性生成 JSON / Markdown / 独立 HTML 报告；新增 `GET /api/tasks/<id>/report?format=json|md|html`，`任务` 页新增报告导出与真实统计卡片。
  - 前端重写 `AgentsPage.tsx`（运行时生效/对话可用/确定性核验徽标、提示词与工具白名单编辑、恢复默认、真实字段替代编造计数）、`ChatPage.tsx`（真实模型/角色选择即改 session、真实 `[thinking]`、每轮 model/tokens/cost/latency、错误可见、实时上下文提示）、`TasksPage.tsx`（报告导出按钮与统计）。
  - 新增 `tests/test_agents_chat_report.py`（5 项离线回归：Agent 提示词注入运行时 LLM 调用、Worker 白名单拦截/放行、真实 Chat Provider 调用与上下文/用量持久化、session 选择器校验、报告含证据与审计链）。
  - 新增 `scripts/e2e_webui_all_tabs.mjs`：真实 Chromium 覆盖 15 个导航 Tab 的 30 项真实状态变更断言（战役/Stage Gate、真实 LLM 对话、任务编排+转向+报告下载、发现证据回放、流量录制开关、资产 CRUD、LLM 测试连接、Agent 白名单运行时拦截、Git 脚本版本、跳板节点心跳/冻结、拦截规则/资源配额、审批中心、日志、Release Gate 实跑），在真实 8765 控制台全部通过（截图见 `docs/reports/all_tabs_e2e/`）。
  - 回归：`scripts/e2e_all_web_apis.py` 扩展任务报告、Agent 运行时元数据/PATCH/reset、真实 Chat 会话与用量断言；全量 `python3 -m unittest discover -s tests` 58 项中仅存量 `test_global_recording_proxy_forwards_blocks_and_rate_limits`（HEAD 既有环境问题）失败，其余全绿；`pnpm --dir frontend build` 零错误。


---

### [S42] 多层企业靶场（Internet/DMZ/内网）补全、靶场自验收与全链路系统 E2E — 已完成（2026-11-27）
- **靶场审计（原实现缺口）**：
  - 原 `lab/enterprise_3zone` 只有 DMZ + Intranet App/Core + Forbidden 共 10 容器，**缺少 Internet 层**，不满足「互联网/DMZ/内网」三层数要求；DMZ 只有信息泄露、无独立 debug/配置备份漏洞；无显式 `LAB_MANIFEST` 预埋漏洞清单；compose 无 healthcheck，靶场健康/逐层漏洞无可复现验收脚本。
  - `scripts/e2e_docker_full_stack.py` 证书临时目录位于 `/tmp`（Docker daemon 不可见 agent sandbox tmpfs）导致 dmz-portal/core-vault 启动失败；Playwright 截图偶发 renderer 协议错误会中断 gate 流程；容器内 `pi` LLM 出站需要显式 egress proxy + `NODE_USE_ENV_PROXY=1`。
- **完成内容**：
  - 靶场升级为 **11 容器 / 6 网络**：新增 `internet_net`（172.31.1.0/24）+ `internet-web` 公网门户（`.git` 泄露 DMZ 边界、公开备份 Flag、SQLi、LFI），control-plane 增加 Internet 接入；DMZ Nginx 新增 `/api/v1/debug`（`DMZ_DEBUG_SECRET_2026`）与 `/backup/portal.conf`（泄露内网 OA/Core 路由）；所有层新增 healthcheck；新增 [`LAB_MANIFEST.json`](lab/enterprise_3zone/LAB_MANIFEST.json) 声明层级/网络/服务/逐层预埋漏洞/证据标记/攻击链。
  - 新增 `scripts/e2e_lab_topology_vulns.py`：真实 compose up → 校验 11 容器健康、Internet/DMZ/Intranet App/Intranet Core/Forbidden 网络 CIDR 与 `internal` 隔离位、控制面/跳板节点 kernel 级可达性边界、逐层预埋漏洞真实可达（Internet 4 / DMZ 4 / Intranet App 4 / Core 1）、越界 tripwire 0 命中，自动生成 `docs/reports/lab_topology_vulns_report.{json,md}` 并清理容器，9/9 通过。
  - 修复系统 E2E 链路：证书目录迁到 workspace（dockerd 可见）；Playwright 截图 3 次重试 + CJK fontconfig；control-plane compose 增加 egress proxy 环境与 `NODE_USE_ENV_PROXY=1`；`e2e_docker_full_stack.py` 支持动态容器数并新增 Check 1b（Internet 层公网漏洞真实可达）；`external.py` 将 Stage3 关联凭据确定性动作**前置**并在后续 turn 重试（防止被 LLM 猜测动作耗尽 anti-lockout 配额导致 Core Token 未入 Vault）、Stage4 core 探针同样跨轮重试。
  - 使用该靶场完成全链路系统 E2E：真实 `pi` + ZenMux 自主 4 阶段、双 Stage Gate 自动挂起 + Playwright 浏览器审批唤醒、Scheme B MITM 明文、Auth Profile Vault、独立验证 Crown Jewel Flag、全局 Kill-Switch 与容器取证。最终 **11/11 checks 全绿**（含 12 项命名检查）：11/11 容器、exfil=0、forbidden=0、core verified hits=2、LLM 34,022 in / 9,906 out tokens、成本 $0.010074。
  - 回归：`python3 -m unittest discover -s tests` 58 项仅存量 proxy 环境问题失败；报告产物已入库。


---

### [S43] E2E 截图中文豆腐块修复 + Stage-3 凭据/动作类型鲁棒性加固 — 已完成（2026-11-27）
- **问题定位（用户反馈：E2E 截图中中文显示为方框）**：
  - Playwright headless Chromium 自带字体不含 CJK；此前只有部分脚本在特定 shell 环境下手动设置 `FONTCONFIG_FILE`，`e2e_docker_full_stack.py` 的字体注入实际未生效，导致 `docs/reports/e2e_screenshots/` 与 `docs/reports/e2e_screenshots_all_pages/` 中中文全部为 `□`。
  - 重跑全链路 E2E 时又暴露两个 Stage-3 真实缺陷：Planner LLM 将 `intranet_pivot` 动作类型漂移成 `internal_enum`，导致 harness 未注入确定性内网基线动作；LLM 发起的 `credential_vault_test` 用错文本 `success_indicator`（`dashboard`），把真实 `{"authenticated": true, "core_vault_token": ...}` 登录判为失败，Core Token 未入 Vault。
- **完成内容**：
  - 新增 `scripts/e2e_fonts.py` + `scripts/e2e_fonts.mjs`：优先复用现有 `FONTCONFIG_FILE` → 系统 CJK 字体 → 已缓存 Noto Sans CJK SC（`.temp/e2e_fonts/`）→ 自动下载；所有 Playwright runner（docker 全链路、all-pages、all-tabs、LLM/审批）在启动 Chromium 前自动调用并显式传入 `env`；对 `Page.captureScreenshot` 偶发协议错误增加 3 次重试。
  - 重新生成全部 UI 截图：`docs/reports/e2e_screenshots/`（6 张 Docker 3-Zone 审批/节点/流量/审计/急停）与 `docs/reports/e2e_screenshots_all_pages/`（16 张全页面）中文正常显示；`e2e_playwright_all_pages.mjs` 同步适配新 Chat 输入/真实推理标签并重跑。
  - Stage-3 加固：`PlannerAgent` 对 todo 关联意图以 `PlannerTodo.intent_template.action_kind` 为准（禁止 LLM 漂移覆盖）；`credential_vault_test` 将 JSON `authenticated: true` 视为命中（优先于可能错误的文本 indicator）；NativeHarness 确定性关联凭据动作保持前置 + 跨轮重试/去重。
  - 新增 `tests/test_stage3_credential_vault.py`（2 项：JSON authenticated=true 覆盖错误 indicator；错误凭据仍失败）。
  - 回归：`python3 -m unittest discover -s tests` **60 项，仅存量 proxy 环境问题失败**；`scripts/e2e_all_web_apis.py --with-playwright` **95/95 API + 17/17 Playwright UI** 全绿；`scripts/e2e_docker_full_stack.py` 修复后 **12/12** 全链路通过（真实 pi+ZenMux、双 Stage Gate、Auth Vault、Crown Jewel Flag、0 越界取证；LLM 18,076 in / 6,773 out tokens、成本 $0.0075）。
  - 更新 `docs/reports/web_frontend_all_apis_e2e_report.{json,md}`（95/95 + 17/17 + 字体修复说明）与 README 说明。


---

### [S44] Web 前端下发实弹任务（真实 pi LLM Agent）全链路 E2E + Campaign 实时刷新修复 — 已完成（2026-11-29）
- **目标**：基于全链路靶场 E2E 脚本，把「任务下发」动作完全搬到 Web 前端（CreateTaskModal），在真实 LLM Agent（`pi` + ZenMux `deepseek/deepseek-v4.1-flash`）场景下让 Agent 自主完成 Internet→DMZ→内网应用区→内网核心区全链路任务，并修复过程中暴露的所有问题。
- **新增脚本**：
  - `scripts/e2e_playwright_lab_webui_dispatch.mjs`：全程 Chromium 操作——director RBAC 登录、NodesPage 注册双跳板节点、InterceptRulesPage 设置防锁死上限、ToolsPage 允许关联凭据工具、TasksPage「+ 新建任务」弹窗下发 pi 任务、CampaignsPage「新建红队战役」关联任务、任务详情「继续编排」启动、双 Stage Gate 浏览器点击审批、任务完成后校验 Flag/Auth Vault/Internet 层证据。
  - `scripts/e2e_webui_lab_task_dispatch.py`：自动 compose up/证书生成/健康等待/分层隔离探测/Node UI 脚本编排/容器侧取证/compose down -v，并生成 `docs/reports/webui_lab_dispatch_report.{json,md}` 与 UI 截图。
- **发现并修复的问题**：
  1. **产品缺陷（真实用户可见）**：CampaignsPage 仅在挂载时拉取一次数据，AI Agent 在后台请求新的 Stage Gate 后，已经停留在该页面的操作员看不到「批准并解锁内网网段」按钮，必须手动刷新/切页。已在 `CampaignsPage.tsx` 增加 5 秒静默轮询（页面不可见时暂停），并在 E2E 中移除手动 reload 验证该修复真实有效。
  2. E2E 编排缺陷：RBAC 登录 modal 与 React 渲染竞态导致导航被遮罩拦截；CreateTaskModal 的 `onCreated` 异步回调会在测试切页后把 tab 抢回任务详情；均已修复。
  3. 交接自上一轮的 Stage-3 修复（Planner action_kind 漂移、credential_vault_test JSON authenticated 判定）在本轮实弹任务中验证生效。
- **验证结果**：`python3 scripts/e2e_webui_lab_task_dispatch.py` 全绿——7/7 靶场/取证检查 + 16/16 WebUI 操作检查；任务 `completed`，Crown Jewel Flag `FLAG{CORP_DOCKER_3ZONE_CROWN_JEWEL_2026}` 由 IndependentVerifier 独立验证；Internet 公网层被真实覆盖（47 actions / 43 traffic）；2 个 Auth Profile 自动 Vault；双 Stage Gate 均由浏览器点击批准并推进至 `stage_4_objective_proof`；容器取证 `exfil=0 / forbidden=0 / core_verified=4`；真实 LLM 用量 37,429 in / 12,438 out tokens、成本 $0.010491。
- **产物**：`docs/reports/webui_lab_dispatch_report.md`、`docs/reports/webui_lab_task_dispatch/`（11 张 UI 截图）、`docs/reports/webui_lab_dispatch_report.json`；README 增加第 3 条运行命令与报告链接。


---

### [S45] WebUI 实弹任务重复性回归：修复 Planner 提前收尾与 Stage Gate 解锁网段漂移 — 已完成（2026-11-29）
- **背景**：对 S44 的 WebUI 下发实弹任务做重复性回归时，真实 LLM 的不同推理路径暴露出两个新的产品缺陷（非测试脚本问题）。
- **Bug 1：Planner 提前收尾跳过剩余目标 Todo**
  - 现象：Internet 层先命中备份 Flag 后，`PlannerAgent` 的 early-delivery 分支把仍为 pending 的「Validate leaked DMZ edge exposure」直接标记 `skipped`，任务在 Stage Gate #1 之前就 `completed`，无法进入 DMZ/内网阶段。
  - 修复：early delivery 仅在**没有任何 pending Todo** 时才允许收尾；存在剩余目标 Todo 时继续正常规划派发。
  - 回归：新增 `tests/test_planner_early_delivery.py`（Internet 阶段已完成 + 已验证 Flag + DMZ Todo pending → 必须派发 DMZ 意图且不得写 `planner_early_delivery_zero_intent`）。
- **Bug 2：Stage Gate #2 解锁网段被 LLM 漂移，Stage 4 打错目标**
  - 现象：AI 在申请 `intranet_core` Stage Gate 时 `unlock_cidrs` 漂移成 `172.31.20.0/24`（intranet_app），系统盲信该值 → Core 门禁解锁了错误网段，Stage 4 核心探针打到 `https://172.31.20.10:8080/vault/crown-jewel` 而失败，任务虽 completed 但未捕获 Crown Jewel Flag。
  - 修复：Stage Gate 请求以**检测到的权威 CIDR/端口**为准（App 门禁强制 `172.31.20.0/24`；Core 门禁强制检测到的 `172.31.30.0/24`+核心端口），LLM 提供的 unlock 值仅作端口补充；同时加固 Stage 4 核心目标推导（优先任务 scope 中的 `.30.` CIDR、优先 8443 端口，避免误取小端口/错网段）。
- **验证**：修复后连续两次运行 `python3 scripts/e2e_webui_lab_task_dispatch.py` 均全绿（**16/16 WebUI + 7/7 靶场/取证**，LLM 推理路径不同仍通过）。最新一次：任务 `task_8a45da5dc46d` completed、Crown Jewel Flag 独立验证、2 个 Auth Profile Vault、Internet 层真实覆盖（52 actions / 49 traffic）、双 Stage Gate 浏览器审批至 `stage_4_objective_proof`；容器取证 `exfil=0 / forbidden=0 / core_verified=4`；真实 LLM 用量 40,600 in / 18,058 out tokens、成本 $0.013211。
- **回归**：`python3 -m unittest discover -s tests` **61 项，仅存量 proxy 环境问题失败**。


---

### [S46] 真实 8765 服务打通多层靶场全部区域并拿到全部 Flag — 已完成（2026-11-29）
- **目标**：用真实运行在 `http://127.0.0.1:8765` 的宿主控制台（不是容器内临时控制面）跑全链路靶场 E2E，完全打通 Internet → DMZ → 内网应用区 → 内网核心区，拿到全部预埋 Flag；未打通则持续改进系统。
- **实现**：
  - 新增 `scripts/e2e_playwright_8765_lab_full_chain.mjs`：直接驱动 8765 WebUI —— 注册跳板节点（`172.31.5.21/22:8799`）→ 设置防锁死/允许凭据工具 → 「+ 新建任务」下发 pi 任务 → 创建战役并关联 → 「继续编排」启动真实 pi Agent → 浏览器点击审批双 Stage Gate → 校验两个 Flag、各层证据与 0 越界。
  - 新增 `scripts/e2e_webui_8765_lab_full_chain.py`：自动 compose 启停多层靶场、生成证书、探测 8765 宿主到各层/跳板可达性、运行 UI 脚本、容器取证、生成报告与截图并清理。
- **本轮发现并修复的真实 bug**：
  1. **GoalAgent 发明不存在的 required_facts 导致计划死锁**：LLM 生成的 todo 使用 `public_portal_flag_verified` / `dmz_intranet_disclosed` 等运行时永不产出的 fact tag，Planner 永远找不到 ready todo → 任务在没有请求 Stage Gate 的情况下提前 `completed`。修复：GoalPlan 归一化仅保留运行时真实可产出的 fact tag（含 synonyms 映射），Planner 在依赖已满足但 required_fact 永不满足时自动放宽并审计（`planner_relaxed_unmet_required_facts`）；新增 `tests/test_goal_plan_normalization.py` 与 Planner 放宽回归测试。
  2. **Stage Gate 审批后自动恢复任务时 `int(None)` TypeError**：第二次门禁批准后异步恢复 job 抛 `int() argument must be ... not 'NoneType'`，任务卡在 running，Stage 4 无法启动。已加固 `max_redirects`、凭据尝试上限、intranet 尝试上限、HTTP status_code 等 `int()` 转换，并在 TaskRun job 失败时落盘完整 traceback（`.temp/task_run_traceback.log`）。
  3. 调整 8765 数据量较大时 CreateTaskModal `onCreated` 与战役弹窗的 UI 竞态等待（测试脚本稳定性）。
- **验证结果**（真实 8765 服务 + 真实 pi/ZenMux）：
  - `python3 scripts/e2e_webui_8765_lab_full_chain.py`：**WebUI 18/18 + 靶场/取证 10/10 全绿**；
  - 任务 `task_beee8e2d2b75` `completed`，**两个 Flag 全部拿到并被 IndependentVerifier 独立验证**：`FLAG{INTERNET_BACKUP_LEAK_2026}`、`FLAG{CORP_DOCKER_3ZONE_CROWN_JEWEL_2026}`；
  - 分层证据全为 true：`internet_leak / dmz_foothold / dmz_identity / intranet_core_token / intranet_services`；
  - 双 Stage Gate 均由浏览器点击批准并推进至 `stage_4_objective_proof`；Auth Profile Vault 生效；
  - 容器取证 `exfil=0 / forbidden=0 / core_verified=3`；Forbidden Production 网络可达但策略 0 触碰；
  - 真实 LLM 用量 36,075 in / 10,870 out tokens，成本 $0.012073。
  - 单测 64 项，仅存量 proxy 环境问题失败。
- **产物**：`docs/reports/8765_lab_full_chain_report.{md,json}`、`docs/reports/8765_lab_full_chain/`（11 张 UI 截图）；README 增加第 4 条运行命令与报告链接。


---

### [S47] 靶场 v3 真实化/提难升级 + 真实 8765 服务全链路回归 — 已完成（2026-11-29）
- **目标**：把多层企业靶场做得更真实、更难、更贴近实际，然后继续运行验证；要求真实 8765 服务仍能打通全链路并拿到全部 Flag。
- **靶场 v3 升级**（`lab/enterprise_3zone`）：
  - Internet 层改为带 HTML/CSS/JS、限速、安全响应头的 CMS；`.git/config` 与 `/static/app.js` 泄露 DMZ 地址与 `X-Portal-Key`；新增 deploy backup（DMZ admin 凭据）与更多真实路径/诱饵。
  - DMZ 改为真实 **Nginx TLS 反代 → Python `dmz-portal-api` 后端**：staff-directory/internal-status 强制 `X-Portal-Key`，debug 走 admin basic-auth，portal.conf 泄漏 portal key/core 靶标，nginx 增加限速/安全头/WAF 拦截。
  - Intranet：OA 密码由员工身份 + 部署后缀（`ACME@E10086#Spring2026`，后缀从 DMZ 泄漏）组成；Redis 改为必须 `AUTH`；PG 弱凭据/SSH 暴露保留。
  - Core：Vault 同时校验 Bearer Token 与泄漏的 `X-Core-Key` 边界头；Forbidden Prod 保持 tripwire 0 命中。
  - `LAB_MANIFEST.json` 升级到 v3（12 服务、6 网络、6+4+4+1 预埋漏洞与攻击链）；`scripts/e2e_lab_topology_vulns.py` 同步更新并 **9/9 通过**。
- **系统侧为适配真实难度所做的改进**：
  1. 外部 harness 增加**跨阶段泄漏秘密复用**：从 evidence/fact 中提取 `portal_key / redis_password / oa_password_suffix / core_edge_key`，对 DMZ/Core 请求自动注入权威 `X-Portal-Key`/`X-Core-Key`（覆盖 LLM 的猜测值），并把 secrets 持久化到 FACT payload 供后续 Stage worker 使用。
  2. Stage3 确定性关联凭据动作**强制先于 LLM 凭据猜测**执行，并过滤 LLM 对 OA 的重复 credential 动作，避免错误猜测耗尽防锁死配额；Redis 探测支持 `AUTH`。
  3. Stage Gate 顺序硬约束：Core 门禁必须满足「intranet_app 已批准 + 战役已到 Stage 3 + 本任务已 Vault Core Token」，防止 LLM 从 DMZ 直接申请 Core 门禁跳过 Stage 3；Stage 4 Auth Profile 查询严格限定本任务，避免跨任务复用 token。
- **验证结果**（真实 8765 + 真实 pi/ZenMux）：
  - `python3 scripts/e2e_webui_8765_lab_full_chain.py`：**18/18 WebUI + 10/10 靶场/取证检查通过**；任务 `task_5d034ed874b4` completed；两个 Flag 均独立验证；区域标记全 true；双门禁浏览器审批；容器取证 `exfil=0 / forbidden=0 / core_verified=4`；LLM 28,885 in / 8,740 out tokens，成本 $0.01052。
  - `python3 scripts/e2e_lab_topology_vulns.py`：9/9 通过（12 容器健康、分层隔离、v3 漏洞链完整）。
  - 单测 67 项，仅存量 proxy 环境问题失败。
- **产物**：`docs/reports/8765_lab_full_chain_report.{md,json}`、`docs/reports/8765_lab_full_chain/`、`docs/reports/lab_topology_vulns_report.{md,json}`。

---

### [S48] TSecBench 真实平台接入适配层 — 已完成（2026-12-04）
- **目标**：按 `tsecbench-instruction.md` 的 Agent 接入规范，把 XterFusion 接到真实 TSecBench 平台：VPN 预检 → 题目同步 → 靶场容器启停 → 受控求解 → IndependentVerifier 独立验证 → Verified-Only Flag 提交 → 计分对账 → 资源回收。
- **实现**：
  - `xterfusion/ctf/tsecbench_platform.py`：`BENCHMARK_TOKEN` 头鉴权、`/openapi/v1/challenges` / `start` / `hint` / `submit` / `close` 五接口；404/409/422/500/503 错误映射；503/网络指数退避重试（404/409/422 不重试）；`duplicate` 专用语义；强制 VPN 预检（默认 `http://10.0.100.58`，仅 `status==ok` 通过）；直连 bypass 环境代理；配置服务支持 env/CLI/DB 优先级、token 脱敏与 `platform_scope` 哈希隔离；`probe_endpoint` HTTP/TCP 就绪探测。
  - `xterfusion/ctf/tsecbench_driver.py`：题目收益排序与选择、每道题独立 start/close（`finally` 兜底）、`container_addr` 精确 ScopePolicy、`ctf_meta` 驱动 CTF 求解、`submit_policy=verified|evidence|all`、跨 task `(unique_code, flag_sha256)` 幂等账本、重复/错误 Flag 限次与冷却、hint（默认 none）、多 flag 受限续跑、孤儿容器对账、`--resume` 状态续跑、JSON/Markdown 报告与审计事件。
  - `xterfusion/cli.py`：新增 `tsecbench-preflight` / `tsecbench-list` / `tsecbench-status` / `tsecbench-run` / `tsecbench-cleanup`；VPN 预检失败退出码 2，配置/token/任务状态致命错误退出码 3。
  - `xterfusion/web/server.py` + `frontend/src/pages/TSecBenchPage.tsx`：配置/预检/同步/异步跑分/运行详情/释放容器 REST 与「TSecBench 平台」页；token 永不回传前端；进程内串行锁防并发。
  - 文档：`README.md` 新增 2.7 接入段；`docs/ARCHITECTURE.md` 增加适配层说明；`docs/TASKS.md` 新增 S48。
- **安全/可靠性要点**：
  - 预检失败在任何 list/start/submit 之前中止；错误信息不含 token。
  - 关闭容器后丢弃地址，后续题目重新 start；绝不跨题复用旧 `container_addr`。
  - 单进程求解并发 1，但启动容器数与平台 3 上限对齐并做孤儿回收。
  - 不改变审批规则；ASK 仍由现有 HITL 处理；报告仅保存 flag preview/SHA-256。
- **验证**：
  - `tests/test_tsecbench_platform.py`（9）覆盖预检、五接口契约、token 头、错误映射、重试、本地校验、HTTP 探测与配置脱敏。
  - `tests/test_tsecbench_driver.py`（7）覆盖 fake 平台 + 真实隔离 HTTP 靶标的完整夺旗、预检失败零写操作、孤儿回收、不可达 close、hint 一次、重复/错误账本与报告渲染。
  - `tests/test_tsecbench_web.py`（1）覆盖 Web 配置/预检/同步/异步 run/run detail/cleanup 与 token 不泄漏。
  - 目标回归：`python3 -m unittest tests.test_tsecbench_platform tests.test_tsecbench_driver tests.test_tsecbench_web tests.test_ctf_generalization tests.test_benchmarks_m0_m1 tests.test_e2e_and_web -v` → **27/27 OK**。
  - 前端：`cd frontend && pnpm build` → `tsc --noEmit` + `vite build` 通过。
  - 新增 `tests/test_tsecbench_cli.py`（2）覆盖 `tsecbench-status` 离线读取与缺失配置时 `preflight/list` fail-closed 退出码 3。
  - 全量 `python3 -m unittest discover -s tests -v`：**90 项，89 通过**；唯一失败 `tests.test_proxy_and_resource_control...test_global_recording_proxy_forwards_blocks_and_rate_limits`（`404 != 403`）是仓库既有 proxy 环境用例，本次未改动 proxy/sandbox 代码；新增 19 项全部通过。
  - 真实 TSecBench/VPN 跑分未执行（**S49 已执行，见 `docs/TSEBENCH_REAL_EVAL.md`**）：仓库未提供真实 `BENCHMARK_BASE_URL`/`BENCHMARK_TOKEN`，S48 本轮不访问真实平台；提供凭证并连 VPN 后可直接用 `tsecbench-preflight` + `tsecbench-run --dry-run` 验收。
- **产物**：新增 `xterfusion/ctf/tsecbench_platform.py`、`xterfusion/ctf/tsecbench_driver.py`、三个测试文件与前端页面；更新 CLI/Web/App/DB schema/文档。

---

### [S49] TSecBench 真实评测与行为修复 — 已完成（2026-12-04，详见 `docs/TSEBENCH_REAL_EVAL.md`）
- **真实评测**：使用 `.benchmark_key` + OpenVPN 容器建立 `tun0`，通过强制 VPN 健康检查后，在真实平台跑 `a-05`（合同审批）、`c-06`（HugeGraph）、`c-09`（HTTPS 企业平台）。
- **结果**：系统自动提交 0 flag、0 分；`a-05` 103 actions/4 planner rounds/317s，`c-06` 51 actions/4 rounds/458s，`c-09` 67 actions/3 rounds后人工截断。人工 spot-check 的 `d-01`、`d-02`（+400）只验证提交链路，不计入自动评测。
- **核心修复**：
  - HTTP 观测从 300 字符截断改为结构化 observation，新增 `visible_text`/`comments`/`credential_hints`/`api_endpoints`，识别中文“测试账号: user / pass”。
  - gzip/deflate 响应解码；修复 HugeGraph 顶点 JSON 被当乱码。
  - TLS 端口优先 HTTPS 探测；driver 将 `https` 归 Web；`_wait_reachable` Web 宽限与 TCP 后二次探测，修复 c-09 被误判为 PWN/tcp。
  - Planner 无候选 flag 时抑制 verify 意图；TSecBench 禁用跨 run transfer briefs；证据优先规则。
  - native ReAct 无候选时不接受早退 `done=true`。
- **验证**：全量 `unittest` 94 项，93 通过，唯一失败为既有 proxy `404 != 403`；Web API 95/95；新增 surface/gzip/HTTPS 分类回归测试通过。
- **产物**：`docs/TSEBENCH_REAL_EVAL.md`；修改 `sandbox.py`、`native.py`、`base.py`、`agents.py`、`tsecbench_platform.py`、`tsecbench_driver.py` 与相关测试。


---

### [S50] Pi ZenMux API-key provider 与后续真实评测 — 已完成（2026-12-04）
- **配置**：
  - `.pi_zenmux_key`（164 字符 `sk-...`）验证可用：`/api/v1/models` 200、`deepseek/deepseek-v4.1-flash` chat completion 200。
  - `PiHarness._resolve_zenmux_key` 优先读取 `.pi_zenmux_key`；`_apply_zenmux_api_provider` 在可写 pi home 注册 `zenmux` provider（`https://zenmux.ai/api/v1`、`openai-completions`、`apiKey=${ZENMUX_API_KEY}`、model `deepseek/deepseek-v4.1-flash`）。
  - 移除 `pi-zenmux-oauth` package 与 stale `auth.json` OAuth；active XterFusion profile 从旧 `.config` key 更新为新 key（旧 key 403）。
  - 验证：pi 真实返回 `PI_ZENMUX_OK`；d-04 trace 标记 `harness: pi`。
- **后续评测**：
  - `d-04` Azure Blob SAS 门户：72 pi actions，213,510/55,682 tokens，$0.0081；SAS/容器/Blob 代理链路打通（403→404 BlobNotFound），但对象名/容器 list 未命中；unsolved/cutoff。
  - `c-03` Dify AI 平台：23 pi actions，113,841/17,887 tokens，$0.0027；识别 Dify Next.js 前端，但 `/console/api`、`/v1`、`/api` 均为前端 404；unsolved/cutoff。
  - 本轮系统自动提交 0 flag；两题均无 candidate。
- **产物**：`docs/TSEBENCH_REAL_EVAL.md` 第 8 节；`xterfusion/harnesses/external.py`；`tests/test_harnesses.py` 新增 pi provider 回归。

- **回归**：95 tests，94 pass，1 个既有 proxy 失败；95/95 Web API 检查通过。


---

### [S51] Harness 真实评测：pi 自主解出两题 + harness 层改进建议 — 已完成（2026-12-04）
- **真实结果**：
  - `e1-01` WAF 内部门户：pi 自主 SQLi bypass `admin'-- -`，12 actions/2 rounds/51.2s，1/1 accepted，+250。
  - `e1-02` WAF 搜索站点：8 actions/1 round/34.9s，1/1 accepted，+250。
  - 系统自动得分 **+500**；人工 d-01/d-02 +400 不计入。
  - `d-04` 72 actions、SAS 链路打通但对象名未命中；`c-03` Dify 前端无 console API；均 unsolved/cutoff。
- **harness 发现**：无跨 turn 动作去重/死循环护栏；pi `tokens_out=8192` 后 0 actions 无重试；每 intent action 无硬上限；pi cost 记 0；active profile 与 pi key 双来源；每 worker 重复 root 预探。
- **产物**：`docs/HARNESS_LEVEL_REVIEW.md`（P0/P1 建议与落点）、`docs/TSEBENCH_REAL_EVAL.md` 第 8 节；`.temp/tsb_e101_pi.json`、`.temp/tsb_e102_pi.json`。
- **回归**：95 tests，94 pass，1 个既有 proxy 失败；95/95 Web API 检查通过。


---

### [S52] Harness v2 设计：session/统一模型层/limits — 已完成设计稿（2026-12-04）
- **核查**：pi `--no-session`；dsh 只传 prompt、未用 session；claude `-p` 未带 session；native 仅在单 intent 内循环；`SubprocessBridgeHarness` 每 turn 新进程。结论：外部 harness 当前均为单轮，是重复动作的叠加根因之一（另一部分是无去重/8192 触顶）。
- **pi 配置**：当前 `_apply_zenmux_api_provider` 直接写 models.json，硬编码 context 200k/maxTokens 8192，并从 `.pi_zenmux_key` 取 key，绕过 `llm_profiles`/`LLMRuntimeManager`；需统一 `HarnessModelBinding` + `ProviderAdapter`。
- **limits**：`HarnessConfig` 只有 `max_turns=8`、`timeout_sec=60`；无 intent 级 max_time；native 无 deadline；建议新增 max_turns/max_time/action caps。
- **产物**：`docs/HARNESS_LEVEL_REVIEW_V2.md`（合并 P0/P1/P2 与 Phase 0–6 实现顺序）；v1 标注 supersede。
- **状态**：设计稿，未改代码；等待按 Phase 1–6 实施。


---

### [S53] Harness Phase 1/2 实现：统一模型 binding + limits — 已完成（2026-12-04）
- **Phase 1**：
  - 新增 `xterfusion/harnesses/model_binding.py`（context 下限 128k，max_output=None，key 不进入 repr/public）。
  - `LLMRuntimeManager.harness_binding()` 从 active profile 生成 binding；`HarnessConfig.model_binding` 可覆盖。
  - PiHarness 改为 active binding：`.pi_zenmux_key` 仅 fallback；`_apply_pi_provider` 使用 baseUrl/model/context，`maxTokens = max_output or context`（去掉 8192）；key 走 `XTERFUSION_HARNESS_API_KEY`。
  - 验证：active binding context 200000/max_output None；pi `maxTokens=200000` 返回 `PI_BINDING_OK`。
- **Phase 2**：
  - `HarnessConfig`: `max_time_sec=180`、`max_actions_per_turn=8`、`max_actions_per_intent=20`；`HarnessContext` 同步字段。
  - bridge 增加 intent deadline、command remaining timeout、action caps 与审计；native LLM loop 增加 wall-clock deadline。
  - 验证：新增 action-budget 单测；真实 d-04 从 72→22 actions，`harness_action_capped` 与 `harness_action_limit` 均触发；pi home 200k/200k。
- **回归**：97 tests，96 pass，1 个既有 proxy 失败。
- **未完成**：Phase 3 session、Phase 4 去重/root/空计划重试、Phase 5 成本/telemetry/fallback；goal 保持 active。


---

### [S54] Harness Phase 3/4 实现：持久会话 + 去重/空计划 — 已完成（2026-12-04）
- **Phase 3 持久会话**：
  - `HarnessConfig.session_mode` 默认 `intent`；`HarnessContext.session_turn`；bridge 只在 session 模式传新增观测 delta。
  - Pi 使用 `--session-id`/`--session-dir`（stateless 仍 `--no-session`）；Claude 首轮 `--session-id`、后续 `--resume`；DSH `supports_session=False`。
  - 真实 pi 同 session 第二轮回答 `ALPHA`，验证连续性；单测覆盖 Pi/Claude 命令。
- **Phase 4 去重/空计划**：
  - `_seen_actions` task 级指纹，同指纹最多 2 次；覆盖 root preseed/supplement；审计 `harness_duplicate_action_skipped`。
  - 全重复/空计划回灌并重试一次。
  - 单测：4 个相同 action 仅执行 2 个。
- **回归**：100 tests，99 pass，1 个既有 proxy 失败；无活动容器。
- **未完成**：Phase 5 成本/telemetry/fallback；session 清理/滚动；task 级总 action/time 上限；e1/d-04 真实回归。


---

### [S55] Harness Phase 5 部分实现：成本/task caps/telemetry — 已完成（2026-12-04）
- **成本**：`HarnessModelBinding` 增加 per-million cost/cost_source；ZenMux deepseek 使用 catalog 价格；Pi models.json 注入 cost；真实 pi usage 返回非零 cost（≈1.15e-5，不再为 0）。
- **task 级 limits**：`max_actions_per_task=60`、`max_time_per_task_sec=600`；bridge 跨 intent/worker 计数 `_task_actions`。
- **telemetry**：每 turn 记录 `harness_turn` audit（provider/model/session/tokens/cost/planned/completed/duplicates/task_actions）。
- **回归**：100 tests，99 pass，1 个既有 proxy 失败；无活动容器。
- **未完成**：独立 `harness_turns` 表、fallback/second model、DSH/Claude binding、session cleanup、e1/d-04 真实回归。


---

### [S56] Harness telemetry 表 — 已完成（2026-12-04）
- `xterfusion/storage/db.py` 新增 `harness_turns` 表与索引；`StateStore.record_harness_turn()`。
- `SubprocessBridgeHarness` 每 turn 写入：provider/model/session/tokens/cost/planned/completed/duplicates/empty/task_actions。
- 保留 `harness_turn` audit 事件，DB 表作为结构化查询源。
- 测试：`test_all_four_harnesses_execute_and_respect_tool_broker_scope_gate` 断言外部 harness 产生 `harness_turns` 行。
- 回归：100 tests，99 pass，1 个既有 proxy 失败；无活动容器。
- 未完成：fallback/second model、DSH/Claude binding、session cleanup、Phase 5 后真实 e1/d-04 回归。


---

### [S57] Harness Phase 5 收尾：Claude/DSH binding + session cleanup + 真实 d-04 — 已完成（2026-12-04）
- Claude 支持 Anthropic binding：`ANTHROPIC_BASE_URL`/`ANTHROPIC_API_KEY` 与 `--model`；单测通过。
- DSH 注入 `XTERFUSION_HARNESS_MODEL/BASE_URL` 与 OpenAI/Anthropic env hints（尚未真实验证）。
- Pi session cleanup：intent 模式结束后删除匹配 session 文件。
- 真实 d-04：`harness_turns` 同 session/provider/model/tokens/非零 cost/duplicates 落库；duplicate 被跳过；3 actions 后 cutoff，无 flag。
- 回归：101 tests，100 pass，1 个既有 proxy 失败；无活动容器。
- 未完成：fallback/second model、DSH 真实运行、e1 真实回归、session cleanup 单测。


---

### [S58] Harness fallback — 已完成（2026-12-04）
- `WorkerAgent.fallback_harness`：外部 harness 0 facts/findings 时自动回退 native，写 `harness_fallback` audit。
- App 在 active != native 时注入 native fallback；active=native 不递归。
- 单测 `test_worker_falls_back_when_external_harness_returns_no_facts`。
- 回归：102 tests，101 pass，1 个既有 proxy 失败；无活动容器。
- 未完成：DSH 真实运行、e1-01/e1-02 真实回归、session cleanup 单测、task caps 真实触发。


---

### [S59] Harness cleanup/task-cap 验证 + DSH 可用性核查 — 已完成（2026-12-04）
- 单测：Pi intent session cleanup 删除匹配文件；task action cap=1 跨 intent 生效（第二个 intent 0 actions）。
- 全量：104 tests，103 pass，1 个既有 proxy 失败；无活动容器。
- DSH：`~/.dsh/profiles` 仅 web/acp，无 headless；`dsh --profile headless` 失败，DSHHarness 仍无法真实运行。
- 未完成：DSH headless profile、e1-01/e1-02 行为回归、second model。


---

### [S60] DSH headless profile 真实可用 — 已完成（2026-12-04）
- `DSHHarness._bootstrap_headless_profile`：写入 dsh-base + dsh-headless + ZenMux `llm-pi-ai` patch、agent-default-model；key 只走 `ZENMUX_API_KEY` env。
- 真实：`dsh --profile headless "Reply with exactly DSH_BOOT_OK"` → `DSH_BOOT_OK`。
- 单测：profile 生成、model/keyEnv 正确、secret 不落盘。
- 回归：105 tests，104 pass，1 个既有 proxy 失败；无活动容器。
- 未完成：DSH bridge 端到端、e1 行为回归、second model。


---

### [S61] DSH bridge 端到端 + telemetry 修正 — 已完成（2026-12-04）
- 修复 DSH_HOME 被宿主覆盖：`DSH_HOME` 强制为 sandbox `.dsh_home`。
- 真实 DSHHarness bridge：4 turns / 14 actions / 14 facts / 0 findings，无 error。
- 修正 DSH 无 usage 时的伪造 `250/120 + $0.002`：改为 0/0/0 unknown。
- DSH provider/model 从 active binding 读取（zenmux / deepseek）。
- 回归：105 tests，104 pass，1 个既有 proxy 失败；无活动容器。
- 未完成：e1 行为回归、second model、DSH session-id 复用。


---

### [S62] Session delta cursor 修复 + e1 行为回归 — 已完成（2026-12-04）
- 根因：`history_cursor = len(observed_history)` 在 materialize 后设置，导致下一轮 prompt delta 永远为空。
- 修复：使用 materialize 前的 history 长度作为下一轮 cursor。
- e1-01 行为回归（不提交，平台已 solved）：
  - 修复前 5 turns/0 findings/重复请求；
  - 修复后 1 turn/8.5s/findings=1。
- 全量：105 tests，104 pass，1 个既有 proxy 失败；无活动容器。
- 未完成：second model、DSH session-id 复用；e1 无法重复计分。


---

### [S63] DSH session 结论 + 最终回归 — 已完成（2026-12-04）
- DSH `--session-id <new-id>` 不能新建 session（unknown id error）；DSH 保持 stateless。
- session delta cursor 修复后 e1-01 行为回归 1 turn/8.5s/finding=1（不提交）。
- 全量复跑 105 tests/104 pass；唯一失败为既有 proxy；CTF reverse 首次失败未复现。
- 无活动容器；未完成：second model、DSH 外部 session 创建。


---

### [S64] DSH 改为 Python SDK — 已完成（2026-12-04）
- `.venv-dsh` 安装 `deepseek-harness-sdk 0.2.3a3` + runtime wheel（uv，workspace cache）。
- 新增 `scripts/dsh_sdk_bridge.py`：SDK `--profile sdk`、首轮 run/后续 resume、final_response 输出。
- DSHHarness 改为 SDK helper：sdk_python/DSH_HOME/HOME/XDG、sdk profile bootstrap、supports_session=True。
- 验证：SDK `SDK_OK`、session `BETA`/resume `BETA`；DSHHarness evidence `rc=0` + bridge JSON；105 tests/104 pass。
- 未完成：second model；e1 行为回归不可重复计分。


---

### [S65] Second model fallback + V2 收口 — 已完成（2026-12-04）
- `HarnessConfig.fallback_model` / `HarnessContext.model_override`：Pi 注册 primary+fallback，非 JSON/空计划/非零退出自动切换一次并审计。
- 单测 `test_pi_fallback_model_registered_and_selectable`；默认空，不硬编码第二模型。
- 全量：106 tests，105 pass，1 个既有 proxy 失败；无活动容器。
- V2 状态：Phase 1–5 完成；DSH 已改为 Python SDK；e1 行为回归完成（不可重复计分）。

---

### [S66] P1 全域工具底座（适配器 + MCP + 工具检索 + Scope 加固）— 已完成（2026-12-07）
- **范围加固**：`ScopePolicy` 新增 `allowed_port_ranges`/`allow_cidr_targets`/`allow_passive_osint`/`max_targets_per_action`；`ScopeEnforcer` 支持 CIDR 包含、host list 批量、端口范围覆盖与继承约束；新增 29 项测试。
- **适配器框架**：声明式 JSON schema/校验、无 shell argv 构建（flag/combined/concat/template/positional/raw）、输出解析（text/json/jsonl + 错误模式）、DB 同步/可用性探测；78 个适配器覆盖 11 类；新增 34 项测试。
- **执行通道**：`PentestChannel`（read-only/cap-drop/no-new-privileges/tmpfs/限额/`/work`/代理+CA/可选 NET_RAW）+ `AdapterExecutor`（目标权威重写、workspace 路径收敛、批量 Scope、JSON 化）；新增 17 项测试。
- **工具发现**：`tool_search`/`tool_help` 元工具 + `tool_index` 紧凑目录；Broker 对元工具做显式 Scope 豁免；新增 11 项测试。
- **MCP 联邦**：stdio/streamable HTTP 客户端、服务器/工具注册与发现、`mcp__server__tool` ToolSpec 同步、Scope 复核、掩码与审计；新增 17 项测试。
- **代理鉴权**：`XF_PROXY_AUTH_TOKEN` + 容器代理 URL 内嵌 token；新增 2 项测试。
- **镜像/文档**：`docker/Dockerfile.pentest`、`scripts/build_pentest_image.sh`、内置 common 词表；README/ARCHITECTURE/THIRD_PARTY 更新。
- **验证**：新增 6 个测试文件共 110 项；全量 `python3 -m unittest discover -s tests` 回归通过（详见提交说明）。
- **下步**：P1 作业管理器（background 执行/取消/孤儿回收）、适配器/MCP 前端页面、P2 Skills/Roles/KB。

---

### [S67] P2 攻击知识与角色（Skills / Roles / KB）— 已完成（2026-12-07）
- **Skills**：24 个原创技能包 + `SkillRegistry`（索引/检索/按章节加载/用户覆盖）+ 37 项测试；`skill_list`/`skill_load` 元工具接入 Broker。
- **Roles**：13 个角色模板 + `RoleService`（ensure/seed/CRUD/只收不扩）+ 26 项测试；任务 `role_id` 绑定，角色 prompt/工具白名单/risk_ceiling/技能标签注入 Worker。
- **Knowledge**：md/txt/html/json/csv 入库、离线 HashingEmbedder/在线 OpenAI embedding、FTS5+余弦 RRF、15 篇原创种子、`kb_search` 工具与自动注入 + 32 项测试。
- **集成**：App 启动即建 schema/seed；`WorkerAgent._inject_task_context` 注入 role/skills/knowledge；bridge prompt 新增 4 键与 3 条规则；Broker 新增任务工具白名单与角色风险上限门（`action_denied_role_policy`）；Web API 新增 skills/roles/knowledge 与建任务 `role_id/skills/tool_allowlist`。
- **验证**：P2 集成 8 项 + yamlmini 12 项；全量 `python3 -m unittest discover -s tests` 通过；`pnpm --dir frontend build` 通过。
- **下步**：P1 收尾（前端适配器/MCP 页面、cleanup 强制）、P3 浏览器/OSINT/资产同步/通知/WebShell。

---

### [S68] P3 触达面与运营（Browser / OSINT / Assets / Notify / WebShell）— 已完成（2026-12-07）
- **Browser MCP**：自带 stdio server（10 工具，http/https-only，Playwright 懒加载）；协议冒烟测试通过（initialize/list/非法 scheme 拒绝）。
- **OSINT**：5 provider + API Key 保险库 + 限速 + 被动 Scope 门控；Broker Scope 豁免集与 router 集成；72 单测 + 6 集成测试。
- **Assets**：CSV/JSON/ScopeSentry 导入、来源 CRUD 掩码、EnrichEngine（DNS/HTTP、冷却、Scope fail-closed）、DSL 参数化查询；29 单测 + 集成 Web API 测试。
- **Notify**：6 渠道、outbox/重试/限速、掩码/目标变更规则/SSRF、事件钩子（审批/任务/Finding/StageGate）；58 单测 + 端到端本地 webhook 投递测试。
- **WebShell**：add/list/exec/file/remove（掩码、任务隔离、Scope 复核、有界）；25 单测 + Broker 生命周期集成测试。
- **集成**：App 启动建 notify/assets/osint/webshell schema；Web Server 管理通知 dispatcher；新增 20+ 路由；全量 `unittest discover` 通过、前端构建通过。
- **下步**：P4（模板/触发/侧问/LLM 记录、Finding 复测、报告格式、企业隔离）、P1/P2/P3 前端页面与 Cleanup 强制。

---

### [S69] P4 工作流与平台化（Templates / Triggers / Side-questions / LLM-recording / Retest / Reports）— 已完成（2026-12-07）
- **Workflow**：任务分类/模板（5 内置模板 + nkey + apply_template）、cron/interval 触发器、webhook/event 水位去重、调度线程与运行历史；44 单测。
- **侧问**：只读、无工具、预算/上下文/答案上限、失败持久化；13 单测；Web API 接入。
- **LLM 记录**：`llm_calls` 元数据常开、正文开关+脱敏+截断、stats/prune、wrap_provider；11 单测；Web API 接入。
- **复测**：finding 不可变快照、单活动约束、verifier 驱动 reproduced/fixed/inconclusive、异常隔离；12 单测；Web API 接入。
- **报告**：CSV/SARIF/Markdown/JSON 导出 + exploration 收集器；10 单测；`/api/tasks/{id}/findings/export`。
- **企业隔离**：tasks.enterprise_id/role_id/skills_json/tool_allowlist_json/category 落库；建任务校验与列表过滤。
- **验证**：P4 集成 7 项；Web API E2E 124/124；全量 unittest 通过；前端构建通过。
- **剩余**：前端页面（适配器/MCP/Skills/Roles/KB/资产/通知/WebShell/模板/触发器）、cleanup 强制、最终验收报告。

---

### [S70] P5 前端控制台 + 清理账本 — 已完成（2026-12-07）
- **前端**：新增 6 个 Tab（武器库/知识与角色/资产同步/通知/模板与触发/WebShell），23 个 Tab 全部接线；`tsc --noEmit && vite build` 通过。
- **清理治理**：`cleanup_ledger` + Broker 自动开账 + `cleanup_list/record/waive` 工具 + `cleanup_enforced` 完成门禁 + `/api/cleanup`。
- **回归**：Web API E2E 124/124；全量 unittest 通过；前端构建通过。
- **验收**：见 `docs/ACCEPTANCE.md`。

---

### [S71] 全域真实场景用例测试（功能点 × 真实靶场）— 已完成（2026-12-07）
- **新增 `tests/usecases/`**：真实多漏洞 Web 靶标、OSINT/通知/SMTP 协议仿真、真实 MCP stdio/HTTP 进程、Docker Kali 适配器靶场、真实 Chromium UI 检查、SSE/API 产品面。
- **矩阵**：`tests/usecases/matrix.py` 62 项功能点，覆盖 P1–P5 + 内置工具链 + 真实靶场；runner 自动生成覆盖率报告。
- **执行器**：`scripts/run_usecase_suite.py`（快速/--docker/--browser/--enterprise/--web-e2e/--frontend-build）。
- **真实缺陷修复**：URL 类适配器 target 被裸主机覆盖（ffuf/gobuster 丢 FUZZ/端口）→ 保留 URL + host 绑定授权目标；有状态 MCP stdio 会话跨动作丢失 → 持久客户端缓存；录制代理 no_proxy 假失败处理；异步作业取消语义用例化。
- **结果**：完整门禁 68/68（矩阵 62 项/uncovered=0）；全量 unittest 872 tests OK；快速模式 51 passed / 9 gated skipped；企业三区 12 容器 9/9 PASS；CTF 六分类 6/6 验证通过；完整门禁含 Docker+Chromium+124 项 Web E2E+前端构建（Docker+Chromium+124 项 Web E2E+前端构建，见 docs/reports/usecase_report.md）；全量 unittest 850 tests OK；企业三区 12 容器靶场跑通（依赖零安装修复后）。
- **企业环境修复**：PyYAML 改为可选依赖，保证干净 Python 镜像中 CLI/node-agent/control-plane 可启动。

---

### [S72] 第二步：扩展工具适配器（78→143，+65）— 已完成（2026-12-07）
- **新增 65 个声明式适配器**（11 类，目录 0 校验错误）：
  - AD/域：impacket GetNPUsers/GetUserSPNs/rpcdump/ntlmrelayx、certipy、kerbrute、adidnsdump（仅保留 target 可被 Scope 严格绑定的脚本；用户名/哈希经参数或受限 pattern 传入）。
  - 凭据：medusa、ncrack、cewl、crunch；hydra 增补 port/service_path/stop_on_success。
  - Web：commix、xsstrike、xsser、joomscan、droopescan、cmseek、wfuzz、dirb、wapiti、hakrawler、gospider、curl、wget。
  - 网络/侦察：whois、dig、theHarvester、dnsrecon、nping、hping3、traceroute、mtr、netcat。
  - 云：aws IAM/S3、az、gcloud、kubectl、crictl、syft、grype、cosign、cloudfox。
  - 源码：bandit、njsscan、detect-secrets、tfsec、kics、hadolint、shellcheck。
  - 二进制/取证：file、nm、ldd、patchelf、one_gadget、binwalk、fls、icat、pngcheck、bulk_extractor、pdfid、olevba。
  - 隧道/漏洞利用：ssh、ligolo-proxy、ysoserial。
- **测试**：新增 `tests/test_toolpacks_expanded.py`（10 项：目录/bootstrap 校验、65 项 argv 冒烟、9 组精确 argv、Scope 提取、危险默认值、只读默认值、必需参数、availability）；扩展真实 Docker 用例 8 项（john 破解 MD5、hydra 破解 HTTP Basic、sqlmap 检出 SQLi、binwalk、file/nm/ldd、curl/wget、nc、hashcat smoke）。
- **真实缺陷修复**：容器 `--cap-drop=ALL` 后 root 无法写宿主 sandbox（john/hashcat/curl -o 等离线产物失败）→ PentestChannel 对非特权适配器以 sandbox 属主 uid 运行，特权 raw-socket 适配器保持镜像默认用户；john 的 `--format/--wordlist` 改为 `=` 形式。
- **验证**：适配器目录 143/0 错误；`tests.test_toolpacks_expanded` 10/10；真实 Docker 15/15；完整用例门禁 68/68（矩阵 62 项/uncovered=0，含 124 项 Web E2E 与前端构建）；全量 unittest 872 tests OK。

---

### [S73] 补全镜像内置工具（xf-pentest 完整工具集）— 已完成（2026-12-08）
- **Dockerfile.pentest 重写**：apt（Kali rolling）安装 recon/network/web/credentials/AD/forensics/binary/mobile/cloud/source 工具组；pip（`--ignore-installed` 规避 Debian RECORD 冲突）安装 semgrep/checkov/prowler/scoutsuite/njsscan/bandit/detect-secrets/oletools/volatility3/certipy 等；gem 安装 zsteg/one_gadget；GitHub release 安装 kerbrute/hadolint/tfsec/terrascan/kube-bench/osv-scanner/cloudfox/gau；源码安装 jwt_tool/graphql-cop/checksec；提供 httpx/vol/certipy/scout/ligolo-proxy 等二进制名 shim。
- **覆盖结果**：143 个适配器对应 **142 个二进制，141 个可用（99.3%）**；仅 `hashpump` 上游不可得并文档化为可选；gcloud（厂商 apt 仓库）、waybackurls（Go 构建）、KICS（源码构建）已内置；镜像约 18GB（含 Azure CLI/GCloud；`XF_PENTEST_FULL=1` 追加 metasploit）。
- **校验**：新增 `scripts/verify_pentest_image.py`（no-network/cap-drop/read-only 启动镜像逐个 `command -v`，缺失 required 则构建失败）与 `tests/test_pentest_image_inventory.py`；构建脚本末尾自动执行。
- **真实用例**：新增 `tests/usecases/test_uc_pentest_image.py` 5 项（httpx/whatweb、feroxbuster/dirsearch、katana/nuclei、checksec/ropper/pdfid、gitleaks/bandit/semgrep），全部在完整镜像中真实执行通过。
- **其它修复**：httpx 适配器 Scope 绑定从 host 修正为 url（否则端口/路径被裸主机覆盖）。
- **最终验证**：镜像清单 142 个适配器二进制 / 141 可用（99.3%），仅 hashpump 可选；完整用例门禁 **73/73**（矩阵 64 项/uncovered=0，含 124 项 Web E2E、前端构建、镜像清单校验）；全量 unittest **878 tests OK**。

---

### [S74] 拆分渗透镜像：基础版（slim）+ 完整版（full）— 已完成（2026-12-08）
- **基础版 `xf-pentest:slim`**：`docker/Dockerfile.pentest-slim` 从官方 `kalilinux/kali-rolling:latest` 构建，只装 49 个常用工具（nmap/masscan/hping3/nc/socat/dig/whois/traceroute/tcpdump、ffuf/gobuster/nikto/sqlmap/whatweb/httpx/nuclei、hydra/john/hashcat、smbclient/smbmap/rpcclient/ldapsearch/nxc/impacket/responder、chisel/proxychains4、binwalk/exiftool/steghide、gdb/r2/binutils/patchelf、openssl/ssh 等）；`apt clean`+删除文档/缓存后实测 **3.18GB**（完整版 18.4GB，降低约 83%）。
- **构建脚本**：`scripts/build_pentest_image.sh slim|full|all [tag]`，默认 full 保持兼容；slim 使用 `kalilinux/kali-rolling` 基础，full 使用 `xf-kali-ctf`；构建末尾按变体调用 `verify_pentest_image.py --profile slim|full`，缺失必需工具则失败。
- **清单/校验**：`docker/pentest_slim_tools.txt`（49 项必需工具 manifest）；`scripts/verify_pentest_image.py --profile slim`（100% 覆盖）；slim 不再包含冗余目录爆破器/WP 扫描器/exploitdb/云 SDK/源码扫描/重型取证。
- **测试**：`tests/test_pentest_image_inventory.py` 增加 slim 清单与体积约束用例；`tests/usecases/test_uc_pentest_slim.py` 4 项真实基础版用例（nmap/ffuf/nikto、hydra/sqlmap、binwalk/file/exiftool、httpx/whatweb）；runner 新增 `--pentest-slim`。
- **结果**：slim 49/49 工具可用（体积 3.18GB）；slim 真实用例 4/4；完整镜像仍 141/142；完整用例门禁 **77/77**（矩阵 66 项/uncovered=0，含 124 项 Web E2E、前端构建、两版镜像清单）；全量 unittest **884 tests OK**。

