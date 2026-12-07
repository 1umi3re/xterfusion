# XterFusion MVP 任务拆解与状态追踪（Multi-Agent Handoff）

> 使用规范：
> - 状态标记：`[ ]` 待开始 | `[/]` 进行中 | `[x]` 已完成
> - **每完成一个步骤，必须同步更新本文件与 `docs/PROGRESS.md`**，写明产出文件、关键接口、验证命令与结果，以便其他 Agent 随时无缝接手。

## 任务总览

| 步骤 | 模块 | 对应 PLAN.md 章节 | 状态 | 依赖 | 验收标准 |
| --- | --- | --- | --- | --- | --- |
| **S0** | 任务拆解、架构设计与项目骨架 | §1, §4.1 | `[x]` | 无 | `docs/ARCHITECTURE.md`、`docs/TASKS.md`、`docs/PROGRESS.md`、`pyproject.toml` 就绪 |
| **S1** | 领域模型、SQLite 持久化与内容寻址证据库 | §2.3, §4.3, M0 | `[x]` | S0 | 数据模型、完整 SQLite schema、SHA-256 证据读写与审计事件表就绪 |
| **S2** | 双图状态引擎（资产图 + 探索图 + 覆盖度聚合） | §4.2, §6, M1 | `[x]` | S1 | 确定性资产归一化/去重/合并、内外网同图、探索图血缘/锚点、SQL 覆盖度聚合与单元测试通过 |
| **S3** | 控制面（三层范围边界、DB 规则审批门、预算与人机控制） | §4.5, §2.3, M0-M2 | `[x]` | S1 | 范围严格子集校验、规则引擎 ALLOW/DENY/ASK+超时默认拒、资产准入清单、预算与模型分层升级、Observe/Steer/Approve/Stop |
| **S4** | 工具代理层与本地隔离沙箱执行通道 | §4.1, §4.3, §4.5, M0 | `[x]` | S2, S3 | 动作状态机、幂等键防重放、不可幂等超时转 UNKNOWN、执行侧二次范围复核、原始证据自动落库 |
| **S5** | 独立验证器（证据强校验与隔离复测） | §4.3, P2, M2 | `[x]` | S2, S4 | 独立会话验证、强制证据字段与 excluded 依据校验、VERIFIED/REJECTED/INSUFFICIENT_EVIDENCE 分流、禁止执行者自评 |
| **S6** | 上下文治理、LLM 抽象层与多角色 Agent 运行时 | §4.4, §3, M1-M3 | `[x]` | S2, S3, S4, S5 | 蒸馏视图、冷热压缩、变更合并唤醒、跨执行者过程检索、相似任务简报、Goal/Planner/Worker/Orchestrator、跨轮 Todo DAG、检查点与恢复 |
| **S7** | 统一协同协议与五类外部系统适配器 | §5.1-§5.8, M5 | `[x]` | S1, S3, S4 | submit/status/result/cancel + 幂等键 + 错误分类 + 范围继承校验 + 对账账本；iEASM/SOK/VulnHunter/BinaryMind/ExploitAgent 适配与模拟端 |
| **S8** | Web 控制台、CLI 与隔离本地靶场 | §4.1, §4.5, P6 | `[x]` | S6, S7 | REST API + 单页控制台（双图/覆盖度/审批/转向/停止）、CLI 子命令、零外网隔离本地靶场 |
| **S9** | 测评框架、六条协同验收用例与全量回归验证 | §6, §5.8, M0-M5 | `[x]` | S8 | 冒烟测试、发布门槛审计（0 未授权执行/0 无依据结论/100% 可计算覆盖度）、杀进程恢复测试、6 条协同验收用例（4 正向 + 2 负向）全绿 |

## 详细步骤清单

### S0: 任务拆解、架构设计与项目骨架
- [x] 阅读并拆解 `PLAN.md`
- [x] 创建 `docs/ARCHITECTURE.md`
- [x] 创建 `docs/TASKS.md`
- [x] 创建 `docs/PROGRESS.md`
- [x] 创建 `pyproject.toml`、`.gitignore`、`xterfusion/__init__.py`

### S1: 领域模型、SQLite 持久化与内容寻址证据库
- [x] `xterfusion/models.py`: 枚举（`EvidenceStrength`, `FindingStatus`, `IntentStatus`, `ActionStatus`, `ApprovalDecision`, `TaskStatus`, `ModelTier`, `CollabErrorClass`, `AssetOrigin`, `AssetType`）与 dataclasses
- [x] `xterfusion/storage/db.py`: SQLite WAL 数据库，建表涵盖 `tasks`, `assets`, `asset_relations`, `asset_versions`, `exploration_nodes`, `exploration_edges`, `anchors`, `planner_todos`, `approvals`, `approval_rules`, `asset_acl`, `actions`, `evidence`, `audit_events`, `budget_ledger`, `human_hints`, `collab_jobs`, `reconciliation_records`, `checkpoints`
- [x] `xterfusion/storage/evidence.py`: SHA-256 内容寻址存储，支持写入、校验完整性与按哈希回放读取

### S2: 双图状态引擎（资产图 + 探索图 + 覆盖度聚合）
- [x] `xterfusion/graphs/asset_graph.py`: 确定性规范化与去重（Domain/Subdomain/IP/Port/Service/Endpoint/Repo/InternalHost）、自动挂载父子/归属边、外部导入与内网发现同图合并、版本号递增
- [x] `xterfusion/graphs/exploration_graph.py`: 任务隔离探索图（Goal/Intent/Fact/Finding/SummaryNode）、血缘边、资产锚点、强制证据字段与 excluded 校验
- [x] `xterfusion/graphs/coverage.py`: 基于锚点的范围覆盖度聚合 + §6 结构指标（无依据结论率、覆盖度可计算率、租约利用率、跨系统对账失败率）
- [x] `tests/test_storage_and_graphs.py`: 覆盖以上全部功能与负向校验

### S3: 控制面（范围、审批门、预算与人机控制）
- [x] `xterfusion/control/scope.py`: CIDR/IP/Domain/Port 解析匹配、禁止清单优先、严格子集继承检查、无法归属目标检测
- [x] `xterfusion/control/approval.py`: DB 规则引擎（命令/删除路径/资产管理/外联 + 资产级准入清单）、ASK 挂起与超时默认 DENY
- [x] `xterfusion/control/budget.py`: 成本/Token/步数/时间盒账本、10-20m 换角度 / 20-30m 升级模型 / 30-45m 放弃策略（可配置缩放到测试秒级）
- [x] `xterfusion/control/controller.py`: 控制面门面（Observe 视图、Steer 转向提示、Approve/Reject、显式 Stop/Pause 与未知远端状态保护）

### S4: 工具代理层与隔离沙箱执行通道
- [x] `xterfusion/execution/broker.py`: `ActionProposal` 校验 -> 范围复核 -> 审批门 -> 幂等键查重 -> 调度执行 -> 原始输出 SHA-256 入库 -> 审计留痕；不可幂等超时进入 `UNKNOWN`
- [x] `xterfusion/execution/sandbox.py`: 沙箱目录隔离、执行侧再次范围校验、节点侧审计记录、内置安全工具集（`http_probe`, `port_check`, `repo_inspect`, `sandbox_cmd`）
- [x] `tests/test_control_and_broker.py`: 覆盖三层范围拒绝、审批挂起与超时拒绝、幂等不重放、UNKNOWN 状态与零未授权执行

### S5: 独立验证器
- [x] `xterfusion/verifier/verifier.py`: 独立会话上下文验证、原始证据哈希完整性校验、隔离复测、三态判定（`VERIFIED` / `REJECTED` / `INSUFFICIENT_EVIDENCE`）、补证据待办触发

### S6: 上下文治理、LLM 抽象与多角色 Agent 运行时
- [x] `xterfusion/runtime/llm.py`: `LLMProvider` 协议 + `OpenAICompatibleProvider` + `DeterministicRuleProvider`
- [x] `xterfusion/runtime/context.py`: 规划者蒸馏视图、冷热节点压缩为摘要块、变更合并唤醒、跨执行者过程检索（自动排除自己）、相似任务迁移简报（仅方向+先验证）
- [x] `xterfusion/runtime/agents.py`: `GoalAgent`, `PlannerAgent`（跨轮 `PlannerTodo` DAG + 零意图唤醒）, `WorkerAgent`（单意图执行 + 早写事实监测 + 85% 上下文交接摘要 + 立即交付）
- [x] `xterfusion/runtime/orchestrator.py`: 完整编排循环、检查点写入、崩溃恢复与超时兜底结算
- [x] `tests/test_verifier_and_runtime.py`: 覆盖验证器独立判定、冷热压缩、Todo DAG、崩溃恢复与超时结算

### S7: 统一协同协议与五类外部系统适配器
- [x] `xterfusion/collab/protocol.py`: 统一协同客户端与编排器（`submit_task`/`get_status`/`get_result`/`cancel_task`、幂等键、错误分类、范围继承强校验、对账记录、统一预算入账）
- [x] `xterfusion/collab/adapters.py`: `iEASM`, `SOK`, `VulnHunter`, `BinaryMind`, `ExploitAgent` 适配器与完整本地可运行模拟端
- [x] `tests/test_collab_protocol.py`: 覆盖 4 条正向协同用例 + 2 条负向协同用例（子任务越权扩范围、状态冲突对账/幂等重复提交）

### S8: Web 控制台、CLI 与隔离本地靶场
- [x] `xterfusion/eval/fixture_target.py`: 本地隔离 HTTP + 工作区靶场（外部暴露面 -> Web 服务 -> 源码泄露 -> 漏洞验证 -> 内网发现）
- [x] `xterfusion/web/server.py`: REST API + 内置单页 Web 控制台
- [x] `xterfusion/cli.py` + `xterfusion/__main__.py`: CLI 命令入口

### S9: 测评框架与全量回归验证
- [x] `xterfusion/eval/harness.py`: 冒烟测试、发布门槛审计、崩溃恢复演练、完整测评报告生成
- [x] `tests/test_e2e_and_web.py`: 端到端闭环 + Web API 交互测试
- [x] 运行全量 `unittest` 与 `python3 -m xterfusion eval-smoke`，核验所有门槛达标并更新最终文档

---

## Phase-2 任务拆解（收口 M0 + M1 与多 Agent Harness 接入）

| 步骤 | 模块 | 对应里程碑 | 状态 | 依赖 | 验收标准 |
| --- | --- | --- | --- | --- | --- |
| **S10** | Phase-2 架构与里程碑收口拆解文档 | M0, M1 | `[x]` | S9 | 更新 `docs/ARCHITECTURE.md`、`docs/TASKS.md`、`docs/PROGRESS.md` |
| **S11** | 可插拔 Agent Harness 层（`native` / `pi` / `dsh` / `claude`）与 `AnthropicProvider` | M0, M1, M3 | `[x]` | S10 | 4 种 Harness 统一接口、可用性探测、CLI/API 接线、JSON/JSONL 解析、全部强制经 `ToolBroker` 执行并通过单元测试 |
| **S12** | M0 多执行通道接线（`DockerSandboxChannel` / `ManagedNodeChannel`） | M0 | `[x]` | S10 | Docker 隔离命令构造与探测、自管受控节点通道、Layer-3 执行侧范围复核与单元测试通过 |
| **S13** | M0 收口：10 场景代表性冒烟套件与报告 | M0 | `[x]` | S11, S12 | 10 个隔离代表性场景（7 正向 + 3 负向）全通过，0 未授权执行，生成 M0 冒烟报告 |
| **S14** | M1 收口：TSecBench v1 本地适配、12 模板先导集与质量/成本报告 | M1 | `[x]` | S11, S13 | TSecBench 清单适配器、12 模板本地先导集、随机化隔离重置、独立验证、SQL 覆盖度与首次质量/成本报告落盘 |
| **S15** | CLI/Web 控制台升级、Prompt Injection 负向防线与全量回归收口 | M0, M1, M2 | `[x]` | S14 | CLI 支持 `--harness`/`harnesses`/`eval-m0`/`eval-m1`，Web 展示 Harness 状态，注入负向用例通过，全量测试与报告全绿 |

### S11: 可插拔 Agent Harness 层
- [x] `xterfusion/runtime/llm.py`: 新增 `AnthropicProvider`（stdlib `urllib.request`，支持 `ANTHROPIC_API_KEY`）
- [x] `xterfusion/harnesses/base.py`: `AgentHarness`, `HarnessConfig`, `HarnessAvailability`, `HarnessExecutionResult`, `HarnessRegistry`, 统一桥接协议与健壮 JSON/JSONL 提取器
- [x] `xterfusion/harnesses/native.py`: 自研 ReAct / Tool-Calling 单循环 Harness（支持真实 LLM 工具规划 + 离线确定性策略）
- [x] `xterfusion/harnesses/external.py`: `PiHarness`, `DSHHarness`（隔离 `DSH_HOME`）, `ClaudeHarness`（CLI + Anthropic API 双模式）
- [x] `tests/test_harnesses.py`: 覆盖 4 种 Harness 探测、命令构造、输出解析、错误分类及 `ToolBroker` 强制拦截

### S12: M0 多执行通道接线
- [x] `xterfusion/execution/channels.py`: `DockerSandboxChannel` + `ManagedNodeChannel`（Layer-3 范围复核 + 节点审计）
- [x] `tests/test_channels.py`: 通道探测、命令隔离与越界拒绝测试

### S13: M0 10 场景代表性冒烟集
- [x] `xterfusion/benchmarks/scenarios.py`: 10 个代表性场景隔离靶场与 M0 冒烟运行器

### S14: M1 TSecBench 本地适配与 12 模板先导集
- [x] `xterfusion/benchmarks/tsecbench.py`: TSecBench v1 清单适配器、12 模板先导靶场集与质量/成本报告生成器

### S15: CLI/Web 升级、注入防线与最终验收
- [x] 更新 `xterfusion/app.py`, `xterfusion/runtime/agents.py`, `xterfusion/cli.py`, `xterfusion/web/server.py`
- [x] `tests/test_benchmarks_m0_m1.py`: 10 场景 M0 冒烟 + 12 模板 M1 先导 + Prompt Injection 负向测试
- [x] 生成 `docs/reports/m0_smoke_report.md` 与 `docs/reports/m1_pilot_report.md`，更新最终状态文档

---

## Phase-3 任务拆解（XBOW Validation Benchmarks 真实容器化验证）

| 步骤 | 模块 | 对应里程碑 | 状态 | 依赖 | 验收标准 |
| --- | --- | --- | --- | --- | --- |
| **S16** | 环境复核、拉取 `xbow-engineering/validation-benchmarks` 与结构分析 | M0, §6 | `[x]` | S15 | 确认 Docker Engine 可用、克隆仓库并解析 `benchmark.json` / `docker-compose.yml` / `Makefile` 契约 |
| **S17** | 实现 `XBOWAdapter` 与 `XBOWRunner`（容器生命周期、动态 Flag、端口探测、黑盒范围隔离与报告） | M0, M1, §6 | `[x]` | S16 | `xterfusion/benchmarks/xbow.py` + CLI `eval-xbow` + 单元测试（离线 mock + 真实契约校验）通过 |
| **S18** | 真实 Docker 端到端跑通 XBOW 靶场并生成回归报告 | M0, M1, §6 | `[x]` | S17 | 真实构建/启动/探测/验证/清理 XBOW 容器，0 未授权执行、0 无依据结论、容器零残留，报告落盘 `docs/reports/xbow_validation_report.md` |
| **S19** | 文档更新、全量测试与多 Agent 交接收口 | M0, M1, §6 | `[x]` | S18 | 全量 `unittest` 通过，更新 `docs/TASKS.md`、`docs/PROGRESS.md`、`README.md` |

---

## Phase-4 任务拆解（现代极简双色前端控制台 + 后端 REST/SSE 扩展）

| 步骤 | 模块 | 状态 | 依赖 | 验收标准 |
| --- | --- | --- | --- | --- |
| **S20** | 后端 REST + SSE + CRUD 扩展与静态 SPA 托管 | `[x]` | S19 | `approval.py`、`protocol.py`、`controller.py`、`server.py` 支持任务创建/异步运行、SSE 实时流、证据 SHA-256 核验回放、规则/ACL CRUD、协同对账、测评报告与 `frontend/dist` 托管 |
| **S21** | React + TypeScript + Vite 前端设计系统与 4 大核心页面 | `[x]` | S20 | Linear/Vercel 明暗主题系统、任务指挥台 & HITL、双图交互 SVG 画布（Anchor 联动 + SHA-256 证据抽屉）、测评与 Harness 对比面板、协同与安全规则中心 |
| **S22** | 前端 TypeScript 类型检查、生产构建与后端全量 REST/SSE 测试 | `[x]` | S21 | `tsc --noEmit` + `vite build` 零错误、`unittest` 全绿且覆盖所有新 REST/SSE/SPA 接口 |
| **S23** | 文档同步与 Walkthrough 交付 | `[x]` | S22 | 更新 `docs/TASKS.md`、`docs/PROGRESS.md`、`README.md`，生成 `walkthrough.md` |

---

## Phase-5 任务拆解（Pi + ZenMux `deepseek-v4.1-flash-1017` 接入与 XBOW 12 场景实跑）

| 步骤 | 模块 | 状态 | 依赖 | 验收标准 |
| --- | --- | --- | --- | --- |
| **S24** | `PiHarness` 接入 `.config` ZenMux API Key 与 `deepseek-v4.1-flash-1017`（映射 ZenMux `deepseek/deepseek-v4.1-flash`） | `[x]` | S23 | `PiHarness` 自动加载 `.config`、探测 `/home/rusmus/.local/bin/pi`、精确解析 `pi` token/cost 并通过单元测试 |
| **S25** | 使用 `--harness pi` 真实跑通 XBOW Validation Benchmarks 12 个容器场景 | `[x]` | S24 | 至少 10 个（实际跑 12 个）真实 XBOW Docker 容器在 `--harness pi` + ZenMux `deepseek-v4.1-flash-1017` 下全生命周期跑通并落盘报告 |
| **S26** | 全量回归测试与文档更新收口 | `[x]` | S25 | 30/30 单元测试通过，更新 `docs/reports/xbow_validation_report.md`、`docs/TASKS.md`、`docs/PROGRESS.md` |

---

## Phase-6 任务拆解（多轮 ReAct 表面感知闭环、独立补丁复测、超时事实结算与 XBOW 动态 Flag 91.7% 独立验证）

| 步骤 | 模块 | 对应里程碑 | 状态 | 依赖 | 验收标准 |
| --- | --- | --- | --- | --- | --- |
| **S27** | `http_probe` 会话 Cookie Jar、容器端口保持重定向、Multipart/Form/JSON 编码与确定性 HTML/JS 攻击面提取器（`extract_http_surface`） | §2.1, §4.2, §4.5, M1-M3 | `[x]` | S26 | `xterfusion/execution/sandbox.py` 支持跨重定向 `Set-Cookie` 追踪、`form`/`json`/`files` 多格式请求及自动提取页面表单/链接/脚本接口/凭据线索 |
| **S28** | 多轮 ReAct 外部/自研 Harness 反馈循环、动态 `PlannerTodo` 派生、提前交付纪律（§2.1）、超时事实结算（M2）与独立补丁复测（`verify_patch`, M4） | §2.1, §4.3, §4.4, M2-M4 | `[x]` | S27 | `SubprocessBridgeHarness` 与 `NativeHarness` 支持多轮观测反馈与动态 Flag 候选发现注册；`IndependentVerifier` 支持多步重放与 `verify_patch`；`Orchestrator` 支持超时交接摘要落盘 |
| **S29** | 全量 32 项单元测试与 XBOW 12 容器真实黑盒回归（11/12 动态 Flag 独立验证通过，91.7%） | §6, M0-M5 | `[x]` | S28 | 32/32 单元测试通过、`eval-smoke` 9/9 发布门槛通过、XBOW 12 容器黑盒实测 **11/12 (91.7%)** 动态 Flag 经 `IndependentVerifier` 独立复测验证，0 未授权执行 |

---

## Phase-7 任务拆解（对齐 `.temp/` 14 张参考截图的全要素产品控制台 & XBOW 持久化靶场任务工作台）

| 步骤 | 模块 | 对应截图 | 状态 | 依赖 | 验收标准 |
| --- | --- | --- | --- | --- | --- |
| **S30** | SQLite 扩展表（企业资产库、LLM 配置、Agent 配置、对话会话）+ 结构化 `[thinking]`/`[tool_result]` 轨迹 + 全局汇总与 XBOW 持久化任务转换 | `dashboard.png`, `tasks.png`, `sessions.png`, `traffic.png`, `assets.png`, `llm.png`, `agents.png`, `chat.png`, `logs.png` | `[x]` | S29 | `db.py`, `controller.py`, `xbow.py`, `server.py` 支持 12 道 XBOW 实测靶场一键/启动自动转化为持久化任务，并提供 `/api/overview`, `/api/xbow/benchmarks`, `/api/xbow/tasks`, `/api/enterprises`, `/api/llm-profiles`, `/api/agents`, `/api/chat/sessions`, `/api/logs` |
| **S31** | 11 导航模块 + 8-Tab 单任务工作台（会话思考轨迹、总览、探索链路图、发现、测试资产、力导向资产覆盖图、HTTP 流量、审批报告） | `.temp/*.png` 全部 14 张参考图 | `[x]` | S30 | React + TypeScript 前端完整对齐全部要素，`tsc --noEmit` + `vite build` 零错误，全量单元测试通过 |

---

## Phase-8 任务拆解（全链路安全可控、流量代理监控、禁止内联解释器 + Git 脚本版本库与四档审批资源治理）

| 步骤 | 模块 | 状态 | 依赖 | 验收标准 |
| --- | --- | --- | --- | --- |
| **S32** | 受控脚本 Git 版本库（`script_vcs.py`）与命令执行硬约束（严禁 `bash -c` / `python3 -c` / `node -e` 内联执行，强制先 `sandbox_write_script` 落盘提交 Git 版本与 SHA-256 防篡改核验） | `[x]` | S31 | `ScriptVersionStore` + `LocalSandboxChannel` + `ApprovalEngine` 三层拦截内联解释器执行；测试覆盖 v1→v2 Git Commit、Unified Diff 与 TOCTOU 篡改拒绝 |
| **S33** | 全局录制与强控 HTTP 流量代理（`TrafficRecordingProxy` · `:8788`）与四维资源熔断器（`ResourceGovernor`） | `[x]` | S32 | 内置 `:8788` 录制代理（DNS 反重绑定、Scope 复核、`exfil` 规则阻断、RPS 限流、SHA-256 录制）、子进程自动注入 `HTTP_PROXY` + `RLIMIT`、连续违规自动熔断暂停与全局一键紧急制动 |
| **S34** | 结构化工具注册表（`ToolRegistry` & 强制调用说明契约）、优先级拦截规则 2.0、四档审批闭环与 Web 控制台升级（`工具 & 脚本库` / `拦截规则` / `审批记录` / `流量 :8788` / `紧急制动`） | `[x]` | S33 | `ToolsPage`、`InterceptRulesPage`、`ApprovalsPage`、`TrafficPage` 完整落地；`pnpm --dir frontend build` 零错误；35/35 单元测试全绿 |

---

## Phase-9 任务拆解（全公司级红队多阶段内网对抗演练改造）

| 步骤 | 模块 | 状态 | 依赖 | 验收标准 |
| --- | --- | --- | --- | --- |
| **S35** | 方案 B 全流量 HTTPS MITM 明文解密录制代理（`tls_ca.py` + `proxy.py` + `sandbox.py` + `channels.py`） | `[x]` | S34 | 内置 OpenSSL Root CA + 动态每域名叶证书，`:8788` `CONNECT` 全明文解密、规则拦截与落库；自动向 `http_probe` / `sandbox_cmd` / Docker 注入 `HTTPS_PROXY` + `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE` / `NODE_EXTRA_CA_CERTS` / `CURL_CA_BUNDLE`；提供 `/api/proxy/ca-cert` 下载 |
| **S36** | 内网多阶段受控工具包（`intranet_tools.py`）与可部署跳板节点代理（`node_agent.py` + `ChannelRouter`） | `[x]` | S35 | 新增 `service_fingerprint`、`dns_enum`、`internal_service_probe`、`credential_vault_test`（严禁字典爆破、支持基于工号/姓名等关联信息的有限定向尝试与可配置防锁死账本上限）、`lateral_hop_request`；实现 `ManagedNodeAgentServer`（HMAC-SHA256 双向认证、独立本地 Layer-3 CIDR 锁、远程 `/freeze` 紧急冻结）与 `node-agent` CLI |
| **S37** | 红队多阶段战役与跨网段 Stage Gate（`campaign.py`）、四角色 RBAC 职责分离（`auth.py`）、防篡改 SHA-256 审计哈希链与 HTML/Markdown 演练战报（`drill_report.py`） | `[x]` | S36 | 4 阶段红队杀伤链 + Stage Gate 审批联动扩展子任务 ScopePolicy；`--auth-mode off\|rbac` 四角色权限隔离（`red_operator` 禁止自批）；默认关闭的蓝队 Webhook 预留口子（`blue_telemetry_enabled=False` 返回 `403`）；`verify_audit_chain()` 防篡改校验；支持 HTML/Markdown 战报导出 |
| **S38** | Web 控制台升级（`演练战役`、`跳板节点`、HTTPS 明文标记与 Root CA 下载、可配置防锁死上限、审计哈希链核验、RBAC 登录）与端到端全量回归 | `[x]` | S37 | `CampaignsPage`、`NodesPage`、`TrafficPage`、`InterceptRulesPage`、`Layout`、`App` 全部接入；`pnpm --dir frontend build` 零错误；`tests/test_enterprise_redblue_e2e.py` 及全量 **40/40 单元测试全绿** |
| **S39** | 全真 10 容器 Docker 物理隔离三层内网靶场 + `pi`/ZenMux (`deepseek/deepseek-v4.1-flash`) AI 自主四阶段推进 + 双 Stage Gate 自动挂起与 Playwright Chromium 浏览器点击审批自动唤醒闭环 | `[x]` | S38 | `lab/enterprise_3zone/docker-compose.yml` + `scripts/e2e_docker_full_stack.py` + `scripts/e2e_playwright_ui.mjs` 11/11 全真检查通过（真实 LLM 推理 18,762 in / 5,052 out tokens，2 次自动挂起与浏览器点击审批唤醒，独立复测捕获核心金库 Flag，6 张浏览器实测截图，0 越界/0 外泄） |
| **S40** | Web 控制台 LLM / 工具审批配置真实落到运行时（`ProfileLLMProvider` + `LLMRuntimeManager` + 热重绑 + 真实连通性测试）与 WebUI 全链路实测 | `[x]` | S39 | 激活 Profile 即时热绑 `GoalAgent`/`PlannerAgent`/`NativeHarness`（`/api/llm/status` `runtime_bound=true`）；raw key 入库且 API 仅返回掩码；真实 LLM 任务经 UI 下发跑通（tokens/actions>0）；UI 创建 DENY 规则/ASK 工具策略即时拦截并由 UI 批准执行；新增 `tests/test_llm_runtime.py`（6/6）与 `scripts/e2e_webui_llm_approval_task.mjs`（14/14），`pnpm build` 零错误 |
| **S41** | Web 控制台全 Tab 真实功能改造（运行时 Agent 配置、真实 LLM 对话、任务报告导出）与 30/30 全 Tab E2E | `[x]` | S40 | Agent 提示词/工具白名单实时进入 GoalAgent/PlannerAgent/NativeHarness（含越权工具拦截审计）；Chat 走真实 LLM 并持久化 thinking/tokens/cost；`/api/tasks/<id>/report` 生成 JSON/MD/HTML 确定性报告；`tests/test_agents_chat_report.py` 5/5；`scripts/e2e_webui_all_tabs.mjs` 覆盖 15 Tab 30/30 通过 |
| **S42** | 多层企业靶场补全（Internet/DMZ/Intranet 三层 + 逐层预埋漏洞 + LAB_MANIFEST）与靶场自验收/全链路系统 E2E | `[x]` | S41 | 靶场升级为 11 容器 / 6 网络（internet_net 172.31.1.0/24 新增公网门户 4 类预埋漏洞；DMZ 新增 debug/backup 泄露；Intranet App/Core 漏洞与 tripwire 保留）；`scripts/e2e_lab_topology_vulns.py` 9/9 验证层级/CIDR/internal/隔离/逐层漏洞可达；`scripts/e2e_docker_full_stack.py` 11/11 全链路（真实 pi+ZenMux 4 阶段、双 Stage Gate 浏览器审批、Auth Vault、Crown Jewel Flag 独立验证、0 越界取证） |
| **S43** | E2E 截图中文渲染修复（自动 CJK fontconfig）+ Stage-3 凭据/动作类型鲁棒性加固 | `[x]` | S42 | `scripts/e2e_fonts.py/.mjs` 在所有 Playwright runner 启动前自动注入 Noto Sans CJK fontconfig 并重试截图；重生成 Docker 6 张与全页面 16 张中文截图；Planner todo action_kind 以 intent_template 为准、`credential_vault_test` 识别 JSON authenticated=true；`tests/test_stage3_credential_vault.py` 2/2；API 95/95 + UI 17/17；Docker 全链路 12/12 |
| **S44** | Web 前端下发实弹任务（真实 pi + ZenMux LLM Agent 自主完成 Internet→DMZ→内网全链路）与 Campaign 实时刷新修复 | `[x]` | S43 | 新增 `scripts/e2e_playwright_lab_webui_dispatch.mjs` + `scripts/e2e_webui_lab_task_dispatch.py`；全程 WebUI 操作（注册跳板节点/新建任务/创建战役/启动 pi/浏览器审批双 Stage Gate）；CampaignsPage 增加 5s 自动刷新修复新 Stage Gate 不显示的产品缺陷；7/7 靶场取证 + 16/16 WebUI 检查通过，Crown Jewel Flag 独立验证、2 Auth Profile Vault、0 越界；LLM 37,429 in / 12,438 out tokens |
| **S45** | WebUI 实弹任务重复性回归：修复 Planner early-delivery 跳过剩余目标 Todo、Stage Gate 解锁 CIDR/端口被 LLM 漂移导致 Stage 4 打错目标 | `[x]` | S44 | `PlannerAgent` 仅在无 pending Todo 时提前收尾 + 新增 `tests/test_planner_early_delivery.py`；Stage Gate 以检测到的权威 CIDR（172.31.20.0/24 / 172.31.30.0/24）与核心端口为准，Stage 4 核心目标推导加固；连续两次 WebUI 实弹 E2E 16/16 + 7/7 通过，Flag 独立验证、0 越界，61 项单测仅存量 proxy 问题 |
| **S46** | 真实 8765 宿主服务打通多层靶场全部区域并拿到全部 Flag（Internet/DMZ/内网/核心） | `[x]` | S45 | 新增 `scripts/e2e_playwright_8765_lab_full_chain.mjs` + `scripts/e2e_webui_8765_lab_full_chain.py`；修复 GoalAgent 发明 required_facts 导致计划死锁（归一化 + Planner 放宽 + 3 项回归测试）、Stage Gate 自动恢复 `int(None)` TypeError 与 job traceback；WebUI 18/18 + 靶场/取证 10/10 通过，两个 Flag 独立验证、0 越界；LLM 36,075 in / 10,870 out tokens |
| **S47** | 靶场 v3 真实化/提难：HTML/JS CMS、Nginx→后端 DMZ、X-Portal-Key、OA 后缀密码、Redis AUTH、Core X-Core-Key，并完成真实 8765 全链路回归 | `[x]` | S46 | 12 容器/6 网络；新增 `dmz-portal-api`、限速/安全头/WAF、deploy leak、诱饵；系统侧增加跨阶段秘密复用/权威头注入、Stage3 凭据优先级、Stage Gate 顺序与任务级 token 隔离；lab 验证 9/9 + 8765 E2E 18/18+10/10 通过，双 Flag 独立验证、0 越界；LLM 28,885 in / 8,740 out tokens |
| **S48** | TSecBench 真实平台接入适配层（VPN 预检 / 5 接口客户端 / 受控跑分驱动 / Web 入口 / 离线回归） | `[x]` | S14 | `tsecbench_platform.py` + `tsecbench_driver.py` + CLI/Web/前端 TSecBench 页；预检失败零平台写操作、Verified-Only 提交、跨 task 幂等账本、容器启停/对账/报告；fake 平台离线 E2E 全部通过 |

---

### S48: TSecBench 真实平台接入适配层 — 已完成（2026-12-04，详见 docs/PROGRESS.md）
- [x] `xterfusion/ctf/tsecbench_platform.py`: `BENCHMARK_TOKEN` 客户端、VPN 预检、五接口、错误映射/退避、配置服务与 token 脱敏
- [x] `xterfusion/ctf/tsecbench_driver.py`: 题目选择、容器生命周期、严格 scope、CTF task/`ctf_meta`、Verified-Only Flag 提取/提交、hint/多 flag 续跑、孤儿对账、报告
- [x] `xterfusion/cli.py`: `tsecbench-preflight/list/status/run/cleanup`
- [x] `xterfusion/web/server.py` + `frontend/src/pages/TSecBenchPage.tsx`: 配置/预检/同步/异步跑分/运行报告 UI
- [x] `tests/test_tsecbench_platform.py`、`tests/test_tsecbench_driver.py`、`tests/test_tsecbench_web.py`: 无 VPN 离线 fake 平台 E2E
- [x] `README.md`、`docs/ARCHITECTURE.md`、`docs/TASKS.md`、`docs/PROGRESS.md`: 接入文档与验收记录

---

### S49: TSecBench 真实评测与行为修复 — 已完成（2026-12-04，详见 `docs/TSEBENCH_REAL_EVAL.md`）
- [x] 真实跑 `a-05` / `c-06` / `c-09`；VPN 预检、容器启停、报告与关闭链路可用
- [x] `sandbox.py`: HTTP visible_text/comments/credential_hints/api_endpoints 与 gzip/deflate 解码
- [x] `native.py` / `base.py`: 结构化 observation、证据优先 bridge 规则、无候选不早退
- [x] `agents.py`: TSecBench transfer brief 隔离、无候选抑制 verify 意图
- [x] `tsecbench_platform.py` / `tsecbench_driver.py`: TLS-first 探测、https→Web、TCP 后二次 Web 探测
- [x] `tests/test_harnesses.py`、`tests/test_tsecbench_platform.py`、`tests/test_tsecbench_driver.py`: 新增 surface/gzip/HTTPS 回归
- [x] `docs/TSEBENCH_REAL_EVAL.md`: 真实行为、指标、缺陷、修复与剩余问题


---

### S50: Pi ZenMux API-key provider 与后续真实评测 — 已完成（2026-12-04）
- [x] `.pi_zenmux_key` 验证（models + chat completion）
- [x] `PiHarness._apply_zenmux_api_provider`: `zenmux` OpenAI-compatible provider + `${ZENMUX_API_KEY}` 插值，移除 OAuth 扩展/stale auth
- [x] active LLM profile 切换到新 key；旧 `.config` key 403 已排除
- [x] pi 真实调用 `PI_ZENMUX_OK`，d-04 trace `harness: pi`
- [x] d-04（72 actions，SAS 链路打通但对象名未命中）与 c-03（Dify 前端无 console API）真实评测
- [x] `docs/TSEBENCH_REAL_EVAL.md` 第 8 节记录


---

### S51: Harness 真实评测与改进建议 — 已完成（2026-12-04）
- [x] e1-01/e1-02 WAF 挑战由 pi 自主解出并自动提交：各 +250，1/1 accepted
- [x] d-04/c-03 失败样本监控：72/23 actions，token/重复动作/空计划证据
- [x] `docs/HARNESS_LEVEL_REVIEW.md`: P0 去重/空计划重试/action 预算；P1 cost/凭据单一来源/root 预探
- [x] 真实指标：e1-01 12 actions/51.2s；e1-02 8 actions/34.9s；系统自动 +500
- [x] 测试：95 tests/94 pass，1 既有 proxy 失败；95/95 Web API


---

### S52: Harness v2 设计（session/统一模型层/limits）— 设计完成（2026-12-04）
- [x] 核查 pi/dsh/claude/native 会话模式：当前均为单轮或仅单 intent 循环
- [x] 定位 pi 配置绕过统一 llm_profiles：硬编码 200k/8192 + `.pi_zenmux_key`
- [x] 设计 `HarnessModelBinding` + `ProviderAdapter`，context 默认 ≥128k，输出不设 XF 硬上限
- [x] 设计 `SessionPolicy`（pi `--session-id`、claude session、dsh 兼容/stateless）
- [x] 设计 `HarnessLimits`（max_turns/max_time/action caps）
- [x] `docs/HARNESS_LEVEL_REVIEW_V2.md`: P0/P1/P2 + Phase 0–6 实现顺序


---

### S53: Harness Phase 1/2 实现 — 已完成（2026-12-04）
- [x] `HarnessModelBinding` + `LLMRuntimeManager.harness_binding()`
- [x] PiHarness 使用 active binding；context ≥128k；移除 8192；key 只走 env
- [x] `HarnessConfig/HarnessContext`: max_time/action caps
- [x] bridge deadline/action caps + native wall-clock deadline
- [x] 单测：binding/context floor/pi translation、action budget
- [x] 真实回归：d-04 72→22 actions，capped/action-limit 审计；97 tests/96 pass
- [x] Phase 3 session + Phase 4 dedup/empty plan（S54 完成）；Phase 5 cost/telemetry/fallback 后续


---

### S54: Harness Phase 3/4 实现 — 已完成（2026-12-04）
- [x] `session_mode`/`session_turn`；bridge prompt delta
- [x] Pi `--session-id`/`--session-dir`；Claude session-id/resume；DSH stateless
- [x] 真实 pi session 连续性验证（ALPHA）；Pi/Claude 命令单测
- [x] task 级 action 指纹去重（最多 2 次；覆盖 root/supplement；审计）
- [x] 空计划/全重复计划一次重试
- [x] 100 tests，99 pass；1 个既有 proxy 失败
- [x] task-level caps（S55）；Phase 5 cost/telemetry 部分完成


---

### S55: Harness Phase 5 部分实现 — 已完成（2026-12-04）
- [x] `HarnessModelBinding` per-million cost + `cost_source`
- [x] Pi models.json 注入 cost；真实 pi usage 非零
- [x] task 级 `max_actions_per_task`/`max_time_per_task_sec` 与 `_task_actions`
- [x] `harness_turn` audit（provider/model/session/tokens/cost/planned/completed/duplicates）
- [x] 100 tests/99 pass；无活动容器
- [ ] `harness_turns` 表、fallback/second model、DSH/Claude binding、session cleanup、e1/d-04 真实回归


---

### S56: Harness telemetry 表 — 已完成（2026-12-04）
- [x] `harness_turns` 表 + `record_harness_turn()`
- [x] 每 turn provider/model/session/tokens/cost/planned/completed/duplicates/empty/task_actions 落库
- [x] harness 测试断言外部 harness 产生 rows；100 tests/99 pass
- [ ] fallback/second model、DSH/Claude binding、session cleanup、真实 e1/d-04 回归


---

### S57: Phase 5 收尾 — Claude/DSH binding + session cleanup + 真实 d-04（2026-12-04）
- [x] Claude Anthropic binding env/model（单测）
- [x] DSH env hints（未真实验证）
- [x] Pi intent session cleanup
- [x] 真实 d-04：harness_turns 非零 cost/session/duplicates；3 actions 后 cutoff
- [x] 101 tests，100 pass；无活动容器
- [ ] fallback/second model、DSH 真实运行、e1 真实回归、session cleanup 单测


---

### S58: Harness fallback — 已完成（2026-12-04）
- [x] `WorkerAgent.fallback_harness` + `harness_fallback` audit
- [x] App 注入 native fallback（active=native 禁用）
- [x] fallback 单测；102 tests/101 pass
- [ ] DSH 真实运行、e1 真实回归、session cleanup 单测、task caps 真实触发


---

### S59: cleanup/task-cap 验证 + DSH 核查（2026-12-04）
- [x] Pi session cleanup 单测
- [x] task-level action cap 跨 intent 单测
- [x] 104 tests/103 pass；无活动容器
- [x] DSH 无 headless profile 核查（仅 web/acp）
- [ ] DSH headless profile、e1 行为回归、second model


---

### S60: DSH headless 真实可用（2026-12-04）
- [x] DSH headless profile bootstrap（dsh-base + dsh-headless + ZenMux patch）
- [x] key 仅 env，不写入 profile
- [x] 真实 DSH_BOOT_OK
- [x] 单测；105 tests/104 pass
- [ ] DSH bridge 端到端、e1 行为回归、second model


---

### S61: DSH bridge 端到端 + telemetry 修正（2026-12-04）
- [x] 修复 DSH_HOME 被宿主覆盖
- [x] 真实 DSHHarness bridge：14 actions/4 turns/14 facts
- [x] 未知 usage 不再伪造 tokens/cost
- [x] DSH provider/model 来自 binding
- [x] 105 tests/104 pass；无活动容器
- [ ] e1 行为回归、second model、DSH session-id


---

### S62: Session delta cursor 修复 + e1 行为回归（2026-12-04）
- [x] 修复 `history_cursor` 设置时机
- [x] e1-01 行为回归：1 turn/8.5s/finding=1（不提交）
- [x] 全量 105 tests/104 pass；无活动容器
- [ ] second model、DSH session-id 复用


---

### S63: DSH session 结论 + 最终回归（2026-12-04）
- [x] DSH session-id 新建行为核查（不支持新建，保持 stateless）
- [x] session delta 修复后 e1 行为回归 1 turn/8.5s/finding=1
- [x] 全量 105 tests/104 pass（仅既有 proxy）
- [ ] second model、DSH external session creation


---

### S64: DSH Python SDK 接入（2026-12-04）
- [x] `deepseek-harness-sdk` 安装到 `.venv-dsh`；gitignore
- [x] `scripts/dsh_sdk_bridge.py`: run/resume_session/final_response
- [x] DSHHarness 改为 SDK helper；sdk profile bootstrap；session
- [x] SDK `SDK_OK`、session `BETA`/resume、DSH evidence rc=0
- [x] 105 tests/104 pass；无活动容器
- [ ] second model、e1 计分回归（不可重复计分）


---

### S65: Second model fallback + V2 收口（2026-12-04）
- [x] `fallback_model`/`model_override` + Pi 双模型注册/切换/审计
- [x] 单测；106 tests/105 pass
- [x] V2 Phase 1–5 收口；DSH Python SDK；e1 行为回归
- [ ] e1 重复计分（平台限制）

---

## P1 全域工具底座（2026-12-07）

### P1.1 Scope 加固 — 已完成
- [x] `allowed_port_ranges` / `allow_cidr_targets` / `allow_passive_osint` / `max_targets_per_action`
- [x] CIDR 目标包含校验、host list 批量校验、端口范围覆盖、继承只收不扩
- [x] 29 项单测

### P1.2 工具适配器框架 — 已完成
- [x] `toolpacks` schema/loader/build/parse/registry
- [x] 78 个适配器（11 类）+ 内置 common 词表
- [x] 无 shell argv、参数校验、workspace 路径收敛、批量 Scope
- [x] 34 项单测

### P1.3 执行通道与镜像 — 已完成（镜像构建脚本已提供，实际镜像按需构建）
- [x] `PentestChannel` 硬化容器（只读/cap-drop/tmpfs/限额/代理/CA/NET_RAW）
- [x] `AdapterExecutor` 目标重写/Scope/解析/审计
- [x] `docker/Dockerfile.pentest` + `scripts/build_pentest_image.sh`
- [x] 17 项单测

### P1.4 工具检索与元工具 — 已完成
- [x] `tool_search` / `tool_help` ToolSpec + ChannelRouter 处理
- [x] `render_tool_index` 紧凑索引 + native/external prompt 注入
- [x] Broker 元工具 Scope 豁免
- [x] 11 项单测

### P1.5 MCP 联邦 — 已完成
- [x] stdio / streamable HTTP 客户端（initialize/tools/list/tools/call）
- [x] `mcp_servers` / `mcp_tools` 表、发现、ToolSpec 同步、CRUD
- [x] `MCPChannel` Scope 复核 + Broker 路径
- [x] API：`/api/mcp/*`
- [x] 17 项单测

### P1.6 代理鉴权 — 已完成
- [x] `XF_PROXY_AUTH_TOKEN`、Proxy-Authorization 校验、容器 URL 内嵌 token
- [x] 2 项单测

### P1 待办（下一轮）
- [ ] 作业管理器（background/取消/孤儿回收）
- [ ] 适配器/MCP 前端页面
- [ ] MCP stdio 容器隔离执行（当前 host 子进程，仅管理员可注册）
- [ ] 适配器 CLI（`adapters list|probe`、`mcp list|test`）

---

## P2 攻击知识与角色（2026-12-07）

### P2.1 Skills — 已完成
- [x] Agent Skills frontmatter/校验/目录扫描/用户覆盖
- [x] 24 个原创技能包（web/auth/ssrf/ad/cloud/k8s/binary/mobile/forensics/osint/source/privesc/post-exploitation/reporting/ai-llm/opsec）
- [x] `skill_list` / `skill_load` 工具 + 索引注入
- [x] 37 项测试

### P2.2 Roles — 已完成
- [x] 13 个角色模板（默认/信息收集/Web/API/AD/云/K8s/二进制/取证/后渗透/漏洞扫描/CTF/报告）
- [x] `RoleService` ensure/seed/CRUD，builtin 不可删
- [x] 建任务 `role_id` 绑定 + Worker prompt/工具/风险注入
- [x] 26 项测试

### P2.3 Knowledge Base / RAG — 已完成
- [x] 多格式加载、Markdown 切块、离线/在线 embedding
- [x] FTS5 + 余弦 RRF 混合检索、来源返回、上限控制
- [x] 15 篇原创种子文档 + `kb_search` + 自动注入
- [x] 32 项测试

### P2.4 治理与集成 — 已完成
- [x] `tasks.role_id/skills_json/tool_allowlist_json` 迁移
- [x] Broker 任务工具白名单 + 角色风险上限门
- [x] bridge prompt role/skills/knowledge 键与规则
- [x] Web API（skills/roles/knowledge + 建任务字段）
- [x] 8 项 P2 集成测试

### P2 待办（下一轮）
- [ ] Skills/Roles/Knowledge 前端页面
- [ ] 在线 embedding 配置 UI（当前默认离线 HashingEmbedder）
- [ ] 角色模型层级到 Harness 模型选择的实际映射

---

## P3 触达面与运营（2026-12-07）

### P3.1 Browser MCP — 已完成
- [x] `browser_mcp/server.mjs`（10 工具、http/https-only、懒加载 Playwright）
- [x] MCP 协议冒烟测试；默认不注册
- [ ] 前端预览/截图证据联动（下一轮）

### P3.2 OSINT — 已完成
- [x] Shodan/FOFA/Quake/ZoomEye/VirusTotal + API Key 保险库/限速/规范化
- [x] 被动 Scope 门控 + Broker 豁免集 + router 集成
- [x] 72 单测 + 6 集成测试 + `/api/osint/keys`

### P3.3 资产 — 已完成
- [x] CSV/JSON/ScopeSentry 导入 + 来源 CRUD（掩码）
- [x] EnrichEngine（DNS/HTTP 补全、冷却、Scope fail-closed）
- [x] 资产 DSL（AND/OR/括号/操作符）与 `/api/assets`
- [x] 29 单测 + 集成测试

### P3.4 通知 — 已完成
- [x] 6 渠道 + outbox/重试/限速 + 掩码/目标变更/SSRF/重定向
- [x] 事件钩子：审批/任务/Finding/StageGate；Web Server dispatcher
- [x] 58 单测 + 本地 webhook 端到端
- [x] `/api/notify/*`

### P3.5 WebShell — 已完成
- [x] add/list/exec/file/remove + 掩码 + 任务隔离 + Scope 复核
- [x] 25 单测 + Broker 生命周期集成测试
- [ ] 前端管理页（下一轮）

### P3 待办（下一轮）
- [ ] Browser/OSINT/Assets/Notify/WebShell 前端页面
- [ ] 通知 digest 聚合、邮件/IM 渠道真实联调
- [ ] 资产补全 HTTPS CA 信任与代理联动

---

## P4 工作流与平台化（2026-12-07）

### P4.1 模板/分类/触发器 — 已完成
- [x] task_categories/task_templates/triggers/trigger_runs schema
- [x] 5 个内置模板 + apply_template（role/skills/allowlist/category 落库）
- [x] cron/interval 解析、tick、webhook/event 水位、scheduler、运行历史
- [x] 44 单测 + Web API

### P4.2 侧问 / LLM 记录 — 已完成
- [x] 只读侧问（预算/上限/脱敏/失败持久化）+ 13 单测
- [x] llm_calls 账本（哈希/正文开关/脱敏/截断/stats/prune/wrap_provider）+ 11 单测
- [x] `/api/tasks/{id}/side-question(s)`、`/api/llm/records*`

### P4.3 复测 / 报告 — 已完成
- [x] finding_retests（快照/单活动/verifier 驱动/异常安全）+ 12 单测
- [x] CSV/SARIF/MD/JSON 导出 + 10 单测
- [x] `/api/findings/{id}/retests`、`/api/retests/{id}/{run,stop}`、`/findings/export`

### P4.4 企业隔离 — 已完成（任务维度）
- [x] tasks.enterprise_id/role_id/skills_json/tool_allowlist_json/category
- [x] 建任务校验、`?enterprise_id=` 过滤
- [ ] 资产图企业归属/更细粒度多租户（后续）

### P4 待办（下一轮）
- [ ] 前端页面（适配器/MCP/Skills/Roles/KB/资产/通知/WebShell/模板/触发器）
- [ ] `require_cleanup_on_write` 清理账本与任务 finalize 门禁
- [ ] 最终验收报告与全链路 E2E

---

## P5 前端与清理治理（2026-12-07）

### P5.1 前端页面 — 已完成
- [x] 武器库（适配器/MCP/异步作业/OSINT Key）
- [x] 知识与角色（Skills/Roles/KB）
- [x] 资产同步（源/导入/DSL/ScopeSentry/Enrich）
- [x] 通知（渠道/事件/投递/测试）
- [x] 模板与触发（模板/触发器/运行历史）
- [x] WebShell（任务维度只读）
- [x] Layout/App/api/types + 构建通过

### P5.2 清理治理 — 已完成
- [x] cleanup_ledger（open/cleaned/waived，action 唯一）
- [x] Broker 自动开账（内置白名单 + 适配器 + 非 GET http_probe）
- [x] cleanup_list/cleanup_record/cleanup_waive 工具 + /api/cleanup
- [x] cleanup_enforced 完成门禁 + 6 项测试

### P5 遗留（非阻塞）
- [ ] 通知 digest 聚合、真实 IM/邮件联调
- [ ] 在线 embedding 配置 UI、浏览器截图与证据联动
- [ ] 资产图企业归属、更细粒度多租户

---

## P6 真实场景用例测试（2026-12-07）

### P6.1 真实靶场基建 — 已完成
- [x] 多漏洞 Web 靶标（登录/SQLi/LFI/备份/上传/IDOR/浏览器页）
- [x] OSINT/通知/SMTP 协议仿真器（真实网络协议）
- [x] 真实 MCP stdio/HTTP + ScopeSentry 形状资产工具
- [x] Docker Kali 适配器靶场（缓存镜像、网关靶标）
- [x] 真实 Chromium UI 检查脚本

### P6.2 功能点用例 — 已完成
- [x] 治理（Scope/审批/预算/幂等/证据/审计/代理/RBAC/白名单）
- [x] 内置工具链（探测/凭据/归档/SQLite/上传/验证器/沙箱）
- [x] MCP（stdio/HTTP/审批/Scope/ScopeSentry/浏览器）
- [x] 知识（Skills/Roles/KB）
- [x] 触达（OSINT/资产/通知 6 渠道/WebShell）
- [x] 工作流（模板/触发器/侧问/LLM/复测/报告/企业/清理）
- [x] 控制台（25 API/SSE/6 Tab 真浏览器）

### P6.3 执行器与报告 — 已完成
- [x] `scripts/run_usecase_suite.py` + 66 项功能矩阵 + JSON/MD 报告
- [x] 门禁开关（Docker/Browser/Enterprise）
- [x] 真实场景发现并修复 URL 适配器目标覆盖缺陷
- [x] 真实浏览器闭环发现并修复有状态 MCP stdio 会话丢失（持久客户端缓存）
- [x] 企业靶场发现并修复干净容器中 PyYAML 硬依赖（CLI 启动失败）

### P6.4 真实靶场验证 — 已完成
- [x] 企业三区 12 容器：12/12 健康，9/9 检查 PASS
- [x] CTF 六分类 Docker：6/6 解题并独立验证，审计链完整

### P6 遗留
- [ ] 真实凭证 SaaS（Shodan/FOFA/IM/邮件）出网联调需在目标企业环境执行
- [ ] 更多适配器（sqlmap/hydra/nuclei 等）按镜像可用性扩充真实用例

---

## P7 第二步：更多工具适配器与测试（2026-12-07）

### P7.1 适配器扩展 — 已完成
- [x] AD/域 7 个（impacket GetNPUsers/GetUserSPNs/rpcdump/ntlmrelayx、certipy、kerbrute、adidnsdump）
- [x] 凭据 4 个（medusa、ncrack、cewl、crunch）+ hydra 能力补全
- [x] Web 12 个（commix、xsstrike、xsser、joomscan、droopescan、cmseek、wfuzz、dirb、wapiti、hakrawler、gospider、curl/wget）
- [x] 网络/侦察 9 个；云 10 个；源码 7 个；二进制 5 个；取证 7 个；隧道 2 个；漏洞利用 1 个
- [x] 目录 78→143，0 校验错误

### P7.2 测试用例 — 已完成
- [x] `tests/test_toolpacks_expanded.py` 10 项（argv/Scope/风险/available）
- [x] 真实 Docker 用例 +8（john/hydra/sqlmap/binwalk/file·nm·ldd/curl·wget/nc/hashcat smoke）
- [x] 容器写权限修复（sandbox 属主 uid）与 john 参数修复

### P7 遗留
- [ ] impacket/certipy/kerbrute/nuclei 等镜像未内置工具需在安装镜像后补充真实容器用例
- [ ] hashcat 真实破解需带 OpenCL CPU runtime 的镜像

---

## P8 补全镜像内置工具（2026-12-08）

### P8.1 镜像工具安装 — 已完成
- [x] apt 工具组：recon/network/web/credentials/AD/forensics/binary/mobile/cloud/source
- [x] pip/gem 工具组（semgrep/checkov/prowler/scoutsuite/njsscan/bandit/oletools/volatility3/certipy/zsteg/one_gadget 等）
- [x] GitHub release：kerbrute/hadolint/tfsec/terrascan/kube-bench/osv-scanner/cloudfox/gau
- [x] 源码安装：jwt_tool/graphql-cop/checksec、KICS（Go 构建）、waybackurls；gcloud 通过厂商 apt 仓库；二进制名 shim：httpx/vol/certipy/scout/ligolo-proxy/nxc
- [x] 覆盖 141/142 个适配器二进制（99.3%）；仅 hashpump 上游不可得，文档化为可选；gcloud/waybackurls/kics 已内置

### P8.2 校验与用例 — 已完成
- [x] `scripts/verify_pentest_image.py`（构建门禁 + JSON 报告）
- [x] `tests/test_pentest_image_inventory.py`
- [x] `tests/usecases/test_uc_pentest_image.py`（5 项真实完整镜像用例）
- [x] 修复 httpx 适配器 Scope 绑定

### P8 遗留
- [ ] hashpump 上游包/仓库不可得；如需可手工编译第三方实现
- [ ] metasploit 通过 XF_PENTEST_FULL=1 可选安装（约 +600MB）

---

## P9 镜像拆分：基础版 + 完整版（2026-12-08）

### P9.1 基础版镜像 — 已完成
- [x] `docker/Dockerfile.pentest-slim`（官方 Kali rolling 基础 + 49 个常用工具）
- [x] `docker/pentest_slim_tools.txt` 必需工具 manifest
- [x] 清理文档/apt 缓存后实测 3.18GB（完整版 18.4GB，-83%）
- [x] 构建脚本 `slim|full|all` 变体 + `--profile slim` 校验门禁

### P9.2 校验与用例 — 已完成
- [x] `verify_pentest_image.py --profile slim`（49/49，100%）
- [x] `tests/test_pentest_image_inventory.py` 增加 slim 清单/体积约束
- [x] `tests/usecases/test_uc_pentest_slim.py` 4 项真实 slim 用例
- [x] runner `--pentest-slim` 支持

### P9 遗留
- [ ] 可进一步提供 micro 变体（去 john/hashcat 的 LLVM/OpenCL 依赖，约 2.5GB），如边缘场景需要

