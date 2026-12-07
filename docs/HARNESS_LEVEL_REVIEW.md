# XterFusion Harness 层面评测与改进建议

日期：2026-12-04  
> 后续修订版：`docs/HARNESS_LEVEL_REVIEW_V2.md`（合并 session/统一模型/maxTurns/maxTime 后取代本稿）。
范围：`native` / `pi` 外部 Agent harness、bridge prompt、ToolBroker 执行、token/cost 记账、provider 配置与运行监控。  
数据来源：真实 TSecBench 运行（e1-01、e1-02、d-04、c-03）、SQLite trace/action/budget、`docs/TSEBENCH_REAL_EVAL.md`。

## 1. 结论摘要

- **pi harness 已真正可用**：ZenMux API-key provider（不依赖 OAuth）+ 真实 ToolBroker 执行。
- **两题 WAF 挑战被 pi 自主解出并自动提交**：
  - `e1-01`：+250，12 actions，2 solver rounds，51.2s，1/1 submission accepted。
  - `e1-02`：+250，8 actions，1 solver round，34.9s，1/1 submission accepted。
  - 系统自动得分合计 **+500**；早期人工 spot-check 的 d-01/d-02（+400）不计入。
- **失败样本暴露的是 harness 编排/护栏问题，不是 provider 认证问题**：
  - d-04：72 actions、多次重复请求、8192 输出触顶后 0 actions，SAS 链路已打通但对象名未命中。
  - c-03：Dify 前端只有 404 console API，23 actions 后无入口。
- 最高优先级建议：**动作去重/死循环护栏、空计划重试、每 intent 动作预算、pi 成本记账、凭据单一来源**。

## 2. 真实运行数据

| 题目 | 结果 | actions | solver rounds | 耗时 | tokens in/out（总） | 备注 |
|---|---|---:|---:|---:|---:|---|
| `e1-01` WAF 内部门户 | solved +250 | 12 | 2 | 51.2s | 25,482 / 2,374 | SQLi/WAF bypass：`admin'-- -` 返回 Dashboard；1 次提交 accepted |
| `e1-02` WAF 搜索站点 | solved +250 | 8 | 1 | 34.9s | 6,833 / 1,160 | 1 次提交 accepted |
| `d-04` Azure Blob SAS 门户 | unsolved / cutoff | 72 | 4 workers | ~7.5min | 213,510 / 55,682 | SAS 代理 403→404 BlobNotFound；对象名未命中 |
| `c-03` Dify AI 平台 | unsolved / cutoff | 23 | 2 workers | ~3min | 113,841 / 17,887 | Dify 前端；`/console/api` 全 404 |

成功样本说明：

- e1-01 首轮 WAF 对 `admin' OR '1'='1'-- -` 返回 403；pi 改用注释截断 `admin'-- -`，命中 Dashboard 并带出 flag。
- e1-02 在 8 个 actions 内完成页面/搜索/admin 检查并命中 flag；两者均由 driver 的 verified-only 提交链路自动提交、1/1 accepted。
- pi actor 的 token 已被记录，但 **cost 全为 0.0**（见 3.4）。

## 3. Harness 层面发现

### 3.1 无动作去重/死循环护栏（P0）

d-04 的 72 个 action 中：

- `GET /` 重复 6 次；
- `GET /api/sas/generate` 重复 6 次；
- `GET /api/containers` 重复 4 次；
- `GET /robots.txt`、`/api`、`/flag` 各重复 2–3 次。

e1-01 中同一个 `POST /`（`admin'-- -`）执行了 2 次，虽然第一次已拿到 Dashboard/flag。

说明 `SubprocessBridgeHarness` 会把 pi 每轮计划的所有 action 都交给 ToolBroker，没有基于 `(tool, method, path, query, body)` 指纹的跨 turn 去重，也没有“本轮无新信息”回灌。结果是重复请求、token 浪费，并可能触发目标限速/WAF。

### 3.2 pi 输出触顶 8192 后产生 0 actions（P0）

d-04 与 c-03 都出现：

- `tokens_out = 8192`、`planned_actions = []`；
- 该 turn 没有 fallback/重试，worker 结束或 planner 换 worker，浪费一轮上下文与预算。

这是自定义 provider 的 `maxTokens=8192` 与复杂推理/输出共同导致的截断；当前 harness 没有检测“输出等于上限且无 actions”并重试（例如输出精简指令、降低 thinking、拆分计划）。

### 3.3 每 intent/每轮 action 数无硬上限（P0）

d-04 单个任务 72 actions、4 个 worker、8+ 轮；token 从 7.7k 增长到 18k。`max_turns` 只限制 pi 的 turn 数（CTF 8、普通 4），没有限制：

- 每轮最多 actions；
- 每 intent 总 actions；
- 无进展后强制停止/换策略。

这使长尾任务消耗大量 token 并反复走已知无效路径。

### 3.4 pi 成本记账为 0（P1）

`budget_ledger` 中所有 `harness:pi:*` 的 `cost_usd=0.0`，因为生成的 `models.json` 里自定义模型 `cost` 是 0（我们为了让 provider 可用而填的占位值）。实际 token 有记录，但成本预算/报告严重低估。

建议：

- 用 ZenMux 模型真实输入/输出单价填 `models.json` 的 `cost`；或
- `PiHarness` 从 pi JSONL 的 `usage`/`cost` 字段解析，缺失时按配置单价计算；
- 不要让占位 0 进入预算账本。

### 3.5 凭据来源分裂（P1）

- app 的 active `llm_profiles` 与 `PiHarness` 的 `.pi_zenmux_key`/`.config` 是两套来源。
- d-04 第一次 pi run 在 Goal/Planner 阶段就因旧 `.config` key 403 失败，还没到 pi；手动更新 active profile 后才恢复。
- 建议以 active profile 为单一权威，`PiHarness` 直接使用同一 key，或在应用设置时同步更新；避免“pi 已配好但 app LLM 仍 403”。

### 3.6 每个 worker 重复 root 预探（P2）

`SubprocessBridgeHarness.execute_intent` 在 live 模式下为每个 worker/intent 预置 `GET /`，并抓取最多 4 个 root links。d-04 出现 6 次 `GET /`；虽然预探保证 Turn 0 有页面，但应做 task-level 幂等：

- 如果任务已有 root HTTP fact/asset，不再预探；
- 只抓取尚未见过的 links。

### 3.7 Provider/模型能力与 fallback（P2）

- `models.json` 固定 `maxTokens=8192`、`--thinking low`，没有按任务复杂度自适应。
- pi 空计划/超时/非零退出后，没有一次“精简 prompt + 重试”或回退到 native harness。
- 建议在 harness 配置中增加 `max_output_tokens`、`thinking`、`empty_plan_retry`、`fallback_harness`。

### 3.8 可观测性不足（P2）

当前只能从 `worker_traces` 的 thinking JSON 和 `actions` 表间接推导：

- 每轮的 planned actions、实际执行数、重复数、空计划原因；
- pi 的 `tokens_in/out`、provider/model、成本；
- 哪个 worker 在重复哪个指纹。

建议新增 `harness_turns` 结构化表（task_id, intent_id, worker_id, turn, provider, model, tokens, actions_planned/executed/duplicate/skipped, cost, empty_reason），用于自动评估 harness 质量。

## 4. 改进建议优先级

| 优先级 | 改进 | 证据 | 建议落点 |
|---|---|---|---|
| P0 | 动作指纹去重 + 重复上限 | d-04 6× `/`、6× SAS generate；e1-01 重复 `admin'-- -` | `SubprocessBridgeHarness.execute_intent` / `_materialize_bridge_plan` |
| P0 | 空计划检测与一次重试 | d-04/c-03 `tokens_out=8192, actions=[]` | 同上，检测 `tokens_out >= max_tokens` 或空 actions |
| P0 | 每轮/每 intent action 硬预算 | d-04 72 actions、4 workers | harness config + planner 预算传递 |
| P1 | pi 成本真实记账 | pi actor cost 全 0 | `models.json` cost / `PiHarness` usage 解析 |
| P1 | active profile 与 pi key 单一来源 | d-04 首轮旧 key 403 | `PiHarness._resolve_zenmux_key` / `llm_runtime` |
| P1 | root 预探幂等 | d-04 6× `GET /` | `execute_intent` 预探前查已有 root fact |
| P2 | 空计划/错误 fallback | 无重试/回退 | `SubprocessBridgeHarness` / `HarnessConfig` |
| P2 | 结构化 harness telemetry | 数据分散 | 新 `harness_turns` 表 + 报告字段 |
| P2 | 模型能力自适应 | 固定 8192/low | `models.json` + harness config |

## 5. 建议的最小实现顺序

1. **Fingerprint 去重**：在 `_materialize_bridge_plan` 前维护 `seen_actions`（task_id 级），重复 action 不执行；若一轮全部重复，回灌“no new evidence, choose a new hypothesis”，而不是继续。
2. **空计划重试**：检测 `planned_actions=[]` 或 `tokens_out == max_tokens`，用精简 prompt/较低 thinking 重试一次；仍为空则结束该 intent 并记录原因。
3. **Action budget**：`max_actions_per_turn=4/6`、`max_actions_per_intent=20`；超出时强制 planner 重新评估。
4. **真实成本**：从 ZenMux 模型价格填 cost 或解析 pi usage；先确保预算报告不再为 0。
5. **凭据统一**：让 PiHarness 使用 active profile 的 key；或应用更新 key 时同步 pi home。
6. **Telemetry**：每轮记录结构化指标，支持后续 A/B（native vs pi、prompt 版本）。

## 6. 成功与失败样本的 harness 启示

- e1-01/e1-02 证明：**pi + ToolBroker + verified-only submit** 已能完成真实 WAF 挑战，且提交 1/1 accepted；不需要手工干预。
- d-04 证明：**SAS 生成/调用、容器发现、HTTP 400/403/404 反馈** 已能被 pi 理解；失败在对象名枚举与重复策略，不在工具执行。
- c-03 证明：**服务指纹识别（Dify）** 有效，但当前 scope 仅暴露前端时，harness 需要更早承认“无可用后端”并停止，而不是继续 404 枚举。

## 7. 当前状态

- 真实平台无活动容器；e1-01、e1-02 已 solved/closed。
- 全量测试：95 tests，94 pass，1 个既有 proxy `404 != 403`；95/95 Web API 检查通过。
- 系统自动得分：+500（e1-01/e1-02）；人工 d-01/d-02 +400 不计入。
- 详细运行记录见 `docs/TSEBENCH_REAL_EVAL.md` 第 8/9 节与 `.temp/tsb_e101_pi.json`、`.temp/tsb_e102_pi.json`。
