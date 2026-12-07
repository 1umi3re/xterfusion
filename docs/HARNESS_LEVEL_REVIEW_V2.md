# XterFusion Harness 评测与改进建议 v2

日期：2026-12-04  
范围：`native` / `pi` / `dsh` / `claude` 的会话模式、统一模型配置、maxTurns/maxTime、动作去重与空计划处理。  
关系：v2 合并并取代 `docs/HARNESS_LEVEL_REVIEW.md` 的旧建议；旧文档保留作历史记录。

## 0. 三个关键结论

### 0.1 其他 harness 是否使用持续 session？

**结论：当前 XterFusion 没有使用 task/intent 级持久会话；外部 harness 都是“每 turn 新建子进程”的单轮模式。**

证据（代码）：

| Harness | 当前调用 | session 状态 |
|---|---|---|
| `pi` | `xterfusion/harnesses/external.py:1608`：`pi --mode json --no-session --no-tools --thinking low ...` | **显式禁用 session** |
| `dsh` | `external.py:1784`：`dsh --profile <profile> <prompt>` | 只传 prompt；未使用 `--resume`/session |
| `claude` | `external.py:1817`：`claude -p <prompt> --output-format json` | `-p` 单次打印；未传 `--session-id`/`--continue` |
| `native` | `native.py:113`：`for step in range(ctx.max_steps)` | 仅 **单个 intent 内**的进程内循环；跨 intent/worker 不保留会话 |

`SubprocessBridgeHarness.execute_intent`（`external.py:411`）每个 turn 都重新 `build_command` + `command_runner`，即每轮一个独立进程；`observed_history` 只是 prompt 里的历史，不是模型侧会话。

**但 session 不是重复动作的唯一根因**：

- d-04 在 `observed_history` 中已有请求记录，仍重复 `GET /` 6 次、`/api/sas/generate` 6 次；
- e1-01 已拿到 Dashboard 后，同一个 `admin'-- -` POST 仍执行 2 次。

因此根因是 **“无持久会话 + 无动作指纹去重 + 无进展护栏 + 8192 输出触顶”** 的叠加，不能只改 session 一项。

### 0.2 pi 配置是否绕过统一模型层？

**是。** 当前 `PiHarness._apply_zenmux_api_provider` 直接写 `models.json`，并：

- 硬编码 `contextWindow=200000`、`maxTokens=8192`；
- 从 `.pi_zenmux_key`/`.config` 自行取 key，而不是使用 `llm_profiles` active profile；
- 生成 provider `zenmux`，与 `LLMRuntimeManager.active_profile()` / `ProfileLLMProvider` 的模型配置是两套来源。

这导致 d-04 首次 run 时 app 的 Goal/Planner 仍用旧 `.config` key 返回 403，pi 配置却已更新；两套配置漂移。

pi 官方 `models-configuration.md` 的默认值也说明当前设置偏小：`contextWindow` 默认 128000，`maxTokens` 默认 16384；当前自定义模型是 context 200000 + maxTokens 8192（比官方默认输出上限还低）。

**应增加统一适配层**：

```
llm_profiles (active profile)
  -> LLMRuntimeManager.active_profile()/resolve_secret()/build_for_profile()
  -> HarnessModelBinding (provider_format/model/base_url/key/context/max_output/thinking)
  -> HarnessProviderAdapter (native/pi/dsh/claude)
       - native: ProfileLLMProvider
       - pi: models.json + ENV key
       - dsh: profile/env
       - claude: env/model args
  -> SessionPolicy + HarnessLimits
  -> ToolBroker
```

`HarnessModelBinding` 建议字段：

```text
profile_id, provider_format, model_id, base_url, api_key (memory only),
context_window (default >= 128000), max_output_tokens (None = 不设硬上限),
thinking_mode/effort, rate limits, extra
```

原则：

- key 只通过环境变量/内存传递，不写入 `models.json`、argv、证据；
- context 默认 `max(128_000, profile.context_window_k * 1000)`；
- **移除 8192 硬编码**；单次输出不设 XterFusion 级别的硬上限；若后端/模型必须给 `maxTokens`，用模型真实能力或至少 128k context 的上界，而不是 8k；
- 所有 harness 共用同一绑定，pi 只是“翻译器”，不再自行取 key。

### 0.3 maxTurns / maxTime 现状

`HarnessConfig`（`base.py:24-25`）只有：

- `max_turns: int = 8`
- `timeout_sec: float = 60.0`（单次子进程超时）

`SubprocessBridgeHarness` 在 `max_turns` 上循环，但没有 **每 intent 总时长**；`NativeHarness` 只看 `ctx.max_steps`，没有 wall-clock deadline。driver 的 `max_runtime_sec` 是整题/整轮总时长，不是 harness/ intent 级。

因此需要新增：

- `max_turns_per_intent`
- `max_time_per_intent_sec`
- `max_actions_per_turn`
- `max_actions_per_intent`
- task 级 `max_runtime_sec` 继续由 driver 管

建议默认（可配置，不写死到业务里）：

```text
max_turns_per_intent = 8（pi/native）
max_time_per_intent_sec = 180
max_actions_per_turn = 8
max_actions_per_intent = 20
task max_runtime_sec = 600（driver 现有）
```

## 1. 真实评测证据

| 题目 | 结果 | actions | 关键 harness 现象 |
|---|---|---:|---|
| `e1-01` WAF 门户 | solved +250 | 12 | pi 2 turns；SQLi bypass；1/1 accepted；同一 POST 重复 2 次 |
| `e1-02` WAF 搜索 | solved +250 | 8 | pi 1 turn；1/1 accepted |
| `d-04` Azure SAS 门户 | unsolved/cutoff | 72 | 4 workers；`GET /` 6 次、SAS generate 6 次；turn 3/4 `tokens_out=8192, actions=0`；SAS 链路已打通 |
| `c-03` Dify 前端 | unsolved/cutoff | 23 | 2 workers；Dify 前端无 `/console/api`；turn 4 `8192, actions=0` |

- 系统自动 +500（e1-01/e1-02）；人工 d-01/d-02 +400 不计入。
- 全量测试：95 tests，94 pass，1 个既有 proxy 失败；95/95 Web API。

## 2. 合并后的改进建议

### P0-1 统一 HarnessModelBinding / ProviderAdapter

**问题**：pi 配置绕过统一模型层；context/maxTokens/key 多套来源。  
**改动**：

- 新增 `xterfusion/harnesses/model_binding.py`：
  - `HarnessModelBinding.from_profile(profile_row, secret)`
  - `context_window = max(128_000, profile.context_window_k*1000)`
  - `max_output_tokens = profile.max_output_tokens or None`
- `HarnessConfig` 增加 `model_binding`。
- `PiHarness._apply_zenmux_api_provider` 改为 `PiProviderAdapter.materialize(binding, home)`：
  - 不取 `.pi_zenmux_key`；key 由 `HarnessModelBinding` 注入 `ZENMUX_API_KEY`；
  - 写 `contextWindow`、`maxTokens` 来自 binding（无 8192）；
  - 移除 OAuth package/stale auth。
- DSH/Claude 同样通过 adapter 注入 base URL/model/key。

**验收**：同一 active profile 下 native/pi/dsh 的 model/context/base_url 一致；`models.json` 不再出现硬编码 8192；e1-01/e1-02 仍可解。

### P0-2 会话模式与 prompt delta

**问题**：外部 harness 单轮子进程；每轮把全量历史塞 prompt，既浪费 token 又无法形成模型侧连续计划。  
**改动**：

- `HarnessConfig.session_policy`：
  - `mode: "task" | "intent" | "stateless"`
  - `session_id = f"{task_id}:{intent_id}"` 或 task 级；
  - `session_dir` 放在 task sandbox。
- Pi：去掉 `--no-session`，改为 `--session-id <id> --session-dir <dir> -p <delta>`；每轮只传**新增观测**和当前目标。
- Claude：`--session-id <uuid>` 或 `--continue`；每轮 delta。
- DSH：确认 headless profile 的 resume/session 参数；不支持则显式 `stateless` + 结构化 state digest，不伪装成连续会话。
- Native：保持单 intent 内 in-process loop；跨 intent 用 graph/facts，不强行 session。
- 会话结束/失败时清理 session 文件；task 隔离。

**验收**：会话 ID 在 intent 内复用；重复动作数量下降（d-04 的 6× root/6× SAS ≤2）；上下文不因全量历史线性膨胀。

### P0-3 动作指纹去重 / 死循环护栏

**问题**：d-04 大量重复；e1-01 重复成功动作。  
**改动**：

- task 级 `seen_actions`：`(tool, method, path, query, body_hash)`。
- `_materialize_bridge_plan` 执行前过滤重复；一轮全重复时返回 no-new-evidence，planner/worker 换假设。
- 同一指纹最多执行 2 次（显式 retry 例外）；超过则强制换路径。
- root 预探幂等：已有 root fact/asset 时不再 `GET /`。

**验收**：重复指纹 ≤2；d-04 action 数明显下降；e1-01 不再重复同一 POST。

### P0-4 空计划 / 输出触顶重试

**问题**：d-04/c-03 `tokens_out=8192, planned_actions=[]`，没有重试。  
**改动**：

- 检测 `planned_actions == []` 或 `tokens_out >= max_tokens`；
- 用精简 prompt / 降低 thinking 重试一次（“只输出 1–4 个 actions JSON，不写解释”）；
- 仍为空则结束该 intent，记录 `harness_empty_plan`，不继续消耗。
- 配合 P0-1 移除 8192 上限；保留 provider 真实上限。

**验收**：空计划不再静默耗一轮；有明确 audit 事件；重试最多一次。

### P0-5 maxTurns / maxTime / action budget

**改动**：

- `HarnessLimits` 进入 `HarnessConfig`（见 0.3）。
- `SubprocessBridgeHarness` 每轮检查 deadline；单次子进程 timeout 取 `min(config.timeout_sec, remaining)`。
- `NativeHarness._execute_llm_react_loop` 与 deterministic loop 增加 wall-clock 检查。
- 达到 action/turn/time 上限时写审计事件，返回 partial result。
- CLI/Web 暴露 `--max-turns`、`--max-time-sec`、`--max-actions-per-turn`。

**验收**：d-04 不会跑 72 actions；总时长不超 cap；e1-01/e1-02 不受影响。

### P1-1 pi 成本记账

**问题**：`harness:pi` cost 全 0，因为自定义模型 `cost` 填 0。  
**改动**：从 ZenMux 模型价格或 pi usage 计算；无价格时用 0 但标记 `cost_source=unknown`，不要伪装为真实 0。

**验收**：预算报表显示 pi 成本/未知标记；总成本不再被低估。

### P1-2 凭据单一来源

**问题**：active profile 与 `.pi_zenmux_key`/`.config` 双来源，d-04 首次 403。  
**改动**：PiAdapter 只使用 `LLMRuntimeManager` active profile 的 secret；`.pi_zenmux_key` 作为显式 operator override 时才读取；启动时校验 app/pi 使用同一 profile。

**验收**：切换 active profile 后 Goal/Planner/pi 同步；不再出现 app 403 而 pi 已配置。

### P1-3 根预探幂等

每个 worker 不再重复 root 预探；已有 root fact/asset 时跳过；只抓取未见过的 links。

### P2-1 fallback / model capability / telemetry

- 空计划/超时/非零退出后，允许 fallback native 或 second model。
- `models.json` 的 context/maxTokens 来自 binding；context ≥128k；max output 不设 XterFusion 硬上限。
- 新增 `harness_turns` 结构化表：provider/model/tokens/actions planned/executed/duplicate/skipped/empty_reason/cost。
- 评估报告按 harness 维度输出 success rate、duplicate rate、empty-plan rate、cost/action。

## 3. 实现顺序

按依赖与风险排序：

### Phase 0：基线冻结

- 保留 e1-01/e1-02/d-04/c-03 当前报告作为回归基线。
- 记录 metrics：actions、duplicates、turns、tokens、cost、duration。
- 验收：可重复生成基线。

### Phase 1：统一模型配置适配层（P0-1）

1. 新增 `HarnessModelBinding` + `ProviderAdapter`。
2. 从 `LLMRuntimeManager.active_profile()` 构造 binding；context ≥128k；max_output=None/模型能力。
3. Pi adapter 替代 `_apply_zenmux_api_provider` 的硬编码；key 走 env。
4. 迁移 native/pi；DSH/Claude 先接 binding 字段。

**验收**：配置来源单一；pi 可解 e1-01；`models.json` 无 8192；active profile 与 pi 一致。

### Phase 2：limits（P0-5）

1. 增加 `HarnessLimits` 到 `HarnessConfig` 和 CLI/Web。
2. bridge/native 执行 deadline、turn/action 上限。
3. 审计事件与 partial result。

**验收**：d-04 在 cap 内停止；e1 不受影响；超限可观测。

### Phase 3：会话模式（P0-2）

1. `SessionPolicy` + session ID/dir 生命周期。
2. Pi `--session-id`；Claude `--session-id`/`--continue`；DSH 查 headless resume，不支持则 stateless。
3. prompt delta（只传新增观测）；会话清理/隔离。
4. 对比 session on/off 的重复率与 token。

**验收**：session 复用成功；重复动作明显下降；上下文增长受控。

### Phase 4：去重/根预探/空计划（P0-3/P0-4）

1. task 级 action fingerprint ledger。
2. 全重复时 no-new-evidence 回灌。
3. root 预探幂等。
4. 空计划/8192 触顶重试一次。

**验收**：d-04 重复 ≤2；空计划有 audit；e1-01 不重复 POST。

### Phase 5：成本/凭据/fallback/telemetry（P1/P2）

1. pi cost 计算/unknown 标记。
2. 凭据单源。
3. `harness_turns` 表与报告字段。
4. fallback/second model（可后置）。

### Phase 6：回归与再评测

- 单测：binding、limits、session、dedup、empty plan、cost。
- 集成：e1-01/e1-02 必须保持 solved；d-04/c-03 对比 duplicate/empty-plan 指标。
- 全量 95 tests（当前 94 pass / 1 既有 proxy）；Web 95/95。

## 4. 风险与注意事项

- **持久会话上下文膨胀**：必须用 prompt delta + context 预算；否则比单轮更贵。
- **session 隔离**：task/intent ID 防串话；清理 session 文件；不要把 key 写入 session。
- **DSH/Claude 能力差异**：不要假设都有 `--session-id`；不支持就显式 stateless，不能伪装连续。
- **max_output 无上限**：仍受 provider/model 实际限制；adapter 要处理 400/截断，不要无限放大。
- **成本**：无价格时标记 unknown，不能报 0。
- **改动顺序**：不要先做 session 而保留 8192/无去重，否则仍会重复。

## 5. 历史状态（S53 实现前）

- pi API-key provider 已工作；e1-01/e1-02 自动 +500。
- d-04/c-03 的失败可作为 Phase 3/4 的验收样本。
- 当前 `HarnessConfig` 仍是 `max_turns=8`、`timeout_sec=60`；没有 `max_time`，native 没有 deadline。
- 当前 pi `models.json` 是 200k context + 8192 maxTokens；需按 P0-1 改为统一 binding，去掉 8k。
- S53 时所有外部 harness 都是单轮；Phase 3 已在 S54 实现（见第 6 节）。


## 6. 实施状态（2026-12-04 本轮）

已实现 Phase 1/2：

### Phase 1：统一模型配置适配层

- 新增 `xterfusion/harnesses/model_binding.py`：
  - `HarnessModelBinding`，context 下限 128k，`max_output_tokens=None` 表示不设 XterFusion 硬上限。
  - key 字段 `repr=False`，`public_dict()` 不含 secret。
- `LLMRuntimeManager.harness_binding()`：从 active `llm_profiles` + `resolve_secret()` 生成 binding。
- `HarnessConfig.model_binding` 可选覆盖。
- `PiHarness`：
  - 优先使用 active binding；`.pi_zenmux_key` 仅 fallback。
  - `_apply_pi_provider` 使用 binding 的 baseUrl/model/context；移除 8192，`maxTokens = max_output_tokens or context_window`。
  - key 走 `XTERFUSION_HARNESS_API_KEY` 环境变量，不写 `models.json`/argv。
- 验证：
  - active profile binding：`context=200000`、`max_output_tokens=None`、`key_source=profile`，repr 不含 key。
  - 真实 pi：`maxTokens=200000` 下返回 `PI_BINDING_OK`。
  - ready pi home：`context=200000/maxTokens=200000/model=deepseek/deepseek-v4.1-flash`。

### Phase 2：limits

- `HarnessConfig` 新增：
  - `max_time_sec=180`
  - `max_actions_per_turn=8`
  - `max_actions_per_intent=20`
- `HarnessContext` 新增 `max_time_sec`、`max_actions_per_intent`。
- `SubprocessBridgeHarness`：
  - intent deadline；单次 command timeout 取剩余时间；
  - 每轮/每 intent action cap；审计 `harness_action_capped` / `harness_action_limit` / `harness_time_limit`。
- `NativeHarness._execute_llm_react_loop` 增加 wall-clock deadline。
- 验证：
  - 新增单测 `test_bridge_enforces_action_budget_per_turn_and_intent`：8 个动作计划在 cap=4/turn、20/intent、3/intent 下只执行 3 个（测试用 3）。
  - 真实 d-04：新 binding/limits 下从 **72 actions** 降到 22 actions；三轮 `harness_action_capped`（6/9/6 → 4；该回归用显式 4/turn 保守验证），第 6 轮 `harness_action_limit`（executed=20/max=20）；pi home 为 200k context / 200k maxTokens。
  - 全量测试：106 tests，105 pass，1 个既有 proxy 失败（S65 最终回归）。

### Phase 3：持久会话（已实现）

- `HarnessConfig.session_mode` 默认 `intent`；`HarnessContext.session_turn` 记录轮次。
- `SubprocessBridgeHarness`：
  - `session_id`（task+intent 或 task）、`session_dir`；
  - session 模式下 prompt 只传 `observed_history` 的新增 delta；首轮全量；
  - DSH `supports_session=False`，保持 stateless + 全量历史。
- Pi：
  - 移除 `--no-session`；使用 `--session-id <xf-...>` + `--session-dir .sessions`；
  - stateless 模式仍显式 `--no-session`。
- Claude：
  - 首轮 `--session-id <uuid5>`；后续 `--resume <uuid5>`。
- 真实验证：同一 pi session 第二轮准确回答第一轮记住的 `ALPHA`，证明 session 持久化生效。
- 单测：`test_pi_session_command_and_prompt_delta`、`test_claude_session_id_then_resume`。
- 尚未做：session 文件清理/滚动、task 级 session 跨 intent 复用策略、DSH headless resume 实测。

### Phase 4：去重/根预探/空计划（已实现）

- `SubprocessBridgeHarness._seen_actions`：task 级 action fingerprint（tool/target/port/params），同一指纹最多执行 2 次；
  - 覆盖 LLM plan、root preseed、supplement；
  - 审计 `harness_duplicate_action_skipped`；
  - 全重复计划会回灌“换新假设”，并重试一次；
  - 空计划（无 actions/candidate findings）重试一次，回灌明确 JSON action 指令。
- 单测：`test_bridge_deduplicates_repeated_action_fingerprint`（4 次相同 action 只执行 2 次）。
- 尚未做：task 级总 action/time 上限（当前仍 per intent）、去重计数与 action cap 的精确合并（当前 cap 按计划动作计，去重后实际执行可能更少）。

### Phase 5：部分实现（S55/S56/S57）

- **pi cost**：`HarnessModelBinding` 增加 per-million 成本字段和 `cost_source`；ZenMux `deepseek/deepseek-v4.1-flash` 使用 catalog 价格（0.075/0.3/cache 0.0015），Pi models.json 注入 cost。
  - 真实验证：pi usage 返回非零 `cost.total≈1.15e-5`，不再是 0。
- **task 级 limits**：`max_actions_per_task=60`、`max_time_per_task_sec=600`；bridge 跨 intent/worker 计数，`_task_actions` 已接入。
- **telemetry**：每 turn 写 `harness_turn` audit 事件（provider/model/session/tokens/cost/planned/completed/duplicates/task_actions）。
- **仍未完成**：
  - ~~`harness_turns` 独立 DB 表~~（S56 已实现；audit 事件保留）。
  - fallback 已实现 native fallback（单测）；second model 未实现。
  - Claude 已支持 Anthropic binding env/model（单测）；DSH 仅注入 env hints，尚未真实验证。
  - session 文件清理/滚动、Claude/DSH 真实 session 回归。
  - Phase 3/4/5 后的真实 e1-01/e1-02 回归（d-04 已做一次，未解）。

### 历史待办（S53 时；Phase 3/4 已实现）

### 历史待办（S53 时；Phase 3/4 已在 S54 实现）

- **Phase 3 会话模式**：pi `--session-id`、Claude `--session-id`/`--continue`、DSH headless session/stateless fallback；prompt delta。
- **Phase 4 去重/根预探/空计划**：task 级 fingerprint、root seed 幂等、8192 空计划重试（Phase 1 已去掉 8192，但空计划重试仍未做）。
- **Phase 5 成本/凭据/telemetry/fallback**。
- 需要把 d-04 的 22 actions 进一步降为“无重复、≤cap”，并补 task 级 action/time 上限（当前 limits 是 per intent；planner 会启动新 worker）。


## 7. S57 真实回归补充

- d-04 真实跑（Phase 3/4/5 代码）：
  - Pi session ID 稳定：`xf-task_d0b70428bbea_int_...`；
  - `harness_turns` 每轮记录 provider=`zenmux`、model、tokens、**非零 cost**、duplicates、task_actions；
  - duplicate `GET /api/containers` 被 `harness_duplicate_action_skipped` 跳过；
  - 3 个 actions 后人工 cutoff，未拿 flag；容器已关闭。
- 全量：101 tests，100 pass，1 个既有 proxy 失败。
- Claude Anthropic binding 单测通过；DSH 仍只有 env hints。


## 8. S58 fallback

- `WorkerAgent` 增加 `fallback_harness`：外部 harness 返回 0 facts/findings 时，自动切换 native fallback，并写 `harness_fallback` audit。
- `XterFusionApp` 在 active != native 时注入 native fallback。
- 单测：`test_worker_falls_back_when_external_harness_returns_no_facts`。
- 全量：102 tests，101 pass，1 个既有 proxy 失败。
- 仍未完成：DSH 真实运行、e1-01/e1-02 真实回归、session cleanup 单测、task caps 真实触发。


## 9. S59 收尾验证

- 新增单测：
  - `test_pi_cleanup_session_removes_matching_files`：Pi intent session cleanup 删除匹配文件、保留其他 session。
  - `test_bridge_enforces_task_action_limit_across_intents`：task action cap=1 跨 intent 生效，第二个 intent 0 actions。
- 全量：104 tests，103 pass，1 个既有 proxy 失败。
- DSH 现状：`~/.dsh/profiles` 只有 `web`、`acp`，没有 `headless`；`dsh --profile headless` 直接 mkdir 失败。因此 DSHHarness 仍不能真实运行，当前仅有 env hints。
- e1-01/e1-02 已 solved，无法重复计分；真实行为回归仍未做。


## 10. S60 DSH headless

- DSH 发布版自带 `headless` profile 模板，`DSH_HOME/profiles/headless` 可自动初始化。
- `DSHHarness._bootstrap_headless_profile` 写入：
  - `@deepseek-ai/dsh-base` + `@deepseek-ai/dsh-headless`；
  - `llm-pi-ai` ZenMux provider（anthropic-messages，`ZENMUX_API_KEY` 环境变量）；
  - `agent-default-model`。
- 真实调用：
  - `dsh --profile headless "Reply with exactly DSH_BOOT_OK"` → `DSH_BOOT_OK`；
  - key 未写入 profile（仅 env）。
- 单测：`test_dsh_headless_profile_uses_binding_without_key_on_disk`。
- 全量：105 tests，104 pass，1 个既有 proxy 失败。
- 仍未完成：DSH bridge 端到端（真实 JSON actions）、e1-01/e1-02 行为回归、second model。


## 11. S61 DSH bridge end-to-end

- 修复 `DSHHarness.build_env`：此前 `env.setdefault("DSH_HOME")` 被宿主 `/home/rusmus/.dsh` 覆盖，导致沙箱 headless profile 从未生效；改为强制 `DSH_HOME=<sandbox>/.dsh_home`。
- 真实 DSH bridge：
  - 本地靶标 + `DSHHarness.execute_intent`；
  - 4 turns，14 actions，14 facts，0 findings；
  - DSH 输出被正确解析为 JSON actions；无 error。
- 修复 DSH telemetry：
  - DSH 文本模式无 usage，之前伪造 `250/120 tokens + $0.002`；现在为 `0/0/0`（unknown），不伪装。
  - DSH provider/model 现在来自 active binding（zenmux / deepseek）。
- 全量：105 tests，104 pass，1 个既有 proxy 失败。
- 仍未完成：e1-01/e1-02 行为回归、second model、DSH session-id 复用。


## 12. S62 session delta cursor 修复

- 真实 e1-01 行为回归发现：session 模式 prompt delta 为空。
- 根因：`history_cursor` 在 materialize **之后**设为 `len(observed_history)`，下一轮 `observed_history[cursor:]` 永远为空。
- 修复：记录 materialize 前长度 `history_before_materialize`，materialize 后把 cursor 设为该值；下一轮 delta 才包含本轮新增观测。
- 效果（e1-01 行为回归，不提交）：
  - 修复前：5 turns、0 findings、重复 GET/POST；
  - 修复后：**1 turn、8.5s、findings=1**；
  - `harness_turn` 诊断显示 `history_len=3, prompt_history_len=3`。
- 全量：105 tests，104 pass，1 个既有 proxy 失败。
- e1-01 平台已 solved，不能重复计分；这是行为回归，不是分数。


## 13. S63 最终回归与 DSH session 结论

- `dsh --profile headless --session-id <new-id>` 返回 `session ... does not exist; omit --session-id to start a new Session`，因此 DSH 不能通过该参数创建新会话；当前 DSH 明确保持 stateless。
- session delta cursor 修复后，e1-01 行为回归：1 turn / 8.5s / finding=1（不提交）。
- 全量复跑：105 tests，104 pass；唯一失败为既有 proxy `404 != 403`。
- CTF generalization 用例在单跑/复跑通过；首次全量出现的 reverse 失败为套件内偶发，未复现。
- 剩余：second model、DSH 真正 session（需外部 session 创建机制）；e1 无法重复计分。


## 12. S64 DSH 改为 Python SDK（用户指定）

- 安装：`uv venv .venv-dsh` + `uv pip install deepseek-harness-sdk`（0.2.3a3 + runtime wheel）；`.venv-dsh/` 已加入 `.gitignore`。
- 新增 `scripts/dsh_sdk_bridge.py`：
  - 通过 `DeepSeekHarness` Python SDK 启动 `--profile sdk` runtime；
  - 首轮 `run(session_id=...)`，后续 `resume_session(session_id).run(...)`；
  - 只把 `final_response` 输出给 XterFusion bridge，key 仅走 env。
- `DSHHarness`：
  - `_resolve_binary` 指向 `.venv-dsh/bin/python`（可用 `DSH_SDK_PYTHON`/`sdk_python` 覆盖）；
  - bootstrap `sdk` profile（dsh-base + dsh-sdk-app + ZenMux patch）；
  - `build_env` 设置可写 `HOME`/`XDG_*`、`DSH_HOME`、`ZENMUX_API_KEY`；
  - `build_command` 调用 helper；`supports_session=True`，使用 base 的 session delta。
- 验证：
  - SDK 直连 `SDK_OK`；同 session 第二轮 `BETA`；跨进程 `resume_session` 也返回 `BETA`。
  - DSHHarness + SDK helper：evidence `returncode=0`，turn 0/1 返回合法 bridge JSON；本地静态页无 actions，符合预期。
  - 全量：105 tests，104 pass，1 个既有 proxy 失败；无活动容器。
- 未完成：second model；e1 行为回归（已做一次，不提交/不可计分）。


## 14. S65 收口：second model fallback + V2 状态

- `HarnessConfig.fallback_model` + `HarnessContext.model_override`：
  - Pi models.json 可注册 primary + fallback model；
  - 非 JSON/空计划/非零退出时自动切换一次并写 `harness_model_fallback`；
  - 默认空，只有显式配置才启用；unknown model 不会被硬编码。
- 单测：`test_pi_fallback_model_registered_and_selectable`。
- 全量：106 tests，105 pass，1 个既有 proxy 失败；无活动容器。
- V2 状态：
  - Phase 1 统一 binding：完成；
  - Phase 2 limits：完成；
  - Phase 3 session：Pi/Claude/DSH SDK 完成（DSH 通过 SDK session resume）；
  - Phase 4 dedup/empty plan：完成；
  - Phase 5 cost/telemetry/fallback：完成；second model 支持为可配置选项；
  - DSH 改为 Python SDK（S64）；e1 行为回归 1 turn/8.5s（不提交，平台已 solved 无法计分）。
- 已知保留项：DSH 直连 CLI 的 headless profile 仍可用于调试；生产 DSH 走 SDK。e1 无重复计分能力。
