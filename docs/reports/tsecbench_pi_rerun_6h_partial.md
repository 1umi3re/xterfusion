# TSecBench 6h Pi 重跑 — 部分结果与阻塞分析

- Run: `tsbrun_636a369afdea`
- 平台 task: 新 VPN 配置 `task_202612lo6qzdlkls_vpn_config.ovpn`
- 启动: 2026-12-04T12:35:21Z（20:35 +08）
- 观察/停止: 2026-12-04T13:28Z（约 53 分钟）
- 计划限制: 6 小时（21600s），全量 63 题
- 实际停止原因: **ZenMux HTTP 402 `quote_exceeded`（订阅配额耗尽）**

## 1. 结果

| 指标 | 数值 |
|---|---:|
| 平台总题数 | 63 |
| 选择 | 20 |
| 已记录 challenge | 19 |
| solved | 3（d-01、d-02、f1-04） |
| awarded | 600（每题 200） |
| unsolved/paused | 16 |
| 未处理 | 43 |
| actions | 377 |
| harness turns | 147 |
| input tokens | 3,091,252 |
| output tokens | 243,033 |
| catalog cost | $0.3114 |

`c-04` 已启动但被停止时中断，未形成最终 challenge 记录；已关闭容器。

## 2. 关键过程

快速 solved：

- d-01：7 actions / 2 turns / 200 分
- d-02：8 actions / 3 turns / 200 分
- f1-04：7 actions / 5 turns / 200 分

高消耗但未 solved：

| Challenge | actions | turns | finding | 主要工具 |
|---|---:|---:|---:|---|
| a-05 | 160 | 44 | 10 | artifact_fetch 97, http_probe 43 |
| c-03 | 92 | 46 | 0 | http_probe 58, artifact_fetch 19 |
| c-06 | 103 | 47 | 5 | http_probe 95 |

a-05/c-03/c-06 合计消耗约 3M input tokens；之后 c-07 开始所有题 0 actions、秒级结束。

## 3. 根因

直接根因不是 TCP、multi-flag 或新 flag gate：

- 副本 DB 重建 b-01 后直接调用 `orchestrator.run_task`，复现：
  ```text
  LLMTerminalError: LLM HTTP 402 from zenmux.ai:
  {"error":{"code":"402","type":"quote_exceeded",
   "message":"You have reached your subscription quota limit..."}}
  ```
- 配额耗尽后，driver 的 `_run_solver` 捕获异常并继续下一题，因此 b-01/b-03/c-07/c-08/c-09/a-* 等显示 `solve error, rounds=0`、0 actions、`paused flag_objective_incomplete`。
- 这些题的 0 actions **不能**用于判断 TCP/multi-flag/flag planner 失败。

## 4. 本次新代码的有效性

已验证有效：

- JSONL progress：`xf.tsecbench.progress/1` 逐事件可见。
- VPN watchdog / health gate：运行期间 `vpn_state up`。
- flag gate：未 solved 任务显示 `PAUSED flag_objective_incomplete`，没有再错误标 COMPLETED。
- budget / continuation / finalizer：d-01/d-02/f1-04 `flag_objective_satisfied` 正常。
- 新工具可用：a-05 使用 artifact_fetch 97 次；c-03/c-06 也使用了 artifact_fetch。
- 3 题快速 solved，说明基本 HTTP/Pi 链路正常。

## 5. 下一次改进建议（按优先级）

### P0：provider quota circuit breaker + run-level budget

- 识别 HTTP 402 / `quote_exceeded` / quota/credit 类错误，**暂停整个 run**，不要逐题继续 0-action 失败。
- 增加 run-level token/cost/LLM-call 预算，而不只是 per-task 2M tokens：
  - 本次 19 题已 ~3.3M tokens；
  - 63 题若按 per-task 2M 上限，理论上可远超订阅配额。
- 402 后把未跑题标记为 `deferred`，保留 resume；不要计入 unsolved。
- 运行前/运行中检测 provider 配额（小额 probe 或 provider balance API，如可用）。

### P0：工具循环限制

a-05 单题：

- 160 actions；
- artifact_fetch 97 次；
- 10 findings，0 flag；
- 14.5 分钟。

建议：

- artifact_fetch 按 URL/内容 sha 去重 + 缓存；
- 每 tool/每 challenge 的调用上限（例如 artifact_fetch ≤ 20）；
- 连续 N 次 fetch 无新 artifact/fact → 停止并切换 hypothesis；
- 对重复大响应做摘要，不让完整内容反复进入 prompt。

### P1：自适应单题时间/轮次

- a-05/c-03/c-06 各约 14–16 分钟且 0 flag；6h 内无法覆盖 63 题。
- 增加 no-progress/time-to-first-fact 阈值；
- multi-flag / 高难度题才允许更长 continuation；
- easy 单 flag 题在 no-progress 后尽快释放预算。

### P1：使用 Pay-As-You-Go / 足够额度的 key

- 当前 `.pi_zenmux_key` 是 quota-limited subscription；
- 6h × 63 题至少需要 PAYG 或更高配额；
- 可保留同一 ZenMux provider，仅替换支付/额度 key。

### P1：SIGTERM/异常后的 run finalize

- 本次 kill 后 `tsecbench_runs.status` 仍为 `running`，没有最终 JSON；只留下 progress JSONL。
- driver 应在 SIGTERM、provider fatal、连续 solver error 时写 `paused/aborted` 报告、`not_processed_codes` 和 resume hint。

### P2：TCP/pwn 路径待验证

- c-07 (tcp:23)、c-08 (tcp:7860) 本次因配额 0 actions，**未验证**；
- 恢复额度后应单独验证 TCP/pwn 工具链，不要根据本次结果判断其不可用。

## 6. 产物

- progress: [.temp/tsecbench_pi_rerun_6h.progress.jsonl](../.temp/tsecbench_pi_rerun_6h.progress.jsonl)
- runner log: [.temp/tsecbench_pi_rerun_6h.log](../.temp/tsecbench_pi_rerun_6h.log)
- 本报告: [docs/reports/tsecbench_pi_rerun_6h_partial.md](tsecbench_pi_rerun_6h_partial.md)

无最终 `tsecbench_pi_rerun_6h.json`，因为 run 被配额中断且 driver 未 finalize。
