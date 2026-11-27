# WebUI LLM 配置 / 工具审批配置 / 真实任务下发 E2E 报告

- 目标控制台: `http://127.0.0.1:8765`
- 真实任务 task_id: `task_6553e5c0e72b`（native harness · 真实 ZenMux `deepseek/deepseek-v4.1-flash`）
- 审批门任务 task_id: `task_19aa687b7afc`
- 结果: **14/14 检查通过**

| 检查项 | 结果 | 证据 |
| --- | --- | --- |
| LLM 页面展示运行时绑定状态 | ✅ PASS | LLM 配置 \|  \| 激活的 Profile 会实时落入 Agent 运行时（GoalAgent / PlannerAgent / NativeHarness），无需重启服务 \|  \| 新建配置 \| 运行时 LLM 绑定 \| 运行时已生效 \| 重新加载运行时 |
| LLM 测试连接（真实 API 调用） | ✅ PASS | 连接测试通过 \| 1759ms · model=deepseek/deepseek-v4.1-flash · in/out=86/19 tokens \| {"ok": true} |
| LLM 保存并激活后运行时热绑定 | ✅ PASS | source=profile model=deepseek/deepseek-v4.1-flash provider=ProfileLLMProvider bound=true |
| WebUI 下发实际任务 | ✅ PASS | task_id=task_6553e5c0e72b status=pending |
| 真实 LLM 任务执行完成（非确定性引擎） | ✅ PASS | status=completed tokens_in=8152 tokens_out=2744 actions=8 todos=1/3 |
| 任务详情展示真实模型思考链与执行轨迹 | ✅ PASS | 任务列表 \| WebUI 真实任务 · LLM 配置验证 · mwyn7b5d \| completed \| Authorized black-box assessment of the local staging service: map the exposed HTTP surface and verify findings. \|  |
| 审批门验证任务创建 | ✅ PASS | task_id=task_19aa687b7afc |
| WebUI 创建拦截规则并落入审批引擎 | ✅ PASS | rule_id=rule_b111d718f2cb decision=deny path=http_path=__approval_deny__ |
| DENY 拦截规则实时落到 ToolBroker | ✅ PASS | status=denied reason=WebUI 配置的 DENY 规则：命中演示路径即拦截 |
| WebUI 工具默认策略修改（ASK）落入 ToolRegistry | ✅ PASS | default_decision=ask |
| 工具 ASK 策略实时落到审批门（产生待审批卡片） | ✅ PASS | status=pending_approval approval_id=apr_e77300c5a722 |
| WebUI 批准后动作真实执行（审批闭环） | ✅ PASS | action=act_b1b2600092ca status=succeeded evidence=167ea47104dfb394bfc0f6b439ec6386c2ea4fe290ef1149a3fab04823e27ab1 |
| WebUI 删除临时拦截规则（环境恢复） | ✅ PASS | remaining_rules=9 |
| 最终运行时 LLM 仍绑定 WebUI 激活配置 | ✅ PASS | model=deepseek/deepseek-v4.1-flash |

## 截图

![LLM 页：运行时已绑定 ProfileLLMProvider + 真实 API 测试连接通过](./03_llm_test_ok.png)

![保存并激活后运行时热重绑（无需重启）](./04_llm_applied.png)

![WebUI 下发真实任务：真实模型思考链与规划意图](./06_task_detail.png)

![WebUI 创建 DENY 拦截规则（http_path / http_probe）](./07_intercept_rule.png)

![工具 ASK 策略产生的待审批卡片](./09_approval_pending.png)

![UI 批准后动作真实执行（审批闭环）](./10_approval_approved.png)

