# Web 控制台全 Tab 真实功能 E2E 报告

- 目标控制台: `http://127.0.0.1:8765`（真实运行中的 8765 实例）
- 本轮 runId: `mwyp7a7o`
- 结果: **30/30 检查通过**（覆盖 15 个导航 Tab 的真实状态变更）

## 覆盖范围（每个 Tab 至少一项真实状态变更断言）

| # | Tab | 真实效果验证 | 结果 |
| --- | --- | --- | --- |
| 1 | 仪表盘 | 全局 KPI/活动流由真实 DB 聚合渲染 | ✅ |
| 2 | 演练战役 | UI 创建战役 → 申请 Stage Gate → 批准并推进阶段 | ✅ |
| 3 | 对话 | 真实 LLM 回复，持久化 model/tokens/thinking 并引用真实任务/证据 | ✅ |
| 4 | 任务 | 人工转向落库 → 真实 LLM 编排（tokens/actions>0）→ 独立验证发现 → UI 下载确定性报告 | ✅ |
| 5 | 发现 | 跨任务发现列表 + 搜索 + SHA-256 证据回放抽屉 | ✅ |
| 6 | 流量 | 录制代理暂停/恢复真实生效 | ✅ |
| 7 | 资产 | UI 建企业/删除企业，落库与删除均校验 | ✅ |
| 8 | LLM | 真实连通性测试 + 运行时绑定检查 | ✅ |
| 9 | Agent | UI 修改 Worker 工具白名单 → 真实 NativeHarness 拦截并审计 → 恢复默认；创建自定义对话 Agent | ✅ |
| 10 | 工具 & 脚本库 | UI 改工具默认策略 ASK；UI 写受控脚本并提交 Git 版本（含版本列表） | ✅ |
| 11 | 跳板节点 | UI 注册节点 → 心跳探活真实调用 → 冻结开关落库 | ✅ |
| 12 | 拦截规则 | UI 创建 DENY 规则 → 保存四维资源配额 → UI 删除规则 | ✅ |
| 13 | 审批记录 | 审批中心加载真实审批数据 | ✅ |
| 14 | 日志 | 审计日志包含本轮真实 Agent 配置事件 | ✅ |
| 15 | 测评与协同 | 真实运行 Release Gate 套件并产出报告 | ✅ |

## 逐项检查明细

| 检查项 | 结果 | 证据 |
| --- | --- | --- |
| 仪表盘：全局 KPI/活动流真实渲染 | ✅ PASS | 仪表盘 \|  \| 全局多任务态势、XBOW 靶场验证成果、资产覆盖与实时 Agent 活动流 \|  \| 启动 XBOW 靶场任务 \| 新建任务 \| 任务 \| 23 \| 0 运行中 \| · \| 0 暂停 \| · \| 21 完成 \| 发现 \| 44 \| 22 高危 \| 22 中危 \| 0 低危 \| 资产 \| 92 \| 2  |
| 演练战役：UI 创建战役落到数据库 | ✅ PASS | campaign_id=cmp_5d3348445936 status=active |
| 演练战役：Stage Gate 申请→批准并推进阶段 | ✅ PASS | gate=approved stage=stage_1_recon->stage_3_internal_pivot |
| 对话：真实 LLM 回复并持久化模型/tokens | ✅ PASS | model=deepseek/deepseek-v4.1-flash tokens=3420/1979 chars=2325 |
| 任务：预置待编排任务 | ✅ PASS | task_id=task_88618fbca6e8 |
| 任务：人工转向提示落库（Planner 下一轮消费） | ✅ PASS | hints=1 |
| 任务：真实 LLM 编排执行完成（tokens/actions>0） | ✅ PASS | status=completed tokens=16533/4888 actions=16 findings=1 |
| 任务：动作证据 + 独立验证发现落库（供发现/报告使用） | ✅ PASS | evidence=c730bc999a11 finding=fin_e35c34a5fd5d verdict=verified |
| 任务：UI 下载确定性 Markdown 报告（含证据/审计链） | ✅ PASS | file=task_report_mwyp7a7o.md chars=5461 |
| 发现：跨任务发现列表与搜索可用 | ✅ PASS | rows=46 |
| 发现：证据回放抽屉展示 SHA-256 内容 | ✅ PASS | SHA-256 Evidence Replay \| CONTENT-ADDRESSED ARTIFACTS (1) \| sha256:c730bc999a11… \| SHA-256 Integrity Verif |
| 流量：录制代理暂停/恢复真实生效 | ✅ PASS | recording_enabled=true |
| 资产：UI 新建企业资产空间落库 | ✅ PASS | enterprise_id=ent_55bdcb792806 targets=127.0.0.1,corp.local |
| 资产：UI 删除企业资产空间 | ✅ PASS | remaining=2 |
| LLM：真实连通性测试 + 运行时绑定 | ✅ PASS | model=deepseek/deepseek-v4.1-flash source=profile |
| Agent：UI 修改 Worker 工具白名单实时落库 | ✅ PASS | worker_tools=["port_check"] runtime=NativeHarness ReAct + 工具白名单（运行时生效） |
| Agent：工具白名单在 NativeHarness 运行时真实拦截并审计 | ✅ PASS | task=completed blocked_events=2 reason=工具 'http_probe' 不在 Agent「worker」的白名单 ['port_check'] 内；请在 Web 控制台「Agent」页调整绑定工具。 |
| Agent：恢复默认提示词/白名单生效 | ✅ PASS | worker_tools=["*"] |
| Agent：UI 创建自定义对话 Agent | ✅ PASS | agent_id=agt_42b1f162932e tools=["http_probe","repo_inspect"] |
| 工具：UI 修改工具默认策略为 ASK | ✅ PASS | dns_enum=ask |
| 工具：UI 写入受控脚本并入库 Git 版本 | ✅ PASS | script_id=scr_20949471b8c8 versions=1 |
| 跳板节点：UI 注册节点落库 | ✅ PASS | node_id=e2e-alltabs-node-mwyp7a7o |
| 跳板节点：心跳探活真实调用远端端点 | ✅ PASS | status=offline |
| 跳板节点：冻结开关落库生效 | ✅ PASS | frozen=true |
| 拦截规则：UI 创建 DENY 规则落库 | ✅ PASS | rule_id=rule_470e3af9849d |
| 拦截规则：四维资源配额保存并实时生效 | ✅ PASS | max_http_rps=25 |
| 拦截规则：UI 删除规则真实生效 | ✅ PASS | remaining=9 |
| 审批记录：审批中心可加载 | ✅ PASS | approvals=1 |
| 日志：审计日志包含本轮真实 Agent 配置事件 | ✅ PASS | logs=250 |
| 测评与协同：真实运行 Release Gate 套件并产出报告 | ✅ PASS | job=completed reports=5 |

## 截图

### 仪表盘真实 KPI
![仪表盘真实 KPI](./01_dashboard.png)

### 演练战役 + Stage Gate 审批通过
![演练战役 + Stage Gate 审批通过](./02_campaigns.png)

### 对话：真实 LLM 基于实时任务/发现/证据回答（含 token 统计）
![对话：真实 LLM 基于实时任务/发现/证据回答（含 token 统计）](./03_chat.png)

### 任务：UI 下载确定性 Markdown 报告
![任务：UI 下载确定性 Markdown 报告](./04_task_report.png)

### 发现：SHA-256 证据回放
![发现：SHA-256 证据回放](./05_findings.png)

### 流量：录制代理开关
![流量：录制代理开关](./06_traffic.png)

### 资产：企业空间 CRUD
![资产：企业空间 CRUD](./07_assets.png)

### LLM：真实连通性测试
![LLM：真实连通性测试](./08_llm.png)

### Agent：运行时提示词/工具白名单编辑
![Agent：运行时提示词/工具白名单编辑](./09_agents.png)

### 工具：策略与 Git 脚本版本
![工具：策略与 Git 脚本版本](./10_tools_scripts.png)

### 跳板节点：注册/心跳/冻结
![跳板节点：注册/心跳/冻结](./11_nodes.png)

### 拦截规则：规则与资源配额
![拦截规则：规则与资源配额](./12_intercept_rules.png)

### 审批记录
![审批记录](./13_approvals.png)

### 日志
![日志](./14_logs.png)

### 测评与协同：Release Gate 实跑
![测评与协同：Release Gate 实跑](./15_benchmarks.png)

> 测试脚本: `scripts/e2e_webui_all_tabs.mjs`；运行方式：`node scripts/e2e_webui_all_tabs.mjs http://127.0.0.1:8765 <shotsDir> 8099`。
> 同轮配套脚本: `scripts/e2e_webui_llm_approval_task.mjs`（LLM/审批/任务下发 14/14）。
