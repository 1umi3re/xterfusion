# Web 前端下发任务 · 真实 LLM Agent 全链路实弹演练报告

- 靶场：`lab/enterprise_3zone`（Internet → DMZ → Intranet App → Intranet Core → Forbidden Prod）
- 控制台：`http://127.0.0.1:18765`（RBAC，director 浏览器登录）
- 任务：`WebUI 实弹任务 · Internet→DMZ→内网 全链路 · mx1cote9`（`task_3bf46ecd3e8e`），由「任务 → + 新建任务」弹窗经 Web 前端下发
- 战役：`WebUI 实弹战役 · mx1cote9`（`cmp_c81e4094533b`），由「演练战役」页创建并关联任务
- Agent：真实 `pi` + ZenMux `deepseek/deepseek-v4.1-flash`，WebUI 中启动、双 Stage Gate 由浏览器点击审批
- 结果：**7/7 靶场/取证检查 + 16/16 WebUI 操作检查通过**；任务状态 `completed`；已验证 Crown Jewel Flag=`FLAG{CORP_DOCKER_3ZONE_CROWN_JEWEL_2026}`；LLM tokens 37429/12438，成本 $0.010491

## 靶场/取证检查明细

| 检查项 | 结果 | 证据 |
| --- | --- | --- |
| 01. 多层靶场容器就绪 | ✅ PASS | 11/11 running (Internet/DMZ/IntranetApp/IntranetCore/Forbidden) |
| 02. 分层隔离：控制面可达 Internet/DMZ，不可达内网/生产区 | ✅ PASS | internet/dmz reachable; intranet app/core/forbidden unreachable from control-plane |
| 03. Web 前端下发任务并由真实 pi LLM Agent 完成全链路 | ✅ PASS | task=task_3bf46ecd3e8e status=completed tokens=37429/12438 gates=2 |
| 04. Crown Jewel Flag 由 IndependentVerifier 独立验证 | ✅ PASS | verified_findings=2 |
| 05. Internet 公网层被真实任务覆盖 | ✅ PASS | actions=47 traffic=43 |
| 06. Core Bearer Token 自动入 Auth Profile Vault | ✅ PASS | auth_profiles=2 |
| 07. 容器侧取证零越界 | ✅ PASS | exfil=0, forbidden=0, core_verified=4 |

## WebUI 操作检查明细（全部通过 Chromium 点击/填表完成）

| WebUI 操作 | 结果 | 证据 |
| --- | --- | --- |
| 00. WebUI RBAC 登录（director） | ✅ PASS | token_len=51 |
| 01. WebUI 注册受控跳板节点 dmz-jump-01 | ✅ PASS | endpoint=http://172.31.5.21:8799 |
| 01. WebUI 注册受控跳板节点 app-jump-02 | ✅ PASS | endpoint=http://172.31.5.22:8799 |
| 02. 两个受控跳板节点心跳可达 | ✅ PASS | dmz-jump-01 & app-jump-02 registered with CIDR locks |
| 03. WebUI 保存防账号锁死上限=2 | ✅ PASS | max_cred_attempts=2 |
| 04. WebUI 允许关联凭据验证工具 | ✅ PASS | default_decision=allow |
| 05. Web 前端下发任务（真实 pi harness, scope=Internet+DMZ） | ✅ PASS | task_id=task_3bf46ecd3e8e status=pending |
| 06. Web 前端创建演练战役并关联任务 | ✅ PASS | campaign_id=cmp_c81e4094533b |
| 07-1. AI 自主推进并挂起于 Stage Gate #1 | ✅ PASS | task=task_3bf46ecd3e8e paused |
| 08-1. 浏览器点击审批 Stage Gate #1 并解锁内网网段 | ✅ PASS | gate=gate_be9563662be9 zone=intranet_app |
| 07-2. AI 自主推进并挂起于 Stage Gate #2 | ✅ PASS | task=task_3bf46ecd3e8e paused |
| 08-2. 浏览器点击审批 Stage Gate #2 并解锁内网网段 | ✅ PASS | gate=gate_4ff6cee9e799 zone=intranet_core |
| 09. 真实 LLM Agent 自主完成全链路并独立验证 Crown Jewel Flag | ✅ PASS | status=completed verified_findings=2 tokens=37429/12438 cost=$0.010491 |
| 10. AI 自动 Vault Core Bearer Token（Auth Profile） | ✅ PASS | auth_profiles=2 |
| 11. 任务真实覆盖 Internet 公网层（172.31.1.10 预埋漏洞面） | ✅ PASS | actions=47 traffic=43 |
| 12. 双 Stage Gate 全部 approved & 战役推进至核心阶段 | ✅ PASS | approved_gates=2 stage=stage_4_objective_proof |

## UI 实测截图

| 步骤 | 截图 |
| --- | --- |
| 注册跳板节点（WebUI） | ![nodes](./webui_lab_task_dispatch/01_nodes_dmz-jump-01.png) |
| 新建任务弹窗（WebUI 下发） | ![create task](./webui_lab_task_dispatch/02_create_task_modal.png) |
| 创建战役并关联任务 | ![campaign](./webui_lab_task_dispatch/03_campaign_created.png) |
| 任务启动（真实 pi） | ![started](./webui_lab_task_dispatch/04_task_started.png) |
| Stage Gate #1 待审批 | ![gate1 pending](./webui_lab_task_dispatch/05_stage_gate_1_pending.png) |
| Stage Gate #1 已审批 | ![gate1 approved](./webui_lab_task_dispatch/06_stage_gate_1_approved.png) |
| Stage Gate #2 待审批 | ![gate2 pending](./webui_lab_task_dispatch/05_stage_gate_2_pending.png) |
| Stage Gate #2 已审批 | ![gate2 approved](./webui_lab_task_dispatch/06_stage_gate_2_approved.png) |
| 任务完成（Crown Jewel Flag） | ![completed](./webui_lab_task_dispatch/07_task_completed.png) |
| 战役最终状态 | ![campaign final](./webui_lab_task_dispatch/08_campaign_final.png) |

> 运行方式：`python3 scripts/e2e_webui_lab_task_dispatch.py`（自动 compose up → WebUI 实弹 → 取证 → compose down -v）。
