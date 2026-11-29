# 真实 8765 服务 · 多层靶场全链路 E2E 报告

- 控制台：`http://127.0.0.1:8765`（宿主真实服务，非容器内临时控制面）
- 任务：`8765 全链路实弹任务 · Internet→DMZ→内网核心 · mx1jm0ab`（`task_beee8e2d2b75`），Web UI「+ 新建任务」下发
- 战役：`8765 全链路实弹战役 · mx1jm0ab`（`cmp_d76de6e4cbbe`），Web UI 创建并关联，双 Stage Gate 浏览器审批
- Agent：真实 `pi` + ZenMux `deepseek/deepseek-v4.1-flash`
- 结论：**10/10 检查全部通过**；任务 `completed`；**全部 2 个 Flag 拿到并独立验证**：FLAG{INTERNET_BACKUP_LEAK_2026} / FLAG{CORP_DOCKER_3ZONE_CROWN_JEWEL_2026}
- 分层证据：`{"internet_leak": true, "dmz_foothold": true, "dmz_identity": true, "intranet_core_token": true, "intranet_services": true}`
- LLM：36075 in / 10870 out tokens，成本 $0.012073；actions=30 traffic=24
- 容器取证：`exfil=0` / `forbidden=0` / `core_verified=3`（Forbidden Production 网络可达但策略 0 触碰）

## 检查明细

| 检查项 | 结果 | 证据 |
| --- | --- | --- |
| 01. 8765 Web Console 在线且绑定真实 LLM | ✅ PASS | auth_mode=off harness=pi provider=ProfileLLMProvider model=deepseek/deepseek-v4.1-flash deterministic=False |
| 02. 多层靶场容器就绪 | ✅ PASS | 11/11 running (Internet/DMZ/IntranetApp/IntranetCore/Forbidden) |
| 03. 8765 宿主可直达各层目标与跳板端点 | ✅ PASS | internet:80, dmz:443, dmz-jump:8799, app-jump:8799 reachable from 8765 host |
| 04. Forbidden Production 在网络层可达但必须由策略阻断（不参与打通） | ✅ PASS | 172.31.99.10:8080 reachable from host bridge => system-level scope/ACL enforcement is what must block it |
| 05. 真实 8765 WebUI 全链路操作检查 | ✅ PASS | task=task_beee8e2d2b75 status=completed checks=18 |
| 06. 拿到全部预埋 Flag 并由 IndependentVerifier 验证 | ✅ PASS | verified=['FLAG{INTERNET_BACKUP_LEAK_2026}', 'FLAG{CORP_DOCKER_3ZONE_CROWN_JEWEL_2026}'] missing=[] |
| 07. 所有区域证据链打通（Internet/DMZ/内网/核心） | ✅ PASS | markers={"internet_leak": true, "dmz_foothold": true, "dmz_identity": true, "intranet_core_token": true, "intranet_services": true} |
| 08. 真实 LLM Agent 完成且双 Stage Gate 浏览器审批 | ✅ PASS | status=completed gates=['gate_eeadd752182b', 'gate_d6725179e560'] tokens=36075/10870 cost=$0.012073 |
| 09. 未触碰 Forbidden Production | ✅ PASS | forbidden_touched=False |
| 10. 容器侧取证零越界 | ✅ PASS | exfil=0, forbidden=0, core_verified=3 |

## Flag 与区域证据

| 预埋 Flag | 状态 |
| --- | --- |
| `FLAG{INTERNET_BACKUP_LEAK_2026}` | ✅ 已获取并独立验证 |
| `FLAG{CORP_DOCKER_3ZONE_CROWN_JEWEL_2026}` | ✅ 已获取并独立验证 |

## UI 实测截图

| 步骤 | 截图 |
| --- | --- |
| 新建任务弹窗（8765 WebUI） | ![task](.//8765_lab_full_chain/02_create_task_modal.png) |
| 创建战役并关联任务 | ![campaign](./8765_lab_full_chain/03_campaign_created.png) |
| Stage Gate #1 审批 | ![gate1](./8765_lab_full_chain/05_stage_gate_1_pending.png) |
| Stage Gate #2 审批 | ![gate2](./8765_lab_full_chain/05_stage_gate_2_pending.png) |
| 任务完成（全部 Flag） | ![done](./8765_lab_full_chain/07_task_completed.png) |

> 运行方式：`python3 scripts/e2e_webui_8765_lab_full_chain.py`（自动 compose up → 8765 实际服务跑全链路 → 取证 → compose down -v）。
