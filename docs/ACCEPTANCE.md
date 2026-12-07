# XterFusion 全域渗透测试 Agent — 验收报告（P1–P5）

> 日期：2026-12-07 · 分支：`feat/universal-pentest-agent`
> 参考项目（只读对照）：`/home/rusmus/AIPentest-CyberStrikeAI-af6cf75`（Apache-2.0）、`/home/rusmus/ARTEX-main`（AGPL-3.0，仅借鉴设计，未复制代码/文案）。
> `/root` 当前用户不可读，因此对照以上两个点名项目。

## 1. 目标与结论

**目标**：在保留既有治理不变量（三层 Scope、审批门、预算账本、SHA-256 证据、独立验证器、双图、审计哈希链）的前提下，把 XterFusion 扩展为可覆盖任意授权目标面的渗透测试 Agent。

**结论**：P1–P5 全部落地并通过门禁：

| 阶段 | 交付 | 提交 |
| --- | --- | --- |
| P1 工具底座 | 78 适配器、MCP 联邦、tool_search/help、PentestChannel、异步作业、代理鉴权 | `40bc8a6` |
| P2 攻击知识 | 24 Skills、13 Roles、KB/RAG、任务级角色/白名单/风险上限 | `748a10a` |
| P3 触达面 | Browser MCP、5 家 OSINT、资产导入/补全/DSL、6 渠道通知、WebShell | `04e34a5` |
| P4 工作流 | 模板/分类/触发器、侧问、LLM 记录、Finding 复测、CSV/SARIF 报告、企业字段 | `a5dc2c9` |
| P5 前端与清理治理 | 6 个新 Tab（共 23）、cleanup 账本与完成门禁 | `f2c331e` |
| P6 真实场景用例 | 60 项功能矩阵、60 条真实靶场用例、企业 12 容器 9/9、CTF 6/6 | `b38e89a` |
| P7 适配器扩展 | 适配器 78→143（+65）、扩展单元/真实 Docker 用例 | `8ad4697` |
| P8 镜像工具补全 | xf-pentest 镜像 141/142 个适配器二进制可用（99.3%）、镜像校验门禁与真实用例 | `09929c3` |
| P9 镜像拆分 | 基础版 slim 3.18GB（49 常用工具）+ 完整版 18.4GB（141/142），变体构建/校验/真实用例 | 本次提交 |

## 2. 能力清单（可核实）

| 能力 | 数量/证据 |
| --- | --- |
| 外部 CLI 适配器 | 143（`xterfusion/toolpacks/adapters/*.json`，11 类，0 校验错误）；基础版镜像 49 个常用工具 100%，完整版镜像 141/142=99.3% |
| 内置工具契约 | 45（含 9 个 META 工具、5 OSINT、5 WebShell、5 清理/作业/技能/KB） |
| MCP 传输 | stdio / streamable HTTP（JSON/SSE 响应）；工具命名 `mcp__server__tool` |
| 技能包 | 24 个原创 SKILL.md（Agent Skills 规范，索引 + 按章节加载） |
| 角色模板 | 13 个 YAML（工具白名单/技能标签/模型层级/风险上限） |
| 知识库 | 15 篇原创种子文档 + md/txt/html/json/csv 入库 + FTS5/向量 RRF |
| 通知渠道 | 6（钉钉/飞书/企微/Telegram/邮件/Webhook）+ outbox/重试/限速/SSRF |
| 资产 | CSV/JSON/ScopeSentry 导入、DNS/HTTP 补全、DSL 查询 |
| 工作流 | 5 内置模板、cron/interval/webhook/event 触发器、运行历史 |
| 前端 Tab | 23 个（新增 武器库/知识与角色/资产同步/通知/模板与触发/WebShell） |

## 2.5 P6 真实场景用例测试（企业/真实环境）

- 用例套件：`tests/usecases/`（真实 HTTP 靶标、真实 MCP 进程、真实 Docker 容器、真实 Chromium、真实 SMTP/Webhook、真实 OSINT 协议）。
- 功能矩阵：`tests/usecases/matrix.py`（66 项功能点，P1–P5 + 内置工具链 + 真实靶场）；报告 `docs/reports/usecase_report.md`。
- 执行器：`scripts/run_usecase_suite.py [--docker --browser --web-e2e --frontend-build --enterprise]`。
- 实测：完整门禁 **77/77 用例通过**，矩阵 uncovered=0；企业三区 **12/12 容器健康 + 9/9 检查 PASS**；CTF 六分类 **6/6 解题并独立验证**；全量 unittest **884 tests OK**。
- 真实场景发现并修复：URL 类适配器 target 被裸主机覆盖（ffuf/gobuster 丢 FUZZ/端口）、有状态 MCP stdio 会话跨动作丢失（浏览器）、干净容器中 PyYAML 硬依赖导致 CLI 启动失败。
- 详细说明与边界见 [USE_CASE_TESTING.md](USE_CASE_TESTING.md)。

## 3. 验证证据

以下命令均在 `/home/rusmus/xterfusion` 执行（离线可回归，除真实 Docker E2E）：

```bash
# 1) 全量单元/集成/E2E 测试（含 124 项 Web API E2E）
python3 -m unittest discover -s tests
# 结果：exit 0；884 项测试全部通过（含 P6/P7 真实场景用例；重环境用例按门禁跳过）

python3 scripts/run_usecase_suite.py --docker --browser --web-e2e --frontend-build
# 结果：77/77 用例通过，矩阵 uncovered=0；Web API E2E 124/124；前端构建通过
# 注：录制代理相关用例要求环境未设置 no_proxy 绕过（宿主 shell 若设置
#     no_proxy=127.0.0.1 会使 urllib 直连本地靶标，导致既有的 404 != 403 假失败；
#     用 `env -u no_proxy -u NO_PROXY python3 -m unittest discover -s tests` 可复现全绿）。
#     CTF reverse 用例在满载并发下偶发一次，单独/复跑通过（既有已知 flake）。

# 2) Web API E2E（脚本可独立运行）
python3 scripts/e2e_all_web_apis.py
# 结果：ALL 124/124 WEB FRONTEND API ENDPOINT CHECKS PASSED

# 3) 前端类型检查 + 构建
pnpm --dir frontend build
# 结果：tsc --noEmit + vite build 通过

# 4) 真实 Docker 适配器链路（需 docker + 本地镜像）
#    broker -> nmap 适配器 -> PentestChannel(容器) -> 结构化结果
#    实测：status=SUCCEEDED；解析出 18080/tcp open http SimpleHTTPServer

# 5) 浏览器 MCP 协议冒烟（无需 Chromium）
python3 -m unittest tests.test_browser_mcp
```

### 安全不变量回归

- 未授权执行：0（Scope 三层 + Broker 任务白名单/角色风险上限 + 执行侧复核）。
- 审计哈希链：`GET /api/audit/verify-chain` 在 E2E 删除任务后仍 100% 完整。
- 证据：每个成功动作写入 SHA-256 内容寻址证据；适配器/MCP/WebShell/OSINT 均经 Broker。
- 密钥：MCP env/headers、通知配置、OSINT Key、WebShell 口令、LLM 密钥全部掩码回显；通知目标变更需重输密钥。
- 危险能力默认：`metasploit`/`msfvenom`/`chisel`/`proxychains4` 默认 `deny`；Browser MCP/WebShell/OSINT/raw socket 默认关闭或强审批。
- 清理：写入类动作生成清理账本；`cleanup_enforced=1` 时未清理任务不能完成。

## 4. 关键文件索引

- 工具底座：[toolpacks](../xterfusion/toolpacks/)、[pentest_channel.py](../xterfusion/execution/pentest_channel.py)、[mcp](../xterfusion/mcp/)、[jobs.py](../xterfusion/execution/jobs.py)
- 知识与角色：[skills](../xterfusion/skills/)、[skillpacks](../xterfusion/skillpacks/)、[roles](../xterfusion/roles/)、[knowledge](../xterfusion/knowledge/)
- 触达面：[browser_mcp](../xterfusion/browser_mcp/)、[osint_tools.py](../xterfusion/execution/osint_tools.py)、[assets](../xterfusion/assets/)、[notify](../xterfusion/notify/)、[webshell_tools.py](../xterfusion/execution/webshell_tools.py)
- 工作流：[workflow](../xterfusion/workflow/)、[side_questions.py](../xterfusion/runtime/side_questions.py)、[llm_recording.py](../xterfusion/runtime/llm_recording.py)、[retest](../xterfusion/retest/)、[report_formats.py](../xterfusion/eval/report_formats.py)
- 治理：[cleanup.py](../xterfusion/control/cleanup.py)、[scope.py](../xterfusion/control/scope.py)、[broker.py](../xterfusion/execution/broker.py)
- 前端：[App.tsx](../frontend/src/App.tsx)、[Layout.tsx](../frontend/src/components/Layout.tsx)、[pages](../frontend/src/pages/)
- 文档：[ARCHITECTURE.md](ARCHITECTURE.md)、[PROGRESS.md](PROGRESS.md)、[TASKS.md](TASKS.md)、[THIRD_PARTY.md](THIRD_PARTY.md)

## 5. 已知边界与后续

**明确非目标（本周期未做）**：完整 C2 框架（WebShell 之外）、自更新、可视化工作流 DAG 编辑器、IM 机器人、多租户 SaaS 隔离、PDF 报告、无线硬件驱动栈。

**非阻塞遗留**：
1. 通知 digest 聚合与真实 IM/邮件联调；
2. 在线 embedding 配置 UI（当前默认离线 HashingEmbedder）；
3. 浏览器截图与证据库/发现联动；
4. 资产图企业归属（当前 `tasks.enterprise_id` 为任务维度过滤）；
5. `metasploit/msfvenom` 镜像层默认不安装（需 `XF_PENTEST_FULL=1` 构建）；
6. 适配器镜像需操作员执行 `scripts/build_pentest_image.sh`（未联网环境按可用性降级）。

> 上述均为增量优化，不影响“任意授权目标面覆盖 + 治理不变量”的核心目标达成。
