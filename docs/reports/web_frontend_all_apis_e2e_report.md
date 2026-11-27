# XterFusion Web 前端全接口端到端验证报告

- **生成时间**：2026-11-27 19:51 (+08:00)（E2E 截图中文渲染修复后重跑）
- **被测对象**：XterFusion Web Console（React SPA + `xterfusion/web/server.py`）
- **结论**：**通过**。覆盖 `xterfusion/web/server.py` 全部 REST 路由与 CORS 预检；**95/95 项 API 断言、17/17 项 Playwright UI 步骤**全部通过，UI 无 page error / console error / 5xx；40/40 项运行中实例只读探测为此前快照（C 层）。本轮同时修复了 E2E 截图中的中文豆腐块问题并重生成全部截图。
- **附带修复**：发现并修复 2 个高危缺陷（审计链历史事件未入链、`$no_proxy` 静默绕过 MITM 代理），并验证了上一轮 Agent 的 2 个修复。

## 0. 本轮修复：E2E 截图中文显示为方框

- **根因**：Playwright 使用的 headless Chromium 自带字体中没有 CJK 字体，且部分 E2E runner 没有把 `FONTCONFIG_FILE` 传入浏览器进程，导致页面中文全部渲染成 `□`。
- **修复**：新增 `scripts/e2e_fonts.py` + `scripts/e2e_fonts.mjs`（优先复用现有 fontconfig / 系统 CJK 字体 / 已缓存 Noto Sans CJK SC，缺失时自动下载到 `.temp/e2e_fonts/`），所有 Playwright E2E 脚本在启动 Chromium 前自动调用；并对 `Page.captureScreenshot` 的偶发协议错误做 3 次重试。
- **验证**：重生成 `docs/reports/e2e_screenshots/`（6 张 Docker 3-Zone UI 截图）与 `docs/reports/e2e_screenshots_all_pages/`（16 张全页面截图），"红队多阶段演练战役 / Stage Gate 审批 / 拦截规则 / LLM 配置" 等中文均正常显示。

## 1. 验证层次

| 层次 | 内容 | 结果 |
|---|---|---|
| A. 隔离实例 API E2E | 临时 `XterFusionApp` + 全新 SQLite + RBAC 模式，真实 ExecutionBroker / verifier / SSE / 审计链 / Docker 节点 | 95/95 |
| B. Playwright UI E2E | Headless Chromium 走查 15 个侧边栏页面、任务工作台 8 个子标签、弹窗与证据抽屉（自动注入 Noto Sans CJK fontconfig，中文正常渲染） | 17/17，0 page/console/5xx 错误 |
| C. 运行中实例只读探测 | `http://127.0.0.1:8765`（`auth_mode=off`，13 任务 / 55 资产 / 336 审计事件） | 40/40 |

## 2. 覆盖范围

服务端共 **84 条 API 路由模式**：`GET 36`、`POST 32`、`PATCH 7`、`DELETE 9`；另有 `GET /`、`GET /assets/*.js` 两条静态路由和 `OPTIONS /api/*` CORS 预检。测试套件按 15 个功能组覆盖全部模式，并对部分路由验证多模式/多过滤/多导出格式。

| # | 功能组 | 关键验证点 |
|---|---|---|
| 1 | 静态 SPA 与健康检查 | SPA 入口、Vite bundle、`/api/health`（spa_built）、CORS 预检 204 |
| 2 | 认证与 4 角色 RBAC | 4 角色登录、错误口令 401、logout 令牌吊销、权限分离 403 |
| 3 | 总览 / 日志 / 审计链 | 聚合统计、审计日志流、SHA-256 链全量校验 |
| 4 | 任务生命周期 | 创建/观察/SSE/steer/run/stop/actions/findings/demo-run/删除 |
| 5 | SHA-256 证据库 | 证据读取与 `integrity_ok` |
| 6 | HTTPS MITM 录制代理 | 状态、流量、blocked 过滤、Root CA 下载 |
| 7 | 工具规范与 Git 脚本库 | 工具列表/更新、脚本提交、版本与 diff |
| 8 | 拦截规则/ACL/审批/配额/急停 | 规则 CRUD、4 种审批模式、ACL、资源策略、Kill-Switch |
| 9 | 红队战役 / Stage Gate | 创建、附加任务、跨区解锁、审批、蓝队 Hook、HTML/MD/JSON 战报 |
| 10 | 跳板节点与凭据档案 | 注册、心跳、冻结/解冻、删除、脱敏凭据 |
| 11 | 企业与资产 | 企业空间 CRUD、目标追加 |
| 12 | LLM Profile | 创建、激活+字段更新、删除 |
| 13 | Agent 配置 | 列表、创建、删除 |
| 14 | 对话会话 | 会话 CRUD、消息发送与持久化、[thinking] 回复 |
| 15 | 协同 / 测评 / XBOW | 适配器与作业、reconcile、报告、异步 M0、XBOW 目录/seed/launch 契约 |

## 3. 发现与修复

| ID | 级别 | 接口 | 问题 | 状态 |
|---|---|---|---|---|
| F1 | **高** | `GET /api/audit/verify-chain` | 336 条审计事件中仅 2 条带 SHA-256 链哈希，旧事件被校验逻辑跳过；篡改旧事件仍返回 `valid=true` | 已修复 |
| F7 | **高** | `http_probe`(HTTPS) / `GET /api/proxy/traffic` | `$no_proxy` 命中目标时 stdlib 会静默绕过 MITM 代理，导致 HTTPS 探测不解密、不落审计流量 | 已修复 |
| F2 | 中 | `PATCH /api/llm-profiles/<id>` | `is_active` 激活与字段更新互斥，字段修改被忽略 | 已验证修复 |
| F3 | 中 | `DELETE /api/tasks/<id>` | 删除任务同时删除 `audit_events`，破坏哈希链 | 已验证修复 |
| F4 | 说明 | `POST /api/xbow/tasks` | 自动化套件仅覆盖 400 校验契约；正向启动依赖 Docker | 由运行实例证据验证 |
| F5 | 说明 | `POST /api/chat/sessions/<id>/messages` | 助手回复由本地数据生成，非外部 LLM 调用 | 设计如此 |
| F6 | 说明 | 验证范围 | 运行中实例仅做只读探测，变更类用例只在隔离实例执行 | 设计如此 |

### F1 详情（本轮修复）

修复前，对真实库副本的篡改实验：

- 篡改一条**未入链**旧事件 → `valid=true`（完全不可见）
- 篡改一条**已入链**事件 → `valid=false`，`broken_at_event_id` 正确

修复：`StateStore._backfill_audit_chain()` 在启动时把历史 `entry_hash=''` 的事件按插入顺序重新链接进哈希链，并写入一条 `audit_chain_backfilled` 迁移审计事件；`verify-chain` 新增 `total_events` / `unchained_events` 字段，UI 显示 `checked/total` 覆盖率。

修复后在真实库副本上的结果：**337/337 全部入链，`unchained_events=0`，`valid=true`**。回归测试 `tests/test_audit_chain_backfill.py`（4 项）覆盖回填、幂等、篡改检测、全新库无迁移标记。

> 说明：迁移建立的是“向前”基线，迁移前的历史篡改无法追溯证明；该修复在运行中实例**下次启动**时自动生效。

### F7 详情（本轮修复）

本机环境存在 `no_proxy=localhost,127.0.0.1,::1`。`urllib` 的 `ProxyHandler.proxy_open()` 在命中 `no_proxy` 时会直接返回（不走代理），但沙箱仍把该请求当作“已走 MITM”，于是既没有代理侧解密，也没有 `proxy_traffic` 记录，而动作本身仍执行成功。

- 修复前：`test_scheme_b_https_mitm_plaintext_and_script_interception` 在默认环境稳定失败（0 条流量、`https_decrypted_count=0`），清空 `no_proxy` 后才通过。
- 修复：新增 `_ForcedProxyHandler`，在 `use_live_mitm_proxy` 时忽略 `$no_proxy`，强制经过 MITM 代理（代理即安全控制：范围校验、TLS 解密、审计记录）。
- 修复后：同一测试在默认 `no_proxy` 下通过；复现脚本记录到 `source=proxy_mitm:*`、`https_decrypted_count=1`。
- 回归测试：`tests/test_proxy_forced_routing.py`（2 项）。

> 影响面：任何把内网域名/网段写入 `no_proxy` 的环境，此前都会静默丢失这些 HTTPS 目标的解密与流量审计；修复后一律经过代理。

## 4. 说明与限制

- A 层使用临时数据目录与独立端口，不污染操作者数据；变更类操作（创建/删除、PATCH 策略、急停）只在 A 层执行。
- C 层为只读探测，包含有界 SSE 读取、OPTIONS、404 错误路径；未对 8765 执行会修改配置的 `--url` 全量套件。
- XBOW 正向链路由运行实例佐证：12 个已完成 XBOW 任务中 11 个 `flag_verified=true`、`container_stage=cleaned`。
- 对话回复是确定性的数据摘要生成，不依赖外部模型；接口本身真实读写数据库。
- 本报告是接口契约/行为 E2E，不替代压力、并发与渗透测试。

## 5. 复现

```bash
# A + B：隔离实例全接口 + Playwright 全页面
python3 scripts/e2e_all_web_apis.py --with-playwright \
  --out docs/reports/web_frontend_all_apis_e2e_report.json \
  --screenshot-dir docs/reports/e2e_screenshots_all_pages

# A：仅接口
python3 scripts/e2e_all_web_apis.py

# C：运行中实例（注意：--url 模式会执行变更类用例）
python3 scripts/e2e_all_web_apis.py --url http://127.0.0.1:8765

# 回归
python3 -m unittest tests.test_audit_chain_backfill -v
python3 -m unittest tests.test_proxy_forced_routing -v
python3 -m unittest \
  tests.test_enterprise_redblue_e2e.EnterpriseRedBlueE2ETests.test_scheme_b_https_mitm_plaintext_and_script_interception -v
python3 -m unittest \
  tests.test_enterprise_redblue_e2e.EnterpriseRedBlueE2ETests.test_all_web_frontend_apis_e2e_contract -v
```

## 6. 产物

- [JSON 报告](web_frontend_all_apis_e2e_report.json)
- [UI 截图目录](e2e_screenshots_all_pages/)（16 张，覆盖 15 页面 + 任务工作台）
- [接口测试套件](../../scripts/e2e_all_web_apis.py)
- [Playwright UI 套件](../../scripts/e2e_playwright_all_pages.mjs)
- [审计链回归测试](../../tests/test_audit_chain_backfill.py)
- [MITM 强制路由回归测试](../../tests/test_proxy_forced_routing.py)
