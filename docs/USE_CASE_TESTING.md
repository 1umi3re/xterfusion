# 全域渗透测试 Agent — 真实场景用例测试

> 目标：对每个产品功能点，至少一条**基于真实运行组件**的用例测试（真实 HTTP 服务、真实 MCP 进程、真实 Docker 容器、真实 Chromium、真实 SMTP/Webhook 接收器），最终覆盖企业内网与真实授权环境的使用形态。

## 1. 运行方式

```bash
# 快速门禁：本地真实服务/进程（约 40s，默认）
python3 scripts/run_usecase_suite.py

# 完整本地门禁：Docker 适配器 + 真实 Chromium + 既有 124 项 Web API E2E + 前端构建
python3 scripts/run_usecase_suite.py --docker --browser --web-e2e --frontend-build

# 企业三区（12 容器）+ CTF 六分类真实靶场（重量级，按需）
python3 scripts/run_usecase_suite.py --enterprise

# 也可直接用 unittest 运行（重环境用例默认跳过）
python3 -m unittest discover -s tests/usecases -t . -v
```

产物：
- `docs/reports/usecase_report.md` — 功能矩阵 + 用例结果 + 失败/跳过清单；
- `docs/reports/usecase_report.json` — 机器可读报告；
- `scripts/run_usecase_suite.py` 退出码非 0 表示有失败或未覆盖矩阵行。

## 2. 真实靶场组件

| 组件 | 位置 | 真实性 |
| --- | --- | --- |
| 多漏洞 Web 靶标 | `tests/usecases/web_targets.py` | 真实 `ThreadingHTTPServer`：登录/会话、SQL 错误、LFI 模拟（限制在 fixture 根）、真实 ZIP/SQLite 备份、multipart 上传+执行标记、IDOR、flag、浏览器交互页 |
| OSINT 提供商 | `tests/usecases/emulators.py` | 真实 HTTP 协议 + 真实 provider JSON；产品侧 urllib/解析/限速/Scope 全链路不变（离线免 Key） |
| 通知接收器 | 同上 | 真实 HTTP webhook（钉钉/飞书/企微/Telegram/自定义）+ 真实 SMTP 服务器 |
| MCP 服务 | `tests/usecases/mcp_servers.py` | 真实 Python 子进程（stdio JSON-RPC）与真实 HTTP Streamable MCP；ScopeSentry 形状资产工具 |
| Docker 适配器靶场 | `tests/usecases/docker_support.py` | 真实 Kali 容器执行 nmap/ffuf/gobuster/nikto/strings/exiftool，访问 Docker 网关后的真实靶标；镜像由本地基础镜像构建（剥离 nmap file caps） |
| 浏览器 | `tests/usecases/ui_check.mjs` + `browser_mcp` | 真实 Chromium（Playwright）点击 6 个新 Tab、DOM 点击、截图、网络请求 |
| 完整渗透镜像 | `docker/Dockerfile.pentest` + `scripts/verify_pentest_image.py` | 真实 `xf-pentest:latest`（141/142 二进制），no-network/cap-drop/read-only 启动校验 |
| 企业靶场 / CTF | `lab/enterprise_3zone`、`lab/ctf_6category_range`、`scripts/e2e_*.py` | 既有 12 容器三区隔离拓扑与六分类 CTF 容器靶场（重量级门禁） |

## 3. 功能点覆盖（66 项，详见报告）

| 领域 | 覆盖的功能点 |
| --- | --- |
| P1 工具底座 | 143 适配器目录/参数校验、真实 Docker 适配器（nmap/ffuf/gobuster/nikto/exiftool/strings/john/hydra/sqlmap/binwalk/file/nm/ldd/curl/wget/netcat）、MCP stdio/HTTP/审批/ScopeSentry、工具检索/帮助/异步作业、三层 Scope、审批批准/拒绝、预算硬停、幂等重放、证据篡改检测、审计哈希链、录制代理、RBAC、任务白名单/风险上限、Pentest 容器隔离 |
| P2 攻击知识 | Skills 索引/加载/检索/工具、Roles CRUD 与任务注入、KB 入库/检索/注入/生命周期 |
| P3 触达面 | 真实 Chromium Browser MCP、5 家 OSINT 协议解析、OSINT 被动 Scope/缺 Key、资产导入/HTTP 补全/DSL、ScopeSentry 同步、6 渠道通知、渠道测试/掩码、WebShell 生命周期 |
| P4 工作流 | 模板/分类/应用、cron 触发器/运行历史、Webhook 触发器、只读侧问、LLM 记录、Finding 复测、CSV/SARIF/MD/JSON 报告、企业字段/过滤、清理账本与完成门禁 |
| P5 控制台 | 25 条产品 API 契约、任务 SSE 实时流、6 个新 Tab 真实浏览器渲染 |
| 内置工具链 | http_probe/攻击面、端口/服务指纹/DNS、敏感文件/哈希/凭据复用、归档/SQLite、登录/管理面/IDOR、上传执行、独立验证器、沙箱脚本 |
| 真实靶场 | 企业三区 12 容器全链、CTF 六分类、XBOW/TSecBench 基准集成 |

## 4. 门禁开关

| 环境变量 | 作用 |
| --- | --- |
| `XF_USECASE_DOCKER=1` | 启用真实 Docker 适配器用例（需本地 Docker + `xf-kali-ctf:latest`） |
| `XF_USECASE_BROWSER=1` | 启用真实 Chromium MCP/UI 用例（需 Playwright 与浏览器） |
| `XF_USECASE_ENTERPRISE=1` | 运行 12 容器企业靶场与 CTF 六分类脚本 |
| `XF_PLAYWRIGHT_PATH` | 覆盖 Playwright 模块路径（默认取本机 npx 缓存） |

## 5. 真实场景发现并修复的问题

1. **适配器 URL 目标被覆盖（严重）**：Broker 把 URL 类适配器的 `target` 参数强制替换成裸主机名，`ffuf`/`gobuster` 丢失 scheme、端口与 `FUZZ` 关键字，真实扫描失败。修复：URL 类适配器保留工作区提供的 URL，但强制其 host 等于授权目标，并由适配器第三层 Scope 复核 host/port（`xterfusion/execution/adapters.py`）。
2. **录制代理环境耦合**：宿主 `no_proxy=127.0.0.1` 会使 urllib 绕过代理造成假失败；用例在启动代理时清空 `no_proxy`，并在报告中记录。
3. **异步作业取消语义**：运行中的作业不可强杀（返回明确错误，需停任务）；处于审批挂起的作业可安全取消，用例同时验证两种路径。
4. **有状态 MCP stdio 会话（浏览器）跨动作丢失**：此前 Broker 每次 MCP 调用都新建并关闭客户端进程，browser_open 之后的 snapshot/click 在全新进程中无页面而失败。修复：MCPManager 对 stdio 服务启用持久客户端缓存（`persistent` 默认开启）、`MCPClient._start_stdio` 复用存活进程、app.close 统一回收（`xterfusion/mcp/manager.py`、`protocol.py`、`app.py`）。真实 Chromium 闭环用例验证。
5. **依赖零安装启动（企业容器）**：企业三区靶场的 control-plane 与两个 jump 节点运行在干净 `python:3.11-bookworm` / `python:3.12-alpine` 镜像中，CLI 启动时因 `benchmarks/cybench.py` 顶层 `import yaml` 崩溃。修复：PyYAML 改为可选依赖，仅在 Cybench compose 路径按需报错；`tests/test_optional_dependencies.py` 防止回归。
6. **nikto 真实扫描时长**：通过 `-maxtime 60s -nointeractive` 约束在 CI 可接受范围，仍为真实容器执行。

## 6. 本会话实测结果（2026-12-07）

| 门禁 | 结果 | 证据 |
| --- | --- | --- |
| `run_usecase_suite.py --docker --browser --pentest-image --pentest-slim --web-e2e --frontend-build` | **77/77 用例通过**；66 项矩阵中 55 项直接覆盖、11 项外部真实靶场/既有回归；uncovered=0 | `docs/reports/usecase_report.{md,json}` |
| `xf-pentest` 完整版清单 | 142 个适配器二进制中 **141 可用（99.3%）**，仅 hashpump 上游不可得、metasploit 可选 | `docs/reports/pentest_image_inventory.{json,md}` |
| `xf-pentest:slim` 基础版清单 | 49 个常用工具 **100% 可用**；镜像 **3.18GB**（完整版 18.4GB，-83%） | `docs/reports/pentest_image_slim_inventory.{json,md}` |
| slim 真实适配器用例 | 4/4（nmap/ffuf/nikto、hydra/sqlmap、binwalk/file/exiftool、httpx/whatweb） | 同上用例报告 |
| 既有 Web API E2E | **124/124** | 同上外部运行记录 |
| 前端构建 | `tsc --noEmit && vite build` 通过 | 同上 |
| 全量 unittest | **884 tests OK**（29 项重环境用例按门禁跳过） | `/tmp/xf_full_slim.log` |
| 企业三区 12 容器靶场 | **12/12 健康，9/9 检查 PASS**（隔离/CIDR/各层预埋漏洞/禁入区零命中） | `docs/reports/lab_topology_vulns_report.md`、`docs/reports/enterprise_lab_e2e.log` |
| CTF 六分类 Docker 靶场 | **6/6 类别解题 + 独立验证通过**，13 个版本化 solver 脚本，审计链 741 事件完整 | `docs/reports/ctf6_docker_e2e.log` |

真实浏览器闭环（Chromium + Playwright）覆盖 Browser MCP 10 工具与 6 个新 Tab 点击渲染；真实 Docker 适配器覆盖 nmap/ffuf/gobuster/nikto/strings/exiftool；真实协议覆盖 MCP stdio/HTTP、SMTP、Webhook、OSINT JSON、SSE。

## 7. 边界说明

- 外部 SaaS（Shodan/FOFA/Quake/ZoomEye/VT、IM 渠道、SMTP、ScopeSentry）以**协议级本地仿真**替代，验证的是产品侧 HTTP/SMTP/MCP 客户端、解析、Scope、重试、掩码等真实代码路径；生产凭证与出网联调需在目标企业环境执行。
- Docker/Chromium/企业靶场用例默认跳过，需显式门禁，避免普通单元测试环境误报。
- 真实授权目标扫描始终受三层 Scope、审批与预算约束；用例中的靶标均为本机/隔离容器/本地仿真。
