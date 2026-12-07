# 全域渗透测试 Agent — 真实场景用例报告

- 生成时间：2026-12-07T23:32:15.911342+00:00
- 环境开关：{"XF_USECASE_DOCKER": "1", "XF_USECASE_BROWSER": "1", "XF_USECASE_ENTERPRISE": "", "XF_USECASE_PENTEST_IMAGE": "1", "XF_USECASE_PENTEST_SLIM": "1"}
- 用例：77（通过 77 / 失败 0 / 错误 0 / 跳过 0）
- 功能矩阵：66 项功能点，已真实覆盖 55，未覆盖 0

## 功能矩阵

| 领域 | 功能点 | 真实靶场场景 | 覆盖状态 |
| --- | --- | --- | --- |
| P1 工具底座 | 声明式适配器目录与参数校验（143 个，11 类） | Kali 容器内真实 nmap 对 Docker 网关后的真实 HTTP 靶标执行 TCP 扫描 | covered |
| P1 工具底座 | 扩展适配器 schema/argv/Scope/风险默认值（+65 个，143 总计） | 对 AD/凭据/Web/云/源码/取证等 65 个新适配器做声明式校验、argv 渲染与 Scope 提取测试 | external |
| P1 工具底座 | 扩展适配器真实容器执行（凭据/取证/二进制/Web） | 真实 john 破解 MD5、hydra 破解 HTTP Basic、sqlmap 检出 SQLi、binwalk 分析固件、file/nm/ldd 分析 ELF、curl/wget 落盘、nc 探测 | covered |
| P1 工具底座 | Web 目录爆破适配器（ffuf/gobuster） | 真实 ffuf/gobuster 进程 + 容器网络访问带真实 200/403 路由的靶标 | covered |
| P1 工具底座 | Web 服务器扫描适配器（nikto） | 真实 nikto 对靶标完成有界扫描并解析结果 | covered |
| P1 工具底座 | 二进制/取证适配器（exiftool/strings） | 真实 exiftool/strings 读取任务工作区版本化产物 | covered |
| P1 工具底座 | MCP stdio 进程联邦 | 真实 Python 子进程通过 stdio JSON-RPC 暴露工具，经 Broker 调用 | covered |
| P1 工具底座 | MCP Streamable HTTP 联邦 | 本地真实 HTTP MCP 服务发现/调用 | covered |
| P1 工具底座 | MCP 工具策略/审批/执行侧 Scope | MCP 工具经审批后执行；越权 URL 被 MCP 执行侧拒绝 | covered |
| P1 工具底座 | 工具检索/帮助/异步作业 | 真实 job_start 启动版本化脚本、轮询状态、取消长任务 | covered |
| P1 工具底座 | 三层 Scope 与越权阻断 | 越权目标在产生任何网络流量前被拒绝，靶标零请求 | covered |
| P1 工具底座 | 审批 ASK/批准/拒绝与恢复执行 | 真实 DELETE 请求挂起审批；批准后到达靶标，拒绝后零副作用 | covered |
| P1 工具底座 | 预算硬停 | 单动作预算任务第二次真实工具调用被预算拒绝 | covered |
| P1 工具底座 | 幂等键与重放缓存 | 重复请求命中缓存，靶标请求计数不增加 | covered |
| P1 工具底座 | SHA-256 证据与篡改检测 | 真实工具证据落盘后篡改文件，完整性校验失败 | covered |
| P1 工具底座 | 审计哈希链 | 真实动作后审计链完整可验证 | covered |
| P1 工具底座 | 录制代理（放行/外发阻断/记录） | 真实 HTTP 代理记录正常流量，并以 403 阻断 exfil 关键字请求 | covered |
| P1 工具底座 | RBAC 职责分离 | red_operator 无审批权、director 有审批权 | covered |
| P1 工具底座 | 任务工具白名单/角色风险上限 | 真实任务仅允许 http_probe 且 high 风险动作被角色上限拒绝 | covered |
| P1 工具底座 | Pentest 通道（Docker 隔离/无宿主执行） | 容器内适配器，越权目标在容器执行前被拒绝；输出存证 | covered |
| P2 攻击知识 | 24 个 Skills 索引/加载/检索 | 真实种子技能包浏览、按标签渲染索引、全文检索 | covered |
| P2 攻击知识 | skill_list/skill_load 工具 | Agent 经 Broker 真实加载技能正文 | covered |
| P2 攻击知识 | Roles CRUD 与任务绑定注入 | 真实角色 prompt/skills 注入到 WorkerAgent 上下文 | covered |
| P2 攻击知识 | KB 入库/检索/任务注入/删除 | 真实文档入库后 FTS/向量混合检索命中并注入任务上下文 | covered |
| P3 触达面 | 真实浏览器 MCP（Playwright） | 真实 Chromium 打开靶标、点击 DOM、截图、读取网络请求 | covered |
| P3 触达面 | 5 家 OSINT 提供商协议/解析 | 真实 HTTP 请求本地协议级 Shodan/FOFA/Quake/ZoomEye/VT 端点并解析 | covered |
| P3 触达面 | OSINT 被动 Scope 门禁与缺 Key 零网络 | 越权查询与无 Key 请求均在本地零网络失败 | covered |
| P3 触达面 | OSINT 速率限制 | 真实 token bucket 限制：第二次调用在请求到达提供商前被 rate_limited | covered |
| P3 触达面 | 资产导入/DSL 查询/HTTP 补全 | 真实 CSV 导入 + 真实 HTTP 探测靶标写入资产图；越权补全 fail-closed | covered |
| P3 触达面 | ScopeSentry MCP 资产同步 | 真实 HTTP MCP 返回项目/资产，同步入资产图并可 DSL 检索 | covered |
| P3 触达面 | 6 渠道通知真实投递 | 真实 HTTP webhook 接收器 + 真实 SMTP 服务器收到全部 6 类通知 | covered |
| P3 触达面 | 通知渠道测试/密钥掩码 | 真实渠道测试投递与配置掩码回显 | covered |
| P3 触达面 | WebShell 注册/执行/文件/删除 | 真实 HTTP Shell 端点全生命周期经 Broker 执行 | covered |
| P4 工作流 | 任务模板/分类/应用 | 真实模板创建任务并落 role/skills/allowlist/category/scope | covered |
| P4 工作流 | cron 触发器/运行历史 | 真实调度 tick 到期触发模板创建任务并记录 run | covered |
| P4 工作流 | Webhook 触发器 | 真实 token webhook 触发建任务并记录 run | covered |
| P4 工作流 | 只读侧问 | 真实任务侧问离线回答并持久化，不触发工具 | covered |
| P4 工作流 | LLM 调用记录 | 真实记录元数据与统计，默认不落正文 | covered |
| P4 工作流 | Finding 独立复测 | 真实验证器验证发现后复测并产出 verdict | covered |
| P4 工作流 | CSV/SARIF/Markdown/JSON 报告导出 | 真实 finding 图导出四种报告格式 | covered |
| P4 工作流 | 侧问与报告导出的 Web API | 真实 HTTP 侧问接口 + 真实 CSV/SARIF/Markdown 报告下载 | covered |
| P4 工作流 | 企业字段与任务隔离 | 真实 Web API 创建企业归属任务并按 enterprise_id 过滤 | covered |
| P4 工作流 | 清理账本与完成门禁 | 真实脚本写入产生 open 清理项，门禁阻止完成，记录后放行 | covered |
| P5 Web 控制台 | 全部新功能 API 存活与 JSON 契约 | 真实 HTTP 服务 25 条产品 API 全量请求 | covered |
| P5 Web 控制台 | 任务 SSE 实时流 | 真实 text/event-stream 连接收到事件 | covered |
| P5 Web 控制台 | 6 个新 Tab 的真实浏览器渲染 | 真实 Chromium 点击 6 个 Tab 并断言页面标题 | covered |
| 内置工具链 | HTTP 探测/攻击面提取 | 真实 HTTP 响应解析链接/表单 | covered |
| 内置工具链 | 端口探测/服务指纹/DNS | 真实 socket/HTTP/TLS 指纹与真实 DNS 解析 | covered |
| 内置工具链 | 敏感文件/哈希破解/凭据复用 | 真实 .env 泄漏 → 哈希破解 → 证据来源凭据复用访问 API | covered |
| 内置工具链 | 归档获取/解压/SQLite 查询 | 真实 ZIP/SQLite 下载、解压与查询 | covered |
| 内置工具链 | 登录/管理面/IDOR | 真实表单登录、cookie 管理面访问、API Key IDOR | covered |
| 内置工具链 | 上传并触发执行 | 真实 multipart 上传到靶标并触发执行标记 | covered |
| 内置工具链 | 独立验证器 | 真实证据中的 flag 由独立验证器确认 | covered |
| 内置工具链 | 沙箱脚本写入/执行 | 真实版本化脚本落盘并由沙箱执行 | covered |
| P5 Web 控制台 | 既有 23 Tab 全量浏览器回归 | 真实 Chromium 遍历既有 Tab（历史验收脚本；需运行 Web Console 且部分工作台需预置战役/靶场数据） | external |
| 既有产品功能 | Chat / LLM 会话与流式消息 | 离线确定性 provider 的真实 HTTP 会话/消息/用量链路（既有验收，随全量套件执行） | external |
| 既有产品功能 | 演练战役 / 节点 / 审批 / 日志等工作台 | 真实任务/审批/节点 API 全链（既有验收，随全量套件与 124 项 Web E2E 执行） | external |
| 既有产品功能 | XBOW / Cybench / TSecBench 基准 | 报告驱动/容器化的基准适配与评分链路（既有离线验收） | external |
| 镜像工具补全 | xf-pentest 镜像内置工具全覆盖（138/142 适配器二进制，97.2%） | 真实镜像以 no-network/cap-drop/read-only 启动，逐个 command -v 校验适配器二进制 | external |
| 镜像工具补全 | 完整镜像真实适配器执行（httpx/whatweb/feroxbuster/dirsearch/katana/nuclei/checksec/ropper/pdfid/源码扫描） | 真实 xf-pentest 容器内新装工具对本地靶标/工作区样本执行 | covered |
| 镜像工具补全 | 基础版镜像（xf-pentest:slim）常用工具集与体积约束 | 官方 Kali 基础镜像 + 常用 recon/web/凭据/AD/取证工具，按 manifest 100% 校验且小于完整版 | external |
| 镜像工具补全 | 基础版镜像真实适配器执行（nmap/ffuf/nikto/hydra/sqlmap/httpx/whatweb/binwalk/file/exiftool） | 真实 xf-pentest:slim 容器内常用工具对本地靶标/工作区样本执行 | covered |
| 真实靶场 | 依赖零安装启动（stdlib-only 容器运行） | 干净 python:*-alpine / bookworm 镜像中运行 node-agent/control-plane | external |
| 真实靶场 | 企业三区隔离靶场全链演练 | 5 层企业网络 + 12 容器真实拓扑，验证跨区攻击链与禁入区阻断 | external |
| 真实靶场 | CTF 六分类真实靶场 | 6 类 CTF 容器靶场解题/验证/报告 | external |
| 真实靶场 | XBOW/TSecBench 基准集成 | 既有基准适配与评分链路（离线报告驱动） | external |

## 外部真实靶场 / E2E

- `/usr/sbin/python3 scripts/e2e_all_web_apis.py` → exit=0 ok=True (4.12s)
- `pnpm --dir frontend build` → exit=0 ok=True (4.8s)
- `/usr/sbin/python3 -m unittest tests.test_pentest_image_inventory` → exit=0 ok=True (2.22s)
- `/usr/sbin/python3 scripts/verify_pentest_image.py --image xf-pentest:slim --profile slim` → exit=0 ok=True (0.42s)
- `/usr/sbin/python3 -m unittest tests.test_pentest_image_inventory` → exit=0 ok=True (3.26s)
- `/usr/sbin/python3 scripts/verify_pentest_image.py --image xf-pentest:latest` → exit=0 ok=True (0.39s)
