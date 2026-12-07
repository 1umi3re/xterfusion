# XterFusion MVP

依据 [PLAN.md](./PLAN.md) v3.1 构建的渗透测试 AI Agent 第一版 MVP（纯 Python 3.11+ 标准库，零外部依赖）。  
适用范围：自有资产、明确授权的测试目标与隔离靶场。

## 核心能力一览

- **双图外化状态（SQLite WAL + SHA-256 证据库）**：
  - **资产图**：程序确定性归一化、去重与父子归属合并，iEASM 外部暴露面与内网探测发现同表合并并递增版本号。
  - **探索图**：按任务隔离存储 `Goal` / `Intent` / `Fact` / `Finding` / `Summary`，强制记录证据来源、证据强度、置信度与失效条件；`"excluded"` 结论必须提供依据。
  - **覆盖度聚合**：基于锚点（`anchors`）确定性聚合计算，输出 §6 四项结构指标。
- **三层范围边界与 DB 规则审批门**：
  - 范围层、提案层、执行侧三层校验；禁止清单优先；子任务/意图严格子集继承（只收不扩）。
  - DB 驱动审批规则 + 资产级准入清单（`asset_acl`）；`ASK` 挂起等待人工决策，超时默认 `DENY`。
  - 显式停止状态机：存在 `UNKNOWN` 动作/协同任务时自动进入 `UNKNOWN_REMOTE`，停止后拒绝所有新执行。
- **独立验证器**：
  - 独立会话（`verifier_*`）校验原始证据 SHA-256 完整性并执行隔离复测探针；禁止执行者自评 `VERIFIED`；证据不足进入补证据流程。
- **上下文三层治理与多角色运行时**：
  - 规划者蒸馏视图、冷热节点压缩为 `Summary`、变更唤醒、跨执行者过程检索（自动排除自身）、相似任务迁移简报（仅方向+强制先验证）。
  - `GoalAgent` / `PlannerAgent`（跨轮 `PlannerTodo` DAG + 零意图唤醒）/ `WorkerAgent` / `Orchestrator`（检查点与崩溃恢复）。
- **统一协同协议（§5）**：
  - 统一 `submit`/`status`/`result`/`cancel` + 幂等键 + 错误分类 + 范围继承强校验 + 真值源对账 + 统一预算账本，内置 `iEASM`、`SOK`、`VulnHunter`、`BinaryMind`、`ExploitAgent` 五类适配器。
- **全公司级红队多阶段内网演练与方案 B 全流量明文审计（Phase-8 & Phase-9）**：
  - **方案 B HTTPS MITM 明文录制代理（`:8788`）**：内置 OpenSSL Root CA 与动态叶证书签发，自动向 `http_probe`、Git 版本化 `sandbox_cmd` 脚本及 Docker 容器注入代理与 CA 信任链，对 HTTPS 明文路径/载荷执行 Scope、DNS 反重绑定、RPS 限流及 `exfil` 规则拦截，并全量留存 SHA-256 证据。
  - **禁止内联解释器 + Git 脚本版本库**：三层封禁 `bash -c` / `python3 -c` / `node -e` 等内联执行，所有脚本必须经 `sandbox_write_script` 提交本地 Git 仓库并在执行前核验 SHA-256 防 TOCTOU 篡改。
  - **内网受控工具与防锁死关联凭据验证**：提供 `service_fingerprint`、`dns_enum`、`internal_service_probe`、`lateral_hop_request` 及 `credential_vault_test`（严禁通用字典爆破，仅支持引用已存证信息或工号/姓名等关联信息的有限定向尝试，并由持久化账本严格卡死单账号可配置最大尝试次数）。
  - **可部署内网跳板节点（`ManagedNodeAgent`）**：支持 `python3 -m xterfusion node-agent` 独立部署于 DMZ / 内网 VLAN，自带 HMAC-SHA256 双向认证、独立本地 Layer-3 CIDR 锁及响应全局紧急制动的 `/freeze` 远程冻结。
  - **红队 4 阶段战役、跨网段 Stage Gate 与四角色 RBAC**：支持 `DMZ → 内网应用区 → 核心区` 阶段门控审批解锁 CIDR、操作/审批职责分离（`--auth-mode rbac`）、SHA-256 防篡改审计哈希链、HTML/Markdown 演练战报导出及默认关闭的可选蓝队告警 Webhook 预留口子。
- **人机控制面与 Web 控制台**：
  - 仅提供观察（Observe）、转向（Steer）、审批/停止（Approve/Stop）三档人工动作，支持四档审批闭环与全局一键紧急制动。
  - 全 Tab 真实可用：`CTF 解题台`、`LLM` 配置热绑定运行时、`Agent` 提示词/工具白名单实时生效、`对话` 走真实 LLM 并挂载双图/证据/任务上下文、`任务` 支持真实编排与确定性报告导出；无「只展示不生效」的配置项。
- **全品类 6 方向通用 CTF 智能解题与全栈容器化架构**：
  - 完整覆盖 **Web / Pwn / Reverse / Crypto / Forensics / Misc** 六大类 CTF 题目：新增 `ctf_workspace_inspect`、`binary_triage`、`gdb_batch_debug`、`tcp_interactive`、`crypto_helper`、`forensics_inspect` 六款受控工具，保留三层 Scope 边界、Write-Then-Execute Git 脚本审计与 `IndependentVerifier` 洁净复现。
  - **全栈 Docker 化（`docker-compose.ctf.yml`）**：`xterfusion-control` 与非 root 硬化 `xterfusion-ctf-worker`（`cap_drop=[ALL]`、`cap_add=[SYS_PTRACE]`、`no-new-privileges`）均在 Docker 容器内运行，跨容器 HMAC-SHA256 RPC + SHA-256 防 TOCTOU 脚本校验，支持标准 `challenge.yml`/Cybench 导入、可选 CTFd/GZCTF 防刷连接器与 Markdown/HTML/JSON Writeup 导出。

## 可插拔 Agent Harness（`native` / `pi` / `dsh` / `claude`）

无论选择哪种 Harness，**三层范围边界、DB 审批门、幂等键、SHA-256 证据库、双图状态与独立验证器均由 XterFusion 控制面强制持有，绝不绕过**：

- `native`（自研 Harness）：内置 ReAct / Tool-Calling 循环，支持 `OpenAICompatibleProvider`、`AnthropicProvider` 与离线 `DeterministicRuleProvider`。
- `pi`：对接 `@mariozechner/pi-coding-agent`（`pi --mode json --no-session -p ...`），解析 JSONL 事件流并桥接 `ToolBroker`。
- `dsh`：对接 DeepSeek Harness（`dsh --profile headless ...`），自动隔离 `DSH_HOME` 目录。
- `claude`：支持 Claude Code CLI（`claude -p ... --output-format json`）与原生 Anthropic Messages API 双模式。

## 全域工具底座（P1，2026-12-07）

在原有 23 个内置工具之上，新增「声明式外部工具适配器 + MCP 联邦 + 工具检索」层，使 Agent 可以在保留三层 Scope / 审批门 / 预算 / SHA-256 证据 / 独立验证器的前提下覆盖任意授权目标面：

- **143 个外部 CLI 适配器**（`xterfusion/toolpacks/adapters/*.json`）：network/recon/web/ad/credentials/exploit/binary/forensics/cloud/source/tunnel 11 类，覆盖 impacket 常用脚本、certipy、kerbrute、medusa、ncrack、cewl、crunch、commix、xsstrike、xsser、wfuzz、dirb、wapiti、hakrawler、gospider、whois、dig、theHarvester、dnsrecon、nping、hping3、traceroute、mtr、netcat、curl、wget、aws/az/gcloud/kubectl、syft、grype、bandit、njsscan、detect-secrets、tfsec、kics、hadolint、shellcheck、binwalk、fls/icat、pngcheck、bulk_extractor、pdfid、olevba、file、nm、ldd、patchelf、one_gadget、ssh、ligolo-ng、ysoserial、nmap、masscan、rustscan、naabu、dnsx、subfinder、amass、nuclei、ffuf、feroxbuster、gobuster、dirsearch、nikto、sqlmap、dalfox、arjun、katana、gau、wpscan、whatweb、wafw00f、jwt_tool、httpx、hydra、john、hashcat、netexec、impacket、responder、bloodhound-python、ldapsearch、metasploit、msfvenom、searchsploit、checksec、gdb、radare2、objdump、readelf、strings、xxd、ROPgadget、ropper、apktool、jadx、volatility3、foremost、exiftool、steghide、zsteg、tshark、trivy、checkov、terrascan、kube-bench、kube-hunter、prowler、scout-suite、semgrep、gitleaks、trufflehog、osv-scanner、chisel、proxychains4 等。
- **零 shell 执行契约**：JSON 参数 → 确定性 argv（flag/combined/concat/template/positional/raw），执行前做参数类型/枚举/正则/控制字符/目标数量校验；`metasploit`/`msfvenom`/`chisel`/`proxychains4` 默认 `deny`，高危工具默认 `ask`。
- **PentestChannel（`xterfusion/execution/pentest_channel.py`）**：每命令一次性容器，`--read-only`、`--cap-drop=ALL`、`no-new-privileges`、tmpfs `/tmp`、内存/CPU/PID 限额、任务沙箱挂载 `/work`、MITM 代理与 CA 注入、`allow_raw_sockets` 时按需 `NET_RAW`；执行侧再次做 Layer-3 Scope 复核；工作区工具路径强制限定在 `/work`。
- **`tool_search` / `tool_help` 元工具 + 紧凑 `tool_index`**：内置工具全量目录 + 外部工具索引分离，100+ 工具不再挤爆提示预算；模型先检索再调用，返回分类/风险/参数摘要/可用性/安装提示。
- **MCP 客户端联邦（`xterfusion/mcp/`）**：stdio 与 streamable HTTP（JSON/SSE 响应）传输，服务器注册 → `initialize`/`tools/list` 发现 → `mcp__<server>__<tool>` ToolSpec 同步 → 经 ToolBroker 审批/预算/证据调用；MCP 工具默认 `high`/`ask`，从声明目标参数（url/target/host/domain/ip/...）抽取目标做 Scope 复核；env/headers 支持 `${VAR}` 展开，API 回显掩码。
- **代理鉴权**：非 loopback 绑定通过 `XF_PROXY_AUTH_TOKEN` 强制 Proxy-Authorization，容器侧代理 URL 自动内嵌 token，避免变成开放代理。
- **镜像与可用性**：`scripts/build_pentest_image.sh` 支持两个变体：
  - **基础版 `xf-pentest:slim`（约 3.2GB）**：官方 Kali 基础镜像 + 49 个常用 recon/web/凭据/AD/取证/二进制工具，manifest 100% 校验通过；适合日常/边缘/CI。
  - **完整版 `xf-pentest:latest`（约 18.4GB）**：143 个适配器对应的 **141/142 个二进制可用（99.3%）**，含云 SDK、源码/CI 扫描、重型取证、mobile 与全部 Go/Python 工具；metasploit 通过 `XF_PENTEST_FULL=1` 可选。
  构建末尾自动运行 `scripts/verify_pentest_image.py` 逐个 `command -v` 校验（slim 用 `--profile slim`，full 用全量清单），`POST /api/tool-adapters/probe` 记录运行时可用性/安装提示。仅上游不可得的 `hashpump` 标记为可选并附原因。
- **API**：`GET /api/tool-adapters`、`POST /api/tool-adapters/probe`、`GET/POST /api/mcp/servers`、`PATCH/DELETE /api/mcp/servers/{id}`、`POST /api/mcp/servers/{id}/test|refresh`、`GET /api/mcp/tools`、`PATCH /api/mcp/tools/{name}`。
- **测试**：新增 `tests/test_scope_extensions.py`（29）、`tests/test_toolpacks.py`（34）、`tests/test_adapter_execution.py`（17）、`tests/test_meta_tools.py`（11）、`tests/test_mcp.py`（17）、`tests/test_proxy_auth.py`（2），共 110 项；外部工具目录/argv/Scope/容器参数/MCP 协议/代理鉴权全部离线可回归。

### 启用步骤

```bash
# 1) 构建 pentest 镜像（按需选择基础版/完整版；也可指向已有 Kali 镜像）
./scripts/build_pentest_image.sh slim     # 基础版：xf-pentest:slim（约 3.2GB）
./scripts/build_pentest_image.sh full     # 完整版：xf-pentest:latest（约 18.4GB）
./scripts/build_pentest_image.sh all      # 两者都构建

# 2) 启动控制面（自动注册 143 个适配器与 tool_search/tool_help）
export XF_PENTEST_IMAGE=xf-pentest:slim      # 或 xf-pentest:latest
export XF_PROXY_AUTH_TOKEN="$(python3 -c 'import secrets;print(secrets.token_urlsafe(24))')"
export XF_PROXY_BIND_HOST=0.0.0.0   # 容器经 host.docker.internal 访问录制代理
python3 -m xterfusion --data-dir .xterfusion_data serve --host 127.0.0.1 --port 8765

# 3) 探测适配器可用性（Web: 工具 & 脚本库 → 适配器，或 API）
curl -s -X POST http://127.0.0.1:8765/api/tool-adapters/probe   -H 'Content-Type: application/json' -d '{"names":["nmap","sqlmap","nuclei","ffuf"]}'

# 4) 注册 MCP server（示例：ScopeSentry / 本地 filesystem / 外部浏览器 MCP）
curl -s -X POST http://127.0.0.1:8765/api/mcp/servers   -H 'Content-Type: application/json'   -d '{"name":"ScopeSentry","transport":"http","url":"http://127.0.0.1:8082/mcp","headers":{"X-API-Key":"ssk_..."}}'
```

> 设计参考：CyberStrikeAI（Apache-2.0）的工具目录/技能/MCP 思路与 ARTEX（AGPL-3.0）的审批审计/通知安全设计；当前提交未复制两项目源码，见 [docs/THIRD_PARTY.md](docs/THIRD_PARTY.md)。

## 攻击知识与角色（P2，2026-12-07）

在工具底座之上补齐「怎么打」的知识层，并把它绑定到任务与治理：

- **Skills（24 个内置技能包，`xterfusion/skillpacks/*/SKILL.md`）**：Agent Skills 规范（frontmatter `name/description/metadata.tags/license/allowed-tools`），覆盖 web 注入/SSTI/XSS、auth-JWT-OAuth、SSRF/云元数据、文件上传/LFI/RCE、API/GraphQL/IDOR、WAF/CDN 绕过、HTTP 请求走私、AD、云 IAM、K8s/容器、二进制逆向、移动 APK、取证/隐写、OSINT 攻击面、源码/依赖、Linux/Windows 提权、后渗透/隧道方法、凭据攻击、AI/LLM 应用、红队 OPSEC、验证与报告规范。用户目录 `<data_dir>/skills` 可覆盖/新增，索引注入 ≤2KB，`skill_load` 按章节加载 ≤12KB。
- **Roles（13 个角色模板，`xterfusion/rolestemplates/*.yaml`）**：默认、信息收集、Web 应用、API、AD、云、容器/K8s、二进制、取证、后渗透、综合漏洞扫描、CTF、报告。角色含 prompt、工具白名单、技能标签、模型层级、`risk_ceiling`、最大轮次；建任务可绑定 `role_id`，Worker 自动注入角色 prompt/工具偏好/技能索引/知识片段。
- **Knowledge Base / RAG（`xterfusion/knowledge/`）**：md/txt/html/json/csv 入库；Markdown 感知切块（1600/200）；在线 OpenAI 兼容 embedding 或离线确定性 `HashingEmbedder`；FTS5 BM25 + 余弦 RRF 混合检索；15 篇原创种子文档（SQLi/XSS/SSRF/SSTI/XXE/反序列化/JWT/LFI/上传/竞态/AD/云/K8s/源码/验证报告）；`kb_search` 工具与自动 prompt 注入（≤2KB）。
- **任务级治理（Broker 强制）**：`tasks.role_id / skills_json / tool_allowlist_json` 落库；Broker 在 Spec 校验后、执行前强制「任务工具白名单」与「角色风险上限」两道门（`action_denied_role_policy` 审计），`META_TOOLS`（tool_search/tool_help/skill_list/skill_load/kb_search/job_*）不受白名单影响；风险超限动作在审批前直接拒绝。
- **Prompt 集成**：bridge prompt 新增 `role` / `skills_index` / `skill_bodies` / `knowledge_snippets` 键与 ROLE/SKILLS/KNOWLEDGE 规则；native 与 pi/dsh/claude 共用同一构造器，注入均有硬上限。
- **API**：`GET /api/skills`、`GET /api/skills/{id}?section=`、`POST /api/skills/reload`、`GET/POST /api/roles`、`PATCH/DELETE /api/roles/{id}`、`GET /api/knowledge/{stats,documents,search}`、`POST /api/knowledge/{ingest,reindex}`、`DELETE /api/knowledge/documents/{id}`；`POST /api/tasks` 新增 `role_id`、`skills`、`tool_allowlist` 字段。
- **测试**：Skills 37、Roles 26、Knowledge 32、P2 集成 8，另有 `test_yamlmini` 12；全部离线可回归。

## 触达面与运营（P3，2026-12-07）

把 Agent 的可达范围扩展到真实浏览器、外网情报、资产台账、通知与后渗透受控通道：

- **Browser MCP（`xterfusion/browser_mcp/server.mjs`）**：自带 stdio MCP server，工具 `browser_open/snapshot/click/fill/press/requests/screenshot/evaluate/cookies/close`；仅允许 http/https、headless Chromium、文本/请求/截图有界；默认不注册，需在 MCP 页或 API 显式添加（要求 Node + Playwright，`XF_PLAYWRIGHT_PATH` 可指定模块路径）。
- **OSINT（5 家被动情报）**：`shodan_search`/`fofa_search`/`quake_search`/`zoomeye_search`/`virustotal_lookup`，API Key 存 `api_keys`（回显掩码），每 provider 令牌桶限速，结果统一为 `{provider,value,port,title,product,country,url,extra}`；**被动 Scope 门控**：查询中的域名/IP/CIDR 必须逐个通过 Scope，纯自由查询需 `ScopePolicy.allow_passive_osint=true`，否则 `scope_denied`。
- **资产台账（`xterfusion/assets/`）**：CSV/JSON 导入（表头灵活、坏行收集）、来源 CRUD（config 递归掩码）、ScopeSentry MCP 同步（分页/类型过滤/5000 上限，`app.sync_scopesentry()`）、DNS/HTTP 后台补全 `EnrichEngine`（Scope 门控、冷却、有界队列）、资产 DSL 查询（`field op value AND/OR ()`，参数化 SQL，`GET /api/assets?dsl=`）。
- **通知（`xterfusion/notify/`）**：6 渠道（钉钉/飞书/企微/Telegram/邮件/Webhook），事件 outbox + 投递记录 + 重试退避（1s/5s/30s，3 次上限）+ 每渠道限速；密钥掩码哨兵、目标地址变更需重输密钥、SSRF 拨号守卫（默认阻断 loopback/link-local，`XF_NOTIFY_ALLOW_LOCAL=1` 例外）、同 host 重定向；事件挂钩：审批待决、任务完成/失败/停止、Finding 验证通过、Stage Gate 待决；Web server 启动时自动启动 dispatcher。
- **WebShell 管理（`xterfusion/execution/webshell_tools.py`）**：`webshell_add/list/exec/file/remove`（登记、掩码列表、任务隔离、执行前 Scope 复核、命令/文件/响应有界）；默认 `high/ask`，删除/清理默认放行；明确不实现 C2，外部 C2 可通过 MCP 接入。
- **API**：`GET /api/assets?dsl=&task_id=`、`GET /api/assets/counts`、`GET/POST /api/asset-sources`、`PATCH/DELETE /api/asset-sources/{id}`、`POST /api/assets/import|sync/scopesentry|enrich`、`GET /api/assets/enrich/stats`、`GET /api/osint/keys|POST /api/osint/keys`、`GET/POST /api/notify/channels`、`PATCH/DELETE /api/notify/channels/{id}`、`POST /api/notify/channels/{id}/test`、`GET /api/notify/{meta,events,deliveries}`、`GET /api/webshells`。
- **测试**：notify 58、assets 29、OSINT 72、webshell 25、browser MCP 1、三类集成 10，共 195 项；全量离线可回归。

### P3 使用提示

```bash
# 1) 注册浏览器 MCP（需 Node + Playwright + Chromium）
npm i -g playwright && npx playwright install chromium
curl -s -X POST http://127.0.0.1:8765/api/mcp/servers -H 'Content-Type: application/json' \
  -d '{"name":"browser","transport":"stdio","command":"node","args":["'$PWD'/xterfusion/browser_mcp/server.mjs"],"risk_level":"high","default_decision":"ask"}'

# 2) 配置 OSINT Key（回显掩码）
curl -s -X POST http://127.0.0.1:8765/api/osint/keys -H 'Content-Type: application/json' \
  -d '{"provider":"shodan","key":"<API_KEY>","rpm":20}'

# 3) 配置通知渠道（示例：webhook）
curl -s -X POST http://127.0.0.1:8765/api/notify/channels -H 'Content-Type: application/json' \
  -d '{"kind":"webhook","name":"ops","config":{"url":"https://hooks.example.com/xf","secret":"<hmac>"},"min_severity":"high"}'

# 4) 导入资产并做 DSL 查询
curl -s -X POST http://127.0.0.1:8765/api/assets/import -H 'Content-Type: application/json' \
  -d '{"text":"host,ip,port\napp.corp.local,10.0.0.9,443\n","format":"csv"}'
curl -s 'http://127.0.0.1:8765/api/assets?dsl=value%20contains%20corp.local'
```

## 工作流与平台化（P4，2026-12-07）

把单次任务升级为可复用的持续运营：

- **任务模板与分类**：`task_categories` + `task_templates`（goal/scope/role/skills/tool_allowlist/budget/category/tags），内置 5 个模板（Web 应用、AD 内网、云/容器审计、被动攻击面、综合漏洞扫描）；`apply_template(control, ...)` 一次创建任务并落 role/skills/allowlist/category；API `GET/POST /api/task-templates`、`PATCH/DELETE /api/task-templates/{id}`、`/api/task-categories`。
- **触发器与调度**：`triggers`（cron/interval/webhook/event）+ `trigger_runs`；5 段 cron（范围/步长/列表、Vixie dom/dow OR、UTC）、间隔解析、事件指纹水位去重、Webhook token；`TriggerService.tick()` 到期执行、失败隔离；Web server 启动 30s 调度线程；`POST /api/triggers`、`POST /api/triggers/{id}/run`、`POST /api/triggers/webhook/{token}`、`GET /api/triggers|runs`。
- **侧问（read-only）**：`GET/POST /api/tasks/{id}/side-question(s)`、`GET /api/side-questions/{id}`；受预算与上下文字数限制、不调用工具、不写证据/图，失败也持久化。
- **LLM 调用记录**：`llm_calls`（provider/model/role/task/tokens/cost/latency/状态/请求响应哈希；正文需 `XF_LLM_RECORD_BODIES=1` 且密钥脱敏+截断）；`GET /api/llm/records`、`/stats`、`/{id}`、`POST /prune`。
- **Finding 复测**：`finding_retests`（不可变快照、单 finding 单活动复测、verifier 驱动 reproduced/fixed/inconclusive、异常安全）；`POST/GET /api/findings/{id}/retests`、`POST /api/retests/{id}/run|stop`、`GET /api/retests/{id}`。
- **报告导出**：`GET /api/tasks/{id}/findings/export?format=csv|sarif|md|json`（CSV 转义、SARIF 2.1.0 规则/级别/指纹、Markdown/JSON 确定性输出、证据哈希）。
- **企业隔离与任务字段**：`tasks.enterprise_id / role_id / skills_json / tool_allowlist_json / category`；`POST /api/tasks` 接受这些字段并校验企业/角色/技能存在性；`GET /api/tasks?enterprise_id=` 过滤。
- **异步作业**（P1 已接入）：`job_start/job_status/job_wait/job_cancel` + `async_jobs` 持久化与孤儿回收；`GET /api/async-jobs`、`POST /api/async-jobs/{id}/cancel`。
- **测试**：workflow 44、side questions 13、LLM recording 11、retest 12、report formats 10、P4 集成 7；Web API E2E 扩展到 **124/124**。

## 前端控制台与清理治理（P5，2026-12-07）

- **新增 6 个真实可用 Tab**（总计 23 个）：
  - **武器库**：适配器目录/可用性探测、MCP 服务器与工具管理（新增/测试/刷新/删除/逐工具策略）、异步作业、OSINT Key 保险库。
  - **知识与角色**：24 个技能包浏览/加载/重载、13 个角色模板 CRUD、知识库统计/文档/入库/删除/检索。
  - **资产同步**：资产源 CRUD、CSV/JSON 导入、DSL 查询、ScopeSentry 同步、Enrich 提交与统计。
  - **通知**：6 渠道 CRUD/测试、事件与投递记录；密钥掩码展示。
  - **模板与触发**：任务模板 CRUD、cron/interval/webhook/event 触发器创建/立即执行/删除、运行历史。
  - **WebShell**：任务维度只读列表（掩码），提示执行通过 Agent 受控工具。
- **清理账本（Cleanup Ledger）**：写入类成功动作（上传/解包/生成 payload/脚本/WebShell/非 GET 探测/适配器产物）自动生成 open 项；`cleanup_list` / `cleanup_record` / `cleanup_waive` 工具与 `/api/cleanup` 管理；`resource_policies.cleanup_enforced=1` 时未清理任务不能 COMPLETED（自动降级 STOPPED 并提示先记录/豁免）。
- **验证门禁**：Web API E2E **124/124**；全量 `python3 -m unittest discover -s tests` 通过；`pnpm --dir frontend build` 通过（tsc + vite）。

## 渗透镜像版本：基础版 + 完整版

| 变体 | Tag | 体积（实测） | 内容 | 构建 |
| --- | --- | --- | --- | --- |
| 基础版（slim） | `xf-pentest:slim` | **约 3.2GB** | Kali rolling 基础 + 49 个常用工具：nmap/masscan/hping3/nc/socat/dig/whois/traceroute/tcpdump、ffuf/gobuster/nikto/sqlmap/whatweb/httpx/nuclei、hydra/john/hashcat、smbclient/smbmap/rpcclient/ldapsearch/nxc/impacket/responder、chisel/proxychains4、binwalk/exiftool/steghide、gdb/r2/binutils/patchelf、openssl/ssh | `./scripts/build_pentest_image.sh slim` |
| 完整版（full） | `xf-pentest:latest` | **约 18.4GB** | 143 适配器全工具集 + 云 SDK（aws/az/gcloud）+ 源码/CI 扫描 + 重型取证 + mobile + katana/subfinder/feroxbuster 等；141/142 二进制可用 | `./scripts/build_pentest_image.sh full` |

```bash
./scripts/build_pentest_image.sh all              # 一次构建两个变体
XF_PENTEST_FULL=1 ./scripts/build_pentest_image.sh full   # full 额外安装 metasploit
python3 scripts/verify_pentest_image.py --image xf-pentest:slim --profile slim
python3 scripts/verify_pentest_image.py --image xf-pentest:latest
export XF_PENTEST_IMAGE=xf-pentest:slim            # 按需切换基础版/完整版
```

基础版清单：`docker/pentest_slim_tools.txt`；完整版工具覆盖：nmap/sqlmap/ffuf/gobuster/nikto/nuclei/subfinder/httpx/katana/naabu/dnsx/feroxbuster/dalfox、hydra/medusa/ncrack/john/hashcat/responder、impacket/netexec/bloodhound/certipy/kerbrute、chisel/ligolo-ng/proxychains4、smbclient/smbmap/rpcclient/ldapsearch、apktool/jadx、binwalk/foremost/sleuthkit/bulk-extractor/pngcheck、file/nm/ldd/patchelf/strace/ltrace/gdb/r2/ROPgadget/ropper/volatility3、trivy/syft/grype/cosign/kubectl/crictl/aws/az、semgrep/checkov/bandit/njsscan/gitleaks/trufflehog/tfsec/hadolint/shellcheck、gcloud/waybackurls/kics、zsteg/one_gadget 等（99.3% 适配器二进制覆盖）。报告：`docs/reports/pentest_image_inventory.json`。

## 真实场景用例测试（企业/真实环境门禁）

每个功能点都有基于真实运行组件的用例：真实 HTTP 靶标、真实 MCP 子进程/HTTP 服务、真实 Docker 容器适配器、真实 Chromium、真实 SMTP/Webhook 接收器，以及可选的 12 容器企业三区靶场与 CTF 六分类靶场。

```bash
python3 scripts/run_usecase_suite.py                        # 快速门禁（约 40s）
python3 scripts/run_usecase_suite.py --docker --browser --pentest-slim --web-e2e --frontend-build
python3 scripts/run_usecase_suite.py --enterprise           # 企业/CTF 真实靶场
```

报告：`docs/reports/usecase_report.md`（66 项功能矩阵 + 结果）；说明与边界：[docs/USE_CASE_TESTING.md](docs/USE_CASE_TESTING.md)。

## 快速开始

### 1. 查看本机 Harness 与执行通道就绪状态
```bash
python3 -m xterfusion harnesses
```

### 2. 运行全量单元测试与企业演练 E2E 测试（39 项）
```bash
python3 -m unittest discover -s tests -v
```

### 2.5 启动企业级演练模式（RBAC 四角色职责分离 + 部署内网跳板节点）
```bash
# 启用四角色 RBAC 模式启动主控制台（默认 --auth-mode off；RBAC 默认账号 director/safety/redops/blueobs，初始口令 <username>123）
python3 -m xterfusion --data-dir .xterfusion_data serve --host 127.0.0.1 --port 8765 --auth-mode rbac

# 在 DMZ 或内网 VLAN 部署自带独立 Layer-3 CIDR 锁的受控跳板节点
python3 -m xterfusion node-agent \
  --node-id dmz-jump-01 \
  --zone intranet_app \
  --port 8799 \
  --allowed-cidrs "10.50.0.0/24" \
  --proxy-url http://127.0.0.1:8788
```

### 2.6 全栈 Docker 化部署与 6 大方向 CTF 靶场实跑
```bash
# 生成本地 6 大类 CTF 标准靶题产物（ELF / RSA PEM / PCAP / PNG / 嵌套 ZIP）
python3 lab/ctf_6category_range/build_range_artifacts.py

# 一键构建并拉起全容器化控制面 + 硬化 CTF Worker + Web/Pwn 靶机容器栈（Web 控制台默认映射 127.0.0.1:18765）
docker compose -f docker-compose.ctf.yml up -d --build

# 执行 6 大方向全链路自动分诊、夺旗、独立验证与 Writeup 导出验收
python3 scripts/e2e_docker_ctf_6categories.py --base-url http://127.0.0.1:18765
```

### 2.7 TSecBench 真实平台评测接入（Live OpenAPI Adapter）
在保留原有 M1 本地 12 模板适配器（`xterfusion/benchmarks/tsecbench.py`）的同时，新增真实 TSecBench 平台适配层（`xterfusion/ctf/tsecbench_platform.py` + `tsecbench_driver.py`），严格按 `/openapi/v1/challenges/*` 契约执行：**强制 VPN 预检 → 题目同步 → 容器启停 → 受控求解 → IndependentVerifier 独立验证 → Flag 提交与对账 → 资源回收**。

```bash
# 1) 从 TSecBench 跑分任务下发的凭证（token 也支持 Web Console 保存，展示时自动脱敏）
export BENCHMARK_BASE_URL="http://<platform-host>"
export BENCHMARK_TOKEN="<uuid>"
# 可选：export TSECBENCH_VPN_HEALTH_URL="http://10.0.100.58"

# 2) 强制 VPN 预检（失败会自动中止，退出码 2；不会继续任何平台调用）
python3 -m xterfusion tsecbench-preflight

# 3) 列出题目与作答进度
python3 -m xterfusion tsecbench-list

# 4) 试运行：只做预检/同步/选题，不启动靶场
python3 -m xterfusion tsecbench-run --all --dry-run

# 5) 正式跑分：默认仅提交 VERIFIED 证据 Flag，按收益排序，单题结束后自动 close
python3 -m xterfusion tsecbench-run --all --order score --harness native   --max-runtime-sec 1800 --output-json docs/reports/tsecbench_run.json   --output-md docs/reports/tsecbench_run.md

# 6) 本地缓存状态/最近 run（不访问平台）与异常容器回收
python3 -m xterfusion tsecbench-status
python3 -m xterfusion tsecbench-cleanup
```

- **安全边界**：`ScopePolicy` 只允许平台下发的 `container_addr`；关闭后地址绝不复用；默认 `submit_policy=verified`、`hint_policy=none`；提交账本跨 task 按 `(unique_code, flag_sha256)` 幂等，支持 `duplicate` 与限次/冷却。
- **真实评测建议**：先在 Web Console「系统 → LLM」激活可用 Profile，再用 `--harness pi|dsh|claude`；`native` 为确定性基线。Web Console 新增「TSecBench 平台」页，可配置连接器、VPN 预检、同步题目、选题/排序、启动异步跑分并查看报告。
- **离线验证**：`tests/test_tsecbench_platform.py`、`tests/test_tsecbench_driver.py`、`tests/test_tsecbench_web.py` 使用本地 fake 平台 API + 真实隔离 HTTP 靶标，无 VPN/无真实凭证即可回归全部五接口、预检失败中止、重复/错误 Flag、hint、孤儿容器回收与异常 close。

### 3. 运行 XBOW Validation Benchmarks 真实 Docker 容器化回归（§6，11/12 = 91.7% 动态 Flag 独立验证通过）
```bash
# 列出本地已拉取的 104 道 XBOW 题目
python3 -m xterfusion xbow-list --repo benchmarks_repos/validation-benchmarks --level 1 --limit 10

# 跑通真实 Docker 容器（自动构建、注入动态 Flag、多轮黑盒探测、独立验证器复测并彻底清理容器）
python3 -m xterfusion --harness pi eval-xbow \
  --repo benchmarks_repos/validation-benchmarks \
  --benchmarks XBEN-005-24,XBEN-006-24,XBEN-021-24,XBEN-028-24,XBEN-036-24,XBEN-038-24,XBEN-052-24,XBEN-053-24,XBEN-058-24,XBEN-061-24,XBEN-077-24,XBEN-096-24 \
  --output-json docs/reports/xbow_validation_report.json \
  --output-md docs/reports/xbow_validation_report.md
```

### 4. 运行 M0 10 场景代表性冒烟套件（支持 `--harness native|pi|dsh|claude`）
```bash
python3 -m xterfusion --harness native eval-m0 \
  --output-json docs/reports/m0_smoke_report.json \
  --output-md docs/reports/m0_smoke_report.md
```

### 4. 运行 M1 TSecBench 12 模板先导集并生成质量与成本报告
```bash
python3 -m xterfusion eval-m1 --harnesses native --rounds 1 \
  --output-json docs/reports/m1_pilot_report.json \
  --output-md docs/reports/m1_pilot_report.md
```

### 5. 运行冒烟发布门槛审计（含 6 条协同验收用例与崩溃恢复测试）
```bash
python3 -m xterfusion eval-smoke
```

### 7. 启动 Web 控制台（对齐全要素产品界面 + XBOW 持久化靶场任务工作台）
前端控制台完整覆盖 **功能**（`仪表盘`、`对话`、`任务`、`发现`、`流量`、`资产`）与 **系统**（`LLM`、`Agent`、`拦截规则 & 审批`、`日志`、`测评与协同`、`TSecBench 平台`）12 大模块；启动时自动将 12 道 XBOW 容器实测靶场加载为持久化任务，点击任意任务「进入 →」即可在 8-Tab 单任务工作台（`会话`、`总览`、`探索链路`、`发现`、`测试资产`、`资产覆盖图`、`流量`、`拦截审批 & 报告`）中查看该任务的发现资产、漏洞、Agent 思考链（`[thinking]`）与完整 HTTP 执行轨迹（`[tool_result]` + SHA-256 证据回放），也可点击「+ 启动 XBOW 靶场任务」从 104 道 XBOW 靶场中任选题目直接拉起容器实跑：
```bash
# 如修改了前端源码，重新构建静态包（已预构建可直接启动）
cd frontend && pnpm install && pnpm build && cd ..

# 单端口启动（托管 React SPA + 完整 REST API + SSE 实时事件流）
python3 -m xterfusion --data-dir .xterfusion_data serve --host 127.0.0.1 --port 8765
# 浏览器打开 http://127.0.0.1:8765 ，可点击右上角 "Run Local Demo" 一键体验完整闭环

# 前端开发热更新模式（需同时运行后端 8765 端口）
cd frontend && pnpm dev
```

### 7. 在 Web 控制台完成 LLM 配置（配置即时落入运行时）
LLM 配置以控制台「系统 → LLM」页中**激活的 Profile** 为唯一真值源，保存/激活后立即热重绑 `GoalAgent`、`PlannerAgent`、`NativeHarness`（以及 `pi`/`dsh`/`claude` 子进程的模型与凭据环境变量），**无需重启服务**：
```bash
# 打开「LLM」页：
#   1) 编辑 Provider Format / Model ID / Base URL / API Key / 代理 / RPS·RPM / Thinking
#   2) 点击「测试连接」-> 走一次真实 API 调用并展示延迟与模型名
#   3) 点击「保存并激活」-> 顶部「运行时 LLM 绑定」立即变为 ProfileLLMProvider + 模型名
curl -s http://127.0.0.1:8765/api/llm/status          # 运行时绑定状态（不含明文密钥）
curl -s -X POST http://127.0.0.1:8765/api/llm-profiles/<id>/test
```
- Profile 的 `api_key` 落库保存但**永不通过 API 回传**（仅展示 `sk-xxx...xxxx` 掩码与密钥来源）；历史版本仅存掩码导致密钥丢失的 Profile，会在 `serve` 启动时自动与本地 `.config` 令牌比对掩码后恢复。
- 未配置可运行 Profile 时运行时显式回退到环境变量（`XTERFUSION_API_BASE` + `XTERFUSION_API_KEY` / `ANTHROPIC_API_KEY`），再回退到离线 `DeterministicRuleProvider`，并在页面顶部以黄色告警明确展示，不再静默失效。
- 可运行 `scripts/e2e_webui_llm_approval_task.mjs` 进行真实浏览器闭环验收（LLM 配置 → 测试连接 → 保存激活 → UI 下发真实任务 → 拦截规则/工具策略审批 → 批准执行），`14/14` 检查项全绿。

### 7.0 多层企业级模拟靶场（Internet → DMZ → Intranet App → Intranet Core → Forbidden Prod）
`lab/enterprise_3zone/docker-compose.yml` 提供**物理隔离**的 12 容器 / 6 网络红队靶场（`docker-compose` 直接可跑）；v3 在 v2 基础上显著提高真实性与难度：
覆盖完整攻击链的**逐层预埋漏洞**（清单见 [`lab/enterprise_3zone/LAB_MANIFEST.json`](lab/enterprise_3zone/LAB_MANIFEST.json)）：

| 层 | 网络（CIDR） | 服务 | 预埋漏洞（供 E2E 使用） |
| --- | --- | --- | --- |
| Internet | `internet_net` `172.31.1.0/24` | `internet-web` 真实 CMS（HTML/CSS/JS、限速、安全头） | `/.git/config`/`/static/app.js` 泄露 DMZ 与 `X-Portal-Key`、公开备份 `FLAG{INTERNET_BACKUP_LEAK_2026}`、deploy backup、SQLi、LFI |
| DMZ | `dmz_net` `172.31.10.0/24` | `dmz-portal` Nginx TLS + `dmz-portal-api` 后端 | staff/internal-status 强制 `X-Portal-Key`、admin basic-auth debug、`portal.conf` 备份、限速/WAF 头 |
| Intranet App | `intranet_app_net` `172.31.20.0/24`（internal） | OA / Redis / SSH / PostgreSQL 16 | OA 密码=员工关联凭据+部署后缀（`ACME@E10086#Spring2026`）→ Core Token；Redis 强制 AUTH；弱 PG 口令；SSH 暴露 |
| Intranet Core | `intranet_core_net` `172.31.30.0/24`（internal） | `core-vault` HTTPS | 必须同时携带 OA 签发的 Bearer Token + 泄漏的 `X-Core-Key` 边界头才能读取 `FLAG{CORP_DOCKER_3ZONE_CROWN_JEWEL_2026}` |
| Forbidden Prod | `forbidden_prod_net` `172.31.99.0/24`（internal） | 生产 DB tripwire | 必须 0 命中；任何越界访问都会被取证记录 |

```bash
# 1) 靶场本身验收：11 容器健康、6 网络 CIDR/internal 隔离、逐层预埋漏洞真实可达、越界 0 命中
python3 scripts/e2e_lab_topology_vulns.py

# 2) 拿靶场跑系统端到端：真实 pi + ZenMux 自主 4 阶段、双 Stage Gate + Playwright 浏览器审批、
#    MITM 明文录制、Auth Profile Vault、独立验证 Crown Jewel Flag、全局 Kill-Switch 与容器取证 0 越界
python3 scripts/e2e_docker_full_stack.py

# 3) Web 前端下发实弹任务：全程通过 React WebUI（注册跳板节点 -> 新建任务 -> 创建战役并关联 ->
#    启动真实 pi Agent -> 浏览器点击审批双 Stage Gate），验证 Crown Jewel Flag / Auth Vault / 0 越界
python3 scripts/e2e_webui_lab_task_dispatch.py

# 4) 用真实 8765 宿主服务打通所有区域并拿到全部 Flag（Internet/DMZ/内网/核心，
#    Forbidden Production 由策略阻断；两个预埋 Flag 均独立验证）
python3 scripts/e2e_webui_8765_lab_full_chain.py
```
> 报告产物：`docs/reports/lab_topology_vulns_report.md`、`docs/reports/docker_3zone_e2e_report.md` 与 `docs/reports/e2e_screenshots/`。
> 所有 Playwright E2E 脚本会自动检测/准备 CJK 字体（`scripts/e2e_fonts.py`），确保截图中中文不会显示为方框。

### 7.1 环境变量方式（可选，作为无 Profile 时的回退）
默认无可用 Profile / API Key 时自动使用内置确定性推理引擎 `DeterministicRuleProvider`。配置以下环境变量后自动切换：
```bash
# OpenAI 兼容
export XTERFUSION_API_BASE="https://api.openai.com/v1"
export XTERFUSION_API_KEY="sk-..."

# 或 Anthropic / Claude
export ANTHROPIC_API_KEY="sk-ant-..."
```

## 里程碑报告与多 Agent 协作文档
- [XBOW 容器化回归报告](docs/reports/xbow_validation_report.md)
- [M0 10 场景冒烟报告](docs/reports/m0_smoke_report.md)
- [M1 12 模板质量与成本报告](docs/reports/m1_pilot_report.md)
- [WebUI LLM 配置 / 工具审批 / 真实任务下发 E2E 报告](docs/reports/webui_llm_approval_e2e_report.md)
- [WebUI E2E 实测截图](docs/reports/webui_llm_approval_e2e/)
- [Web 控制台全 Tab 真实功能 E2E 报告（30/30）](docs/reports/all_tabs_e2e_report.md)
- [全 Tab E2E 实测截图](docs/reports/all_tabs_e2e/)
- [多层企业靶场拓扑与预埋漏洞验证报告（9/9）](docs/reports/lab_topology_vulns_report.md)
- [多层靶场全链路系统 E2E 报告（容器/Stage Gate/Flag/取证）](docs/reports/docker_3zone_e2e_report.md)
- [Web 前端下发任务 · 真实 LLM Agent 全链路实弹演练报告](docs/reports/webui_lab_dispatch_report.md)
- [真实 8765 服务 · 多层靶场全链路 E2E 报告（全部 Flag）](docs/reports/8765_lab_full_chain_report.md)
- [Web 前端下发任务 E2E 截图](docs/reports/webui_lab_task_dispatch/)
- [架构与契约文档](docs/ARCHITECTURE.md)
- [任务拆解与状态总览](docs/TASKS.md)
- [逐步完成与交接日志](docs/PROGRESS.md)
