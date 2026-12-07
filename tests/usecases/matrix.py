"""Feature -> real-scenario use-case coverage matrix.

Each row maps one shipped product feature to an executable use case (or an external
real-range/E2E suite when the feature is already covered end-to-end elsewhere).
The runner (``scripts/run_usecase_suite.py``) joins this matrix with actual results
and reports uncovered or skipped rows.
"""

from __future__ import annotations

FEATURE_MATRIX: list[dict] = [
    # ---------------------------------------------------------------- P1 工具底座
    {
        "area": "P1 工具底座",
        "feature": "声明式适配器目录与参数校验（143 个，11 类）",
        "tests": ["tests.usecases.test_uc_docker_adapters.TestDockerAdaptersReal.test_nmap_tcp_scan"],
        "external": ["tests.test_toolpacks"],
        "real_scenario": "Kali 容器内真实 nmap 对 Docker 网关后的真实 HTTP 靶标执行 TCP 扫描",
    },
    {
        "area": "P1 工具底座",
        "feature": "扩展适配器 schema/argv/Scope/风险默认值（+65 个，143 总计）",
        "tests": [],
        "external_suite": "tests.test_toolpacks_expanded (10 tests: argv/scope/risk/availability)",
        "real_scenario": "对 AD/凭据/Web/云/源码/取证等 65 个新适配器做声明式校验、argv 渲染与 Scope 提取测试",
    },
    {
        "area": "P1 工具底座",
        "feature": "扩展适配器真实容器执行（凭据/取证/二进制/Web）",
        "tests": [
            "tests.usecases.test_uc_docker_adapters.TestDockerAdaptersReal.test_john_cracks_real_md5_hash",
            "tests.usecases.test_uc_docker_adapters.TestDockerAdaptersReal.test_hydra_http_basic_auth_real",
            "tests.usecases.test_uc_docker_adapters.TestDockerAdaptersReal.test_sqlmap_real_injection_detection",
            "tests.usecases.test_uc_docker_adapters.TestDockerAdaptersReal.test_binwalk_firmware_analysis_real",
            "tests.usecases.test_uc_docker_adapters.TestDockerAdaptersReal.test_file_nm_ldd_binary_triage_real",
            "tests.usecases.test_uc_docker_adapters.TestDockerAdaptersReal.test_curl_and_wget_fetch_real",
            "tests.usecases.test_uc_docker_adapters.TestDockerAdaptersReal.test_netcat_open_port_real",
            "tests.usecases.test_uc_docker_adapters.TestDockerAdaptersReal.test_hashcat_container_smoke",
        ],
        "real_scenario": "真实 john 破解 MD5、hydra 破解 HTTP Basic、sqlmap 检出 SQLi、binwalk 分析固件、file/nm/ldd 分析 ELF、curl/wget 落盘、nc 探测",
    },
    {
        "area": "P1 工具底座",
        "feature": "Web 目录爆破适配器（ffuf/gobuster）",
        "tests": [
            "tests.usecases.test_uc_docker_adapters.TestDockerAdaptersReal.test_ffuf_directory_discovery_against_real_target",
            "tests.usecases.test_uc_docker_adapters.TestDockerAdaptersReal.test_gobuster_directory_enumeration",
        ],
        "real_scenario": "真实 ffuf/gobuster 进程 + 容器网络访问带真实 200/403 路由的靶标",
    },
    {
        "area": "P1 工具底座",
        "feature": "Web 服务器扫描适配器（nikto）",
        "tests": ["tests.usecases.test_uc_docker_adapters.TestDockerAdaptersReal.test_nikto_web_server_scan"],
        "real_scenario": "真实 nikto 对靶标完成有界扫描并解析结果",
    },
    {
        "area": "P1 工具底座",
        "feature": "二进制/取证适配器（exiftool/strings）",
        "tests": ["tests.usecases.test_uc_docker_adapters.TestDockerAdaptersReal.test_exiftool_and_strings_on_workspace_artifact"],
        "real_scenario": "真实 exiftool/strings 读取任务工作区版本化产物",
    },
    {
        "area": "P1 工具底座",
        "feature": "MCP stdio 进程联邦",
        "tests": ["tests.usecases.test_uc_mcp.TestMCPUseCases.test_stdio_process_discovery_and_call_through_broker"],
        "real_scenario": "真实 Python 子进程通过 stdio JSON-RPC 暴露工具，经 Broker 调用",
    },
    {
        "area": "P1 工具底座",
        "feature": "MCP Streamable HTTP 联邦",
        "tests": ["tests.usecases.test_uc_mcp.TestMCPUseCases.test_streamable_http_mcp_discovery_and_call"],
        "real_scenario": "本地真实 HTTP MCP 服务发现/调用",
    },
    {
        "area": "P1 工具底座",
        "feature": "MCP 工具策略/审批/执行侧 Scope",
        "tests": [
            "tests.usecases.test_uc_mcp.TestMCPUseCases.test_mcp_approval_flow",
            "tests.usecases.test_uc_mcp.TestMCPUseCases.test_mcp_scope_gate_blocks_out_of_scope_url",
        ],
        "real_scenario": "MCP 工具经审批后执行；越权 URL 被 MCP 执行侧拒绝",
    },
    {
        "area": "P1 工具底座",
        "feature": "工具检索/帮助/异步作业",
        "tests": ["tests.usecases.test_uc_tools_web.TestBuiltinToolsOnRealWebTarget.test_tool_search_help_and_async_jobs"],
        "real_scenario": "真实 job_start 启动版本化脚本、轮询状态、取消长任务",
    },
    {
        "area": "P1 工具底座",
        "feature": "三层 Scope 与越权阻断",
        "tests": ["tests.usecases.test_uc_governance.TestGovernanceUseCases.test_scope_denial_is_enforced_before_network"],
        "real_scenario": "越权目标在产生任何网络流量前被拒绝，靶标零请求",
    },
    {
        "area": "P1 工具底座",
        "feature": "审批 ASK/批准/拒绝与恢复执行",
        "tests": [
            "tests.usecases.test_uc_governance.TestGovernanceUseCases.test_approval_ask_approve_and_execute",
            "tests.usecases.test_uc_governance.TestGovernanceUseCases.test_approval_rejection_blocks_execution",
        ],
        "real_scenario": "真实 DELETE 请求挂起审批；批准后到达靶标，拒绝后零副作用",
    },
    {
        "area": "P1 工具底座",
        "feature": "预算硬停",
        "tests": ["tests.usecases.test_uc_governance.TestGovernanceUseCases.test_budget_hard_stop"],
        "real_scenario": "单动作预算任务第二次真实工具调用被预算拒绝",
    },
    {
        "area": "P1 工具底座",
        "feature": "幂等键与重放缓存",
        "tests": ["tests.usecases.test_uc_governance.TestGovernanceUseCases.test_idempotency_replays_without_side_effects"],
        "real_scenario": "重复请求命中缓存，靶标请求计数不增加",
    },
    {
        "area": "P1 工具底座",
        "feature": "SHA-256 证据与篡改检测",
        "tests": ["tests.usecases.test_uc_governance.TestGovernanceUseCases.test_evidence_tamper_detection"],
        "real_scenario": "真实工具证据落盘后篡改文件，完整性校验失败",
    },
    {
        "area": "P1 工具底座",
        "feature": "审计哈希链",
        "tests": ["tests.usecases.test_uc_governance.TestGovernanceUseCases.test_audit_hash_chain_valid_after_real_actions"],
        "real_scenario": "真实动作后审计链完整可验证",
    },
    {
        "area": "P1 工具底座",
        "feature": "录制代理（放行/外发阻断/记录）",
        "tests": ["tests.usecases.test_uc_governance.TestGovernanceUseCases.test_recording_proxy_blocks_exfiltration_and_records_traffic"],
        "real_scenario": "真实 HTTP 代理记录正常流量，并以 403 阻断 exfil 关键字请求",
    },
    {
        "area": "P1 工具底座",
        "feature": "RBAC 职责分离",
        "tests": ["tests.usecases.test_uc_governance.TestGovernanceUseCases.test_rbac_separation_of_duties"],
        "real_scenario": "red_operator 无审批权、director 有审批权",
    },
    {
        "area": "P1 工具底座",
        "feature": "任务工具白名单/角色风险上限",
        "tests": ["tests.usecases.test_uc_governance.TestGovernanceUseCases.test_task_tool_allowlist_and_role_risk_ceiling"],
        "real_scenario": "真实任务仅允许 http_probe 且 high 风险动作被角色上限拒绝",
    },
    {
        "area": "P1 工具底座",
        "feature": "Pentest 通道（Docker 隔离/无宿主执行）",
        "tests": [
            "tests.usecases.test_uc_docker_adapters.TestDockerAdaptersReal.test_container_isolation_blocks_out_of_scope_target",
            "tests.usecases.test_uc_docker_adapters.TestDockerAdaptersReal.test_adapter_output_is_recorded_as_evidence",
        ],
        "real_scenario": "容器内适配器，越权目标在容器执行前被拒绝；输出存证",
    },
    # ---------------------------------------------------------------- P2 攻击知识
    {
        "area": "P2 攻击知识",
        "feature": "24 个 Skills 索引/加载/检索",
        "tests": ["tests.usecases.test_uc_knowledge.TestKnowledgeUseCases.test_seeded_skills_and_roles_are_browsable"],
        "real_scenario": "真实种子技能包浏览、按标签渲染索引、全文检索",
    },
    {
        "area": "P2 攻击知识",
        "feature": "skill_list/skill_load 工具",
        "tests": ["tests.usecases.test_uc_knowledge.TestKnowledgeUseCases.test_skill_tools_through_broker"],
        "real_scenario": "Agent 经 Broker 真实加载技能正文",
    },
    {
        "area": "P2 攻击知识",
        "feature": "Roles CRUD 与任务绑定注入",
        "tests": ["tests.usecases.test_uc_knowledge.TestKnowledgeUseCases.test_role_binding_injects_prompt_skills_and_risk_ceiling"],
        "real_scenario": "真实角色 prompt/skills 注入到 WorkerAgent 上下文",
    },
    {
        "area": "P2 攻击知识",
        "feature": "KB 入库/检索/任务注入/删除",
        "tests": [
            "tests.usecases.test_uc_knowledge.TestKnowledgeUseCases.test_kb_ingest_search_and_injection",
            "tests.usecases.test_uc_knowledge.TestKnowledgeUseCases.test_kb_document_lifecycle",
        ],
        "real_scenario": "真实文档入库后 FTS/向量混合检索命中并注入任务上下文",
    },
    # ---------------------------------------------------------------- P3 触达面
    {
        "area": "P3 触达面",
        "feature": "真实浏览器 MCP（Playwright）",
        "tests": ["tests.usecases.test_uc_mcp.TestMCPUseCases.test_real_browser_mcp"],
        "real_scenario": "真实 Chromium 打开靶标、点击 DOM、截图、读取网络请求",
        "gated": "XF_USECASE_BROWSER=1",
    },
    {
        "area": "P3 触达面",
        "feature": "5 家 OSINT 提供商协议/解析",
        "tests": ["tests.usecases.test_uc_reach.TestOSINTRealProtocol.test_five_providers_parse_real_http_responses"],
        "real_scenario": "真实 HTTP 请求本地协议级 Shodan/FOFA/Quake/ZoomEye/VT 端点并解析",
    },
    {
        "area": "P3 触达面",
        "feature": "OSINT 被动 Scope 门禁与缺 Key 零网络",
        "tests": [
            "tests.usecases.test_uc_reach.TestOSINTRealProtocol.test_passive_scope_gate_denies_out_of_scope_query",
            "tests.usecases.test_uc_reach.TestOSINTRealProtocol.test_missing_key_fails_without_network",
        ],
        "real_scenario": "越权查询与无 Key 请求均在本地零网络失败",
    },
    {
        "area": "P3 触达面",
        "feature": "OSINT 速率限制",
        "tests": ["tests.usecases.test_uc_reach.TestOSINTRealProtocol.test_rate_limit_enforced_on_real_provider_calls"],
        "real_scenario": "真实 token bucket 限制：第二次调用在请求到达提供商前被 rate_limited",
    },
    {
        "area": "P3 触达面",
        "feature": "资产导入/DSL 查询/HTTP 补全",
        "tests": ["tests.usecases.test_uc_reach.TestAssetEnrichmentRealHTTP.test_import_enrich_dsl_and_scope_gate"],
        "real_scenario": "真实 CSV 导入 + 真实 HTTP 探测靶标写入资产图；越权补全 fail-closed",
    },
    {
        "area": "P3 触达面",
        "feature": "ScopeSentry MCP 资产同步",
        "tests": ["tests.usecases.test_uc_mcp.TestMCPUseCases.test_scopesentry_asset_sync_via_real_http_mcp"],
        "real_scenario": "真实 HTTP MCP 返回项目/资产，同步入资产图并可 DSL 检索",
    },
    {
        "area": "P3 触达面",
        "feature": "6 渠道通知真实投递",
        "tests": ["tests.usecases.test_uc_reach.TestNotificationChannelsRealProtocol.test_six_channels_deliver_to_real_endpoints"],
        "real_scenario": "真实 HTTP webhook 接收器 + 真实 SMTP 服务器收到全部 6 类通知",
    },
    {
        "area": "P3 触达面",
        "feature": "通知渠道测试/密钥掩码",
        "tests": ["tests.usecases.test_uc_reach.TestNotificationChannelsRealProtocol.test_channel_send_test_and_masking"],
        "real_scenario": "真实渠道测试投递与配置掩码回显",
    },
    {
        "area": "P3 触达面",
        "feature": "WebShell 注册/执行/文件/删除",
        "tests": ["tests.usecases.test_uc_reach.TestWebShellRealLifecycle.test_add_exec_file_list_remove"],
        "real_scenario": "真实 HTTP Shell 端点全生命周期经 Broker 执行",
    },
    # ---------------------------------------------------------------- P4 工作流
    {
        "area": "P4 工作流",
        "feature": "任务模板/分类/应用",
        "tests": ["tests.usecases.test_uc_workflow.TestWorkflowUseCases.test_template_apply_creates_governed_task"],
        "real_scenario": "真实模板创建任务并落 role/skills/allowlist/category/scope",
    },
    {
        "area": "P4 工作流",
        "feature": "cron 触发器/运行历史",
        "tests": ["tests.usecases.test_uc_workflow.TestWorkflowUseCases.test_cron_trigger_creates_task_and_run_history"],
        "real_scenario": "真实调度 tick 到期触发模板创建任务并记录 run",
    },
    {
        "area": "P4 工作流",
        "feature": "Webhook 触发器",
        "tests": ["tests.usecases.test_uc_workflow.TestWorkflowUseCases.test_webhook_trigger_creates_task"],
        "real_scenario": "真实 token webhook 触发建任务并记录 run",
    },
    {
        "area": "P4 工作流",
        "feature": "只读侧问",
        "tests": ["tests.usecases.test_uc_workflow.TestWorkflowUseCases.test_side_question_and_llm_recording"],
        "real_scenario": "真实任务侧问离线回答并持久化，不触发工具",
    },
    {
        "area": "P4 工作流",
        "feature": "LLM 调用记录",
        "tests": ["tests.usecases.test_uc_workflow.TestWorkflowUseCases.test_side_question_and_llm_recording"],
        "real_scenario": "真实记录元数据与统计，默认不落正文",
    },
    {
        "area": "P4 工作流",
        "feature": "Finding 独立复测",
        "tests": ["tests.usecases.test_uc_workflow.TestWorkflowUseCases.test_finding_retest_and_report_exports"],
        "real_scenario": "真实验证器验证发现后复测并产出 verdict",
    },
    {
        "area": "P4 工作流",
        "feature": "CSV/SARIF/Markdown/JSON 报告导出",
        "tests": ["tests.usecases.test_uc_workflow.TestWorkflowUseCases.test_finding_retest_and_report_exports"],
        "real_scenario": "真实 finding 图导出四种报告格式",
    },
    {
        "area": "P4 工作流",
        "feature": "侧问与报告导出的 Web API",
        "tests": ["tests.usecases.test_uc_web_console.TestWebConsoleProductSurface.test_side_question_and_report_export_apis"],
        "real_scenario": "真实 HTTP 侧问接口 + 真实 CSV/SARIF/Markdown 报告下载",
    },
    {
        "area": "P4 工作流",
        "feature": "企业字段与任务隔离",
        "tests": ["tests.usecases.test_uc_web_console.TestWebConsoleProductSurface.test_enterprise_task_creation_and_filter"],
        "real_scenario": "真实 Web API 创建企业归属任务并按 enterprise_id 过滤",
    },
    {
        "area": "P4 工作流",
        "feature": "清理账本与完成门禁",
        "tests": ["tests.usecases.test_uc_workflow.TestWorkflowUseCases.test_cleanup_enforcement_blocks_completion_until_recorded"],
        "real_scenario": "真实脚本写入产生 open 清理项，门禁阻止完成，记录后放行",
    },
    # ---------------------------------------------------------------- P5 控制台
    {
        "area": "P5 Web 控制台",
        "feature": "全部新功能 API 存活与 JSON 契约",
        "tests": ["tests.usecases.test_uc_web_console.TestWebConsoleProductSurface.test_spa_and_new_product_apis_are_live"],
        "real_scenario": "真实 HTTP 服务 25 条产品 API 全量请求",
    },
    {
        "area": "P5 Web 控制台",
        "feature": "任务 SSE 实时流",
        "tests": ["tests.usecases.test_uc_web_console.TestWebConsoleProductSurface.test_task_sse_stream_is_real_and_typed"],
        "real_scenario": "真实 text/event-stream 连接收到事件",
    },
    {
        "area": "P5 Web 控制台",
        "feature": "6 个新 Tab 的真实浏览器渲染",
        "tests": ["tests.usecases.test_uc_web_console.TestWebConsoleProductSurface.test_real_browser_ui_tabs"],
        "real_scenario": "真实 Chromium 点击 6 个 Tab 并断言页面标题",
        "gated": "XF_USECASE_BROWSER=1",
    },
    # ---------------------------------------------------------------- 工具链功能点
    {
        "area": "内置工具链",
        "feature": "HTTP 探测/攻击面提取",
        "tests": ["tests.usecases.test_uc_tools_web.TestBuiltinToolsOnRealWebTarget.test_http_probe_discovers_surface"],
        "real_scenario": "真实 HTTP 响应解析链接/表单",
    },
    {
        "area": "内置工具链",
        "feature": "端口探测/服务指纹/DNS",
        "tests": [
            "tests.usecases.test_uc_tools_web.TestBuiltinToolsOnRealWebTarget.test_port_check_and_service_fingerprint",
            "tests.usecases.test_uc_tools_web.TestBuiltinToolsOnRealWebTarget.test_dns_enum_real_resolver",
        ],
        "real_scenario": "真实 socket/HTTP/TLS 指纹与真实 DNS 解析",
    },
    {
        "area": "内置工具链",
        "feature": "敏感文件/哈希破解/凭据复用",
        "tests": ["tests.usecases.test_uc_tools_web.TestBuiltinToolsOnRealWebTarget.test_sensitive_files_hash_crack_and_credential_reuse"],
        "real_scenario": "真实 .env 泄漏 → 哈希破解 → 证据来源凭据复用访问 API",
    },
    {
        "area": "内置工具链",
        "feature": "归档获取/解压/SQLite 查询",
        "tests": ["tests.usecases.test_uc_tools_web.TestBuiltinToolsOnRealWebTarget.test_artifact_fetch_archive_and_sqlite"],
        "real_scenario": "真实 ZIP/SQLite 下载、解压与查询",
    },
    {
        "area": "内置工具链",
        "feature": "登录/管理面/IDOR",
        "tests": [
            "tests.usecases.test_uc_tools_web.TestBuiltinToolsOnRealWebTarget.test_login_and_admin_access",
            "tests.usecases.test_uc_tools_web.TestBuiltinToolsOnRealWebTarget.test_idor_api_key",
        ],
        "real_scenario": "真实表单登录、cookie 管理面访问、API Key IDOR",
    },
    {
        "area": "内置工具链",
        "feature": "上传并触发执行",
        "tests": ["tests.usecases.test_uc_tools_web.TestBuiltinToolsOnRealWebTarget.test_upload_exec_real_multipart"],
        "real_scenario": "真实 multipart 上传到靶标并触发执行标记",
    },
    {
        "area": "内置工具链",
        "feature": "独立验证器",
        "tests": ["tests.usecases.test_uc_tools_web.TestBuiltinToolsOnRealWebTarget.test_independent_verifier_flags_real_evidence"],
        "real_scenario": "真实证据中的 flag 由独立验证器确认",
    },
    {
        "area": "内置工具链",
        "feature": "沙箱脚本写入/执行",
        "tests": ["tests.usecases.test_uc_tools_web.TestSandboxOnRealWorkspace.test_write_script_then_execute_with_bash"],
        "real_scenario": "真实版本化脚本落盘并由沙箱执行",
    },
    {
        "area": "P5 Web 控制台",
        "feature": "既有 23 Tab 全量浏览器回归",
        "tests": [],
        "external_suite": "scripts/e2e_webui_all_tabs.mjs + scripts/e2e_playwright_all_pages.mjs",
        "real_scenario": "真实 Chromium 遍历既有 Tab（历史验收脚本；需运行 Web Console 且部分工作台需预置战役/靶场数据）",
    },
    {
        "area": "既有产品功能",
        "feature": "Chat / LLM 会话与流式消息",
        "tests": [],
        "external_suite": "tests.test_chat_service + scripts/e2e_all_web_apis.py (chat routes)",
        "real_scenario": "离线确定性 provider 的真实 HTTP 会话/消息/用量链路（既有验收，随全量套件执行）",
    },
    {
        "area": "既有产品功能",
        "feature": "演练战役 / 节点 / 审批 / 日志等工作台",
        "tests": [],
        "external_suite": "tests.test_campaign_manager + tests.test_nodes + scripts/e2e_all_web_apis.py",
        "real_scenario": "真实任务/审批/节点 API 全链（既有验收，随全量套件与 124 项 Web E2E 执行）",
    },
    {
        "area": "既有产品功能",
        "feature": "XBOW / Cybench / TSecBench 基准",
        "tests": [],
        "external_suite": "tests.test_xbow_benchmark + tests.test_cybench + tests.test_tsecbench",
        "real_scenario": "报告驱动/容器化的基准适配与评分链路（既有离线验收）",
    },
    {
        "area": "镜像工具补全",
        "feature": "xf-pentest 镜像内置工具全覆盖（138/142 适配器二进制，97.2%）",
        "tests": [],
        "external_suite": "scripts/verify_pentest_image.py + tests.test_pentest_image_inventory",
        "gated": "XF_TEST_PENTEST_IMAGE=1 + xf-pentest:latest",
        "real_scenario": "真实镜像以 no-network/cap-drop/read-only 启动，逐个 command -v 校验适配器二进制",
    },
    {
        "area": "镜像工具补全",
        "feature": "完整镜像真实适配器执行（httpx/whatweb/feroxbuster/dirsearch/katana/nuclei/checksec/ropper/pdfid/源码扫描）",
        "tests": [
            "tests.usecases.test_uc_pentest_image.TestPentestImageAdapters.test_httpx_and_whatweb_real_target",
            "tests.usecases.test_uc_pentest_image.TestPentestImageAdapters.test_feroxbuster_and_dirsearch_real_enumeration",
            "tests.usecases.test_uc_pentest_image.TestPentestImageAdapters.test_nuclei_version_and_katana_crawl",
            "tests.usecases.test_uc_pentest_image.TestPentestImageAdapters.test_checksec_ropper_pdfid_workspace_analysis",
            "tests.usecases.test_uc_pentest_image.TestPentestImageAdapters.test_source_scanners_real_workspace",
        ],
        "gated": "XF_USECASE_PENTEST_IMAGE=1 + XF_USECASE_DOCKER=1",
        "real_scenario": "真实 xf-pentest 容器内新装工具对本地靶标/工作区样本执行",
    },
    {
        "area": "镜像工具补全",
        "feature": "基础版镜像（xf-pentest:slim）常用工具集与体积约束",
        "tests": [],
        "external_suite": "scripts/verify_pentest_image.py --profile slim + tests.test_pentest_image_inventory (slim)",
        "gated": "XF_PENTEST_VARIANT=slim / XF_TEST_PENTEST_SLIM_IMAGE=1",
        "real_scenario": "官方 Kali 基础镜像 + 常用 recon/web/凭据/AD/取证工具，按 manifest 100% 校验且小于完整版",
    },
    {
        "area": "镜像工具补全",
        "feature": "基础版镜像真实适配器执行（nmap/ffuf/nikto/hydra/sqlmap/httpx/whatweb/binwalk/file/exiftool）",
        "tests": [
            "tests.usecases.test_uc_pentest_slim.TestSlimImageAdapters.test_nmap_ffuf_nikto_real_target",
            "tests.usecases.test_uc_pentest_slim.TestSlimImageAdapters.test_hydra_and_sqlmap_real_target",
            "tests.usecases.test_uc_pentest_slim.TestSlimImageAdapters.test_binwalk_file_exiftool_workspace",
            "tests.usecases.test_uc_pentest_slim.TestSlimImageAdapters.test_httpx_whatweb_real_target",
        ],
        "gated": "XF_USECASE_PENTEST_SLIM=1 + XF_USECASE_DOCKER=1",
        "real_scenario": "真实 xf-pentest:slim 容器内常用工具对本地靶标/工作区样本执行",
    },
    # ---------------------------------------------------------------- 真实靶场（外部）
    {
        "area": "真实靶场",
        "feature": "依赖零安装启动（stdlib-only 容器运行）",
        "tests": [],
        "external_suite": "tests.test_optional_dependencies + scripts/e2e_lab_topology_vulns.py",
        "real_scenario": "干净 python:*-alpine / bookworm 镜像中运行 node-agent/control-plane",
    },
    {
        "area": "真实靶场",
        "feature": "企业三区隔离靶场全链演练",
        "tests": [],
        "external_suite": "scripts/e2e_lab_topology_vulns.py",
        "gated": "XF_USECASE_ENTERPRISE=1",
        "real_scenario": "5 层企业网络 + 12 容器真实拓扑，验证跨区攻击链与禁入区阻断",
    },
    {
        "area": "真实靶场",
        "feature": "CTF 六分类真实靶场",
        "tests": [],
        "external_suite": "scripts/e2e_docker_ctf_6categories.py",
        "gated": "XF_USECASE_ENTERPRISE=1",
        "real_scenario": "6 类 CTF 容器靶场解题/验证/报告",
    },
    {
        "area": "真实靶场",
        "feature": "XBOW/TSecBench 基准集成",
        "tests": [],
        "external_suite": "tests.test_xbow_benchmark + tests.test_tsecbench",
        "real_scenario": "既有基准适配与评分链路（离线报告驱动）",
    },
]
