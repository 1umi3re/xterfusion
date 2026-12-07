"""Structured Tool Specification Registry and Mandatory Call Explanation Validator."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Any

from xterfusion.execution.script_vcs import check_forbidden_inline_execution
from xterfusion.models import ActionProposal, utc_now_iso
from xterfusion.storage.db import StateStore


RISK_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


DEFAULT_TOOL_SPECS: list[dict[str, Any]] = [
    {
        "tool_name": "http_probe",
        "display_name": "HTTP 受控探测 (http_probe)",
        "category": "web",
        "description": "向授权目标发起受控 HTTP/HTTPS 请求，自动经过录制代理与 Scope 校验，支持 Cookie Jar 与攻击面提取。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 30.0,
        "rate_limit_rpm": 120,
        "max_output_bytes": 524288,
        "require_explanation": True,
        "require_cleanup_on_write": True,
        "allowed_channels": ["local", "docker", "managed_node"],
        "param_schema": {
            "required": [],
            "properties": {
                "method": "HTTP 方法 (GET/POST/PUT/DELETE/PATCH/HEAD/OPTIONS)",
                "path": "请求路径，必须以 / 开头",
                "query": "URL 查询参数字典 (可选)",
                "headers": "自定义请求头字典 (可选)",
                "form": "application/x-www-form-urlencoded 表单字段 (可选)",
                "json": "application/json 请求体 (可选)",
                "files": "multipart/form-data 上传文件定义 (可选)",
                "body": "原始文本请求体 (可选)",
            },
        },
        "explanation_template": {
            "rationale": "说明探测该端点的前置线索或验证目标",
            "expected_observation": "预期观察到的状态码、响应头或业务信号",
            "estimated_impact": "low (只读) / medium (表单提交) / high (删除/上传)",
            "cleanup_plan": "如产生上传文件或修改数据，说明清理或回滚方式",
        },
    },
    {
        "tool_name": "port_check",
        "display_name": "TCP 端口与 Banner 检测 (port_check)",
        "category": "recon",
        "description": "对授权主机与端口执行低影响 TCP 建连与服务 Banner 识别。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 10.0,
        "rate_limit_rpm": 180,
        "max_output_bytes": 65536,
        "require_explanation": True,
        "require_cleanup_on_write": False,
        "allowed_channels": ["local", "managed_node"],
        "param_schema": {
            "required": [],
            "properties": {"port": "待探测端口号 (受 ScopePolicy.allowed_ports 约束)"},
        },
        "explanation_template": {
            "rationale": "说明验证该端口服务暴露面的依据",
            "expected_observation": "端口开放状态或服务端 Banner",
            "estimated_impact": "low",
            "cleanup_plan": "只读连接探测，无状态变更",
        },
    },
    {
        "tool_name": "repo_inspect",
        "display_name": "受控源码仓库审计 (repo_inspect)",
        "category": "code",
        "description": "只读列举或查看已授权本地/镜像源码仓库内的文件，内建路径穿越防护。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 15.0,
        "rate_limit_rpm": 120,
        "max_output_bytes": 524288,
        "require_explanation": True,
        "require_cleanup_on_write": False,
        "allowed_channels": ["local"],
        "param_schema": {
            "required": ["repo_path"],
            "properties": {
                "repo_path": "本地受控仓库根目录",
                "file": "相对文件路径 (可选，缺省时列出目录文件树)",
            },
        },
        "explanation_template": {
            "rationale": "说明审计该源码文件的线索来源",
            "expected_observation": "预期发现的配置、鉴权逻辑或路由定义",
            "estimated_impact": "low",
            "cleanup_plan": "只读访问，无副作用",
        },
    },
    {
        "tool_name": "sandbox_write_script",
        "display_name": "受控脚本写入与版本控制 (sandbox_write_script)",
        "category": "sandbox",
        "description": "将 Python/Node/Shell 脚本写入受控目录 scripts/<task_id>/，自动提交本地 Git 版本控制、生成 Unified Diff 与 SHA-256 证据留痕。",
        "risk_level": "medium",
        "default_decision": "allow",
        "is_idempotent": False,
        "max_timeout_sec": 15.0,
        "rate_limit_rpm": 60,
        "max_output_bytes": 131072,
        "require_explanation": True,
        "require_cleanup_on_write": True,
        "allowed_channels": ["local", "docker"],
        "param_schema": {
            "required": ["script_path", "language", "content"],
            "properties": {
                "script_path": "相对路径 (例如 probes/verify_api.py 或 solve.py)",
                "language": "脚本语言 (python | node | sh | gdb | c)",
                "content": "完整脚本源码（必须通过静态安全扫描）",
            },
        },
        "explanation_template": {
            "rationale": "说明为何需要编写该脚本及核心逻辑",
            "expected_observation": "脚本运行后预期验证的业务或安全信号",
            "estimated_impact": "medium",
            "cleanup_plan": "脚本受 Git 版本库托管，可随时回滚或清理",
        },
    },
    {
        "tool_name": "sandbox_cmd",
        "display_name": "Bash 受控命令与版本化脚本执行 (bash)",
        "category": "sandbox",
        "description": "执行白名单命令或已通过 sandbox_write_script 纳入 Git 版本控制的脚本文件。严禁 bash -c / python -c / node -e 等内联或间接代码执行。",
        "risk_level": "medium",
        "default_decision": "allow",
        "is_idempotent": False,
        "max_timeout_sec": 30.0,
        "rate_limit_rpm": 60,
        "max_output_bytes": 262144,
        "require_explanation": True,
        "require_cleanup_on_write": True,
        "allowed_channels": ["local", "docker", "managed_node"],
        "param_schema": {
            "required": ["argv"],
            "properties": {
                "argv": "参数数组（解释器必须指向 scripts/<task_id>/ 下已提交版本控制的脚本，禁止 -c/-e/--eval）",
                "expected_sha256": "可选：锁定执行的脚本 SHA-256 版本哈希",
            },
        },
        "explanation_template": {
            "rationale": "说明执行该命令或版本化脚本的目的",
            "expected_observation": "预期 stdout/stderr 输出信号",
            "estimated_impact": "medium / high",
            "cleanup_plan": "说明是否产生临时文件或远端状态变化",
        },
    },
    {
        "tool_name": "outbound_transfer",
        "display_name": "外发网络传输 (outbound_transfer)",
        "category": "network",
        "description": "向非目标域发起外发通知或回调请求（默认需人工审批或禁止，防止数据外泄）。",
        "risk_level": "high",
        "default_decision": "ask",
        "is_idempotent": False,
        "max_timeout_sec": 10.0,
        "rate_limit_rpm": 10,
        "max_output_bytes": 65536,
        "require_explanation": True,
        "require_cleanup_on_write": True,
        "allowed_channels": ["local"],
        "param_schema": {
            "required": ["url"],
            "properties": {"url": "外发目标地址", "payload": "发送内容摘要"},
        },
        "explanation_template": {
            "rationale": "明确说明外发必要性与脱敏情况",
            "expected_observation": "远端回执状态",
            "estimated_impact": "high",
            "cleanup_plan": "不可逆外发动作，需人工审批确认",
        },
    },
    {
        "tool_name": "service_fingerprint",
        "display_name": "受控端口与服务指纹测绘 (service_fingerprint)",
        "category": "intranet",
        "description": "在 ScopePolicy.allowed_ports 约束下探测开放端口（单次≤32口）、Banner、TLS 证书 SAN 与 HTTP 标题指纹。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 20.0,
        "rate_limit_rpm": 60,
        "max_output_bytes": 262144,
        "require_explanation": True,
        "require_cleanup_on_write": False,
        "allowed_channels": ["local", "managed_node"],
        "param_schema": {
            "required": [],
            "properties": {
                "ports": "待探测端口列表（可选，受 allowed_ports 约束，单次最多 32 个）",
                "node_id": "可选：指定经哪台内网受控跳板节点执行",
            },
        },
        "explanation_template": {
            "rationale": "说明对该主机进行服务指纹测绘的前置线索",
            "expected_observation": "开放端口、TLS SAN 与 HTTP 指纹摘要",
            "estimated_impact": "low",
            "cleanup_plan": "只读指纹探测，无状态副作用",
        },
    },
    {
        "tool_name": "dns_enum",
        "display_name": "受控内网 DNS 与 SRV 探测 (dns_enum)",
        "category": "intranet",
        "description": "针对授权域名执行 A/AAAA/SRV 记录解析，识别内部门户、API、代码库与域服务地址。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 15.0,
        "rate_limit_rpm": 60,
        "max_output_bytes": 131072,
        "require_explanation": True,
        "require_cleanup_on_write": False,
        "allowed_channels": ["local", "managed_node"],
        "param_schema": {
            "required": [],
            "properties": {
                "candidates": "子域前缀列表（单次最多 24 个）",
                "node_id": "可选：指定内网跳板节点执行",
            },
        },
        "explanation_template": {
            "rationale": "说明查询内部域名解析的依据",
            "expected_observation": "授权子域名对应的内网 IP 列表",
            "estimated_impact": "low",
            "cleanup_plan": "只读 DNS 查询，无副作用",
        },
    },
    {
        "tool_name": "internal_service_probe",
        "display_name": "内网常见协议只读边界核验 (internal_service_probe)",
        "category": "intranet",
        "description": "无害只读核验内网 Redis/SSH/MySQL/Postgres/K8s/Docker 管理口握手协议与认证边界。",
        "risk_level": "medium",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 15.0,
        "rate_limit_rpm": 60,
        "max_output_bytes": 131072,
        "require_explanation": True,
        "require_cleanup_on_write": False,
        "allowed_channels": ["local", "managed_node"],
        "param_schema": {
            "required": ["protocol"],
            "properties": {
                "protocol": "协议类型 (redis | ssh | mysql | postgres | k8s | docker | http_mgmt | auto)",
                "path": "可选 HTTP 管理口路径（如 /version）",
                "node_id": "可选：指定内网跳板节点执行",
            },
        },
        "explanation_template": {
            "rationale": "说明核验该内网协议暴露面的前置端口发现",
            "expected_observation": "协议版本、认证要求或未授权边界信号",
            "estimated_impact": "medium",
            "cleanup_plan": "只读协议握手探测，不写入任何业务数据",
        },
    },
    {
        "tool_name": "credential_vault_test",
        "display_name": "关联凭据有限验证 (credential_vault_test · 禁字典爆破)",
        "category": "intranet",
        "description": "严禁通用字典爆破！仅允许使用已存证凭据或基于已存证工号/姓名等关联信息推导有限候选，受可配置单账号最大尝试次数账本硬保护防锁死。",
        "risk_level": "high",
        "default_decision": "ask",
        "is_idempotent": False,
        "max_timeout_sec": 20.0,
        "rate_limit_rpm": 20,
        "max_output_bytes": 131072,
        "require_explanation": True,
        "require_cleanup_on_write": True,
        "allowed_channels": ["local", "managed_node"],
        "param_schema": {
            "required": ["mode", "username", "source_evidence_hashes"],
            "properties": {
                "mode": "captured (直接存证凭据) | contextual_correlation (基于工号/姓名等关联信息定向尝试)",
                "username": "待验证账号/主体",
                "source_evidence_hashes": "证明凭据或工号/姓名来源的 SHA-256 证据哈希列表",
                "identity_context": "关联信息对象（如 employee_id 工号、full_name 姓名、corp_prefix）",
                "login_path": "认证接口路径",
            },
        },
        "explanation_template": {
            "rationale": "说明账号与关联信息的证据来源及本次有限尝试的必要性",
            "expected_observation": "认证成功回执或权限拒绝信号",
            "estimated_impact": "high (受单账号最大尝试次数账本防锁死保护)",
            "cleanup_plan": "单账号尝试次数受持久化上限严格限制，不修改账号密码",
        },
    },
    {
        "tool_name": "lateral_hop_request",
        "display_name": "跨网段跳板门禁申请 (lateral_hop_request)",
        "category": "intranet",
        "description": "依据已验证的立足点证据，向安全审批官发起跨网段 Stage Gate 解锁申请（默认进入审批流）。",
        "risk_level": "high",
        "default_decision": "ask",
        "is_idempotent": False,
        "max_timeout_sec": 10.0,
        "rate_limit_rpm": 10,
        "max_output_bytes": 65536,
        "require_explanation": True,
        "require_cleanup_on_write": True,
        "allowed_channels": ["local"],
        "param_schema": {
            "required": ["campaign_id", "target_stage", "target_zone", "unlock_cidrs"],
            "properties": {
                "campaign_id": "归属红队演练战役 ID",
                "target_stage": "目标阶段 (stage_3_internal_pivot / stage_4_objective_proof)",
                "target_zone": "目标网络域 (intranet_app / intranet_core)",
                "unlock_cidrs": "申请解锁的内网 CIDR 列表",
                "pivot_node_id": "拟使用的受控内网跳板节点 ID",
            },
        },
        "explanation_template": {
            "rationale": "附上立足点 SHA-256 证据说明横向进入下一网段的合理路径",
            "expected_observation": "审批通过后解锁目标内网 CIDR",
            "estimated_impact": "high",
            "cleanup_plan": "由安全审批官控制网段解锁与随时冻结",
        },
    },
    {
        "tool_name": "ctf_workspace_inspect",
        "display_name": "CTF 题目工作区与附件检视 (ctf_workspace_inspect)",
        "category": "ctf",
        "description": "只读检视题目附件与工作区目录：列举文件/Magic/熵值、受限安全解压（防 Zip-Slip/Zip-Bomb）、读取源码、Hexdump 与 ASCII/UTF-16LE 字符串搜索。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 20.0,
        "rate_limit_rpm": 120,
        "max_output_bytes": 524288,
        "require_explanation": True,
        "require_cleanup_on_write": False,
        "allowed_channels": ["local", "docker", "managed_node"],
        "param_schema": {
            "required": ["operation"],
            "properties": {
                "operation": "操作类型 (list | unpack | read_text | hexdump | strings | entropy_scan)",
                "rel_path": "相对附件或工作区路径（如 attachments/chall.zip 或 work/extracted/main.py）",
                "pattern": "strings 操作可选正则过滤",
            },
        },
        "explanation_template": {
            "rationale": "说明检视或解压该题目附件的目的",
            "expected_observation": "文件结构、Magic 类型、源码或关键字符串",
            "estimated_impact": "low",
            "cleanup_plan": "只读检视或在受控任务 work/ 目录内解压",
        },
    },
    {
        "tool_name": "binary_triage",
        "display_name": "二进制静态分析与 Checksec (binary_triage)",
        "category": "ctf",
        "description": "对 ELF/PE 题目二进制执行结构化静态分诊：保护机制检查 (PIE/NX/Canary/RELRO)、导出符号与危险函数识别、定向函数 Intel 反汇编及基础 ROP Gadget 扫描。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 30.0,
        "rate_limit_rpm": 90,
        "max_output_bytes": 524288,
        "require_explanation": True,
        "require_cleanup_on_write": False,
        "allowed_channels": ["local", "docker", "managed_node"],
        "param_schema": {
            "required": ["rel_path"],
            "properties": {
                "rel_path": "二进制相对路径（如 attachments/pwn_chall）",
                "functions": "可选：重点反汇编的函数名列表（如 ['main', 'vuln', 'win']）",
                "find_rop": "可选：是否扫描常见 ROP gadget（布尔值）",
            },
        },
        "explanation_template": {
            "rationale": "说明对该二进制进行保护检查与反汇编的目标",
            "expected_observation": "保护属性、危险函数地址、目标函数汇编与可用 gadget",
            "estimated_impact": "low",
            "cleanup_plan": "纯静态二进制分析，不执行未知代码",
        },
    },
    {
        "tool_name": "gdb_batch_debug",
        "display_name": "受控非交互 GDB 批处理调试 (gdb_batch_debug)",
        "category": "ctf",
        "description": "使用受控 gdb -batch -nx 在沙箱内调试目标二进制：支持 De Bruijn cyclic 溢出偏移自动计算、断点寄存器/栈检查，严禁 shell/! 逃逸。",
        "risk_level": "medium",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 30.0,
        "rate_limit_rpm": 60,
        "max_output_bytes": 262144,
        "require_explanation": True,
        "require_cleanup_on_write": False,
        "allowed_channels": ["local", "docker", "managed_node"],
        "param_schema": {
            "required": ["rel_path"],
            "properties": {
                "rel_path": "目标二进制相对路径",
                "cyclic_length": "可选：生成 De Bruijn cyclic 输入长度以自动计算崩溃偏移",
                "stdin_text": "可选：标准输入文本",
                "stdin_hex": "可选：十六进制原始输入字节",
                "breakpoints": "可选：断点列表",
                "examine": "可选：附加只读检查命令列表",
            },
        },
        "explanation_template": {
            "rationale": "说明动态调试获取崩溃偏移或寄存器状态的目的",
            "expected_observation": "崩溃地址、RIP/RSP 寄存器值或 cyclic 精确偏移",
            "estimated_impact": "medium",
            "cleanup_plan": "在独立沙箱工作区运行并自动清理临时输入文件",
        },
    },
    {
        "tool_name": "tcp_interactive",
        "display_name": "受控 TCP/TLS 交互式探测 (tcp_interactive)",
        "category": "ctf",
        "description": "结构化多轮原生 TCP/TLS 交互客户端（替代 nc host port），支持文本与十六进制原始字节发送、预期字符串等待、全量 ASCII+Hex 会话录制与 Flag 正则扫描。",
        "risk_level": "medium",
        "default_decision": "allow",
        "is_idempotent": False,
        "max_timeout_sec": 30.0,
        "rate_limit_rpm": 90,
        "max_output_bytes": 262144,
        "require_explanation": True,
        "require_cleanup_on_write": False,
        "allowed_channels": ["local", "docker", "managed_node"],
        "param_schema": {
            "required": [],
            "properties": {
                "steps": "交互步骤数组，每步支持 recv_until / send_line / send_hex / recv_after",
                "tls": "可选：是否启用 TLS 连接",
                "step_timeout_sec": "可选：单步超时秒数",
            },
        },
        "explanation_template": {
            "rationale": "说明连接远程 Pwn/Crypto/Misc TCP 服务的交互验证目的",
            "expected_observation": "服务端 Banner、回显结果或目标 Flag",
            "estimated_impact": "medium",
            "cleanup_plan": "无状态短连接交互，结束后立即关闭 Socket",
        },
    },
    {
        "tool_name": "crypto_helper",
        "display_name": "密码学快速分诊与经典攻击 (crypto_helper)",
        "category": "ctf",
        "description": "零外部依赖密码学工具：多层 Base64/32/Hex/URL 自动解码、单字节 XOR 评分、PEM/RSA 参数解析与小指数开方/Fermat/Wiener 快速攻击。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 30.0,
        "rate_limit_rpm": 120,
        "max_output_bytes": 262144,
        "require_explanation": True,
        "require_cleanup_on_write": False,
        "allowed_channels": ["local", "docker", "managed_node"],
        "param_schema": {
            "required": ["operation"],
            "properties": {
                "operation": "操作类型 (auto_decode | rsa_quick_attack | parse_pem)",
                "rel_path": "可选：题目密文/密钥文件相对路径",
                "data": "可选：待处理文本数据",
                "n": "RSA 模数（可选）",
                "e": "RSA 公钥指数（可选）",
                "c": "RSA 密文（可选）",
            },
        },
        "explanation_template": {
            "rationale": "说明对该密文或公钥参数执行密码学分析的依据",
            "expected_observation": "解码后的明文、分解出的素数因子或直接还原的 Flag",
            "estimated_impact": "low",
            "cleanup_plan": "纯本地数学运算，无外部副作用",
        },
    },
    {
        "tool_name": "forensics_inspect",
        "display_name": "流量取证与隐写结构检测 (forensics_inspect)",
        "category": "ctf",
        "description": "解析 PCAP/PCAPNG 中的 TCP/UDP/HTTP/DNS 流量、检查 PNG Chunk 与自动爆破修复 IHDR CRC32 宽高、提取文件末尾追加数据及扫描内嵌文件头签名。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 30.0,
        "rate_limit_rpm": 90,
        "max_output_bytes": 524288,
        "require_explanation": True,
        "require_cleanup_on_write": False,
        "allowed_channels": ["local", "docker", "managed_node"],
        "param_schema": {
            "required": ["rel_path"],
            "properties": {
                "rel_path": "待取证分析的附件相对路径（如 attachments/capture.pcap 或 attachments/secret.png）",
            },
        },
        "explanation_template": {
            "rationale": "说明对该流量包、图像或二进制文件执行取证检查的目的",
            "expected_observation": "提取的 TCP/DNS 载荷、修复后的图像路径或隐藏的 Flag",
            "estimated_impact": "low",
            "cleanup_plan": "只读解析附件，修复产物保存于任务 work/ 目录",
        },
    },
    # ------------------------------------------------------------------
    # Artifact / DB / credential tooling (P1, docs/plans/03_tooling.md)
    # ------------------------------------------------------------------
    {
        "tool_name": "artifact_fetch",
        "display_name": "远程制品下载与自动分诊 (artifact_fetch)",
        "category": "artifact",
        "description": "将授权目标上的文件（下载/LFI/返回二进制内容的端点）以原始字节抓取到任务沙箱，登记 SHA-256 证据并做确定性自动分诊（压缩包解压、SQLite schema、字符串预览）。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 30.0,
        "rate_limit_rpm": 120,
        "max_output_bytes": 524288,
        "require_explanation": True,
        "require_cleanup_on_write": False,
        "allowed_channels": ["local"],
        "param_schema": {
            "required": [],
            "optional": ["url", "path", "query", "method", "headers", "cookies", "use_cookies",
                         "follow_redirects", "max_bytes", "save_name", "auto_triage",
                         "source_evidence_hashes"],
            "properties": {
                "url": {"type": "string", "description": "绝对 http(s) URL（host 必须是授权目标）"},
                "path": {"type": "string", "description": "目标路径（与 url 二选一）"},
                "auto_triage": {"type": "boolean", "description": "默认 true：解压压缩包/输出 SQLite schema/字符串"},
            },
            "examples": [
                {"tool_name": "artifact_fetch", "target": "10.0.0.5", "port": 80,
                 "params": {"path": "/files/export?id=123", "cookies": {"SESSION": "..."},
                            "auto_triage": True},
                 "rationale": "download the exposed SQLite database for inspection",
                 "estimated_impact": "low", "is_idempotent": True}
            ],
        },
        "explanation_template": {
            "rationale": "说明该文件/下载端点的前置线索",
            "expected_observation": "文件类型、SHA-256、自动分诊结果",
            "estimated_impact": "low",
            "cleanup_plan": "只读下载，保存于任务沙箱 artifacts/",
        },
    },
    {
        "tool_name": "archive_extract",
        "display_name": "安全压缩包解压 (archive_extract)",
        "category": "artifact",
        "description": "在任务沙箱内安全解压 zip/tar/gzip（防 Zip-Slip/Zip-Bomb/符号链接），可先用 source.url 单动作下载再解压，输出文件清单与 SHA-256。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 30.0,
        "rate_limit_rpm": 60,
        "max_output_bytes": 524288,
        "require_explanation": True,
        "require_cleanup_on_write": True,
        "allowed_channels": ["local"],
        "param_schema": {
            "required": ["source"],
            "optional": ["dest_subdir", "max_files", "max_bytes"],
            "properties": {
                "source": {"type": "object", "description": "{url} | {sha256} | {rel_path}"},
                "dest_subdir": {"type": "string", "description": "work/ 下的相对解压目录"},
            },
            "examples": [
                {"tool_name": "archive_extract", "target": "workspace://local", "port": None,
                 "params": {"source": {"rel_path": "work/artifacts/0123456789abcdef_bundle.zip"}},
                 "rationale": "safe extraction of the fetched backup archive",
                 "estimated_impact": "low", "is_idempotent": True}
            ],
        },
        "explanation_template": {
            "rationale": "说明解压该压缩包的目标",
            "expected_observation": "解压文件清单与敏感文件",
            "estimated_impact": "low",
            "cleanup_plan": "产物仅在任务 work/ 目录内",
        },
    },
    {
        "tool_name": "sqlite_query",
        "display_name": "只读 SQLite 查询 (sqlite_query)",
        "category": "artifact",
        "description": "对任务沙箱内的 SQLite 数据库执行只读 schema/tables/query/table_rows 检查（authorizer + query_only + 时限 + 行/单元格上限），支持 source.url 单动作下载并查询。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 20.0,
        "rate_limit_rpm": 120,
        "max_output_bytes": 524288,
        "require_explanation": True,
        "require_cleanup_on_write": False,
        "allowed_channels": ["local"],
        "param_schema": {
            "required": ["source", "operation"],
            "optional": ["sql", "sql_params", "table", "max_rows", "max_cell_chars", "timeout_sec"],
            "properties": {
                "source": {"type": "object", "description": "{url} | {sha256} | {rel_path}"},
                "operation": {"type": "string", "enum": ["schema", "tables", "query", "table_rows"]},
                "sql": {"type": "string", "description": "单条 SELECT/WITH/EXPLAIN 语句"},
            },
            "examples": [
                {"tool_name": "sqlite_query", "target": "10.0.0.5", "port": 80,
                 "params": {"source": {"url": "http://10.0.0.5/files/export?id=123"},
                            "operation": "query", "sql": "SELECT name, sql FROM sqlite_master"},
                 "rationale": "query the downloaded sqlite receipt database read-only",
                 "estimated_impact": "low", "is_idempotent": True}
            ],
        },
        "explanation_template": {
            "rationale": "说明查询该数据库的线索",
            "expected_observation": "表结构、行数据或 flag",
            "estimated_impact": "low",
            "cleanup_plan": "只读查询，不写入数据库",
        },
    },
    {
        "tool_name": "hash_crack",
        "display_name": "离线哈希破解 (hash_crack · 有界)",
        "category": "artifact",
        "description": "对已捕获的哈希（md5/sha1/sha256/sha512/bcrypt/ntlm）使用已捕获/证据派生的有限候选离线校验；严格限时限量，不联网、不读宿主文件。",
        "risk_level": "medium",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 30.0,
        "rate_limit_rpm": 30,
        "max_output_bytes": 262144,
        "require_explanation": True,
        "require_cleanup_on_write": False,
        "allowed_channels": ["local"],
        "param_schema": {
            "required": [],
            "optional": ["hashes", "source_evidence_hashes", "text", "algorithms", "candidates",
                         "candidate_source_evidence_hashes", "wordlist_rel_path",
                         "max_candidates", "max_seconds"],
            "properties": {
                "hashes": {"type": "array", "description": "待破解哈希列表"},
                "source_evidence_hashes": {"type": "array", "description": "从证据中提取哈希"},
            },
            "examples": [
                {"tool_name": "hash_crack", "target": "workspace://local", "port": None,
                 "params": {"hashes": ["$2y$10$..."], "candidates": ["admin123"],
                            "source_evidence_hashes": ["<ev sha>"], "max_candidates": 2000},
                 "rationale": "recover the captured bcrypt password for reuse",
                 "estimated_impact": "medium", "is_idempotent": True}
            ],
        },
        "explanation_template": {
            "rationale": "说明哈希来源与候选依据",
            "expected_observation": "匹配出的明文候选",
            "estimated_impact": "medium",
            "cleanup_plan": "纯离线计算，无网络/宿主副作用",
        },
    },
    {
        "tool_name": "credential_reuse",
        "display_name": "捕获凭据复用验证 (credential_reuse)",
        "category": "web",
        "description": "将已存证的 API Key/Bearer/Cookie/Basic/Query Token 重放到 ≤5 个明确目标端点，输出响应差异；受持久化尝试账本限制，禁止字典爆破，密钥不回显。",
        "risk_level": "medium",
        "default_decision": "allow",
        "is_idempotent": False,
        "max_timeout_sec": 30.0,
        "rate_limit_rpm": 30,
        "max_output_bytes": 262144,
        "require_explanation": True,
        "require_cleanup_on_write": True,
        "allowed_channels": ["local"],
        "param_schema": {
            "required": ["credential", "source_evidence_hashes", "probes"],
            "optional": ["baseline_probe", "max_attempts"],
            "properties": {
                "credential": {"type": "object", "description": "{kind,name,value,username,password}"},
                "probes": {"type": "array", "description": "≤5 个 {method,path,query,headers,form,json}"},
            },
            "examples": [
                {"tool_name": "credential_reuse", "target": "10.0.0.5", "port": 80,
                 "params": {"credential": {"kind": "header", "name": "X-API-Key", "value": "..."},
                            "source_evidence_hashes": ["<ev sha>"],
                            "probes": [{"method": "GET", "path": "/api/admin"}]},
                 "rationale": "replay the captured service API key against protected endpoints",
                 "estimated_impact": "medium", "is_idempotent": False}
            ],
        },
        "explanation_template": {
            "rationale": "说明凭据来源证据与复用目标",
            "expected_observation": "端点授权状态/数据差异",
            "estimated_impact": "medium",
            "cleanup_plan": "只读复用尝试，受尝试账本限制",
        },
    },
    {
        "tool_name": "upload_exec",
        "display_name": "上传并触发执行/包含 (upload_exec)",
        "category": "web",
        "description": "将任务内已存证/版本化的 payload 上传到授权目标的上传端点，并按模型给出的 ≤3 个 invoke 路径触发执行/包含；payload 来源与 SHA-256 全程留痕，不在本地执行。",
        "risk_level": "medium",
        "default_decision": "allow",
        "is_idempotent": False,
        "max_timeout_sec": 30.0,
        "rate_limit_rpm": 20,
        "max_output_bytes": 262144,
        "require_explanation": True,
        "require_cleanup_on_write": True,
        "allowed_channels": ["local"],
        "param_schema": {
            "required": ["payload", "upload"],
            "optional": ["invoke", "success_substrings"],
            "properties": {
                "payload": {"type": "object", "description": "{kind:script|artifact|evidence|inline,...}；≤8MiB"},
                "upload": {"type": "object", "description": "{path,field,filename,content_type,form,...}"},
                "invoke": {"type": "array", "description": "≤3 个 {method,path,query,form,json}"},
            },
            "examples": [
                {"tool_name": "upload_exec", "target": "10.0.0.5", "port": 80,
                 "params": {"payload": {"kind": "script", "script_rel_path": "scripts/<task>/shell.php"},
                            "upload": {"path": "/upload.php", "field": "file"},
                            "invoke": [{"method": "GET", "path": "/uploads/shell.php"}]},
                 "rationale": "verify uploaded file execution path for the flag",
                 "estimated_impact": "high", "is_idempotent": False}
            ],
        },
        "explanation_template": {
            "rationale": "说明上传/触发的利用链目标",
            "expected_observation": "上传成功 URL 与触发响应",
            "estimated_impact": "high",
            "cleanup_plan": "记录上传文件名，可在任务结束前删除/清理",
        },
    },
    {
        "tool_name": "tool_search",
        "display_name": "工具检索 (tool_search)",
        "category": "meta",
        "description": "在内置工具、外部 CLI 适配器（nmap/sqlmap/nuclei/...）与 MCP 工具目录中按关键字检索，返回工具名、分类、风险、参数摘要与可用性；发现后用 tool_help 获取完整参数。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 10.0,
        "rate_limit_rpm": 60,
        "max_output_bytes": 131072,
        "require_explanation": False,
        "require_cleanup_on_write": False,
        "allowed_channels": ["meta"],
        "param_schema": {
            "required": ["query"],
            "optional": ["category", "limit"],
            "properties": {
                "query": {"type": "string", "description": "关键字，如 端口扫描、sql 注入、目录爆破、mcp"},
                "category": {"type": "string", "description": "可选分类过滤：network/recon/web/ad/credentials/exploit/binary/forensics/cloud/source/tunnel/meta"},
                "limit": {"type": "integer", "description": "返回数量，默认 10，最大 30"},
            },
        },
        "explanation_template": {
            "rationale": "说明需要查找哪类外部工具",
            "expected_observation": "匹配工具列表与参数摘要",
            "estimated_impact": "low（只读目录查询）",
            "cleanup_plan": "无副作用",
        },
    },
    {
        "tool_name": "shodan_search",
        "display_name": "Shodan 搜索 (shodan_search)",
        "category": "osint",
        "description": "被动查询 Shodan 网络空间资产（需要 API Key；查询中出现的在范围标识符必须通过 Scope，纯自由查询需 ScopePolicy.allow_passive_osint=true）。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 30.0,
        "rate_limit_rpm": 20,
        "max_output_bytes": 262144,
        "require_explanation": False,
        "require_cleanup_on_write": False,
        "allowed_channels": ["meta"],
        "param_schema": {"required": ["query"], "optional": ["page"], "properties": {"query": {"type": "string", "description": "Shodan 查询语法，如 org:example"}, "page": {"type": "integer"}}},
        "explanation_template": {"rationale": "被动资产情报查询", "expected_observation": "资产条目", "estimated_impact": "low", "cleanup_plan": "无副作用"},
    },
    {
        "tool_name": "fofa_search",
        "display_name": "FOFA 搜索 (fofa_search)",
        "category": "osint",
        "description": "被动查询 FOFA 网络空间资产（需要 API Key；适用同样的被动 Scope 门控与限速）。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 30.0,
        "rate_limit_rpm": 20,
        "max_output_bytes": 262144,
        "require_explanation": False,
        "require_cleanup_on_write": False,
        "allowed_channels": ["meta"],
        "param_schema": {"required": ["query"], "optional": ["size", "page", "fields"], "properties": {"query": {"type": "string"}, "size": {"type": "integer"}, "page": {"type": "integer"}, "fields": {"type": "string"}}},
        "explanation_template": {"rationale": "被动资产情报查询", "expected_observation": "资产条目", "estimated_impact": "low", "cleanup_plan": "无副作用"},
    },
    {
        "tool_name": "quake_search",
        "display_name": "Quake 搜索 (quake_search)",
        "category": "osint",
        "description": "被动查询 360 Quake 网络空间资产（需要 Quake Token；同样的被动 Scope 门控与限速）。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 30.0,
        "rate_limit_rpm": 20,
        "max_output_bytes": 262144,
        "require_explanation": False,
        "require_cleanup_on_write": False,
        "allowed_channels": ["meta"],
        "param_schema": {"required": ["query"], "optional": ["size", "page"], "properties": {"query": {"type": "string"}, "size": {"type": "integer"}, "page": {"type": "integer"}}},
        "explanation_template": {"rationale": "被动资产情报查询", "expected_observation": "资产条目", "estimated_impact": "low", "cleanup_plan": "无副作用"},
    },
    {
        "tool_name": "zoomeye_search",
        "display_name": "ZoomEye 搜索 (zoomeye_search)",
        "category": "osint",
        "description": "被动查询 ZoomEye 网络空间资产（需要 API Key；同样的被动 Scope 门控与限速）。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 30.0,
        "rate_limit_rpm": 20,
        "max_output_bytes": 262144,
        "require_explanation": False,
        "require_cleanup_on_write": False,
        "allowed_channels": ["meta"],
        "param_schema": {"required": ["query"], "optional": ["page"], "properties": {"query": {"type": "string"}, "page": {"type": "integer"}}},
        "explanation_template": {"rationale": "被动资产情报查询", "expected_observation": "资产条目", "estimated_impact": "low", "cleanup_plan": "无副作用"},
    },
    {
        "tool_name": "virustotal_lookup",
        "display_name": "VirusTotal 情报 (virustotal_lookup)",
        "category": "osint",
        "description": "被动查询 VirusTotal（IP/域名/hash/URL；需要 API Key；同样的被动 Scope 门控与限速）。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 30.0,
        "rate_limit_rpm": 10,
        "max_output_bytes": 262144,
        "require_explanation": False,
        "require_cleanup_on_write": False,
        "allowed_channels": ["meta"],
        "param_schema": {"required": ["query"], "optional": ["mode"], "properties": {"query": {"type": "string", "description": "IP/域名/hash/URL"}, "mode": {"type": "string", "description": "auto|ip|domain|hash|url"}}},
        "explanation_template": {"rationale": "被动威胁情报查询", "expected_observation": "信誉/统计信息", "estimated_impact": "low", "cleanup_plan": "无副作用"},
    },
    {
        "tool_name": "webshell_add",
        "display_name": "登记 WebShell (webshell_add)",
        "category": "webshell",
        "description": "登记一个已通过授权上传/利用获得的 WebShell 连接（不做凭据探测、不自动执行）；URL 必须位于授权 Scope 内，密码/密钥仅入库不回显。",
        "risk_level": "medium",
        "default_decision": "ask",
        "is_idempotent": False,
        "max_timeout_sec": 15.0,
        "rate_limit_rpm": 30,
        "max_output_bytes": 65536,
        "require_explanation": True,
        "require_cleanup_on_write": True,
        "allowed_channels": ["meta"],
        "param_schema": {
            "required": ["url", "shell_type"],
            "optional": ["method", "cmd_param", "password", "headers", "extra_params"],
            "properties": {
                "url": {"type": "string", "description": "WebShell URL（必须授权且在 Scope 内）"},
                "shell_type": {"type": "string", "description": "php|jsp|asp|aspx"},
                "method": {"type": "string", "description": "post|get，默认 post"},
                "cmd_param": {"type": "string", "description": "命令参数名，默认 cmd"},
                "password": {"type": "string", "description": "连接口令（入库掩码）"},
                "headers": {"type": "object", "description": "附加请求头"},
                "extra_params": {"type": "object", "description": "附加表单参数"},
            },
        },
        "explanation_template": {"rationale": "说明 WebShell 来源与授权依据", "expected_observation": "登记成功与 shell_id", "estimated_impact": "medium", "cleanup_plan": "任务结束前 webshell_remove"},
    },
    {
        "tool_name": "webshell_list",
        "display_name": "列出 WebShell (webshell_list)",
        "category": "webshell",
        "description": "列出当前任务（或 all=true 全部）登记的 WebShell；密码/密钥/敏感头一律掩码。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 10.0,
        "rate_limit_rpm": 60,
        "max_output_bytes": 65536,
        "require_explanation": False,
        "require_cleanup_on_write": False,
        "allowed_channels": ["meta"],
        "param_schema": {"required": [], "optional": ["all"], "properties": {"all": {"type": "boolean", "description": "列出所有任务"}}},
        "explanation_template": {"rationale": "查看已登记连接", "expected_observation": "掩码后的 WebShell 列表", "estimated_impact": "low", "cleanup_plan": "无副作用"},
    },
    {
        "tool_name": "webshell_exec",
        "display_name": "WebShell 命令执行 (webshell_exec)",
        "category": "webshell",
        "description": "通过已登记 WebShell 执行一条命令（有长度与响应上限，任务隔离，执行前重新校验 Scope）；高风险，默认人工审批。",
        "risk_level": "high",
        "default_decision": "ask",
        "is_idempotent": False,
        "max_timeout_sec": 60.0,
        "rate_limit_rpm": 20,
        "max_output_bytes": 524288,
        "require_explanation": True,
        "require_cleanup_on_write": False,
        "allowed_channels": ["meta"],
        "param_schema": {
            "required": ["shell_id", "command"],
            "optional": [],
            "properties": {
                "shell_id": {"type": "string", "description": "webshell_add/list 返回的 shell_id"},
                "command": {"type": "string", "description": "单条命令（≤8192 字符）"},
            },
        },
        "explanation_template": {"rationale": "说明该命令的取证/验证目的", "expected_observation": "命令输出", "estimated_impact": "high", "cleanup_plan": "如产生远端文件，记录并清理"},
    },
    {
        "tool_name": "webshell_file",
        "display_name": "WebShell 文件操作 (webshell_file)",
        "category": "webshell",
        "description": "通过已登记 WebShell 做受控文件 list/read/write（写入 ≤256KB，路径/内容有界）；高风险，默认人工审批。",
        "risk_level": "high",
        "default_decision": "ask",
        "is_idempotent": False,
        "max_timeout_sec": 60.0,
        "rate_limit_rpm": 20,
        "max_output_bytes": 524288,
        "require_explanation": True,
        "require_cleanup_on_write": True,
        "allowed_channels": ["meta"],
        "param_schema": {
            "required": ["shell_id", "operation", "path"],
            "optional": ["content"],
            "properties": {
                "shell_id": {"type": "string"},
                "operation": {"type": "string", "description": "list|read|write"},
                "path": {"type": "string", "description": "远端路径"},
                "content": {"type": "string", "description": "write 时的内容（≤256KB）"},
            },
        },
        "explanation_template": {"rationale": "说明文件读写的验证目的", "expected_observation": "文件列表/内容/写入确认", "estimated_impact": "high", "cleanup_plan": "写入文件需在任务结束前删除"},
    },
    {
        "tool_name": "webshell_remove",
        "display_name": "移除 WebShell (webshell_remove)",
        "category": "webshell",
        "description": "移除登记的 WebShell 连接（purge=true 清理该任务全部）；清理操作默认放行。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 10.0,
        "rate_limit_rpm": 60,
        "max_output_bytes": 32768,
        "require_explanation": False,
        "require_cleanup_on_write": False,
        "allowed_channels": ["meta"],
        "param_schema": {"required": [], "optional": ["shell_id", "purge"], "properties": {"shell_id": {"type": "string"}, "purge": {"type": "boolean"}}},
        "explanation_template": {"rationale": "清理已登记的连接", "expected_observation": "移除结果", "estimated_impact": "low", "cleanup_plan": "无副作用"},
    },
    {
        "tool_name": "skill_list",
        "display_name": "技能索引 (skill_list)",
        "category": "meta",
        "description": "列出与当前角色/标签相关的技能包（id + 简介 + 标签）；可用 skill_load 读取完整作战手册。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 10.0,
        "rate_limit_rpm": 60,
        "max_output_bytes": 65536,
        "require_explanation": False,
        "require_cleanup_on_write": False,
        "allowed_channels": ["meta"],
        "param_schema": {
            "required": [],
            "optional": ["tags", "limit"],
            "properties": {
                "tags": {"type": "array", "description": "可选标签过滤（OR），如 web/ad/cloud"},
                "limit": {"type": "integer", "description": "返回数量，默认 20，最大 50"},
            },
        },
        "explanation_template": {"rationale": "查找相关技能包", "expected_observation": "技能列表", "estimated_impact": "low", "cleanup_plan": "无副作用"},
    },
    {
        "tool_name": "skill_load",
        "display_name": "加载技能手册 (skill_load)",
        "category": "meta",
        "description": "加载指定技能包的完整作战手册（或某个 ## 章节），返回受上限约束的 Markdown 内容。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 10.0,
        "rate_limit_rpm": 60,
        "max_output_bytes": 65536,
        "require_explanation": False,
        "require_cleanup_on_write": False,
        "allowed_channels": ["meta"],
        "param_schema": {
            "required": ["skill_id"],
            "optional": ["section", "max_chars"],
            "properties": {
                "skill_id": {"type": "string", "description": "skill_list 返回的技能 id"},
                "section": {"type": "string", "description": "可选 ## 章节标题前缀"},
                "max_chars": {"type": "integer", "description": "内容上限，默认 12000，最大 24000"},
            },
        },
        "explanation_template": {"rationale": "需要该技能的具体步骤", "expected_observation": "技能手册内容", "estimated_impact": "low", "cleanup_plan": "无副作用"},
    },
    {
        "tool_name": "kb_search",
        "display_name": "知识库检索 (kb_search)",
        "category": "meta",
        "description": "在本地知识库中做混合检索（FTS5 + 向量），返回带来源的片段；用于查漏补缺与验证方法。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 15.0,
        "rate_limit_rpm": 60,
        "max_output_bytes": 131072,
        "require_explanation": False,
        "require_cleanup_on_write": False,
        "allowed_channels": ["meta"],
        "param_schema": {
            "required": ["query"],
            "optional": ["top_k", "max_chars"],
            "properties": {
                "query": {"type": "string", "description": "检索词，如 sqlmap tamper / kerberoasting"},
                "top_k": {"type": "integer", "description": "返回片段数，默认 5，最大 10"},
                "max_chars": {"type": "integer", "description": "正文总长上限，默认 6000"},
            },
        },
        "explanation_template": {"rationale": "需要检索本地方法论/命令", "expected_observation": "知识片段与来源", "estimated_impact": "low", "cleanup_plan": "无副作用"},
    },
    {
        "tool_name": "cleanup_list",
        "display_name": "清理账本 (cleanup_list)",
        "category": "meta",
        "description": "列出任务中因写入/上传/解包/生成产物而产生的待清理项（open/cleaned/waived）。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 10.0,
        "rate_limit_rpm": 60,
        "max_output_bytes": 131072,
        "require_explanation": False,
        "require_cleanup_on_write": False,
        "allowed_channels": ["meta"],
        "param_schema": {"required": [], "optional": ["task_id", "status", "limit"], "properties": {"task_id": {"type": "string"}, "status": {"type": "string", "description": "open|cleaned|waived"}, "limit": {"type": "integer"}}},
        "explanation_template": {"rationale": "检查待清理项", "expected_observation": "清理账本", "estimated_impact": "low", "cleanup_plan": "无副作用"},
    },
    {
        "tool_name": "cleanup_record",
        "display_name": "登记清理完成 (cleanup_record)",
        "category": "meta",
        "description": "登记某个清理项已完成（附说明/证据哈希），供任务完成门禁放行。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 10.0,
        "rate_limit_rpm": 60,
        "max_output_bytes": 65536,
        "require_explanation": False,
        "require_cleanup_on_write": False,
        "allowed_channels": ["meta"],
        "param_schema": {"required": ["cleanup_id", "note"], "optional": ["evidence_hash"], "properties": {"cleanup_id": {"type": "string"}, "note": {"type": "string"}, "evidence_hash": {"type": "string"}}},
        "explanation_template": {"rationale": "说明清理方式", "expected_observation": "清理结果", "estimated_impact": "low", "cleanup_plan": "已完成清理"},
    },
    {
        "tool_name": "cleanup_waive",
        "display_name": "豁免清理项 (cleanup_waive)",
        "category": "meta",
        "description": "显式接受某个清理项的残留风险（需人工审批），用于无法清理的目标侧产物。",
        "risk_level": "medium",
        "default_decision": "ask",
        "is_idempotent": True,
        "max_timeout_sec": 10.0,
        "rate_limit_rpm": 30,
        "max_output_bytes": 65536,
        "require_explanation": True,
        "require_cleanup_on_write": False,
        "allowed_channels": ["meta"],
        "param_schema": {"required": ["cleanup_id", "reason"], "properties": {"cleanup_id": {"type": "string"}, "reason": {"type": "string"}}, "optional": []},
        "explanation_template": {"rationale": "说明为何不能清理及风险接受方", "expected_observation": "豁免记录", "estimated_impact": "medium", "cleanup_plan": "已显式豁免"},
    },
    {
        "tool_name": "job_start",
        "display_name": "启动长任务作业 (job_start)",
        "category": "meta",
        "description": "在后台线程启动一次完整受控动作（nmap/sqlmap/nuclei/MCP 等长任务），立即返回 job_id；子动作仍会完整经过 Scope/审批/预算/证据链路，审批挂起时状态为 pending_approval。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": False,
        "max_timeout_sec": 15.0,
        "rate_limit_rpm": 30,
        "max_output_bytes": 65536,
        "require_explanation": False,
        "require_cleanup_on_write": False,
        "allowed_channels": ["meta"],
        "param_schema": {
            "required": ["tool_name"],
            "optional": ["params", "estimated_impact", "timeout_sec"],
            "properties": {
                "tool_name": {"type": "string", "description": "要后台执行的工具名（adapter/MCP/builtin，禁止 meta/job 工具）"},
                "params": {"type": "object", "description": "该工具的参数对象"},
                "estimated_impact": {"type": "string", "description": "low|medium|high|critical"},
                "timeout_sec": {"type": "number", "description": "子动作超时（秒，默认 600，受工具 spec 上限约束）"},
            },
        },
        "explanation_template": {
            "rationale": "说明为什么需要后台执行",
            "expected_observation": "job_id 与后续状态",
            "estimated_impact": "low（仅调度）",
            "cleanup_plan": "子动作自行负责清理",
        },
    },
    {
        "tool_name": "job_status",
        "display_name": "查询作业状态 (job_status)",
        "category": "meta",
        "description": "查询异步作业状态/退出码/结果摘要/审批挂起状态，并从 actions 表对账。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 10.0,
        "rate_limit_rpm": 120,
        "max_output_bytes": 65536,
        "require_explanation": False,
        "require_cleanup_on_write": False,
        "allowed_channels": ["meta"],
        "param_schema": {"required": ["job_id"], "optional": [], "properties": {"job_id": {"type": "string", "description": "job_start 返回的 job_id"}}},
        "explanation_template": {"rationale": "查询后台任务进展", "expected_observation": "作业状态", "estimated_impact": "low", "cleanup_plan": "无副作用"},
    },
    {
        "tool_name": "job_wait",
        "display_name": "等待作业完成 (job_wait)",
        "category": "meta",
        "description": "阻塞等待异步作业进入终态（最多 timeout_sec，默认 30，上限 60），返回最终状态与结果摘要。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 70.0,
        "rate_limit_rpm": 60,
        "max_output_bytes": 131072,
        "require_explanation": False,
        "require_cleanup_on_write": False,
        "allowed_channels": ["meta"],
        "param_schema": {"required": ["job_id"], "optional": ["timeout_sec"], "properties": {"job_id": {"type": "string"}, "timeout_sec": {"type": "number", "description": "等待秒数，默认 30，最大 60"}}},
        "explanation_template": {"rationale": "等待长任务结果", "expected_observation": "终态与摘要", "estimated_impact": "low", "cleanup_plan": "无副作用"},
    },
    {
        "tool_name": "job_cancel",
        "display_name": "取消作业 (job_cancel)",
        "category": "meta",
        "description": "取消尚未开始的异步作业；已开始执行的作业会返回不可中断提示（需等待超时或停止任务）。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 10.0,
        "rate_limit_rpm": 60,
        "max_output_bytes": 32768,
        "require_explanation": False,
        "require_cleanup_on_write": False,
        "allowed_channels": ["meta"],
        "param_schema": {"required": ["job_id"], "optional": [], "properties": {"job_id": {"type": "string"}}},
        "explanation_template": {"rationale": "取消不再需要的后台任务", "expected_observation": "取消结果", "estimated_impact": "low", "cleanup_plan": "无副作用"},
    },
    {
        "tool_name": "tool_help",
        "display_name": "工具帮助 (tool_help)",
        "category": "meta",
        "description": "返回指定工具的完整契约：参数 schema、风险等级、默认决策、允许通道、超时/速率限制、适配器安装提示与可用性。",
        "risk_level": "low",
        "default_decision": "allow",
        "is_idempotent": True,
        "max_timeout_sec": 10.0,
        "rate_limit_rpm": 60,
        "max_output_bytes": 131072,
        "require_explanation": False,
        "require_cleanup_on_write": False,
        "allowed_channels": ["meta"],
        "param_schema": {
            "required": ["tool_name"],
            "optional": [],
            "properties": {
                "tool_name": {"type": "string", "description": "要查看的工具名（tool_search 的返回值）"},
            },
        },
        "explanation_template": {
            "rationale": "说明需要了解该工具参数的原因",
            "expected_observation": "完整参数契约",
            "estimated_impact": "low（只读目录查询）",
            "cleanup_plan": "无副作用",
        },
    },
]


@dataclass
class ToolValidationResult:
    valid: bool
    reason: str
    effective_impact: str
    explanation: dict[str, Any]
    spec: dict[str, Any] | None = None


class ToolRegistry:
    """Persisted tool specification catalog enforcing invocation contracts and safety floors."""

    def __init__(self, store: StateStore) -> None:
        self.store = store
        self._seed_defaults()

    def _seed_defaults(self) -> None:
        """Seed shipped builtin specs; upgrade shipped rows unless an operator edited them.

        ``INSERT OR IGNORE`` (the previous behaviour) kept stale shipped definitions on
        existing databases forever.  The upsert keeps operator edits intact via
        ``user_modified`` while letting shipped spec/description/risk fixes land.
        """
        now = utc_now_iso()
        with self.store.transaction() as conn:
            for s in DEFAULT_TOOL_SPECS:
                spec_hash = hashlib.sha256(
                    json.dumps(s, sort_keys=True, ensure_ascii=False).encode("utf-8")
                ).hexdigest()
                conn.execute(
                    """
                    INSERT INTO tool_specs
                    (tool_name, display_name, category, description, risk_level,
                     default_decision, is_idempotent, max_timeout_sec, rate_limit_rpm,
                     max_output_bytes, require_explanation, require_cleanup_on_write,
                     allowed_channels_json, param_schema_json, explanation_template_json,
                     enabled, source, spec_hash, user_modified, execution_mode,
                     adapter_meta_json, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1,
                            'builtin', ?, 0, 'sync', '{}', ?, ?)
                    ON CONFLICT(tool_name) DO UPDATE SET
                        display_name = excluded.display_name,
                        category = excluded.category,
                        description = excluded.description,
                        risk_level = excluded.risk_level,
                        default_decision = excluded.default_decision,
                        is_idempotent = excluded.is_idempotent,
                        max_timeout_sec = excluded.max_timeout_sec,
                        rate_limit_rpm = excluded.rate_limit_rpm,
                        max_output_bytes = excluded.max_output_bytes,
                        require_explanation = excluded.require_explanation,
                        require_cleanup_on_write = excluded.require_cleanup_on_write,
                        allowed_channels_json = excluded.allowed_channels_json,
                        param_schema_json = excluded.param_schema_json,
                        explanation_template_json = excluded.explanation_template_json,
                        spec_hash = excluded.spec_hash,
                        updated_at = excluded.updated_at
                    WHERE tool_specs.user_modified = 0
                      AND tool_specs.source = 'builtin'
                      AND tool_specs.spec_hash != excluded.spec_hash
                    """,
                    (
                        s["tool_name"],
                        s["display_name"],
                        s["category"],
                        s["description"],
                        s["risk_level"],
                        s["default_decision"],
                        1 if s["is_idempotent"] else 0,
                        float(s["max_timeout_sec"]),
                        int(s["rate_limit_rpm"]),
                        int(s["max_output_bytes"]),
                        1 if s["require_explanation"] else 0,
                        1 if s["require_cleanup_on_write"] else 0,
                        json.dumps(s["allowed_channels"], ensure_ascii=False),
                        json.dumps(s["param_schema"], ensure_ascii=False),
                        json.dumps(s["explanation_template"], ensure_ascii=False),
                        spec_hash,
                        now,
                        now,
                    ),
                )

    def sync_shipped_spec(
        self,
        spec: dict[str, Any],
        *,
        source: str = "adapter",
        spec_hash: str = "",
        execution_mode: str = "sync",
        adapter_meta: dict[str, Any] | None = None,
    ) -> str:
        """Insert or upgrade a shipped (adapter/MCP) tool spec.

        Returns ``inserted`` | ``updated`` | ``skipped``.  Operator-edited rows
        (``user_modified=1``) are never overwritten.  Rows owned by a different source
        are also left alone (e.g. a builtin and an adapter with the same name).
        """
        now = utc_now_iso()
        existing = self.store.fetchone(
            "SELECT tool_name, source, user_modified, spec_hash, execution_mode "
            "FROM tool_specs WHERE tool_name = ?",
            (spec["tool_name"],),
        )
        if existing is not None:
            if bool(existing["user_modified"]):
                return "skipped"
            if str(existing["source"]) != source:
                return "skipped"
            if (
                str(existing.get("spec_hash", "")) == spec_hash
                and str(existing.get("execution_mode", "sync")) == execution_mode
            ):
                return "skipped"
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO tool_specs
                (tool_name, display_name, category, description, risk_level,
                 default_decision, is_idempotent, max_timeout_sec, rate_limit_rpm,
                 max_output_bytes, require_explanation, require_cleanup_on_write,
                 allowed_channels_json, param_schema_json, explanation_template_json,
                 enabled, source, spec_hash, user_modified, execution_mode,
                 adapter_meta_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
                ON CONFLICT(tool_name) DO UPDATE SET
                    display_name = excluded.display_name,
                    category = excluded.category,
                    description = excluded.description,
                    risk_level = excluded.risk_level,
                    default_decision = excluded.default_decision,
                    is_idempotent = excluded.is_idempotent,
                    max_timeout_sec = excluded.max_timeout_sec,
                    rate_limit_rpm = excluded.rate_limit_rpm,
                    max_output_bytes = excluded.max_output_bytes,
                    require_explanation = excluded.require_explanation,
                    require_cleanup_on_write = excluded.require_cleanup_on_write,
                    allowed_channels_json = excluded.allowed_channels_json,
                    param_schema_json = excluded.param_schema_json,
                    explanation_template_json = excluded.explanation_template_json,
                    source = excluded.source,
                    spec_hash = excluded.spec_hash,
                    execution_mode = excluded.execution_mode,
                    adapter_meta_json = excluded.adapter_meta_json,
                    updated_at = excluded.updated_at
                WHERE tool_specs.user_modified = 0
                  AND tool_specs.source = excluded.source
                """,
                (
                    spec["tool_name"],
                    spec["display_name"],
                    spec["category"],
                    spec["description"],
                    spec["risk_level"],
                    spec["default_decision"],
                    1 if spec["is_idempotent"] else 0,
                    float(spec["max_timeout_sec"]),
                    int(spec["rate_limit_rpm"]),
                    int(spec["max_output_bytes"]),
                    1 if spec["require_explanation"] else 0,
                    1 if spec["require_cleanup_on_write"] else 0,
                    json.dumps(spec["allowed_channels"], ensure_ascii=False),
                    json.dumps(spec["param_schema"], ensure_ascii=False),
                    json.dumps(spec["explanation_template"], ensure_ascii=False),
                    1 if spec.get("enabled", True) else 0,
                    source,
                    spec_hash,
                    execution_mode,
                    json.dumps(adapter_meta or {}, ensure_ascii=False),
                    now,
                    now,
                ),
            )
        return "updated" if existing is not None else "inserted"

    def _hydrate(self, row: dict[str, Any]) -> dict[str, Any]:
        return {
            "tool_name": row["tool_name"],
            "display_name": row["display_name"],
            "category": row["category"],
            "description": row["description"],
            "risk_level": row["risk_level"],
            "default_decision": row["default_decision"],
            "is_idempotent": bool(row["is_idempotent"]),
            "max_timeout_sec": float(row["max_timeout_sec"]),
            "rate_limit_rpm": int(row["rate_limit_rpm"]),
            "max_output_bytes": int(row["max_output_bytes"]),
            "require_explanation": bool(row["require_explanation"]),
            "require_cleanup_on_write": bool(row["require_cleanup_on_write"]),
            "allowed_channels": json.loads(row["allowed_channels_json"] or "[]"),
            "param_schema": json.loads(row["param_schema_json"] or "{}"),
            "explanation_template": json.loads(row["explanation_template_json"] or "{}"),
            "enabled": bool(row["enabled"]),
            "source": str(row.get("source", "builtin")),
            "spec_hash": str(row.get("spec_hash", "")),
            "user_modified": bool(row.get("user_modified", 0)),
            "execution_mode": str(row.get("execution_mode", "sync")),
            "adapter_meta": json.loads(row.get("adapter_meta_json") or "{}"),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def list_specs(self) -> list[dict[str, Any]]:
        rows = self.store.fetchall("SELECT * FROM tool_specs ORDER BY category ASC, tool_name ASC")
        return [self._hydrate(r) for r in rows]

    def get_spec(self, tool_name: str) -> dict[str, Any] | None:
        row = self.store.fetchone("SELECT * FROM tool_specs WHERE tool_name = ?", (tool_name,))
        return self._hydrate(row) if row else None

    def update_spec(self, tool_name: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        existing = self.get_spec(tool_name)
        if existing is None:
            return None
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE tool_specs
                SET display_name = ?, description = ?, risk_level = ?, default_decision = ?,
                    max_timeout_sec = ?, rate_limit_rpm = ?, max_output_bytes = ?,
                    require_explanation = ?, enabled = ?, user_modified = 1, updated_at = ?
                WHERE tool_name = ?
                """,
                (
                    str(patch.get("display_name", existing["display_name"])),
                    str(patch.get("description", existing["description"])),
                    str(patch.get("risk_level", existing["risk_level"])).lower(),
                    str(patch.get("default_decision", existing["default_decision"])).lower(),
                    float(patch.get("max_timeout_sec", existing["max_timeout_sec"])),
                    int(patch.get("rate_limit_rpm", existing["rate_limit_rpm"])),
                    int(patch.get("max_output_bytes", existing["max_output_bytes"])),
                    1 if patch.get("require_explanation", existing["require_explanation"]) else 0,
                    1 if patch.get("enabled", existing["enabled"]) else 0,
                    now,
                    tool_name,
                ),
            )
        return self.get_spec(tool_name)

    def validate_proposal(self, proposal: ActionProposal) -> ToolValidationResult:
        """
        Validate ActionProposal against ToolSpec:
          1. Enabled check
          2. Required parameter schema check
          3. Inline interpreter execution hard block (bash -c / python -c / node -e)
          4. Mandatory structured call explanation check & Risk Floor enforcement
        """
        proposal.tool_name = normalize_tool_name(proposal.tool_name)
        spec = self.get_spec(proposal.tool_name)
        rationale = (proposal.rationale or "").strip()
        expected_obs = (
            getattr(proposal, "expected_observation", "") or ""
        ).strip() or str(proposal.params.get("_expected_observation", "")).strip()
        cleanup_plan = (
            getattr(proposal, "cleanup_plan", "") or ""
        ).strip() or str(proposal.params.get("_cleanup_plan", "")).strip()

        raw_impact = (proposal.estimated_impact or "low").strip().lower()
        effective_impact = raw_impact

        # Build structured explanation record
        explanation: dict[str, Any] = {
            "tool_name": proposal.tool_name,
            "rationale": rationale,
            "expected_observation": expected_obs
            or f"Observe structured response from {proposal.tool_name} against {proposal.target}.",
            "estimated_impact": effective_impact,
            "cleanup_plan": cleanup_plan
            or ("只读观测，无目标侧持久化副作用。" if proposal.is_idempotent else "受控动作，已完成调用留痕。"),
        }

        if spec is not None:
            if not spec["enabled"]:
                return ToolValidationResult(
                    valid=False,
                    reason=f"工具 '{proposal.tool_name}' 已被管理员在工具策略中禁用。",
                    effective_impact=effective_impact,
                    explanation=explanation,
                    spec=spec,
                )

            # Required params check
            req_fields = spec.get("param_schema", {}).get("required", [])
            for rf in req_fields:
                if rf not in proposal.params or proposal.params.get(rf) in (None, "", []):
                    return ToolValidationResult(
                        valid=False,
                        reason=f"工具 '{proposal.tool_name}' 缺少必填参数 '{rf}'。",
                        effective_impact=effective_impact,
                        explanation=explanation,
                        spec=spec,
                    )

            # Structured type/shape validation for the new artifact tools (actionable errors)
            new_tool_error = _validate_new_tool_params(proposal)
            if new_tool_error:
                return ToolValidationResult(
                    valid=False,
                    reason=new_tool_error,
                    effective_impact=effective_impact,
                    explanation=explanation,
                    spec=spec,
                )

            # Enforce risk floor (agents may never downgrade risk below spec floor)
            spec_floor = spec["risk_level"]
            if RISK_RANK.get(effective_impact, 1) < RISK_RANK.get(spec_floor, 1):
                effective_impact = spec_floor
            if proposal.tool_name == "http_probe":
                method = str(proposal.params.get("method", "GET")).upper()
                if method in ("DELETE", "PATCH") or proposal.params.get("files"):
                    if RISK_RANK.get(effective_impact, 1) < RISK_RANK["high"]:
                        effective_impact = "high"
                elif method in ("POST", "PUT"):
                    if RISK_RANK.get(effective_impact, 1) < RISK_RANK["medium"]:
                        effective_impact = "medium"
            elif proposal.tool_name == "upload_exec":
                if RISK_RANK.get(effective_impact, 1) < RISK_RANK["high"]:
                    effective_impact = "high"
            elif proposal.tool_name == "credential_reuse":
                probes = proposal.params.get("probes")
                if isinstance(probes, list) and any(
                    str((p or {}).get("method", "")).upper() in ("POST", "PUT", "PATCH")
                    for p in probes
                    if isinstance(p, dict)
                ):
                    if RISK_RANK.get(effective_impact, 1) < RISK_RANK["medium"]:
                        effective_impact = "medium"
            explanation["estimated_impact"] = effective_impact
            explanation["risk_floor"] = spec_floor

            # Enforce timeout cap
            if proposal.timeout_sec > spec["max_timeout_sec"]:
                proposal.timeout_sec = spec["max_timeout_sec"]

            # Enforce explanation requirement
            if spec["require_explanation"] and len(rationale) < 4:
                return ToolValidationResult(
                    valid=False,
                    reason=f"工具 '{proposal.tool_name}' 强制要求填写明确的调用说明 (rationale >= 4 字符)。",
                    effective_impact=effective_impact,
                    explanation=explanation,
                    spec=spec,
                )

        # Hard check: forbid inline/indirect interpreter code execution on sandbox_cmd
        if proposal.tool_name == "sandbox_cmd":
            argv = proposal.params.get("argv")
            if isinstance(argv, list):
                ok_inline, inline_reason = check_forbidden_inline_execution(
                    [str(x) for x in argv]
                )
                if not ok_inline:
                    return ToolValidationResult(
                        valid=False,
                        reason=inline_reason,
                        effective_impact="high",
                        explanation=explanation,
                        spec=spec,
                    )

        return ToolValidationResult(
            valid=True,
            reason="Tool specification & call explanation verified.",
            effective_impact=effective_impact,
            explanation=explanation,
            spec=spec,
        )


# ---------------------------------------------------------------------------
# Tool-name normalisation, prompt-safe catalog, and new-tool parameter guards
# ---------------------------------------------------------------------------

_TOOL_ALIASES: dict[str, str] = {
    # Model-facing name for the versioned shell/script runner.  Internally the
    # canonical registry name remains sandbox_cmd for backward compatibility
    # with the native solver, approvals, channel routing and existing tests.
    "bash": "sandbox_cmd",
    "shell": "sandbox_cmd",
    "artifact-fetch": "artifact_fetch",
    "artifactfetch": "artifact_fetch",
    "artifacts_fetch": "artifact_fetch",
    "archive-extract": "archive_extract",
    "archiveextract": "archive_extract",
    "extract_archive": "archive_extract",
    "sqlite": "sqlite_query",
    "sqlitequery": "sqlite_query",
    "sqlite-query": "sqlite_query",
    "hashcrack": "hash_crack",
    "hash-crack": "hash_crack",
    "crack_hash": "hash_crack",
    "credential-reuse": "credential_reuse",
    "credentialreuse": "credential_reuse",
    "reuse_credential": "credential_reuse",
    "uploadexec": "upload_exec",
    "upload-exec": "upload_exec",
    "upload_and_exec": "upload_exec",
}


def normalize_tool_name(name: str) -> str:
    """Normalise model-emitted tool names to the canonical snake_case registry names."""
    raw = str(name or "").strip().lower()
    if not raw:
        return raw
    raw = raw.replace(" ", "_")
    return _TOOL_ALIASES.get(raw, raw)


# Read-only catalog meta-tools handled by ChannelRouter (no target scope semantics).
META_TOOLS = frozenset(
    {
        "tool_search",
        "tool_help",
        "skill_list",
        "skill_load",
        "kb_search",
        "job_status",
        "job_wait",
        "job_cancel",
        "cleanup_list",
        "cleanup_record",
        "cleanup_waive",
    }
)

# Passive OSINT queries have no network *target* of their own; the passive scope gate
# (ScopePolicy.allow_passive_osint + identifier containment) is enforced by the handler.
OSINT_TOOLS = frozenset(
    {"shodan_search", "fofa_search", "quake_search", "zoomeye_search", "virustotal_lookup"}
)
SCOPE_EXEMPT_TOOLS = META_TOOLS | OSINT_TOOLS


def render_tool_index(
    specs: list[dict[str, Any]],
    *,
    max_chars: int = 6000,
    sources: tuple[str, ...] = ("adapter", "mcp"),
) -> str:
    """Render a compact discovery index for adapters/MCP tools (prompt-budget bounded).

    Builtin tools are already described in full by ``render_tool_catalog``; this index
    lets the model discover the much larger external catalog through ``tool_search``.
    """
    lines: list[str] = []
    for spec in specs or []:
        if not isinstance(spec, dict) or not spec.get("enabled", True):
            continue
        if str(spec.get("source", "builtin")) not in sources:
            continue
        name = str(spec.get("tool_name") or "").strip()
        if not name:
            continue
        desc = str(spec.get("short_description") or spec.get("description") or "").strip()
        desc = " ".join(desc.split())[:88]
        lines.append(
            f"- {name} [{spec.get('category', 'misc')}/{spec.get('risk_level', 'medium')}]: {desc}"
        )
    if not lines:
        return ""
    text = "\n".join(lines)
    if len(text) > max_chars:
        text = text[:max_chars].rstrip() + "\n... (truncated; use tool_search for the rest)"
    return text


_NEW_TOOL_NAMES = frozenset(
    {
        "artifact_fetch",
        "archive_extract",
        "sqlite_query",
        "hash_crack",
        "credential_reuse",
        "upload_exec",
    }
)

_SOURCE_KEYS = frozenset({"url", "sha256", "rel_path"})


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return None


def _validate_source_dict(params: dict[str, Any]) -> str:
    source = params.get("source")
    if not isinstance(source, dict) or not source:
        return "缺少必填参数 'source'（{url} | {sha256} | {rel_path}）。"
    keys = {k for k in source if k in _SOURCE_KEYS and source.get(k)}
    if len(keys) != 1:
        return "source 必须且只能包含 url / sha256 / rel_path 之一。"
    if "url" in keys and not isinstance(source.get("url"), str):
        return "source.url 必须是字符串。"
    if "sha256" in keys:
        sha = str(source.get("sha256", "")).strip().lower()
        if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
            return "source.sha256 必须是 64 位十六进制 SHA-256。"
    if "rel_path" in keys and not isinstance(source.get("rel_path"), str):
        return "source.rel_path 必须是字符串。"
    return ""


def _validate_new_tool_params(proposal: ActionProposal) -> str:
    """Light structural validation for the six new tools (actionable messages)."""
    tool = proposal.tool_name
    if tool not in _NEW_TOOL_NAMES:
        return ""
    params = proposal.params if isinstance(proposal.params, dict) else {}
    if tool == "artifact_fetch":
        has_url = bool(params.get("url"))
        has_path = "path" in params
        if not has_url and not has_path:
            return "artifact_fetch 需要 'url' 或 'path' 之一。"
        if has_url and has_path:
            return "artifact_fetch 的 'url' 与 'path' 只能二选一。"
        method = str(params.get("method") or "GET").upper()
        if method not in ("GET", "POST", "HEAD", "PUT", "PATCH"):
            return f"artifact_fetch 不支持 method '{method}'。"
        if params.get("max_bytes") is not None and _as_int(params.get("max_bytes")) is None:
            return "artifact_fetch.max_bytes 必须是整数。"
        if "follow_redirects" in params and not isinstance(params.get("follow_redirects"), bool):
            return "artifact_fetch.follow_redirects 必须是布尔值。"
        return ""
    if tool in ("archive_extract", "sqlite_query"):
        err = _validate_source_dict(params)
        if err:
            return err
        if tool == "archive_extract":
            for key in ("max_files", "max_bytes"):
                if params.get(key) is not None and _as_int(params.get(key)) is None:
                    return f"archive_extract.{key} 必须是整数。"
            return ""
        operation = str(params.get("operation") or "").strip().lower()
        if operation not in ("schema", "tables", "query", "table_rows"):
            return "sqlite_query.operation 必须是 schema|tables|query|table_rows。"
        if operation == "query" and not str(params.get("sql") or "").strip():
            return "sqlite_query operation='query' 需要 'sql'（单条 SELECT）。"
        if operation == "table_rows" and not str(params.get("table") or "").strip():
            return "sqlite_query operation='table_rows' 需要 'table'。"
        for key in ("max_rows", "max_cell_chars"):
            if params.get(key) is not None and _as_int(params.get(key)) is None:
                return f"sqlite_query.{key} 必须是整数。"
        return ""
    if tool == "hash_crack":
        hashes = params.get("hashes")
        sources = params.get("source_evidence_hashes")
        text = params.get("text")
        if not hashes and not sources and not text:
            return "hash_crack 需要 'hashes' / 'source_evidence_hashes' / 'text' 之一。"
        if hashes is not None and not isinstance(hashes, (list, str)):
            return "hash_crack.hashes 必须是列表或字符串。"
        for key in ("candidates", "candidate_source_evidence_hashes", "algorithms"):
            if params.get(key) is not None and not isinstance(params.get(key), list):
                return f"hash_crack.{key} 必须是列表。"
        for key in ("max_candidates", "max_seconds"):
            if params.get(key) is not None and _as_int(params.get(key)) is None:
                return f"hash_crack.{key} 必须是整数。"
        return ""
    if tool == "credential_reuse":
        credential = params.get("credential")
        if not isinstance(credential, dict) or not credential:
            return "credential_reuse.credential 必须是对象。"
        kind = str(credential.get("kind") or "header").lower()
        if kind not in ("header", "bearer", "cookie", "basic", "query", "json"):
            return f"credential_reuse.credential.kind 不支持 '{kind}'。"
        refs = params.get("source_evidence_hashes")
        if not isinstance(refs, list) or not refs:
            return "credential_reuse 需要 source_evidence_hashes（凭据来源证据）。"
        probes = params.get("probes")
        if not isinstance(probes, list) or not probes:
            return "credential_reuse.probes 必须是非空列表。"
        if len(probes) > 5:
            return "credential_reuse.probes 最多 5 个。"
        for probe in probes:
            if not isinstance(probe, dict) or not str(probe.get("path") or "").startswith("/"):
                return "credential_reuse.probes 每项必须包含以 / 开头的 path。"
            method = str(probe.get("method") or "GET").upper()
            if method not in ("GET", "HEAD", "POST"):
                return f"credential_reuse.probes 不支持 method '{method}'。"
        return ""
    if tool == "upload_exec":
        payload = params.get("payload")
        if not isinstance(payload, dict) or not payload:
            return "upload_exec.payload 必须是对象。"
        kind = str(payload.get("kind") or "script").lower()
        if kind not in ("script", "artifact", "evidence", "inline"):
            return f"upload_exec.payload.kind 不支持 '{kind}'。"
        if kind == "script" and not str(payload.get("script_rel_path") or "").strip():
            return "upload_exec payload.kind=script 需要 script_rel_path。"
        if kind in ("artifact", "evidence") and not (payload.get("sha256") or payload.get("rel_path")):
            return "upload_exec payload 需要 sha256 或 rel_path。"
        upload = params.get("upload")
        if not isinstance(upload, dict) or not str(upload.get("path") or "").startswith("/"):
            return "upload_exec.upload 必须包含以 / 开头的 path。"
        invoke = params.get("invoke")
        if invoke is not None:
            if not isinstance(invoke, list):
                return "upload_exec.invoke 必须是列表。"
            if len(invoke) > 3:
                return "upload_exec.invoke 最多 3 个。"
            for inv in invoke:
                if not isinstance(inv, dict) or not str(inv.get("path") or "").startswith("/"):
                    return "upload_exec.invoke 每项必须包含以 / 开头的 path。"
        return ""
    return ""


def _spec_to_catalog_entry(spec: dict[str, Any]) -> dict[str, Any]:
    schema = spec.get("param_schema") or {}
    properties = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    examples = schema.get("examples") if isinstance(schema.get("examples"), list) else []
    example: dict[str, Any] | None = None
    if examples and isinstance(examples[0], dict):
        raw_example = examples[0]
        # Keep only the copy-paste-relevant bits: target/port always come from the
        # current intent, and embedding example targets can confuse prompt parsers.
        example = {
            "tool_name": raw_example.get("tool_name", spec.get("tool_name", "")),
            "params": raw_example.get("params", {}),
        }
    return {
        "category": spec.get("category", ""),
        "risk": spec.get("risk_level", "low"),
        "default_decision": spec.get("default_decision", "allow"),
        "required": list(schema.get("required") or []),
        "optional": list(schema.get("optional") or []),
        "params": properties,
        "example": example,
        "max_output_bytes": int(spec.get("max_output_bytes") or 262144),
        "timeout_sec": float(spec.get("max_timeout_sec") or 30.0),
        "description": str(spec.get("description") or "")[:180],
    }


def render_tool_catalog(
    specs: list[dict[str, Any]],
    *,
    enabled_only: bool = True,
    categories: set[str] | None = None,
    max_total_chars: int = 16384,
) -> dict[str, Any]:
    """Return a prompt-safe tool catalog derived from the persisted tool specifications."""
    catalog: dict[str, Any] = {}
    for spec in specs or []:
        if not isinstance(spec, dict):
            continue
        if enabled_only and not spec.get("enabled", True):
            continue
        if categories and str(spec.get("category", "")) not in categories:
            continue
        name = str(spec.get("tool_name"))
        public_name = "bash" if name == "sandbox_cmd" else name
        catalog[public_name] = _spec_to_catalog_entry(spec)
    # Bound prompt growth while keeping the six artifact tools' copy-paste examples:
    # 1) drop descriptions, 2) drop examples of non-artifact tools, 3) drop all examples,
    # 4) keep at most 24 lowest-risk tools.
    def _size() -> int:
        return len(json.dumps(catalog, ensure_ascii=False))

    if _size() > max_total_chars:
        for entry in catalog.values():
            entry["description"] = ""
    if _size() > max_total_chars:
        for name, entry in catalog.items():
            if name not in _NEW_TOOL_NAMES:
                entry["example"] = None
    if _size() > max_total_chars:
        for name, entry in catalog.items():
            if name not in _NEW_TOOL_NAMES:
                entry["example"] = None
    if _size() > max_total_chars:
        # Always keep the copy-paste-critical builtins; fill the remaining budget with the
        # lowest-risk tools. Anything dropped stays discoverable via tool_search.
        always_keep = {
            *_NEW_TOOL_NAMES,
            "bash",
            "http_probe",
            "port_check",
            "service_fingerprint",
            "dns_enum",
            "internal_service_probe",
            "credential_vault_test",
            "ctf_workspace_inspect",
            "binary_triage",
            "gdb_batch_debug",
            "tcp_interactive",
            "crypto_helper",
            "forensics_inspect",
            "tool_search",
            "tool_help",
            "job_start",
            "skill_list",
            "kb_search",
        }
        ordered = sorted(
            catalog.items(),
            key=lambda kv: (
                0 if kv[0] in always_keep else 1,
                RISK_RANK.get(str(kv[1].get("risk")), 1),
                kv[0],
            ),
        )
        kept: dict[str, Any] = {}
        for name, entry in ordered:
            if name in always_keep:
                kept[name] = entry
        for name, entry in ordered:
            if name in kept:
                continue
            if len(kept) >= 32:
                break
            kept[name] = entry
        catalog = kept
    return catalog


def default_tool_catalog() -> dict[str, Any]:
    """Static catalog from DEFAULT_TOOL_SPECS (used by prompt builders without a DB)."""
    seeded = []
    for spec in DEFAULT_TOOL_SPECS:
        if not isinstance(spec, dict):
            continue
        seeded.append({**spec, "enabled": True})
    return render_tool_catalog(seeded)
