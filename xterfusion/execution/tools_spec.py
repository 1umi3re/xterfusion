"""Structured Tool Specification Registry and Mandatory Call Explanation Validator."""

from __future__ import annotations

from dataclasses import dataclass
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
        "display_name": "受控命令与版本化脚本执行 (sandbox_cmd)",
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
        now = utc_now_iso()
        with self.store.transaction() as conn:
            for s in DEFAULT_TOOL_SPECS:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO tool_specs
                    (tool_name, display_name, category, description, risk_level,
                     default_decision, is_idempotent, max_timeout_sec, rate_limit_rpm,
                     max_output_bytes, require_explanation, require_cleanup_on_write,
                     allowed_channels_json, param_schema_json, explanation_template_json,
                     enabled, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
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
                        now,
                        now,
                    ),
                )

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
                    require_explanation = ?, enabled = ?, updated_at = ?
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
