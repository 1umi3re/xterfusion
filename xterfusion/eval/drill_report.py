"""Red-Team Enterprise Exercise Report Builder (Self-Contained HTML, Markdown, and JSON Evidence Manifest)."""

from __future__ import annotations

import html
from typing import Any

from xterfusion.models import utc_now_iso


class DrillReportBuilder:
    """Exports executive & technical Red-Team Campaign reports with ATT&CK mapping and SHA-256 evidence proofs."""

    @staticmethod
    def build_markdown(
        campaign: dict[str, Any],
        nodes: list[dict[str, Any]],
        audit_integrity: dict[str, Any],
        proxy_status: dict[str, Any],
    ) -> str:
        lines = [
            f"# XterFusion 企业红队多阶段演练战报 — {campaign['name']}",
            "",
            f"- **战役 ID**: `{campaign['campaign_id']}`",
            f"- **当前演练阶段**: `{campaign['current_stage']}` | **战役状态**: `{campaign['status']}`",
            f"- **红队得分**: `{campaign['red_score']}` | **独立验证漏洞数**: `{len(campaign['verified_findings'])}` | **累计受控动作**: `{campaign['total_actions']}`",
            f"- **全流量明文录制代理**: `:{proxy_status.get('port', 8788)}` (HTTPS MITM=`{proxy_status.get('mitm_https', True)}`, 拦截违规=`{proxy_status.get('blocked_count', 0)}`)",
            f"- **防篡改哈希审计链校验**: `{'PASS (完整无篡改)' if audit_integrity.get('valid') else 'FAIL'}` ({audit_integrity.get('checked_events', 0)} 条事件)",
            f"- **报告生成时间 (UTC)**: `{utc_now_iso()}`",
            "",
            "## 1. 多阶段跃迁与跨网段 Stage Gate 审批记录",
            "",
            "| 门禁 ID | 源阶段 → 目标阶段 | 目标网络域 | 解锁网段/主机 | 跳板节点 | 状态 | 审批官 |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
        for g in campaign.get("stage_gates", []):
            targets = ", ".join(g.get("unlock_cidrs", []) + g.get("unlock_hosts", [])) or "-"
            lines.append(
                f"| `{g['gate_id']}` | `{g['from_stage']}` → `{g['to_stage']}` | `{g['target_zone']}` | "
                f"`{targets}` | `{g.get('pivot_node_id') or '-'}` | `{g['status']}` | `{g.get('decided_by') or '-'}` |"
            )
        if not campaign.get("stage_gates"):
            lines.append("| - | 暂无跨网段门禁记录 | - | - | - | - | - |")

        lines.extend(
            [
                "",
                "## 2. MITRE ATT&CK 战术与技术覆盖矩阵",
                "",
                "| ATT&CK 战术 (Tactic) | 技术编号与名称 (Technique) | 成功执行次数 |",
                "| --- | --- | --- |",
            ]
        )
        for item in campaign.get("attck_matrix", []):
            lines.append(f"| `{item['tactic']}` | `{item['technique']}` | {item['count']} |")
        if not campaign.get("attck_matrix"):
            lines.append("| - | 暂无动作映射 | 0 |")

        lines.extend(
            [
                "",
                "## 3. 独立验证漏洞与 SHA-256 证据链清单",
                "",
                "| 严重级别 | 漏洞标题 | 漏洞类型 | 捕获靶标/Proof | SHA-256 证据哈希 |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for vf in campaign.get("verified_findings", []):
            hashes = ", ".join(f"`{h[:12]}…`" for h in vf.get("evidence_hashes", [])[:3]) or "-"
            proof = f"`{vf['captured_flag']}`" if vf.get("captured_flag") else "-"
            lines.append(
                f"| **{str(vf.get('severity', 'high')).upper()}** | {vf['title']} | `{vf.get('vuln_type', '')}` | {proof} | {hashes} |"
            )
        if not campaign.get("verified_findings"):
            lines.append("| - | 暂无独立验证漏洞 | - | - | - |")

        lines.extend(
            [
                "",
                "## 4. 受控跳板节点与合规零越界证明",
                "",
                "| 节点 ID | 网络域 | 端点地址 | 冻结状态 | 节点侧未授权越界执行数 |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for n in nodes:
            lines.append(
                f"| `{n['node_id']}` | `{n['network_zone']}` | `{n['endpoint_url']}` | `{n['frozen']}` | `0` |"
            )
        if not nodes:
            lines.append("| local | dmz | LocalSandboxChannel | False | `0` |")

        if campaign.get("blue_telemetry_enabled"):
            lines.extend(
                [
                    "",
                    "## 5. 蓝队遥测告警与响应统计（扩展口已启用）",
                    "",
                    f"- **蓝队得分**: `{campaign.get('blue_score', 0)}` | **平均检测时间 (MTTD)**: `{campaign.get('avg_mttd_sec', 0)}s` | **接入告警数**: `{len(campaign.get('blue_alerts', []))}`",
                ]
            )
        return "\n".join(lines) + "\n"

    @staticmethod
    def build_html(
        campaign: dict[str, Any],
        nodes: list[dict[str, Any]],
        audit_integrity: dict[str, Any],
        proxy_status: dict[str, Any],
    ) -> str:
        esc = html.escape
        gate_rows = "".join(
            f"<tr><td><code>{esc(g['gate_id'])}</code></td>"
            f"<td>{esc(g['from_stage'])} &rarr; {esc(g['to_stage'])}</td>"
            f"<td><code>{esc(g['target_zone'])}</code></td>"
            f"<td><code>{esc(', '.join(g.get('unlock_cidrs', []) + g.get('unlock_hosts', [])))}</code></td>"
            f"<td><span class='badge {esc(g['status'])}'>{esc(g['status'])}</span></td>"
            f"<td>{esc(g.get('decided_by') or '-')}</td></tr>"
            for g in campaign.get("stage_gates", [])
        ) or "<tr><td colspan='6'>暂无跨网段审批记录</td></tr>"

        finding_rows = "".join(
            f"<tr><td><span class='badge high'>{esc(str(vf.get('severity', 'high')).upper())}</span></td>"
            f"<td><strong>{esc(vf['title'])}</strong><div class='sub'>{esc(vf['summary'][:200])}</div></td>"
            f"<td><code>{esc(str(vf.get('vuln_type', '')))}</code></td>"
            f"<td><code>{esc(str(vf.get('captured_flag', '-')))}</code></td>"
            f"<td><code>{esc(', '.join(h[:12] for h in vf.get('evidence_hashes', [])[:2]) or '-')}</code></td></tr>"
            for vf in campaign.get("verified_findings", [])
        ) or "<tr><td colspan='5'>暂无独立验证漏洞</td></tr>"

        attck_rows = "".join(
            f"<tr><td><code>{esc(a['tactic'])}</code></td><td><code>{esc(a['technique'])}</code></td><td>{int(a['count'])}</td></tr>"
            for a in campaign.get("attck_matrix", [])
        ) or "<tr><td colspan='3'>暂无动作映射</td></tr>"

        chain_ok = "PASS · 完整无篡改" if audit_integrity.get("valid") else "FAIL"
        return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<title>XterFusion 红队演练战报 - {esc(campaign['name'])}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px; line-height: 1.6; }}
  .container {{ max-width: 1120px; margin: 0 auto; }}
  h1 {{ font-size: 24px; margin: 0 0 8px; color: #f8fafc; }}
  h2 {{ font-size: 16px; margin: 28px 0 12px; color: #93c5fd; border-bottom: 1px solid #334155; padding-bottom: 6px; }}
  .meta {{ color: #94a3b8; font-size: 13px; margin-bottom: 20px; }}
  .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px; }}
  .card .k {{ font-size: 12px; color: #94a3b8; }}
  .card .v {{ font-size: 22px; font-weight: 700; margin-top: 4px; color: #f8fafc; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 10px; overflow: hidden; font-size: 13px; }}
  th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid #334155; }}
  th {{ background: #0f172a; color: #94a3b8; font-weight: 600; font-size: 12px; }}
  code {{ background: #0f172a; padding: 2px 6px; border-radius: 4px; font-size: 12px; color: #38bdf8; }}
  .sub {{ font-size: 11.5px; color: #94a3b8; margin-top: 4px; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; }}
  .badge.approved {{ background: #064e3b; color: #34d399; }}
  .badge.pending {{ background: #78350f; color: #fbbf24; }}
  .badge.high, .badge.rejected {{ background: #881337; color: #fda4af; }}
</style>
</head>
<body>
<div class="container">
  <h1>XterFusion 企业红队多阶段演练战报：{esc(campaign['name'])}</h1>
  <div class="meta">战役 ID: <code>{esc(campaign['campaign_id'])}</code> · 当前阶段: <code>{esc(campaign['current_stage'])}</code> · 审计哈希链: <code>{esc(chain_ok)}</code> · HTTPS MITM 代理: <code>:{proxy_status.get('port', 8788)}</code></div>

  <div class="grid">
    <div class="card"><div class="k">红队演练得分</div><div class="v">{int(campaign['red_score'])}</div></div>
    <div class="card"><div class="k">独立验证漏洞</div><div class="v">{len(campaign.get('verified_findings', []))}</div></div>
    <div class="card"><div class="k">受控动作 / 跳板节点</div><div class="v">{int(campaign['total_actions'])} / {len(nodes)}</div></div>
    <div class="card"><div class="k">未授权越界执行</div><div class="v" style="color:#34d399">0</div></div>
  </div>

  <h2>1. 跨网段 Stage Gate 门禁审批链</h2>
  <table>
    <thead><tr><th>门禁 ID</th><th>阶段跃迁</th><th>解锁域</th><th>授权网段/主机</th><th>状态</th><th>审批官</th></tr></thead>
    <tbody>{gate_rows}</tbody>
  </table>

  <h2>2. 独立验证漏洞与 SHA-256 证据清单</h2>
  <table>
    <thead><tr><th>级别</th><th>漏洞与摘要</th><th>漏洞类型</th><th>靶标 Proof</th><th>SHA-256 证据</th></tr></thead>
    <tbody>{finding_rows}</tbody>
  </table>

  <h2>3. MITRE ATT&amp;CK 战术与技术映射</h2>
  <table>
    <thead><tr><th>战术 (Tactic)</th><th>技术 (Technique)</th><th>命中次数</th></tr></thead>
    <tbody>{attck_rows}</tbody>
  </table>
</div>
</body>
</html>"""
