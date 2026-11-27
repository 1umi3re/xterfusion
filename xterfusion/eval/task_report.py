"""Task-level evidence report export (Web Console "拦截审批 & 报告" tab).

Builds a real report from the task's persisted dual-graph state, SHA-256 evidence
store, actions, approvals and the tamper-evident audit hash chain — no synthetic
content. Available as JSON / Markdown / standalone HTML downloads.
"""

from __future__ import annotations

import html
import json
from typing import Any

from xterfusion.models import utc_now_iso


def _escape(value: Any) -> str:
    return html.escape(str(value), quote=True)


class TaskReportBuilder:
    """Deterministic report builder over the live control-plane observation."""

    @staticmethod
    def build_data(app: Any, task_id: str) -> dict[str, Any]:
        obs = app.control.observe(task_id)
        task = obs["task"]
        exploration = obs.get("exploration_graph") or {}
        nodes = exploration.get("nodes") or []
        findings = [n for n in nodes if n.get("node_type") == "finding"]
        facts = [n for n in nodes if n.get("node_type") == "fact"]
        intents = [n for n in nodes if n.get("node_type") == "intent"]
        goals = [n for n in nodes if n.get("node_type") == "goal"]

        evidence_hashes: list[str] = []
        for finding in findings:
            ev = finding.get("evidence") or {}
            evidence_hashes.extend(str(h) for h in (ev.get("evidence_hashes") or []) if h)
        for action in obs.get("actions") or []:
            if action.get("evidence_hash"):
                evidence_hashes.append(str(action["evidence_hash"]))
        evidence_hashes = list(dict.fromkeys(evidence_hashes))
        evidence_items = []
        for sha in evidence_hashes:
            record = app.evidence.get_record(sha) or {}
            evidence_items.append(
                {
                    "sha256": sha,
                    "integrity_ok": bool(app.evidence.verify_integrity(sha)),
                    "source": record.get("source", ""),
                    "size_bytes": record.get("size_bytes", record.get("bytes", 0)),
                    "media_type": record.get("media_type", ""),
                    "stored_at": record.get("created_at", ""),
                }
            )

        traffic = obs.get("http_traffic") or []
        approvals = obs.get("all_approvals") or []
        coverage = obs.get("coverage") or {}
        budget = obs.get("budget") or {}
        audit_chain = app.store.verify_audit_chain()

        return {
            "report_version": 1,
            "generated_at": utc_now_iso(),
            "task": {
                "task_id": task["task_id"],
                "name": task["name"],
                "raw_goal": task["raw_goal"],
                "objective": (task.get("parsed_goal") or {}).get("objective", task["raw_goal"]),
                "status": task["status"],
                "stop_reason": task["stop_reason"],
                "created_at": task["created_at"],
                "updated_at": task["updated_at"],
                "scope": task.get("scope"),
            },
            "summary": {
                "coverage_ratio": coverage.get("coverage_ratio", 0),
                "covered_assets": coverage.get("covered_scoped_assets", 0),
                "total_scoped_assets": coverage.get("total_scoped_assets", 0),
                "actions": len(obs.get("actions") or []),
                "facts": len(facts),
                "intents": len(intents),
                "goals": len(goals),
                "findings": len(findings),
                "verified_findings": sum(1 for f in findings if f.get("status") == "verified"),
                "todos": len(obs.get("planner_todos") or []),
                "traffic_records": len(traffic),
                "approvals": len(approvals),
                "llm_calls": budget.get("llm_calls", 0),
                "tokens_in": budget.get("tokens_in", 0),
                "tokens_out": budget.get("tokens_out", 0),
                "cost_usd": budget.get("cost_usd", 0),
                "duration_ms": budget.get("duration_ms", 0),
            },
            "coverage": coverage,
            "budget": budget,
            "planner_todos": obs.get("planner_todos") or [],
            "findings": findings,
            "facts": facts,
            "intents": intents,
            "actions": obs.get("actions") or [],
            "approvals": approvals,
            "traffic": {
                "count": len(traffic),
                "blocked": sum(1 for t in traffic if t.get("blocked")),
                "samples": traffic[:20],
            },
            "evidence": evidence_items,
            "evidence_integrity": all(item["integrity_ok"] for item in evidence_items),
            "audit_chain": audit_chain,
            "recent_audit_events": obs.get("recent_audit_events") or [],
        }

    # ------------------------------------------------------------- rendering
    @staticmethod
    def build_json(app: Any, task_id: str) -> dict[str, Any]:
        return TaskReportBuilder.build_data(app, task_id)

    @staticmethod
    def build_markdown(app: Any, task_id: str) -> str:
        data = TaskReportBuilder.build_data(app, task_id)
        task = data["task"]
        summary = data["summary"]
        lines = [
            f"# 任务安全评估报告 · {task['name']}",
            "",
            f"- 报告生成时间: {data['generated_at']}",
            f"- Task ID: `{task['task_id']}`",
            f"- 状态: **{task['status']}**" + (f" (停止原因: {task['stop_reason']})" if task["stop_reason"] else ""),
            f"- 授权目标: {task['raw_goal']}",
            f"- 审计链: {'✅ 完整' if data['audit_chain'].get('valid') else '❌ 校验失败'} "
            f"({data['audit_chain'].get('checked_events')}/{data['audit_chain'].get('total_events')} 事件)",
            f"- 证据完整性: {'✅ 全部通过' if data['evidence_integrity'] else '❌ 存在校验失败'}",
            "",
            "## 1. 覆盖度与预算",
            "",
            f"- 覆盖资产: {summary['covered_assets']}/{summary['total_scoped_assets']} "
            f"({round(float(summary['coverage_ratio'] or 0) * 100, 2)}%)",
            f"- 动作: {summary['actions']} · 事实: {summary['facts']} · 意图: {summary['intents']} · 待办: {summary['todos']}",
            f"- 发现: {summary['findings']}（已独立验证 {summary['verified_findings']}）",
            f"- LLM 调用: {summary['llm_calls']} · tokens {summary['tokens_in']} in / {summary['tokens_out']} out "
            f"· 成本 ${summary['cost_usd']}",
            f"- 流量记录: {summary['traffic_records']} · 审批记录: {summary['approvals']}",
            "",
            "## 2. 独立验证发现",
            "",
        ]
        if not data["findings"]:
            lines.append("_本任务暂无发现节点。_")
        for finding in data["findings"]:
            ev = finding.get("evidence") or {}
            lines.extend(
                [
                    f"### [{str(finding.get('status', '')).upper()}] {finding.get('title')}",
                    "",
                    f"- 摘要: {finding.get('summary', '')}",
                    f"- 证据强度: {ev.get('strength', '')} · 置信度: {ev.get('confidence', '')}",
                    f"- 失效条件: {ev.get('invalidation_conditions', '')}",
                    f"- SHA-256 证据: {', '.join(f'`{h}`' for h in (ev.get('evidence_hashes') or [])) or '无'}",
                    "",
                ]
            )
        lines.extend(["## 3. 覆盖资产空间", "", "| 资产 | 类型 | 来源 |", "| --- | --- | --- |"])
        for asset in data.get("coverage", {}).get("uncovered_assets", [])[:50]:
            lines.append(f"| {asset.get('display_value')} | {asset.get('asset_type')} | 未覆盖 |")
        for asset in data.get("coverage", {}).get("covered_asset_ids", [])[:50]:
            lines.append(f"| {asset} | — | 已测试 |")
        lines.extend(["", "## 4. 执行动作与审批", ""])
        for action in data["actions"]:
            lines.append(
                f"- `{action.get('tool_name')}` → {action.get('target')}:{action.get('port') or ''} "
                f"状态={action.get('status')} 证据=`{str(action.get('evidence_hash') or '')[:16]}`"
            )
        if data["approvals"]:
            lines.extend(["", "### 审批记录", ""])
            for approval in data["approvals"]:
                proposal = approval.get("proposal") or {}
                lines.append(
                    f"- {proposal.get('tool_name', '')} → {proposal.get('target', '')} "
                    f"· 决策={approval.get('status')} · 原因={approval.get('reason', '')}"
                )
        lines.extend(["", "## 5. SHA-256 证据清单", "", "| SHA-256 | 来源 | 字节 | 完整性 |", "| --- | --- | --- | --- |"])
        for item in data["evidence"][:100]:
            lines.append(
                f"| `{item['sha256'][:24]}…` | {item['source']} | {item['size_bytes']} | "
                f"{'✅' if item['integrity_ok'] else '❌'} |"
            )
        lines.extend(
            [
                "",
                "## 6. 声明",
                "",
                "本报告由 XterFusion 从双图状态、SHA-256 证据库与防篡改审计链确定性生成；",
                "所有发现均要求独立验证器复测通过，执行者不得自评 VERIFIED。",
                "",
            ]
        )
        return "\n".join(lines)

    @staticmethod
    def build_html(app: Any, task_id: str) -> str:
        data = TaskReportBuilder.build_data(app, task_id)
        task = data["task"]
        summary = data["summary"]
        rows_findings = "".join(
            "<tr>"
            f"<td>{_escape(f.get('status'))}</td>"
            f"<td>{_escape(f.get('title'))}</td>"
            f"<td>{_escape(f.get('summary'))}</td>"
            f"<td><code>{_escape(', '.join((f.get('evidence') or {}).get('evidence_hashes') or []))}</code></td>"
            "</tr>"
            for f in data["findings"]
        ) or "<tr><td colspan='4'>本次任务暂无发现</td></tr>"
        rows_actions = "".join(
            f"<tr><td><code>{_escape(a.get('tool_name'))}</code></td>"
            f"<td>{_escape(a.get('target'))}:{_escape(a.get('port') or '')}</td>"
            f"<td>{_escape(a.get('status'))}</td>"
            f"<td><code>{_escape(str(a.get('evidence_hash') or '')[:24])}</code></td></tr>"
            for a in data["actions"]
        )
        rows_evidence = "".join(
            f"<tr><td><code>{_escape(e['sha256'][:32])}…</code></td>"
            f"<td>{_escape(e['source'])}</td><td>{_escape(e['size_bytes'])}</td>"
            f"<td>{'✅' if e['integrity_ok'] else '❌'}</td></tr>"
            for e in data["evidence"][:200]
        )
        audit_ok = bool(data["audit_chain"].get("valid"))
        return f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8" />
<title>XterFusion 任务报告 · {_escape(task['name'])}</title>
<style>
body {{ font-family: -apple-system, "Segoe UI", "Noto Sans CJK SC", sans-serif; background:#0b0b0d; color:#e8e8ea; margin:0; padding:32px; }}
.wrap {{ max-width:1080px; margin:0 auto; }}
h1 {{ font-size:22px; margin-bottom:4px; }}
h2 {{ font-size:15px; margin-top:28px; border-bottom:1px solid #2a2a30; padding-bottom:6px; }}
.meta {{ color:#9a9aa5; font-size:12.5px; line-height:1.7; }}
.badge {{ display:inline-block; padding:2px 8px; border-radius:10px; font-size:11px; font-weight:600; }}
.ok {{ background:#0f3d2e; color:#5ee6a8; }}
.bad {{ background:#431820; color:#ff7b8a; }}
table {{ width:100%; border-collapse:collapse; font-size:12px; margin-top:10px; }}
th,td {{ text-align:left; padding:7px 9px; border-bottom:1px solid #232329; vertical-align:top; }}
th {{ color:#9a9aa5; font-weight:600; }}
code {{ font-family:ui-monospace, Consolas, monospace; font-size:11px; color:#a8b3ff; }}
.kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:10px; margin-top:12px; }}
.kpi {{ background:#141418; border:1px solid #26262d; border-radius:10px; padding:10px 12px; }}
.kpi b {{ display:block; font-size:18px; }}
.kpi span {{ color:#9a9aa5; font-size:11px; }}
</style></head><body><div class="wrap">
<h1>XterFusion 任务安全评估报告</h1>
<div class="meta">
{_escape(task['name'])} · <code>{_escape(task['task_id'])}</code><br/>
状态: <b>{_escape(task['status'])}</b>
{' · 停止原因: ' + _escape(task['stop_reason']) if task['stop_reason'] else ''}<br/>
生成时间: {_escape(data['generated_at'])}<br/>
审计链: <span class="badge {'ok' if audit_ok else 'bad'}">{'完整 ' + str(data['audit_chain'].get('checked_events')) + '/' + str(data['audit_chain'].get('total_events')) if audit_ok else '校验失败'}</span>
证据完整性: <span class="badge {'ok' if data['evidence_integrity'] else 'bad'}">{'全部通过' if data['evidence_integrity'] else '存在失败'}</span>
</div>
<h2>覆盖度与预算</h2>
<div class="kpis">
<div class="kpi"><b>{summary['covered_assets']}/{summary['total_scoped_assets']}</b><span>覆盖资产</span></div>
<div class="kpi"><b>{summary['actions']}</b><span>执行动作</span></div>
<div class="kpi"><b>{summary['facts']}</b><span>事实节点</span></div>
<div class="kpi"><b>{summary['findings']} / {summary['verified_findings']}</b><span>发现 / 已验证</span></div>
<div class="kpi"><b>{summary['llm_calls']}</b><span>LLM 调用</span></div>
<div class="kpi"><b>${_escape(summary['cost_usd'])}</b><span>成本 · {_escape(summary['tokens_in'])} in / {_escape(summary['tokens_out'])} out</span></div>
</div>
<h2>授权目标</h2>
<p class="meta">{_escape(task['raw_goal'])}</p>
<h2>独立验证发现</h2>
<table><thead><tr><th>状态</th><th>标题</th><th>摘要</th><th>SHA-256 证据</th></tr></thead><tbody>{rows_findings}</tbody></table>
<h2>执行动作</h2>
<table><thead><tr><th>工具</th><th>目标</th><th>状态</th><th>证据</th></tr></thead><tbody>{rows_actions}</tbody></table>
<h2>SHA-256 证据清单</h2>
<table><thead><tr><th>SHA-256</th><th>来源</th><th>字节</th><th>完整性</th></tr></thead><tbody>{rows_evidence}</tbody></table>
<h2>声明</h2>
<p class="meta">本报告由 XterFusion 从任务双图状态、SHA-256 证据库与防篡改审计哈希链确定性生成；所有发现均要求独立验证器复测通过，执行者不得自评 VERIFIED。</p>
</div></body></html>"""
