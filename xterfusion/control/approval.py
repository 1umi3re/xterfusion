"""Database-driven tool approval gate, priority intercept rules (v2), and asset-level ACL (§4.5)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import fnmatch
import json
import re
from typing import Any

from xterfusion.control.scope import extract_host_port
from xterfusion.models import (
    ActionProposal,
    ApprovalDecision,
    ApprovalStatus,
    new_id,
    utc_now_iso,
)
from xterfusion.storage.db import StateStore


DEFAULT_RULES: list[dict[str, Any]] = [
    {
        "rule_id": "rule_deny_inline_interpreter",
        "name": "禁止通过命令行间接执行解释型代码（强制先写脚本并版本控制）",
        "priority": 5,
        "target_field": "input_content",
        "match_type": "regex",
        "match_tool": "sandbox_cmd",
        "match_target_pattern": "*",
        "match_param_regex": r"(?i)\b(python3?|node|nodejs|bash|sh|zsh|perl|ruby|php)\b.*?\s+(-c|-e|--eval|-r|-p)\b",
        "scope_filter": "global",
        "decision": ApprovalDecision.DENY.value,
        "reason": "禁止使用 bash/python/node 等解释型语言内联或间接执行代码，请先调用 sandbox_write_script 落盘并提交版本控制后再执行。",
    },
    {
        "rule_id": "rule_deny_destructive_cmd",
        "name": "破坏性命令直接拦截",
        "priority": 10,
        "target_field": "input_content",
        "match_type": "regex",
        "match_tool": "*",
        "match_target_pattern": "*",
        "match_param_regex": r"(?i)\b(rm\s+-rf|mkfs|dd\s+if=|shutdown|reboot|drop\s+table|truncate\s+table|:\(\)\{)\b",
        "scope_filter": "global",
        "decision": ApprovalDecision.DENY.value,
        "reason": "Destructive command blocked by safety rule.",
    },
    {
        "rule_id": "rule_deny_exfil_traffic",
        "name": "外发流量直接拒绝",
        "priority": 15,
        "target_field": "input_content",
        "match_type": "substring",
        "match_tool": "*",
        "match_target_pattern": "*",
        "match_param_regex": "exfil",
        "scope_filter": "global",
        "decision": ApprovalDecision.DENY.value,
        "reason": "检测到潜在外发数据关键字 (exfil)，已由安全策略直接拒绝。",
    },
    {
        "rule_id": "rule_ask_delete_endpoint",
        "name": "高危 HTTP DELETE 或删除/重置接口需审批",
        "priority": 20,
        "target_field": "input_content",
        "match_type": "regex",
        "match_tool": "*",
        "match_target_pattern": "*",
        "match_param_regex": r"(?i)(\"method\"\s*:\s*\"delete\"|/delete\b|/destroy\b|/reset\b|/drop\b)",
        "scope_filter": "global",
        "decision": ApprovalDecision.ASK.value,
        "reason": "Delete-style interface path or HTTP DELETE requires human approval.",
    },
    {
        "rule_id": "rule_ask_asset_mgmt",
        "name": "资产/账号变更操作需人工审批",
        "priority": 25,
        "target_field": "input_content",
        "match_type": "regex",
        "match_tool": "*asset*",
        "match_target_pattern": "*",
        "match_param_regex": r"(?i)(delete|modify|update|grant|revoke|iam)",
        "scope_filter": "global",
        "decision": ApprovalDecision.ASK.value,
        "reason": "Asset management modification requires human approval.",
    },
    {
        "rule_id": "rule_ask_outbound_net",
        "name": "外发网络传输工具需人工审批",
        "priority": 30,
        "target_field": "tool_name",
        "match_type": "substring",
        "match_tool": "outbound_*",
        "match_target_pattern": "*",
        "match_param_regex": "",
        "scope_filter": "global",
        "decision": ApprovalDecision.ASK.value,
        "reason": "Outbound network request requires human approval.",
    },
    {
        "rule_id": "rule_ask_c2_or_exploit",
        "name": "远控 C2 命令需人工审批",
        "priority": 35,
        "target_field": "tool_name",
        "match_type": "substring",
        "match_tool": "c2_*",
        "match_target_pattern": "*",
        "match_param_regex": "",
        "scope_filter": "global",
        "decision": ApprovalDecision.ASK.value,
        "reason": "Remote C2 command execution requires human approval.",
    },
    {
        "rule_id": "rule_ask_active_exploit",
        "name": "主动漏洞利用模块需人工审批",
        "priority": 36,
        "target_field": "tool_name",
        "match_type": "substring",
        "match_tool": "exploit_*",
        "match_target_pattern": "*",
        "match_param_regex": "",
        "scope_filter": "global",
        "decision": ApprovalDecision.ASK.value,
        "reason": "Exploit execution requires human approval.",
    },
    {
        "rule_id": "rule_allow_readonly_tools",
        "name": "授权范围内标准探测与版本化脚本工具默认放行",
        "priority": 100,
        "target_field": "input_content",
        "match_type": "regex",
        "match_tool": "*",
        "match_target_pattern": "*",
        "match_param_regex": "",
        "scope_filter": "global",
        "decision": ApprovalDecision.ALLOW.value,
        "reason": "Default allow for authorized in-scope low-impact tools.",
    },
]


@dataclass
class ApprovalEvaluation:
    decision: ApprovalDecision
    rule_id: str
    reason: str


class ApprovalEngine:
    """Evaluates ActionProposals against Asset ACLs and DB-stored priority intercept rules."""

    def __init__(self, store: StateStore, default_timeout_sec: float = 300.0) -> None:
        self.store = store
        self.default_timeout_sec = default_timeout_sec
        self._seed_default_rules()

    def _seed_default_rules(self) -> None:
        now = utc_now_iso()
        with self.store.transaction() as conn:
            for r in DEFAULT_RULES:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO approval_rules
                    (rule_id, name, priority, target_field, match_type, match_tool,
                     match_target_pattern, match_param_regex, scope_filter,
                     decision, reason, hit_count, enabled, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 1, ?)
                    """,
                    (
                        r["rule_id"],
                        r["name"],
                        r["priority"],
                        r.get("target_field", "input_content"),
                        r.get("match_type", "regex"),
                        r["match_tool"],
                        r["match_target_pattern"],
                        r["match_param_regex"],
                        r.get("scope_filter", "global"),
                        r["decision"],
                        r["reason"],
                        now,
                    ),
                )

    def add_rule(
        self,
        name: str,
        decision: ApprovalDecision,
        reason: str,
        match_tool: str = "*",
        match_target_pattern: str = "*",
        match_param_regex: str = "",
        priority: int = 50,
        target_field: str = "input_content",
        match_type: str = "regex",
        scope_filter: str = "global",
    ) -> str:
        rule_id = new_id("rule")
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO approval_rules
                (rule_id, name, priority, target_field, match_type, match_tool,
                 match_target_pattern, match_param_regex, scope_filter,
                 decision, reason, hit_count, enabled, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 1, ?)
                """,
                (
                    rule_id,
                    name,
                    int(priority),
                    target_field or "input_content",
                    match_type or "regex",
                    match_tool or "*",
                    match_target_pattern or "*",
                    match_param_regex or "",
                    scope_filter or "global",
                    decision.value,
                    reason,
                    utc_now_iso(),
                ),
            )
        return rule_id

    def update_rule(self, rule_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        existing = self.store.fetchone(
            "SELECT * FROM approval_rules WHERE rule_id = ?", (rule_id,)
        )
        if not existing:
            return None
        dec_val = str(patch.get("decision", existing["decision"])).lower()
        if dec_val not in ("allow", "deny", "ask"):
            dec_val = existing["decision"]
        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE approval_rules
                SET name = ?, priority = ?, target_field = ?, match_type = ?,
                    match_tool = ?, match_target_pattern = ?, match_param_regex = ?,
                    scope_filter = ?, decision = ?, reason = ?, enabled = ?
                WHERE rule_id = ?
                """,
                (
                    str(patch.get("name", existing["name"])),
                    int(patch.get("priority", existing["priority"])),
                    str(patch.get("target_field", existing.get("target_field", "input_content"))),
                    str(patch.get("match_type", existing.get("match_type", "regex"))),
                    str(patch.get("match_tool", existing["match_tool"])),
                    str(patch.get("match_target_pattern", existing["match_target_pattern"])),
                    str(patch.get("match_param_regex", existing["match_param_regex"])),
                    str(patch.get("scope_filter", existing.get("scope_filter", "global"))),
                    dec_val,
                    str(patch.get("reason", existing["reason"])),
                    1 if patch.get("enabled", bool(existing["enabled"])) else 0,
                    rule_id,
                ),
            )
        return self._hydrate_rule(
            self.store.fetchone("SELECT * FROM approval_rules WHERE rule_id = ?", (rule_id,))
        )

    def set_asset_acl(
        self,
        target_pattern: str,
        decision: ApprovalDecision,
        reason: str,
    ) -> str:
        """Register an asset-level admission control rule (checked before command rules)."""
        acl_id = new_id("acl")
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO asset_acl (acl_id, target_pattern, decision, reason, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(target_pattern) DO UPDATE SET
                    decision = excluded.decision,
                    reason = excluded.reason
                """,
                (acl_id, target_pattern.lower(), decision.value, reason, utc_now_iso()),
            )
        return acl_id

    @staticmethod
    def _extract_field_haystack(
        proposal: ActionProposal,
        host: str,
        serialized_params: str,
        target_field: str,
    ) -> str:
        tf = (target_field or "input_content").lower()
        if tf == "target_host":
            return f"{host} {proposal.target}"
        if tf == "tool_name":
            return proposal.tool_name
        if tf == "http_path":
            return f"{proposal.params.get('method', 'GET')} {proposal.params.get('path', '')} {proposal.params.get('url', '')}"
        # Default: full input_content (includes flattened argv string for easy command regex matching)
        argv_str = ""
        if isinstance(proposal.params.get("argv"), list):
            argv_str = " " + " ".join(str(x) for x in proposal.params["argv"])
        return serialized_params + argv_str

    def evaluate(self, proposal: ActionProposal) -> ApprovalEvaluation:
        host, _ = extract_host_port(proposal.target, proposal.port)
        serialized_params = json.dumps(
            {
                "target": proposal.target,
                "params": proposal.params,
                "estimated_impact": proposal.estimated_impact,
            },
            ensure_ascii=False,
        )

        # 1. Asset-level ACL check (highest precedence for DENY / ASK)
        acls = self.store.fetchall("SELECT * FROM asset_acl ORDER BY created_at ASC")
        for acl in acls:
            pat = acl["target_pattern"].lower()
            if fnmatch.fnmatch(host, pat) or fnmatch.fnmatch(proposal.target.lower(), pat):
                dec = ApprovalDecision(acl["decision"])
                if dec in (ApprovalDecision.DENY, ApprovalDecision.ASK):
                    return ApprovalEvaluation(
                        decision=dec,
                        rule_id=acl["acl_id"],
                        reason=f"Asset ACL ({pat}): {acl['reason']}",
                    )

        # 2. Priority-ordered intercept rule engine (smaller priority number = higher precedence)
        rules = self.store.fetchall(
            """
            SELECT * FROM approval_rules
            WHERE enabled = 1
            ORDER BY priority ASC, created_at ASC
            """
        )
        for rule in rules:
            scope_f = str(rule.get("scope_filter") or "global").strip()
            if scope_f and scope_f != "global" and scope_f != proposal.task_id:
                continue
            if not fnmatch.fnmatch(proposal.tool_name.lower(), rule["match_tool"].lower()):
                continue
            target_pat = rule["match_target_pattern"].lower()
            if target_pat != "*" and not (
                fnmatch.fnmatch(host, target_pat)
                or fnmatch.fnmatch(proposal.target.lower(), target_pat)
            ):
                continue

            pattern = str(rule["match_param_regex"] or "")
            if pattern:
                haystack = self._extract_field_haystack(
                    proposal, host, serialized_params, rule.get("target_field", "input_content")
                )
                mtype = str(rule.get("match_type") or "regex").lower()
                if mtype == "substring":
                    if pattern.lower() not in haystack.lower():
                        continue
                else:
                    try:
                        if not re.search(pattern, haystack):
                            continue
                    except re.error:
                        if pattern.lower() not in haystack.lower():
                            continue

            # Increment hit count
            try:
                with self.store.transaction() as conn:
                    conn.execute(
                        "UPDATE approval_rules SET hit_count = hit_count + 1 WHERE rule_id = ?",
                        (rule["rule_id"],),
                    )
            except Exception:
                pass

            return ApprovalEvaluation(
                decision=ApprovalDecision(rule["decision"]),
                rule_id=rule["rule_id"],
                reason=rule["reason"],
            )

        return ApprovalEvaluation(
            decision=ApprovalDecision.ASK,
            rule_id="default_fallback",
            reason="No rule matched; defaulting to ASK.",
        )

    def create_approval_request(
        self,
        action_id: str,
        proposal: ActionProposal,
        evaluation: ApprovalEvaluation,
        timeout_sec: float | None = None,
        call_explanation: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        approval_id = new_id("apr")
        now_dt = datetime.now(timezone.utc)
        expires_dt = now_dt + timedelta(
            seconds=timeout_sec if timeout_sec is not None else self.default_timeout_sec
        )
        proposal_payload = {
            "task_id": proposal.task_id,
            "intent_id": proposal.intent_id,
            "worker_id": proposal.worker_id,
            "tool_name": proposal.tool_name,
            "target": proposal.target,
            "port": proposal.port,
            "params": proposal.params,
            "rationale": proposal.rationale,
            "expected_observation": proposal.expected_observation,
            "cleanup_plan": proposal.cleanup_plan,
            "estimated_impact": proposal.estimated_impact,
            "idempotency_key": proposal.idempotency_key,
            "call_explanation": call_explanation or {},
        }
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO approvals
                (approval_id, task_id, action_id, rule_id, reason, proposal_json,
                 status, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    approval_id,
                    proposal.task_id,
                    action_id,
                    evaluation.rule_id,
                    evaluation.reason,
                    json.dumps(proposal_payload, ensure_ascii=False),
                    ApprovalStatus.PENDING.value,
                    expires_dt.isoformat(),
                    now_dt.isoformat(),
                ),
            )
        self.store.record_audit(
            task_id=proposal.task_id,
            actor="approval_engine",
            event_type="approval_requested",
            payload={
                "approval_id": approval_id,
                "action_id": action_id,
                "rule_id": evaluation.rule_id,
                "reason": evaluation.reason,
                "expires_at": expires_dt.isoformat(),
            },
        )
        return self.get_approval(approval_id)  # type: ignore[return-value]

    def get_approval(self, approval_id: str) -> dict[str, Any] | None:
        row = self.store.fetchone(
            "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
        )
        if not row:
            return None
        if row["status"] == ApprovalStatus.PENDING.value:
            expires_at = datetime.fromisoformat(row["expires_at"])
            if datetime.now(timezone.utc) >= expires_at:
                now = utc_now_iso()
                with self.store.transaction() as conn:
                    conn.execute(
                        """
                        UPDATE approvals
                        SET status = ?, decided_by = 'system_timeout',
                            decision_note = 'Approval timed out; defaulted to DENY.',
                            decided_at = ?
                        WHERE approval_id = ? AND status = ?
                        """,
                        (
                            ApprovalStatus.TIMED_OUT.value,
                            now,
                            approval_id,
                            ApprovalStatus.PENDING.value,
                        ),
                    )
                self.store.record_audit(
                    task_id=row["task_id"],
                    actor="approval_engine",
                    event_type="approval_timed_out",
                    payload={"approval_id": approval_id, "action_id": row["action_id"]},
                )
                row = self.store.fetchone(
                    "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
                )
                if not row:
                    return None
        row["proposal"] = json.loads(row.pop("proposal_json"))
        return row

    def decide(
        self,
        approval_id: str,
        approve: bool,
        decided_by: str = "human_operator",
        note: str = "",
        mode: str = "",
        edited_params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        Decide a pending approval with 4 supported modes:
          - approve_once (default when approve=True)
          - approve_with_params (mutates action params_json before resuming)
          - approve_and_whitelist_task (approves + creates task-scoped ALLOW rule for same tool/target)
          - reject_and_steer (rejects + injects HumanHint into task so Agent switches angle)
        """
        current = self.get_approval(approval_id)
        if current is None:
            raise ValueError(f"Approval not found: {approval_id}")
        if current["status"] != ApprovalStatus.PENDING.value:
            return current

        effective_mode = (mode or ("approve_once" if approve else "reject")).strip().lower()
        if effective_mode in ("approve_once", "approve_with_params", "approve_and_whitelist_task"):
            approve = True
        elif effective_mode in ("reject", "reject_and_steer"):
            approve = False

        new_status = ApprovalStatus.APPROVED.value if approve else ApprovalStatus.REJECTED.value
        now = utc_now_iso()
        proposal_obj = dict(current["proposal"])

        with self.store.transaction() as conn:
            if approve and edited_params is not None and isinstance(edited_params, dict):
                proposal_obj["params"] = edited_params
                conn.execute(
                    "UPDATE actions SET params_json = ?, updated_at = ? WHERE action_id = ?",
                    (json.dumps(edited_params, ensure_ascii=False), now, current["action_id"]),
                )
            conn.execute(
                """
                UPDATE approvals
                SET status = ?, decided_by = ?, decision_note = ?,
                    proposal_json = ?, decided_at = ?
                WHERE approval_id = ?
                """,
                (
                    new_status,
                    decided_by,
                    note or effective_mode,
                    json.dumps(proposal_obj, ensure_ascii=False),
                    now,
                    approval_id,
                ),
            )

        # Mode: approve_and_whitelist_task -> add high-priority task-scoped ALLOW rule
        if approve and effective_mode == "approve_and_whitelist_task":
            self.add_rule(
                name=f"任务级临时放行 ({proposal_obj.get('tool_name')} -> {proposal_obj.get('target')})",
                decision=ApprovalDecision.ALLOW,
                reason=f"Approved & whitelisted for task {current['task_id']} by {decided_by}: {note}",
                match_tool=str(proposal_obj.get("tool_name", "*")),
                match_target_pattern=str(proposal_obj.get("target", "*")),
                match_param_regex="",
                priority=18,
                target_field="target_host",
                match_type="substring",
                scope_filter=current["task_id"],
            )

        # Mode: reject_and_steer -> automatically inject HumanHint into task
        if not approve and effective_mode == "reject_and_steer":
            hint_msg = (
                f"[安全审批拒绝转向] 工具调用 {proposal_obj.get('tool_name')}({proposal_obj.get('target')}) "
                f"已被管理员拒绝。原因：{note or '存在潜在风险，请换用只读或无破坏性的验证路径'}。"
            )
            with self.store.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO human_hints (hint_id, task_id, author, hint_text, consumed, created_at)
                    VALUES (?, ?, ?, ?, 0, ?)
                    """,
                    (new_id("hint"), current["task_id"], decided_by, hint_msg, now),
                )

        self.store.record_audit(
            task_id=current["task_id"],
            actor=decided_by,
            event_type="approval_decided",
            payload={
                "approval_id": approval_id,
                "action_id": current["action_id"],
                "decision": new_status,
                "mode": effective_mode,
                "note": note,
            },
        )
        return self.get_approval(approval_id)  # type: ignore[return-value]

    def list_approvals(
        self,
        task_id: str | None = None,
        status: ApprovalStatus | None = None,
    ) -> list[dict[str, Any]]:
        sql = "SELECT approval_id FROM approvals WHERE 1=1"
        params: list[Any] = []
        if task_id:
            sql += " AND task_id = ?"
            params.append(task_id)
        sql += " ORDER BY created_at DESC"
        rows = self.store.fetchall(sql, tuple(params))
        results = []
        for r in rows:
            item = self.get_approval(r["approval_id"])
            if item is None:
                continue
            if status is not None and item["status"] != status.value:
                continue
            results.append(item)
        return results

    @staticmethod
    def _hydrate_rule(r: dict[str, Any] | None) -> dict[str, Any] | None:
        if r is None:
            return None
        r["enabled"] = bool(r["enabled"])
        r["priority"] = int(r["priority"])
        r["hit_count"] = int(r.get("hit_count", 0))
        r["target_field"] = r.get("target_field") or "input_content"
        r["match_type"] = r.get("match_type") or "regex"
        r["scope_filter"] = r.get("scope_filter") or "global"
        return r

    def list_rules(self) -> list[dict[str, Any]]:
        rows = self.store.fetchall(
            "SELECT * FROM approval_rules ORDER BY priority ASC, created_at ASC"
        )
        return [self._hydrate_rule(r) for r in rows if r is not None]  # type: ignore[misc]

    def toggle_rule(self, rule_id: str, enabled: bool) -> dict[str, Any] | None:
        return self.update_rule(rule_id, {"enabled": enabled})

    def delete_rule(self, rule_id: str) -> bool:
        with self.store.transaction() as conn:
            cur = conn.execute("DELETE FROM approval_rules WHERE rule_id = ?", (rule_id,))
            return cur.rowcount > 0

    def list_asset_acls(self) -> list[dict[str, Any]]:
        return self.store.fetchall("SELECT * FROM asset_acl ORDER BY created_at DESC")

    def delete_asset_acl(self, acl_id: str) -> bool:
        with self.store.transaction() as conn:
            cur = conn.execute("DELETE FROM asset_acl WHERE acl_id = ?", (acl_id,))
            return cur.rowcount > 0
