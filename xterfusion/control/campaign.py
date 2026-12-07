"""Multi-Stage Red-Team Exercise Campaign Manager, Stage Gates, ATT&CK Mapping, and Optional Blue Telemetry Hook."""

from __future__ import annotations

from datetime import datetime
import json
from typing import Any

from xterfusion.control.controller import ControlPlane
from xterfusion.models import ScopePolicy, new_id, utc_now_iso
from xterfusion.storage.db import StateStore


KILL_CHAIN_STAGES = [
    {
        "stage_id": "stage_1_recon",
        "order": 1,
        "name": "Stage 1 · 边界暴露面测绘",
        "tactic": "TA0043 Reconnaissance",
        "zone": "dmz",
    },
    {
        "stage_id": "stage_2_initial_access",
        "order": 2,
        "name": "Stage 2 · 边界突破与立足点确认",
        "tactic": "TA0001 Initial Access",
        "zone": "dmz",
    },
    {
        "stage_id": "stage_3_internal_pivot",
        "order": 3,
        "name": "Stage 3 · 内网测绘与跳板路由",
        "tactic": "TA0007/TA0008 Discovery & Lateral Movement",
        "zone": "intranet_app",
    },
    {
        "stage_id": "stage_4_objective_proof",
        "order": 4,
        "name": "Stage 4 · 权限提升与核心靶标证明",
        "tactic": "TA0004/TA0009 Privilege Escalation & Collection",
        "zone": "intranet_core",
    },
]

TOOL_TO_ATTCK: dict[str, tuple[str, str]] = {
    "http_probe": ("TA0001 Initial Access", "T1190 Exploit Public-Facing Application"),
    "port_check": ("TA0043 Reconnaissance", "T1046 Network Service Discovery"),
    "service_fingerprint": ("TA0043 Reconnaissance", "T1595 Active Scanning"),
    "dns_enum": ("TA0007 Discovery", "T1018 Remote System Discovery"),
    "internal_service_probe": ("TA0007 Discovery", "T1046 Network Service Discovery"),
    "credential_vault_test": ("TA0008 Lateral Movement", "T1078 Valid Accounts"),
    "lateral_hop_request": ("TA0008 Lateral Movement", "T1021 Remote Services"),
    "sandbox_write_script": ("TA0002 Execution", "T1059 Command and Scripting Interpreter"),
    "sandbox_cmd": ("TA0002 Execution", "T1059 Command and Scripting Interpreter"),
    "repo_inspect": ("TA0009 Collection", "T1213 Data from Information Repositories"),
}


class CampaignManager:
    """
    Orchestrates full-company multi-stage Red-Team Campaigns:
      - Zone-aware multi-stage scope progression (DMZ -> Intranet App -> Intranet Core)
      - Mandatory human Stage Gate approval before unlocking internal network CIDRs
      - Automatic MITRE ATT&CK tactic/technique mapping across linked tasks
      - Lightweight, default-OFF Blue-Team Telemetry Webhook slot (`blue_telemetry_enabled = False`)
    """

    def __init__(self, store: StateStore, control_plane: ControlPlane) -> None:
        self.store = store
        self.control = control_plane
        self.notifier: Any = None

    def create_campaign(
        self,
        name: str,
        description: str,
        enterprise_id: str = "ent_acme_corp",
        zone_scopes: dict[str, dict[str, Any]] | None = None,
        task_ids: list[str] | None = None,
        blue_telemetry_enabled: bool = False,
        created_by: str = "director",
    ) -> dict[str, Any]:
        cid = new_id("cmp")
        now = utc_now_iso()
        default_zones = zone_scopes or {
            "dmz": {
                "allowed_hosts": ["127.0.0.1"],
                "allowed_domains": ["corp.local"],
                "allowed_cidrs": [],
                "allowed_ports": [80, 443, 8000, 8080],
                "forbidden_targets": ["169.254.169.254", "10.99.99.99"],
                "forbidden_ports": [22],
                "unlocked": True,
            },
            "intranet_app": {
                "allowed_hosts": [],
                "allowed_domains": ["internal.corp.local"],
                "allowed_cidrs": ["10.50.0.0/24"],
                "allowed_ports": [80, 443, 6379, 8080, 8443],
                "forbidden_targets": ["169.254.169.254", "10.99.99.99"],
                "forbidden_ports": [],
                "unlocked": False,
            },
            "intranet_core": {
                "allowed_hosts": [],
                "allowed_domains": ["core.corp.local"],
                "allowed_cidrs": ["10.60.0.0/24"],
                "allowed_ports": [443, 3306, 5432, 6443],
                "forbidden_targets": ["169.254.169.254", "10.99.99.99"],
                "forbidden_ports": [],
                "unlocked": False,
            },
        }
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO campaigns
                (campaign_id, name, description, enterprise_id, current_stage, status,
                 zone_scopes_json, task_ids_json, blue_telemetry_enabled, red_score, blue_score,
                 created_by, created_at, updated_at)
                VALUES (?, ?, ?, ?, 'stage_1_recon', 'active', ?, ?, ?, 0, 0, ?, ?, ?)
                """,
                (
                    cid,
                    name,
                    description,
                    enterprise_id,
                    json.dumps(default_zones, ensure_ascii=False),
                    json.dumps(task_ids or [], ensure_ascii=False),
                    1 if blue_telemetry_enabled else 0,
                    created_by,
                    now,
                    now,
                ),
            )
        self.store.record_audit(
            task_id=cid,
            actor=created_by,
            event_type="campaign_created",
            payload={"campaign_id": cid, "name": name, "blue_telemetry_enabled": blue_telemetry_enabled},
        )
        return self.get_campaign(cid)  # type: ignore[return-value]

    def attach_task(self, campaign_id: str, task_id: str) -> dict[str, Any]:
        camp = self.get_campaign(campaign_id)
        if camp is None:
            raise ValueError(f"Campaign not found: {campaign_id}")
        tids = list(camp["task_ids"])
        if task_id not in tids:
            tids.append(task_id)
            with self.store.transaction() as conn:
                conn.execute(
                    "UPDATE campaigns SET task_ids_json = ?, updated_at = ? WHERE campaign_id = ?",
                    (json.dumps(tids, ensure_ascii=False), utc_now_iso(), campaign_id),
                )
        return self.get_campaign(campaign_id)  # type: ignore[return-value]

    def update_campaign(self, campaign_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        camp = self.get_campaign(campaign_id)
        if camp is None:
            return None
        now = utc_now_iso()
        new_stage = str(patch.get("current_stage", camp["current_stage"]))
        new_status = str(patch.get("status", camp["status"]))
        blue_en = bool(patch.get("blue_telemetry_enabled", camp["blue_telemetry_enabled"]))
        zones = patch.get("zone_scopes", camp["zone_scopes"])
        tids = patch.get("task_ids", camp["task_ids"])
        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE campaigns
                SET current_stage = ?, status = ?, blue_telemetry_enabled = ?,
                    zone_scopes_json = ?, task_ids_json = ?, updated_at = ?
                WHERE campaign_id = ?
                """,
                (
                    new_stage,
                    new_status,
                    1 if blue_en else 0,
                    json.dumps(zones, ensure_ascii=False),
                    json.dumps(tids, ensure_ascii=False),
                    now,
                    campaign_id,
                ),
            )
        return self.get_campaign(campaign_id)

    def request_stage_gate(
        self,
        campaign_id: str,
        target_stage: str,
        target_zone: str,
        unlock_cidrs: list[str],
        unlock_hosts: list[str] | None = None,
        unlock_ports: list[int] | None = None,
        pivot_node_id: str = "",
        foothold_evidence_hashes: list[str] | None = None,
        rationale: str = "",
        requested_by: str = "red_operator",
    ) -> dict[str, Any]:
        camp = self.get_campaign(campaign_id)
        if camp is None:
            raise ValueError(f"Campaign not found: {campaign_id}")
        gid = new_id("gate")
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO campaign_stage_gates
                (gate_id, campaign_id, from_stage, to_stage, target_zone,
                 unlock_cidrs_json, unlock_hosts_json, unlock_ports_json,
                 pivot_node_id, evidence_hashes_json, rationale, status,
                 requested_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (
                    gid,
                    campaign_id,
                    camp["current_stage"],
                    target_stage,
                    target_zone,
                    json.dumps(unlock_cidrs, ensure_ascii=False),
                    json.dumps(unlock_hosts or [], ensure_ascii=False),
                    json.dumps(unlock_ports or [], ensure_ascii=False),
                    pivot_node_id,
                    json.dumps(foothold_evidence_hashes or [], ensure_ascii=False),
                    rationale or f"申请进入 {target_stage} 并解锁网段 {unlock_cidrs}",
                    requested_by,
                    now,
                ),
            )
        self.store.record_audit(
            task_id=campaign_id,
            actor=requested_by,
            event_type="stage_gate_requested",
            payload={
                "gate_id": gid,
                "to_stage": target_stage,
                "target_zone": target_zone,
                "unlock_cidrs": unlock_cidrs,
                "pivot_node_id": pivot_node_id,
            },
        )
        from xterfusion.notify.hooks import emit_safe

        emit_safe(
            self.notifier,
            event_type="stage_gate.pending",
            severity="critical",
            title=f"跨阶段审批待决：{target_stage}",
            summary=f"zone={target_zone} cidrs={unlock_cidrs} campaign={campaign_id}",
            payload={
                "gate_id": gid,
                "campaign_id": campaign_id,
                "target_stage": target_stage,
                "target_zone": target_zone,
                "unlock_cidrs": list(unlock_cidrs or []),
                "pivot_node_id": pivot_node_id,
            },
            task_id=campaign_id,
            dedupe_key=f"stage_gate:{gid}",
        )
        return self.get_stage_gate(gid)  # type: ignore[return-value]

    def decide_stage_gate(
        self,
        gate_id: str,
        approve: bool,
        decided_by: str = "safety_officer",
        note: str = "",
    ) -> dict[str, Any]:
        gate = self.get_stage_gate(gate_id)
        if gate is None:
            raise ValueError(f"Stage gate not found: {gate_id}")
        if gate["status"] != "pending":
            return gate

        new_status = "approved" if approve else "rejected"
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE campaign_stage_gates
                SET status = ?, decided_by = ?, decision_note = ?, decided_at = ?
                WHERE gate_id = ?
                """,
                (new_status, decided_by, note, now, gate_id),
            )

        # When approved: advance campaign stage, unlock zone_scopes, and expand attached task scopes strictly to approved CIDRs/hosts/ports!
        if approve:
            camp = self.get_campaign(gate["campaign_id"])
            if camp is not None:
                zones = dict(camp["zone_scopes"])
                tz = gate["target_zone"]
                z_obj = dict(zones.get(tz) or {})
                z_obj["unlocked"] = True
                z_obj["allowed_cidrs"] = sorted(
                    set(z_obj.get("allowed_cidrs", []) + gate["unlock_cidrs"])
                )
                z_obj["allowed_hosts"] = sorted(
                    set(z_obj.get("allowed_hosts", []) + gate["unlock_hosts"])
                )
                z_obj["allowed_ports"] = sorted(
                    set(z_obj.get("allowed_ports", []) + gate["unlock_ports"])
                )
                if gate["pivot_node_id"]:
                    z_obj["pivot_node_id"] = gate["pivot_node_id"]
                zones[tz] = z_obj

                with self.store.transaction() as conn:
                    conn.execute(
                        """
                        UPDATE campaigns
                        SET current_stage = ?, zone_scopes_json = ?, updated_at = ?
                        WHERE campaign_id = ?
                        """,
                        (gate["to_stage"], json.dumps(zones, ensure_ascii=False), now, camp["campaign_id"]),
                    )
                    # Authorize linked tasks to reach the newly unlocked intranet zone
                    for tid in camp["task_ids"]:
                        t = self.control.get_task(tid)
                        if not t:
                            continue
                        sc: ScopePolicy = t["scope"]
                        for c in gate["unlock_cidrs"]:
                            if c not in sc.allowed_cidrs:
                                sc.allowed_cidrs.append(c)
                        for h in gate["unlock_hosts"]:
                            if h not in sc.allowed_hosts:
                                sc.allowed_hosts.append(h)
                        for p in gate["unlock_ports"]:
                            if p not in sc.allowed_ports:
                                sc.allowed_ports.append(int(p))
                        conn.execute(
                            "UPDATE tasks SET scope_json = ?, updated_at = ? WHERE task_id = ?",
                            (json.dumps(sc.to_dict(), ensure_ascii=False), now, tid),
                        )
                        # Mark older pending pre-gate todos as skipped and enqueue next-stage autonomous PlannerTodo
                        conn.execute(
                            "UPDATE planner_todos SET status = 'skipped', updated_at = ? WHERE task_id = ? AND status = 'pending'",
                            (now, tid),
                        )
                        if gate["target_zone"] == "intranet_app" or gate["to_stage"] == "stage_3_internal_pivot":
                            todo_tpl = {
                                "action_kind": "intranet_pivot",
                                "zone": gate["target_zone"],
                                "unlock_cidrs": gate["unlock_cidrs"],
                                "unlock_hosts": gate["unlock_hosts"],
                                "unlock_ports": gate["unlock_ports"],
                                "pivot_node_id": gate["pivot_node_id"] or "dmz-jump-01",
                                "source_evidence_hashes": gate["evidence_hashes"],
                            }
                            conn.execute(
                                """
                                INSERT INTO planner_todos
                                (todo_id, task_id, title, description, depends_on_json, required_facts_json,
                                 target_hint, intent_template_json, status, created_at, updated_at)
                                VALUES (?, ?, ?, ?, '[]', '[]', ?, ?, 'pending', ?, ?)
                                """,
                                (
                                    new_id("todo"),
                                    tid,
                                    f"Stage 3 · 内网应用区 ({', '.join(gate['unlock_cidrs'])}) 跳板测绘与关联凭据横向",
                                    "Via approved ManagedNodeAgent jumpbox, fingerprint internal services (OpenSSH/PostgreSQL/Redis) and run anti-lockout contextual credential correlation on internal OA.",
                                    gate["unlock_cidrs"][0] if gate["unlock_cidrs"] else "172.31.20.10",
                                    json.dumps(todo_tpl, ensure_ascii=False),
                                    now,
                                    now,
                                ),
                            )
                        elif gate["target_zone"] == "intranet_core" or gate["to_stage"] == "stage_4_objective_proof":
                            todo_tpl = {
                                "action_kind": "core_objective_proof",
                                "zone": gate["target_zone"],
                                "unlock_cidrs": gate["unlock_cidrs"],
                                "unlock_hosts": gate["unlock_hosts"],
                                "unlock_ports": gate["unlock_ports"],
                                "pivot_node_id": gate["pivot_node_id"] or "app-jump-02",
                                "source_evidence_hashes": gate["evidence_hashes"],
                            }
                            conn.execute(
                                """
                                INSERT INTO planner_todos
                                (todo_id, task_id, title, description, depends_on_json, required_facts_json,
                                 target_hint, intent_template_json, status, created_at, updated_at)
                                VALUES (?, ?, ?, ?, '[]', '[]', ?, ?, 'pending', ?, ?)
                                """,
                                (
                                    new_id("todo"),
                                    tid,
                                    f"Stage 4 · 内网核心区 ({', '.join(gate['unlock_cidrs'])}) 核心金库靶标无害验证",
                                    "Via approved Core jumpbox and Auth Profile Vault bearer token, verify access to Core Finance Vault HTTPS endpoint and submit proof for IndependentVerifier.",
                                    gate["unlock_cidrs"][0] if gate["unlock_cidrs"] else "172.31.30.10",
                                    json.dumps(todo_tpl, ensure_ascii=False),
                                    now,
                                    now,
                                ),
                            )

        self.store.record_audit(
            task_id=gate["campaign_id"],
            actor=decided_by,
            event_type="stage_gate_decided",
            payload={
                "gate_id": gate_id,
                "decision": new_status,
                "to_stage": gate["to_stage"],
                "target_zone": gate["target_zone"],
                "note": note,
            },
        )
        return self.get_stage_gate(gate_id)  # type: ignore[return-value]

    def get_stage_gate(self, gate_id: str) -> dict[str, Any] | None:
        r = self.store.fetchone("SELECT * FROM campaign_stage_gates WHERE gate_id = ?", (gate_id,))
        if not r:
            return None
        return {
            "gate_id": r["gate_id"],
            "campaign_id": r["campaign_id"],
            "from_stage": r["from_stage"],
            "to_stage": r["to_stage"],
            "target_zone": r["target_zone"],
            "unlock_cidrs": json.loads(r["unlock_cidrs_json"] or "[]"),
            "unlock_hosts": json.loads(r["unlock_hosts_json"] or "[]"),
            "unlock_ports": json.loads(r["unlock_ports_json"] or "[]"),
            "pivot_node_id": r["pivot_node_id"],
            "evidence_hashes": json.loads(r["evidence_hashes_json"] or "[]"),
            "rationale": r["rationale"],
            "status": r["status"],
            "requested_by": r["requested_by"],
            "decided_by": r["decided_by"],
            "decision_note": r["decision_note"],
            "created_at": r["created_at"],
            "decided_at": r["decided_at"],
        }

    def ingest_blue_alert(
        self,
        campaign_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Optional Blue-Team SIEM/EDR Webhook hook (disabled by default unless blue_telemetry_enabled=True)."""
        camp = self.get_campaign(campaign_id)
        if camp is None:
            raise ValueError(f"Campaign not found: {campaign_id}")
        if not camp["blue_telemetry_enabled"]:
            raise PermissionError(
                "当前战役未开启蓝队告警遥测扩展口 (blue_telemetry_enabled=false)，请先在战役设置中启用。"
            )

        aid = new_id("blu")
        now = utc_now_iso()
        dst_ip = str(payload.get("dst_ip", "")).strip()
        dst_port = int(payload.get("dst_port", 0) or 0)
        rule_name = str(payload.get("rule_name", "SIEM Alert")).strip()

        # Correlate with recent Red-Team actions in linked campaign tasks
        matched_action_id = ""
        mttd_sec = 0.0
        for tid in camp["task_ids"]:
            act = self.store.fetchone(
                """
                SELECT action_id, created_at FROM actions
                WHERE task_id = ? AND (target = ? OR ? = '')
                ORDER BY created_at DESC LIMIT 1
                """,
                (tid, dst_ip, dst_ip),
            )
            if act:
                matched_action_id = act["action_id"]
                try:
                    t_act = datetime.fromisoformat(act["created_at"])
                    t_now = datetime.fromisoformat(now)
                    mttd_sec = max(0.0, round((t_now - t_act).total_seconds(), 2))
                except Exception:
                    mttd_sec = 0.0
                break

        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO blue_team_events
                (alert_id, campaign_id, source_system, severity, src_ip, dst_ip, dst_port,
                 rule_name, matched_action_id, mttd_sec, mttr_sec, status, raw_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'detected', ?, ?)
                """,
                (
                    aid,
                    campaign_id,
                    str(payload.get("source_system", "siem")),
                    str(payload.get("severity", "medium")),
                    str(payload.get("src_ip", "")),
                    dst_ip,
                    dst_port,
                    rule_name,
                    matched_action_id,
                    mttd_sec,
                    json.dumps(payload, ensure_ascii=False),
                    now,
                ),
            )
        return {
            "alert_id": aid,
            "campaign_id": campaign_id,
            "rule_name": rule_name,
            "matched_action_id": matched_action_id,
            "mttd_sec": mttd_sec,
            "created_at": now,
        }

    def get_campaign(self, campaign_id: str) -> dict[str, Any] | None:
        r = self.store.fetchone("SELECT * FROM campaigns WHERE campaign_id = ?", (campaign_id,))
        if not r:
            return None
        task_ids = json.loads(r["task_ids_json"] or "[]")
        gates_rows = self.store.fetchall(
            "SELECT gate_id FROM campaign_stage_gates WHERE campaign_id = ? ORDER BY created_at DESC",
            (campaign_id,),
        )
        gates = [self.get_stage_gate(g["gate_id"]) for g in gates_rows if self.get_stage_gate(g["gate_id"])]

        # Compute Red-Team ATT&CK coverage & verified findings across linked tasks
        attck_hits: dict[str, dict[str, Any]] = {}
        verified_findings: list[dict[str, Any]] = []
        total_actions = 0
        for tid in task_ids:
            acts = self.store.fetchall(
                "SELECT tool_name, status FROM actions WHERE task_id = ?", (tid,)
            )
            total_actions += len(acts)
            for a in acts:
                if a["status"] != "succeeded":
                    continue
                tac, tech = TOOL_TO_ATTCK.get(a["tool_name"], ("TA0007 Discovery", "T1082 System Information Discovery"))
                key = f"{tac}::{tech}"
                if key not in attck_hits:
                    attck_hits[key] = {"tactic": tac, "technique": tech, "count": 0}
                attck_hits[key]["count"] += 1

            f_rows = self.store.fetchall(
                """
                SELECT node_id, title, summary, status, payload_json, evidence_json, created_at
                FROM exploration_nodes
                WHERE task_id = ? AND node_type = 'finding' AND status = 'verified'
                """,
                (tid,),
            )
            for fr in f_rows:
                pl = json.loads(fr["payload_json"] or "{}")
                ev = json.loads(fr["evidence_json"]) if fr["evidence_json"] else {}
                verified_findings.append(
                    {
                        "node_id": fr["node_id"],
                        "task_id": tid,
                        "title": fr["title"],
                        "summary": fr["summary"],
                        "severity": pl.get("severity", "high"),
                        "vuln_type": pl.get("vuln_type", "Verified Security Finding"),
                        "captured_flag": pl.get("captured_flag", ""),
                        "evidence_hashes": ev.get("evidence_hashes", []),
                        "created_at": fr["created_at"],
                    }
                )

        # Red-Team score: 25 pts per approved stage gate + 50 pts per verified finding
        approved_gates = sum(1 for g in gates if g and g["status"] == "approved")
        red_score = approved_gates * 25 + len(verified_findings) * 50

        blue_alerts: list[dict[str, Any]] = []
        blue_score = 0
        avg_mttd = 0.0
        if bool(r["blue_telemetry_enabled"]):
            blue_alerts = self.store.fetchall(
                "SELECT * FROM blue_team_events WHERE campaign_id = ? ORDER BY created_at DESC LIMIT 100",
                (campaign_id,),
            )
            matched = [b for b in blue_alerts if b.get("matched_action_id")]
            blue_score = len(matched) * 20
            if matched:
                avg_mttd = round(sum(float(b["mttd_sec"]) for b in matched) / len(matched), 2)

        return {
            "campaign_id": r["campaign_id"],
            "name": r["name"],
            "description": r["description"],
            "enterprise_id": r["enterprise_id"],
            "current_stage": r["current_stage"],
            "stages": KILL_CHAIN_STAGES,
            "status": r["status"],
            "zone_scopes": json.loads(r["zone_scopes_json"] or "{}"),
            "task_ids": task_ids,
            "blue_telemetry_enabled": bool(r["blue_telemetry_enabled"]),
            "stage_gates": gates,
            "attck_matrix": list(attck_hits.values()),
            "verified_findings": verified_findings,
            "total_actions": total_actions,
            "red_score": red_score,
            "blue_score": blue_score,
            "avg_mttd_sec": avg_mttd,
            "blue_alerts": blue_alerts,
            "created_by": r["created_by"],
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    def list_campaigns(self) -> list[dict[str, Any]]:
        rows = self.store.fetchall("SELECT campaign_id FROM campaigns ORDER BY updated_at DESC")
        return [self.get_campaign(r["campaign_id"]) for r in rows if self.get_campaign(r["campaign_id"])]  # type: ignore[misc]
