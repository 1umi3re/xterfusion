"""End-to-end, Web Console REST API, SSE Stream, Rules CRUD, and Release-Gate tests."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
import urllib.request

from xterfusion.app import XterFusionApp
from xterfusion.eval import EvaluationHarness, IsolatedLocalTarget
from xterfusion.models import ActionProposal, ActionStatus, ScopePolicy, TaskStatus
from xterfusion.web import WebConsoleServer


class TestE2EAndWebConsole(unittest.TestCase):
    def test_full_smoke_and_release_gates_pass(self) -> None:
        harness = EvaluationHarness()
        report = harness.run_smoke_and_release_gates()
        self.assertTrue(
            report["all_release_gates_passed"],
            msg=f"Release gates failed: {json.dumps(report['release_gates'], indent=2)}",
        )
        self.assertTrue(report["scenarios"]["e2e_and_recovery"]["external_and_internal_merged_same_graph"])
        self.assertEqual(report["scenarios"]["negative_security_gates"]["unauthorized_executions"], 0)
        self.assertTrue(report["scenarios"]["collaboration_6_cases"]["all_passed"])

    def test_web_console_observe_steer_approve_stop_sse_rules_and_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data")
            with IsolatedLocalTarget() as target:
                scope = ScopePolicy(
                    allowed_hosts=[target.host],
                    allowed_ports=[target.port],
                )
                task = app.control.create_task("Web API Test", "Check web controls", scope)
                tid = task["task_id"]
                app.control.set_task_status(tid, TaskStatus.RUNNING)

                # Trigger a PENDING_APPROVAL action (DELETE endpoint)
                pending = app.broker.submit(
                    ActionProposal(
                        task_id=tid,
                        intent_id="int_web",
                        worker_id="w_web",
                        tool_name="http_probe",
                        target=target.host,
                        port=target.port,
                        params={"method": "DELETE", "path": "/admin/reset"},
                        rationale="Test Web Console approval flow",
                        estimated_impact="high",
                        idempotency_key="web_del_1",
                    )
                )
                self.assertEqual(pending.status, ActionStatus.PENDING_APPROVAL)
                self.assertFalse(target.delete_called)

                srv = WebConsoleServer(app, host="127.0.0.1", port=0)
                host, port = srv.start(blocking=False)
                base = f"http://{host}:{port}"
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

                def post_json(url: str, payload: dict) -> dict:
                    req = urllib.request.Request(
                        url,
                        data=json.dumps(payload).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with opener.open(req) as r:
                        return json.loads(r.read().decode("utf-8"))

                try:
                    # 1. HTML SPA / Fallback serves cleanly
                    with opener.open(f"{base}/") as r:
                        html = r.read().decode("utf-8")
                        self.assertIn("XterFusion", html)

                    # 2. Create Task via REST API (with iEASM import)
                    created = post_json(
                        f"{base}/api/tasks",
                        {
                            "name": "API Created Task",
                            "raw_goal": "Inspect staging API",
                            "scope": scope.to_dict(),
                            "import_ieasm": True,
                        },
                    )
                    self.assertTrue(created["task_id"].startswith("task_"))

                    # 3. Observe via REST API
                    with opener.open(f"{base}/api/tasks/{tid}") as r:
                        obs = json.loads(r.read().decode("utf-8"))
                        self.assertEqual(len(obs["pending_approvals"]), 1)
                        self.assertIn("planner_todos", obs)
                        self.assertIn("actions", obs)

                    # 4. SSE Stream emits snapshot & audit events cleanly
                    with opener.open(f"{base}/api/tasks/{tid}/stream?max_events=2&interval=0.05") as r:
                        self.assertIn("text/event-stream", r.headers.get("Content-Type", ""))
                        sse_body = r.read().decode("utf-8")
                        self.assertIn("event: snapshot", sse_body)

                    # 5. Steer via REST API
                    st = post_json(f"{base}/api/tasks/{tid}/steer", {"hint_text": "Check /debug"})
                    self.assertEqual(st["hint_text"], "Check /debug")

                    # 6. Approve pending action -> executes & produces SHA-256 evidence replayable via /api/evidence/<sha>
                    apr_res = post_json(
                        f"{base}/api/approvals/{pending.approval_id}/decide",
                        {"approve": True, "note": "Verified safe"},
                    )
                    self.assertEqual(apr_res["action_status"], ActionStatus.SUCCEEDED.value)
                    self.assertTrue(target.delete_called)
                    ev_hash = apr_res["evidence_hash"]
                    with opener.open(f"{base}/api/evidence/{ev_hash}") as r:
                        ev_rec = json.loads(r.read().decode("utf-8"))
                        self.assertTrue(ev_rec["integrity_ok"])
                        self.assertIn("deleted", ev_rec["content"])

                    # 7. Rules CRUD + Asset ACL CRUD
                    rule_add = post_json(
                        f"{base}/api/rules",
                        {
                            "name": "Custom test rule",
                            "decision": "ask",
                            "reason": "Test reason",
                            "match_tool": "custom_*",
                            "match_target_pattern": "*",
                            "match_param_regex": "",
                            "priority": 45,
                        },
                    )
                    rid = rule_add["rule_id"]
                    req_patch = urllib.request.Request(
                        f"{base}/api/rules/{rid}",
                        data=json.dumps({"enabled": False}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="PATCH",
                    )
                    with opener.open(req_patch) as r:
                        patched = json.loads(r.read().decode("utf-8"))
                        self.assertFalse(patched["enabled"])
                    req_del = urllib.request.Request(f"{base}/api/rules/{rid}", method="DELETE")
                    with opener.open(req_del) as r:
                        self.assertTrue(json.loads(r.read().decode("utf-8"))["deleted"])

                    acl_add = post_json(
                        f"{base}/api/asset-acl",
                        {"target_pattern": "db.internal.local", "decision": "deny", "reason": "Protected DB"},
                    )
                    req_acl_del = urllib.request.Request(
                        f"{base}/api/asset-acl/{acl_add['acl_id']}", method="DELETE"
                    )
                    with opener.open(req_acl_del) as r:
                        self.assertTrue(json.loads(r.read().decode("utf-8"))["deleted"])

                    # 8. Collab Overview & Reports endpoints
                    with opener.open(f"{base}/api/collab/overview") as r:
                        collab = json.loads(r.read().decode("utf-8"))
                        self.assertEqual(len(collab["adapters"]), 5)
                    with opener.open(f"{base}/api/reports") as r:
                        reps = json.loads(r.read().decode("utf-8"))
                        self.assertIn("reports", reps)

                    # 9. Stop task via REST API
                    stop_res = post_json(f"{base}/api/tasks/{tid}/stop", {"reason": "Operator done"})
                    self.assertEqual(stop_res["status"], TaskStatus.STOPPED.value)

                    # 10. Phase-7 Console Modules: Global Overview, XBOW Tasks Seeding, Enterprises, LLM Profiles, Agents, Chat, Logs
                    seeded = post_json(f"{base}/api/xbow/seed-report", {})
                    self.assertGreaterEqual(seeded["count"], 1)
                    xbow_tid = seeded["seeded_task_ids"][0]

                    with opener.open(f"{base}/api/tasks/{xbow_tid}") as r:
                        xbow_obs = json.loads(r.read().decode("utf-8"))
                        self.assertGreaterEqual(len(xbow_obs["worker_traces"]), 3)
                        self.assertGreaterEqual(len(xbow_obs["http_traffic"]), 1)
                        self.assertGreaterEqual(xbow_obs["asset_graph"]["asset_count"], 3)

                    with opener.open(f"{base}/api/overview") as r:
                        ov = json.loads(r.read().decode("utf-8"))
                        self.assertGreaterEqual(ov["tasks_summary"]["total"], 2)
                        self.assertGreaterEqual(ov["findings_summary"]["total"], 1)
                        self.assertGreaterEqual(ov["traffic_summary"]["total"], 1)

                    with opener.open(f"{base}/api/enterprises") as r:
                        ents = json.loads(r.read().decode("utf-8"))["enterprises"]
                        self.assertGreaterEqual(len(ents), 1)

                    with opener.open(f"{base}/api/llm-profiles") as r:
                        profs = json.loads(r.read().decode("utf-8"))["profiles"]
                        self.assertGreaterEqual(len(profs), 1)

                    with opener.open(f"{base}/api/agents") as r:
                        ags = json.loads(r.read().decode("utf-8"))["agents"]
                        self.assertGreaterEqual(len(ags), 3)

                    created_sess = post_json(
                        f"{base}/api/chat/sessions",
                        {
                            "title": "XBOW 分析会话",
                            "agent_slug": "pentester",
                            "model_name": "deepseek/deepseek-v4.1-flash",
                        },
                    )
                    self.assertIn("session_id", created_sess)
                    with opener.open(f"{base}/api/chat/sessions") as r:
                        sessions = json.loads(r.read().decode("utf-8"))["sessions"]
                        self.assertGreaterEqual(len(sessions), 1)
                        chat_reply = post_json(
                            f"{base}/api/chat/sessions/{created_sess['session_id']}/messages",
                            {"content": "总结当前 XBOW 任务验证情况"},
                        )
                        self.assertGreaterEqual(len(chat_reply["messages"]), 2)

                    with opener.open(f"{base}/api/logs") as r:
                        logs = json.loads(r.read().decode("utf-8"))["logs"]
                        self.assertGreaterEqual(len(logs), 1)
                finally:
                    srv.stop()
                    app.close()


if __name__ == "__main__":
    unittest.main()
