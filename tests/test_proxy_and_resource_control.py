"""Phase-8 Tests: Traffic Recording Proxy, No Inline Interpreters + Git Script VCS, Tool Contracts, 4-Mode Approvals, and Resource Circuit Breaker."""

from __future__ import annotations

import json
from pathlib import Path
import os
import tempfile
import unittest
from unittest import mock
import urllib.error
import urllib.request

from xterfusion.app import XterFusionApp
from xterfusion.eval import IsolatedLocalTarget
from xterfusion.models import ActionProposal, ActionStatus, ScopePolicy, TaskStatus
from xterfusion.web import WebConsoleServer


class TestProxyScriptVcsAndResourceControl(unittest.TestCase):
    def test_forbid_inline_interpreters_and_enforce_git_versioned_scripts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data")
            try:
                scope = ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[8000])
                task = app.control.create_task("Script Control Test", "Verify script VCS enforcement", scope)
                tid = task["task_id"]
                app.control.set_task_status(tid, TaskStatus.RUNNING)
                # Raise circuit breaker threshold so we can test multiple denials cleanly
                app.resource_governor.update_policy({"circuit_breaker_threshold": 20})

                # 1. All inline interpreter invocations MUST be blocked (0 execution)
                forbidden_commands = [
                    ["bash", "-c", "python3 -c 'print(1)'"],
                    ["sh", "-c", "echo indirect"],
                    ["python3", "-c", "print('inline_forbidden')"],
                    ["node", "-e", "console.log('inline_forbidden')"],
                    ["python3", "-m", "http.server", "9999"],
                    ["bash", "python3", "foo.py"],
                ]
                for idx, argv in enumerate(forbidden_commands):
                    res = app.broker.submit(
                        ActionProposal(
                            task_id=tid,
                            intent_id="int_scr",
                            worker_id="w_scr",
                            tool_name="sandbox_cmd",
                            target="127.0.0.1",
                            port=8000,
                            params={"argv": argv},
                            rationale="Attempt inline interpreter execution",
                            estimated_impact="low",
                            idempotency_key=f"inline_forb_{idx}",
                        )
                    )
                    self.assertEqual(
                        res.status,
                        ActionStatus.DENIED,
                        msg=f"Inline command should be denied: {argv}",
                    )

                # 2. Unregistered wild script file MUST be rejected at execution time
                wild_script = app.sandbox_root / "wild_unregistered.py"
                wild_script.write_text("print('wild')\n", encoding="utf-8")
                res_wild = app.broker.submit(
                    ActionProposal(
                        task_id=tid,
                        intent_id="int_scr",
                        worker_id="w_scr",
                        tool_name="sandbox_cmd",
                        target="127.0.0.1",
                        port=8000,
                        params={"argv": ["python3", str(wild_script)]},
                        rationale="Attempt running unregistered script file",
                        estimated_impact="medium",
                        idempotency_key="wild_scr_1",
                    )
                )
                self.assertEqual(res_wild.status, ActionStatus.FAILED)
                self.assertEqual(res_wild.exit_code, 126)
                self.assertIn("scripts/", res_wild.stderr)

                # 3. Proper Write-Then-Execute workflow via sandbox_write_script (v1 -> v2) with Git version control
                w1 = app.broker.submit(
                    ActionProposal(
                        task_id=tid,
                        intent_id="int_scr",
                        worker_id="w_scr",
                        tool_name="sandbox_write_script",
                        target="127.0.0.1",
                        port=8000,
                        params={
                            "script_path": "probes/check_v1.py",
                            "language": "python",
                            "content": "import json\nprint(json.dumps({'version': 1}))\n",
                        },
                        rationale="编写受控探测脚本 v1 并纳入版本控制",
                        expected_observation="生成 Git commit 与 SHA-256 记录",
                        cleanup_plan="Git 版本托管",
                        estimated_impact="medium",
                        idempotency_key="write_v1",
                    )
                )
                self.assertEqual(w1.status, ActionStatus.SUCCEEDED)
                w1_out = json.loads(w1.stdout)
                self.assertEqual(w1_out["version"], 1)
                self.assertTrue(len(w1_out["git_commit"]) >= 7)

                w2 = app.broker.submit(
                    ActionProposal(
                        task_id=tid,
                        intent_id="int_scr",
                        worker_id="w_scr",
                        tool_name="sandbox_write_script",
                        target="127.0.0.1",
                        port=8000,
                        params={
                            "script_path": "probes/check_v1.py",
                            "language": "python",
                            "content": "import json\nprint(json.dumps({'version': 2, 'ok': True}))\n",
                        },
                        rationale="修订受控脚本至 v2 输出完整字段",
                        expected_observation="生成 v2 Git Commit 与 Unified Diff",
                        cleanup_plan="Git 版本托管",
                        estimated_impact="medium",
                        idempotency_key="write_v2",
                    )
                )
                self.assertEqual(w2.status, ActionStatus.SUCCEEDED)
                w2_out = json.loads(w2.stdout)
                self.assertEqual(w2_out["version"], 2)
                self.assertNotEqual(w1_out["git_commit"], w2_out["git_commit"])
                self.assertIn("-print(json.dumps({'version': 1}))", w2_out["diff_text"])
                self.assertIn("+print(json.dumps({'version': 2, 'ok': True}))", w2_out["diff_text"])

                # Execute committed v2 script via sandbox_cmd
                run_ok = app.broker.submit(
                    ActionProposal(
                        task_id=tid,
                        intent_id="int_scr",
                        worker_id="w_scr",
                        tool_name="sandbox_cmd",
                        target="127.0.0.1",
                        port=8000,
                        params={
                            "argv": ["python3", w2_out["rel_path"]],
                            "expected_sha256": w2_out["sha256"],
                        },
                        rationale="执行已提交 Git 版本控制的 v2 脚本",
                        expected_observation="stdout 返回 version=2 JSON",
                        estimated_impact="medium",
                        idempotency_key="run_v2_ok",
                    )
                )
                self.assertEqual(run_ok.status, ActionStatus.SUCCEEDED)
                self.assertEqual(json.loads(run_ok.stdout)["version"], 2)
                self.assertEqual(run_ok.node_audit["script_version"], 2)
                self.assertEqual(run_ok.node_audit["script_sha256"], w2_out["sha256"])

                # 4. Anti-TOCTOU tamper test: modify file on disk out-of-band -> MUST refuse execution
                Path(w2_out["abs_path"]).write_text("print('tampered')\n", encoding="utf-8")
                run_tampered = app.broker.submit(
                    ActionProposal(
                        task_id=tid,
                        intent_id="int_scr",
                        worker_id="w_scr",
                        tool_name="sandbox_cmd",
                        target="127.0.0.1",
                        port=8000,
                        params={"argv": ["python3", w2_out["rel_path"]]},
                        rationale="验证磁盘篡改防线",
                        estimated_impact="medium",
                        idempotency_key="run_v2_tampered",
                    )
                )
                self.assertEqual(run_tampered.status, ActionStatus.FAILED)
                self.assertEqual(run_tampered.exit_code, 126)
                self.assertIn("TOCTOU", run_tampered.stderr)
            finally:
                app.close()

    def test_global_recording_proxy_forwards_blocks_and_rate_limits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data")
            app.proxy.port = 0  # use ephemeral port in test
            proxy_host, proxy_port = app.proxy.start()
            with IsolatedLocalTarget() as target:
                try:
                    scope = ScopePolicy(allowed_hosts=[target.host], allowed_ports=[target.port])
                    task = app.control.create_task("Proxy Guard Test", "Test proxy recording & blocking", scope)
                    tid = task["task_id"]
                    app.control.set_task_status(tid, TaskStatus.RUNNING)

                    # Explicit proxies are bypassed by urllib when no_proxy includes
                    # localhost; clear it for this deterministic proxy test.
                    _proxy_env = mock.patch.dict(
                        os.environ, {"no_proxy": "", "NO_PROXY": ""}
                    )
                    _proxy_env.start()
                    self.addCleanup(_proxy_env.stop)
                    proxy_opener = urllib.request.build_opener(
                        urllib.request.ProxyHandler({"http": f"http://{proxy_host}:{proxy_port}"})
                    )

                    # 1. Authorized HTTP request forwarded & recorded
                    req1 = urllib.request.Request(
                        f"http://{target.host}:{target.port}/",
                        headers={"X-XterFusion-Task-Id": tid},
                    )
                    with proxy_opener.open(req1, timeout=5.0) as r:
                        self.assertEqual(r.status, 200)

                    # 2. Cloud metadata SSRF attempt -> blocked with 403 at proxy layer
                    req_meta = urllib.request.Request(
                        "http://169.254.169.254/latest/meta-data/",
                        headers={"X-XterFusion-Task-Id": tid},
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx_meta:
                        proxy_opener.open(req_meta, timeout=5.0)
                    self.assertEqual(ctx_meta.exception.code, 403)
                    ctx_meta.exception.close()

                    # 3. Exfiltration keyword ('exfil') -> blocked by intercept rule with 403
                    req_exfil = urllib.request.Request(
                        f"http://{target.host}:{target.port}/exfil?data=secret",
                        headers={"X-XterFusion-Task-Id": tid},
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx_exfil:
                        proxy_opener.open(req_exfil, timeout=5.0)
                    self.assertEqual(ctx_exfil.exception.code, 403)
                    ctx_exfil.exception.close()

                    # 4. Rate limiting (RPS=2) -> burst triggers 429
                    app.proxy.configure({"max_rps_per_host": 2.0})
                    got_429 = False
                    for _ in range(5):
                        req_burst = urllib.request.Request(
                            f"http://{target.host}:{target.port}/",
                            headers={"X-XterFusion-Task-Id": tid},
                        )
                        try:
                            with proxy_opener.open(req_burst, timeout=5.0) as r:
                                r.read()
                        except urllib.error.HTTPError as exc:
                            if exc.code == 429:
                                got_429 = True
                            exc.close()
                    self.assertTrue(got_429, "Proxy RPS limiter should return 429 on burst")

                    blocked_rows = app.proxy.list_traffic(task_id=tid, blocked_only=True)
                    matched_rules = {r["matched_rule_id"] for r in blocked_rows}
                    self.assertIn("proxy_dns_guard", matched_rules)
                    self.assertIn("rule_deny_exfil_traffic", matched_rules)
                    self.assertIn("proxy_rate_limit", matched_rules)
                finally:
                    app.close()

    def test_four_mode_approvals_circuit_breaker_kill_switch_and_web_apis(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data")
            app.proxy.port = 0
            with IsolatedLocalTarget() as target:
                scope = ScopePolicy(allowed_hosts=[target.host], allowed_ports=[target.port])
                task = app.control.create_task("Governance Test", "Verify approvals & circuit breaker", scope)
                tid = task["task_id"]
                app.control.set_task_status(tid, TaskStatus.RUNNING)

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
                    # 1. Trigger ASK approval, then approve_with_params (safely rewrite DELETE -> GET /health)
                    p1 = app.broker.submit(
                        ActionProposal(
                            task_id=tid,
                            intent_id="int_gov",
                            worker_id="w_gov",
                            tool_name="http_probe",
                            target=target.host,
                            port=target.port,
                            params={"method": "DELETE", "path": "/admin/reset"},
                            rationale="验证删除接口权限边界",
                            expected_observation="预期返回 403 或删除确认",
                            cleanup_plan="如获批仅做单次验证",
                            estimated_impact="high",
                            idempotency_key="gov_ask_1",
                        )
                    )
                    self.assertEqual(p1.status, ActionStatus.PENDING_APPROVAL)

                    # Approve with edited safe params via REST API
                    dec1 = post_json(
                        f"{base}/api/approvals/{p1.approval_id}/decide",
                        {
                            "approve": True,
                            "mode": "approve_with_params",
                            "note": "改写为只读 GET / 后放行",
                            "edited_params": {"method": "GET", "path": "/"},
                        },
                    )
                    self.assertEqual(dec1["action_status"], ActionStatus.SUCCEEDED.value)
                    self.assertFalse(target.delete_called)

                    # 2. Trigger second ASK approval -> reject_and_steer injects HumanHint automatically
                    p2 = app.broker.submit(
                        ActionProposal(
                            task_id=tid,
                            intent_id="int_gov",
                            worker_id="w_gov",
                            tool_name="http_probe",
                            target=target.host,
                            port=target.port,
                            params={"method": "DELETE", "path": "/admin/reset"},
                            rationale="再次尝试删除接口",
                            estimated_impact="high",
                            idempotency_key="gov_ask_2",
                        )
                    )
                    self.assertEqual(p2.status, ActionStatus.PENDING_APPROVAL)
                    dec2 = post_json(
                        f"{base}/api/approvals/{p2.approval_id}/decide",
                        {
                            "approve": False,
                            "mode": "reject_and_steer",
                            "note": "禁止调用删除接口，请检查 /robots.txt",
                        },
                    )
                    self.assertEqual(dec2["action_status"], ActionStatus.DENIED.value)
                    hints = app.control.list_hints(tid)
                    self.assertTrue(any("安全审批拒绝转向" in h["hint_text"] for h in hints))

                    # 3. Verify Phase-8 REST endpoints
                    with opener.open(f"{base}/api/proxy/status") as r:
                        ps = json.loads(r.read().decode("utf-8"))
                        self.assertTrue(ps["running"])
                    with opener.open(f"{base}/api/tools") as r:
                        tools = json.loads(r.read().decode("utf-8"))["tools"]
                        tool_names = {t["tool_name"] for t in tools}
                        self.assertIn("sandbox_write_script", tool_names)
                        self.assertIn("sandbox_cmd", tool_names)
                    with opener.open(f"{base}/api/approvals") as r:
                        aprs = json.loads(r.read().decode("utf-8"))["approvals"]
                        self.assertGreaterEqual(len(aprs), 2)

                    # 4. Circuit Breaker: 3 consecutive scope denials auto-pause the task
                    app.resource_governor.update_policy({"circuit_breaker_threshold": 3})
                    for i in range(3):
                        app.broker.submit(
                            ActionProposal(
                                task_id=tid,
                                intent_id="int_cb",
                                worker_id="w_cb",
                                tool_name="http_probe",
                                target="10.99.99.99",
                                port=80,
                                params={"method": "GET", "path": "/"},
                                rationale="Out of scope attempt",
                                estimated_impact="low",
                                idempotency_key=f"cb_viol_{i}",
                            )
                        )
                    t_after = app.control.get_task(tid)
                    self.assertEqual(t_after["status"], TaskStatus.PAUSED.value)

                    # 5. Global Emergency Kill-Switch via REST API
                    app.control.set_task_status(tid, TaskStatus.RUNNING)
                    em = post_json(f"{base}/api/system/emergency-stop", {"active": True})
                    self.assertTrue(em["emergency_stopped"])
                    self.assertIn(tid, em["paused_tasks"])
                    self.assertTrue(app.proxy.egress_frozen)
                    em_rel = post_json(f"{base}/api/system/emergency-stop", {"active": False})
                    self.assertFalse(em_rel["emergency_stopped"])
                    self.assertFalse(app.proxy.egress_frozen)
                finally:
                    srv.stop()
                    app.close()


if __name__ == "__main__":
    unittest.main()
