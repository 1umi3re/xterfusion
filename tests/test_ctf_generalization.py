"""Comprehensive unit & integration tests for the 6-Category CTF Solving System."""

from __future__ import annotations

import base64
from http.server import ThreadingHTTPServer
import io
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import zipfile

from lab.ctf_6category_range.build_range_artifacts import FLAGS, build_all
from lab.ctf_6category_range.services import (
    _ThreadedTCPServer,
    make_pwn_tcp_handler,
    make_web_handler,
)
from xterfusion.app import XterFusionApp
from xterfusion.control.scope import ScopeEnforcer
from xterfusion.ctf.platform_client import CtfPlatformClient
from xterfusion.ctf.tools import de_bruijn_cyclic, find_cyclic_offset
from xterfusion.execution.node_agent import ManagedNodeAgentServer
from xterfusion.models import (
    ActionProposal,
    ActionStatus,
    EvidenceMeta,
    EvidenceStrength,
    ExplorationNodeType,
    NodeStatus,
    ScopePolicy,
)
from xterfusion.web.server import WebConsoleServer


def _http_req(
    method: str,
    url: str,
    payload: dict | None = None,
) -> tuple[int, dict | str]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener.open(req, timeout=20.0) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            ctype = resp.headers.get("Content-Type", "")
            if "application/json" in ctype:
                return int(resp.status), json.loads(raw)
            return int(resp.status), raw
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        exc.close()
        try:
            return int(exc.code), json.loads(raw)
        except json.JSONDecodeError:
            return int(exc.code), raw


class CtfGeneralizationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.range_dirs = build_all()

    def test_scope_local_workspace_and_gdb_guardrails(self) -> None:
        denied_scope = ScopePolicy(allowed_hosts=["127.0.0.1"], allow_local_workspace=False)
        allowed_scope = ScopePolicy(allowed_hosts=["127.0.0.1"], allow_local_workspace=True)

        self.assertFalse(ScopeEnforcer.check_target(denied_scope, "workspace://local", None).allowed)
        self.assertTrue(ScopeEnforcer.check_target(allowed_scope, "workspace://local", None).allowed)
        self.assertFalse(ScopeEnforcer.validate_inheritance(denied_scope, allowed_scope)[0])
        self.assertTrue(ScopeEnforcer.validate_inheritance(allowed_scope, denied_scope)[0])

        # Verify De Bruijn cyclic offset recovery
        cyc = de_bruijn_cyclic(256)
        marker = int.from_bytes(cyc[72:80], "little")
        self.assertEqual(find_cyclic_offset(cyc, marker), 72)

        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data")
            task = app.control.create_task("Guardrail Test", "Test guardrails", allowed_scope)
            tid = task["task_id"]

            # 1. Path traversal in ctf_workspace_inspect must fail
            res_trav = app.broker.submit(
                ActionProposal(
                    task_id=tid,
                    intent_id="i1",
                    worker_id="w1",
                    tool_name="ctf_workspace_inspect",
                    target="workspace://local",
                    params={"operation": "read_text", "rel_path": "../../etc/hosts"},
                    rationale="Verify path traversal jail",
                    estimated_impact="low",
                    idempotency_key="trav_1",
                    scope_policy=allowed_scope,
                )
            )
            self.assertNotEqual(res_trav.status, ActionStatus.SUCCEEDED)

            # 2. Zip-slip archive entry must be rejected during unpack
            evil_zip_buf = io.BytesIO()
            with zipfile.ZipFile(evil_zip_buf, "w") as zf:
                zf.writestr("../../escaped.txt", "nope")
            app.ctf_workspace.ingest_attachments(
                tid,
                [{"filename": "slip.zip", "content_bytes": evil_zip_buf.getvalue()}],
            )
            res_slip = app.broker.submit(
                ActionProposal(
                    task_id=tid,
                    intent_id="i1",
                    worker_id="w1",
                    tool_name="ctf_workspace_inspect",
                    target="workspace://local",
                    params={"operation": "unpack", "rel_path": "attachments/slip.zip"},
                    rationale="Verify anti-zip-slip protection",
                    estimated_impact="low",
                    idempotency_key="slip_1",
                    scope_policy=allowed_scope,
                )
            )
            self.assertEqual(res_slip.status, ActionStatus.FAILED)

            # 3. GDB script static scan must reject shell escape (`!id` / `shell`)
            with self.assertRaises(ValueError):
                app.script_vcs.write_and_commit_script(
                    task_id=tid,
                    worker_id="w1",
                    intent_id="i1",
                    script_path="bad.gdb",
                    language="gdb",
                    content="break main\nshell id\n",
                    rationale="Test GDB shell escape block",
                )

    def test_remote_ctf_worker_delegation_and_anti_toctou(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "shared_data"
            worker_scope = ScopePolicy(
                allowed_hosts=["127.0.0.1"],
                allow_local_workspace=True,
                forbidden_targets=["169.254.169.254"],
            )
            worker_srv = ManagedNodeAgentServer(
                node_id="ctf-worker-test",
                network_zone="ctf_worker",
                host="127.0.0.1",
                port=0,
                shared_secret="unit_test_hmac_secret",
                node_scope=worker_scope,
                sandbox_root=data_dir / "sandbox",
                mode="ctf-worker",
            )
            w_host, w_port = worker_srv.start(blocking=False)
            try:
                app = XterFusionApp(data_dir, proxy_port=0)
                app.channel_router.register_node(
                    node_id="ctf-worker-test",
                    name="Unit Test CTF Worker",
                    network_zone="ctf_worker",
                    endpoint_url=f"http://{w_host}:{w_port}",
                    shared_secret="unit_test_hmac_secret",
                    allowed_cidrs=[],
                )
                app.channel_router.default_worker_node_id = "ctf-worker-test"

                task_scope = ScopePolicy(allow_local_workspace=True)
                task = app.control.create_task("Delegation Task", "Test ctf-worker", task_scope)
                tid = task["task_id"]

                # Commit script on control plane, execute on remote ctf-worker
                w_res = app.broker.submit(
                    ActionProposal(
                        task_id=tid,
                        intent_id="i_del",
                        worker_id="w1",
                        tool_name="sandbox_write_script",
                        target="workspace://local",
                        params={
                            "script_path": "hello_worker.py",
                            "language": "python",
                            "content": "print('flag{delegated_worker_ok}')\n",
                        },
                        rationale="Commit solver on control plane",
                        estimated_impact="medium",
                        idempotency_key="w_del_1",
                        is_idempotent=False,
                        scope_policy=task_scope,
                    )
                )
                self.assertEqual(w_res.status, ActionStatus.SUCCEEDED)

                exec_rel = f"scripts/{tid}/hello_worker.py"
                r_res = app.broker.submit(
                    ActionProposal(
                        task_id=tid,
                        intent_id="i_del",
                        worker_id="w1",
                        tool_name="sandbox_cmd",
                        target="workspace://local",
                        params={"argv": ["python3", exec_rel]},
                        rationale="Run solver inside ctf-worker",
                        estimated_impact="medium",
                        idempotency_key="r_del_1",
                        scope_policy=task_scope,
                    )
                )
                self.assertEqual(r_res.status, ActionStatus.SUCCEEDED)
                self.assertIn("flag{delegated_worker_ok}", r_res.stdout)
                self.assertGreaterEqual(worker_srv.status_snapshot()["actions_executed"], 1)

                # Tamper with on-disk script without Git commit -> anti-TOCTOU SHA-256 check must block!
                (data_dir / "sandbox" / exec_rel).write_text("print('tampered')\n", encoding="utf-8")
                bad_res = app.broker.submit(
                    ActionProposal(
                        task_id=tid,
                        intent_id="i_del",
                        worker_id="w1",
                        tool_name="sandbox_cmd",
                        target="workspace://local",
                        params={"argv": ["python3", exec_rel]},
                        rationale="Attempt execution after tampering",
                        estimated_impact="medium",
                        idempotency_key="r_del_tampered",
                        scope_policy=task_scope,
                    )
                )
                self.assertNotEqual(bad_res.status, ActionStatus.SUCCEEDED)
            finally:
                worker_srv.stop()

    def test_ctfd_platform_verified_only_submission_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data", proxy_port=0)
            calls: list[tuple[str, str, dict | None]] = []

            def fake_http(method: str, url: str, headers: dict, body: dict | None):
                calls.append((method, url, body))
                if method == "GET":
                    return 200, {
                        "data": [
                            {
                                "id": 42,
                                "name": "RSA Baby",
                                "category": "crypto",
                                "value": 100,
                                "description": "Factor N",
                            }
                        ]
                    }
                return 200, {"data": {"status": "correct", "message": "Correct"}}

            client = CtfPlatformClient(app.store, http_requester=fake_http)
            # Disabled by default -> must reject sync & submit
            with self.assertRaises(PermissionError):
                client.fetch_remote_challenges()

            client.update_config(
                {
                    "platform_type": "ctfd",
                    "base_url": "https://ctfd.local",
                    "api_token": "ctfd_secret_token_12345",
                    "enabled": True,
                    "max_attempts_per_challenge": 2,
                    "cooldown_sec": 1,
                }
            )
            challs = client.fetch_remote_challenges()
            self.assertEqual(len(challs), 1)
            self.assertEqual(challs[0]["remote_challenge_id"], "42")

            scope = ScopePolicy(allow_local_workspace=True)
            task = app.control.create_task("Platform Test", "Solve", scope)
            tid = task["task_id"]
            ev_h = app.evidence.put_json(tid, {"ok": True}, source="worker_1")
            cand = app.exploration.add_node(
                task_id=tid,
                node_type=ExplorationNodeType.FINDING,
                title="Candidate Flag",
                summary="Unverified flag",
                created_by="worker_1",
                status=NodeStatus.CANDIDATE,
                payload={"captured_flag": "flag{verified_123}"},
                evidence=EvidenceMeta(
                    source="tool:crypto_helper",
                    strength=EvidenceStrength.DIRECT_OBSERVATION,
                    confidence=0.9,
                    invalidation_conditions="None",
                    evidence_hashes=[ev_h],
                ),
            )
            # Unverified CANDIDATE finding must be blocked!
            with self.assertRaises(PermissionError):
                client.submit_verified_flag(tid, "42", "flag{verified_123}", cand.node_id)

            # Promote to VERIFIED via real IndependentVerifier -> submission allowed + deduplicated
            v_res = app.verifier.verify_finding(cand.node_id)
            self.assertEqual(v_res.verdict, NodeStatus.VERIFIED)
            sub1 = client.submit_verified_flag(tid, "42", "flag{verified_123}", cand.node_id)
            self.assertTrue(sub1["accepted"])
            self.assertFalse(sub1["deduplicated"])

            sub2 = client.submit_verified_flag(tid, "42", "flag{verified_123}", cand.node_id)
            self.assertTrue(sub2["deduplicated"])
            self.assertEqual(sub1["submission_id"], sub2["submission_id"])

    def test_all_6_ctf_categories_solve_verify_and_export_writeup_via_web_api(self) -> None:
        # Spin up ephemeral local Web & Pwn TCP servers for categories 1 & 2
        web_srv = ThreadingHTTPServer(("127.0.0.1", 0), make_web_handler(FLAGS["web"]))
        web_port = int(web_srv.server_address[1])
        web_thread = threading.Thread(target=web_srv.serve_forever, daemon=True)
        web_thread.start()

        elf_pwn = self.range_dirs["pwn"] / "dist" / "pwn_handshake"
        pwn_srv = _ThreadedTCPServer(("127.0.0.1", 0), make_pwn_tcp_handler(FLAGS["pwn"], elf_pwn))
        pwn_port = int(pwn_srv.server_address[1])
        pwn_thread = threading.Thread(target=pwn_srv.serve_forever, daemon=True)
        pwn_thread.start()

        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data", harness_name="native", proxy_port=0)
            web = WebConsoleServer(app, host="127.0.0.1", port=0)
            host, port = web.start(blocking=False)
            base = f"http://{host}:{port}"
            try:
                cases = [
                    ("web", self.range_dirs["web"], f"http://127.0.0.1:{web_port}"),
                    ("pwn", self.range_dirs["pwn"], f"nc 127.0.0.1 {pwn_port}"),
                    ("reverse", self.range_dirs["reverse"], ""),
                    ("crypto", self.range_dirs["crypto"], ""),
                    ("forensics", self.range_dirs["forensics"], ""),
                    ("misc", self.range_dirs["misc"], ""),
                ]
                task_ids: dict[str, str] = {}
                for cat, folder, conn_override in cases:
                    code, resp = _http_req(
                        "POST",
                        f"{base}/api/ctf/import",
                        {
                            "directory": str(folder),
                            "connection_info": conn_override,
                            "harness": "native",
                            "auto_run": True,
                            "max_rounds": 6,
                        },
                    )
                    self.assertEqual(code, 201, f"Failed importing {cat}: {resp}")
                    assert isinstance(resp, dict)
                    task_ids[cat] = resp["task_id"]

                # Wait for all 6 background CTF tasks to complete
                deadline = time.monotonic() + 45.0
                while time.monotonic() < deadline:
                    _, t_list = _http_req("GET", f"{base}/api/tasks")
                    assert isinstance(t_list, dict)
                    by_id = {t["task_id"]: t for t in t_list["tasks"]}
                    if all(by_id[tid]["status"] == "completed" for tid in task_ids.values()):
                        break
                    time.sleep(0.3)

                for cat, tid in task_ids.items():
                    code_o, obs = _http_req("GET", f"{base}/api/tasks/{tid}")
                    self.assertEqual(code_o, 200)
                    assert isinstance(obs, dict)
                    self.assertEqual(obs["task"]["status"], "completed", f"{cat} did not complete: {obs['task']}")
                    ctf_meta = obs["task"]["parsed_goal"].get("ctf_meta") or {}
                    self.assertTrue(ctf_meta.get("flag_verified"), f"{cat} flag was not independently verified!")
                    self.assertEqual(ctf_meta.get("captured_flag"), FLAGS[cat])

                    # Verify Markdown, HTML, and JSON Writeup export
                    c_md, md_text = _http_req("GET", f"{base}/api/tasks/{tid}/writeup?format=md")
                    self.assertEqual(c_md, 200)
                    self.assertIn(FLAGS[cat], str(md_text))
                    c_js, js_obj = _http_req("GET", f"{base}/api/tasks/{tid}/writeup?format=json")
                    self.assertEqual(c_js, 200)
                    assert isinstance(js_obj, dict)
                    self.assertIn(FLAGS[cat], js_obj["captured_flags"])

                # Also test browser base64 attachment upload endpoint (`POST /api/ctf/tasks`)
                b64_zip = base64.b64encode(
                    (self.range_dirs["misc"] / "dist" / "outer_bundle.zip").read_bytes()
                ).decode("ascii")
                c_up, up_res = _http_req(
                    "POST",
                    f"{base}/api/ctf/tasks",
                    {
                        "name": "Browser Uploaded Misc ZIP",
                        "description": "Unpack and decode uploaded zip",
                        "category": "auto",
                        "attachments": [{"filename": "outer_bundle.zip", "content_b64": b64_zip}],
                        "harness": "native",
                        "auto_run": False,
                    },
                )
                self.assertEqual(c_up, 201)
                assert isinstance(up_res, dict)
                self.assertEqual(up_res["category"], "misc")

                # Verify immutable SHA-256 audit hash chain across all 6 solved tasks!
                c_aud, aud = _http_req("GET", f"{base}/api/audit/verify-chain")
                self.assertEqual(c_aud, 200)
                assert isinstance(aud, dict)
                self.assertTrue(aud["valid"], aud)
            finally:
                web.stop()
                web_srv.shutdown()
                web_srv.server_close()
                pwn_srv.shutdown()
                pwn_srv.server_close()


if __name__ == "__main__":
    unittest.main()
