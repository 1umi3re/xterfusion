"""Real-target use cases for the builtin tool families (web/artifact/intranet)."""

from __future__ import annotations

import json
import unittest

from xterfusion.models import (
    ActionStatus,
    EvidenceMeta,
    EvidenceStrength,
    ExplorationNodeType,
    NodeStatus,
)
from tests.usecases.support import UseCaseBase
from tests.usecases.web_targets import ADMIN_KEY, VulnerableWebApp


class TestBuiltinToolsOnRealWebTarget(UseCaseBase):
    def setUp(self) -> None:
        super().setUp()
        self.target = VulnerableWebApp().start()
        self.app = self.make_app()
        self.scope = self.scope_for(self.target.host, self.target.port)
        self.tid = self.make_task(self.app, self.scope, goal="probe the acme portal")

    def tearDown(self) -> None:
        self.target.stop()
        super().tearDown()

    # ------------------------------------------------------------------ recon
    def test_http_probe_discovers_surface(self) -> None:
        out = self.assert_success(
            self.submit(self.app, self.tid, "http_probe", self.target.host, {"method": "GET", "path": "/"}, port=self.target.port)
        )
        payload = json.loads(out)
        self.assertEqual(payload["status_code"], 200)
        self.assertIn("Acme Portal", payload.get("body_preview", "") + payload.get("body", ""))
        surface = payload.get("surface") or {}
        self.assertTrue(surface.get("links"), "real page links must be extracted")
        self.assertTrue(surface.get("forms"), "real login form must be extracted")

    def test_port_check_and_service_fingerprint(self) -> None:
        port_out = self.assert_success(
            self.submit(self.app, self.tid, "port_check", self.target.host, {"port": self.target.port}, port=self.target.port)
        )
        self.assertIn("open", port_out.lower())
        fp_out = self.assert_success(
            self.submit(
                self.app,
                self.tid,
                "service_fingerprint",
                self.target.host,
                {"ports": [self.target.port], "probe_http": True},
                port=self.target.port,
            )
        )
        fp = json.loads(fp_out)
        self.assertIn(self.target.port, fp["open_ports"])
        entry = next(item for item in fp["services"] if int(item["port"]) == self.target.port)
        self.assertTrue(entry["open"])
        self.assertIn("Python", entry.get("http_server", "") + entry.get("banner", ""))

    def test_dns_enum_real_resolver(self) -> None:
        task = self.make_task(self.app, self.scope_for("localhost"))
        out = self.assert_success(
            self.submit(self.app, task, "dns_enum", "localhost", {"candidates": [""]}, timeout_sec=20)
        )
        payload = json.loads(out)
        self.assertTrue(payload["records"], payload)
        self.assertTrue(any("127.0.0.1" in rec["values"] or "::1" in rec["values"] for rec in payload["records"]))

    # ------------------------------------------------------------------ credentials
    def test_sensitive_files_hash_crack_and_credential_reuse(self) -> None:
        env_res = self.submit(
            self.app, self.tid, "http_probe", self.target.host, {"method": "GET", "path": "/.env"}, port=self.target.port
        )
        self.assert_success(env_res)
        self.assertIn("demo_key_123", env_res.stdout)

        crack = self.assert_success(
            self.submit(
                self.app,
                self.tid,
                "hash_crack",
                self.target.host,
                {
                    "hashes": ["5f4dcc3b5aa765d61d8327deb882cf99"],
                    "candidates": ["password"],
                },
                port=self.target.port,
            )
        )
        self.assertIn("password", crack)

        reuse = self.assert_success(
            self.submit(
                self.app,
                self.tid,
                "credential_reuse",
                self.target.host,
                {
                    "credential": {"kind": "header", "name": "X-Api-Key", "value": ADMIN_KEY},
                    "source_evidence_hashes": [env_res.evidence_hash],
                    "probes": [{"method": "GET", "path": "/api/users/1"}],
                },
                port=self.target.port,
            )
        )
        self.assertIn("administrator", reuse)

    # ------------------------------------------------------------------ artifacts
    def test_artifact_fetch_archive_and_sqlite(self) -> None:
        fetch = self.assert_success(
            self.submit(
                self.app,
                self.tid,
                "artifact_fetch",
                self.target.host,
                {"path": "/backup.zip", "auto_triage": True},
                port=self.target.port,
            )
        )
        self.assertIn("backup.zip", fetch)
        extracted = self.assert_success(
            self.submit(
                self.app,
                self.tid,
                "archive_extract",
                self.target.host,
                {"source": {"url": self.target.base_url + "/backup.zip"}},
                port=self.target.port,
            )
        )
        self.assertIn("config/settings.py", extracted)
        sqlite_out = self.assert_success(
            self.submit(
                self.app,
                self.tid,
                "sqlite_query",
                self.target.host,
                {
                    "source": {"url": self.target.base_url + "/backup.sqlite"},
                    "operation": "query",
                    "sql": "SELECT username, role FROM users ORDER BY id",
                },
                port=self.target.port,
            )
        )
        self.assertIn("admin", sqlite_out)
        self.assertIn("administrator", sqlite_out)

    def test_login_and_admin_access(self) -> None:
        login = self.submit(
            self.app,
            self.tid,
            "http_probe",
            self.target.host,
            {"method": "POST", "path": "/login", "form": {"username": "admin", "password": "admin123"}},
            port=self.target.port,
        )
        self.assert_success(login)
        payload = json.loads(login.stdout)
        self.assertEqual(payload["status_code"], 200)
        cookie = "session=letmein"
        admin = self.assert_success(
            self.submit(
                self.app,
                self.tid,
                "http_probe",
                self.target.host,
                {"method": "GET", "path": "/admin", "headers": {"Cookie": cookie}},
                port=self.target.port,
            )
        )
        self.assertIn("FLAG{usecase_admin_access}", admin)

    def test_idor_api_key(self) -> None:
        admin = self.assert_success(
            self.submit(
                self.app,
                self.tid,
                "http_probe",
                self.target.host,
                {"method": "GET", "path": "/api/users/1", "headers": {"X-Api-Key": ADMIN_KEY}},
                port=self.target.port,
            )
        )
        self.assertIn("administrator", admin)
        alice = self.assert_success(
            self.submit(
                self.app,
                self.tid,
                "http_probe",
                self.target.host,
                {"method": "GET", "path": "/api/users/2", "headers": {"X-Api-Key": ADMIN_KEY}},
                port=self.target.port,
            )
        )
        self.assertIn("alice", alice)

    # ------------------------------------------------------------------ upload
    def test_upload_exec_real_multipart(self) -> None:
        out = self.assert_success(
            self.submit(
                self.app,
                self.tid,
                "upload_exec",
                self.target.host,
                {
                    "payload": {
                        "kind": "inline",
                        "filename": "shell.php",
                        "content": "<?php echo 'marker'; ?>",
                        "content_type": "application/x-php",
                    },
                    "upload": {"path": "/upload", "field": "file", "filename": "shell.php"},
                    "invoke": [
                        {
                            "method": "GET",
                            "path": "/uploads/shell.php",
                            "query": {"cmd": "id"},
                        }
                    ],
                    "success_substrings": ["EXEC_OUTPUT"],
                },
                port=self.target.port,
                impact="high",
            )
        )
        self.assertIn("EXEC_OUTPUT:id", out)
        self.assertTrue(any(entry["path"].startswith("/upload") for entry in self.target.request_log))

    def test_tool_search_help_and_async_jobs(self) -> None:
        found = self.assert_success(
            self.submit(self.app, self.tid, "tool_search", "127.0.0.1", {"query": "http probe"}, impact="low")
        )
        self.assertIn("http_probe", found)
        helped = self.assert_success(
            self.submit(self.app, self.tid, "tool_help", "127.0.0.1", {"tool_name": "http_probe"}, impact="low")
        )
        self.assertIn("http_probe", helped)
        self.assertIn("param_schema", helped.lower())

        workspace_scope = self.scope_for("workspace://local", None, allow_local_workspace=True)
        workspace_tid = self.make_task(self.app, workspace_scope, goal="async job use case")
        self.assert_success(
            self.submit(
                self.app,
                workspace_tid,
                "sandbox_write_script",
                "workspace://local",
                {
                    "script_path": "probes/job_usecase.py",
                    "language": "python",
                    "content": "import time\ntime.sleep(1)\nprint('job-done')\n",
                    "rationale": "versioned job script for the async use case",
                },
            )
        )
        self.assert_success(
            self.submit(
                self.app,
                workspace_tid,
                "sandbox_write_script",
                "workspace://local",
                {
                    "script_path": "probes/job_long.py",
                    "language": "python",
                    "content": "import time\ntime.sleep(30)\n",
                    "rationale": "long-running job script for the cancel use case",
                },
            )
        )
        started = self.submit(
            self.app,
            workspace_tid,
            "job_start",
            "workspace://local",
            {
                "tool_name": "sandbox_cmd",
                "params": {"argv": ["python3", f"scripts/{workspace_tid}/probes/job_usecase.py"]},
                "timeout_sec": 30,
            },
            impact="low",
        )
        self.assert_success(started)
        job_id = json.loads(started.stdout)["job_id"]
        deadline = 0
        payload = {}
        while deadline < 60:
            status = self.assert_success(
                self.submit(
                    self.app, workspace_tid, "job_status", "workspace://local", {"job_id": job_id}
                )
            )
            payload = json.loads(status)
            if payload.get("status") in ("completed", "failed", "cancelled", "timeout"):
                break
            import time

            time.sleep(0.2)
            deadline += 1
        self.assertEqual(payload.get("status"), "completed", payload)
        self.assertIn("job-done", json.dumps(payload))

        long_started = self.submit(
            self.app,
            workspace_tid,
            "job_start",
            "workspace://local",
            {
                "tool_name": "sandbox_cmd",
                "params": {"argv": ["python3", f"scripts/{workspace_tid}/probes/job_long.py"]},
                "timeout_sec": 60,
            },
            impact="low",
        )
        long_job_id = json.loads(long_started.stdout)["job_id"]
        import time

        time.sleep(0.5)
        refused = self.submit(
            self.app,
            workspace_tid,
            "job_cancel",
            "workspace://local",
            {"job_id": long_job_id},
        )
        self.assertEqual(refused.status, ActionStatus.FAILED, refused.stdout)
        self.assertIn("already executing", (refused.stdout + refused.stderr).lower())

        # A job pending human approval can be cancelled before it starts.
        pending_job = self.submit(
            self.app,
            self.tid,
            "job_start",
            self.target.host,
            {
                "tool_name": "webshell_add",
                "params": {
                    "url": f"http://{self.target.host}:{self.target.port}/shell.php",
                    "shell_type": "php",
                    "password": "pending-approval-pass",
                },
                "timeout_sec": 30,
            },
            port=self.target.port,
            impact="low",
        )
        pending_job_id = json.loads(pending_job.stdout)["job_id"]
        status_payload = {}
        for _ in range(100):
            status_out = self.assert_success(
                self.submit(
                    self.app, self.tid, "job_status", self.target.host,
                    {"job_id": pending_job_id}, port=self.target.port,
                )
            )
            status_payload = json.loads(status_out)
            if status_payload.get("status") not in ("pending", "running"):
                break
            time.sleep(0.1)
        self.assertIn(
            status_payload.get("status"), ("pending_approval", "pending"), status_payload
        )
        cancelled = self.assert_success(
            self.submit(
                self.app, self.tid, "job_cancel", self.target.host,
                {"job_id": pending_job_id}, port=self.target.port,
            )
        )
        self.assertIn("cancel", cancelled.lower())

    # ------------------------------------------------------------------ verifier
    def test_independent_verifier_flags_real_evidence(self) -> None:
        admin_result = self.submit(
            self.app,
            self.tid,
            "http_probe",
            self.target.host,
            {"method": "GET", "path": "/admin", "headers": {"Cookie": "session=letmein"}},
            port=self.target.port,
        )
        admin = self.assert_success(admin_result)
        self.assertIn("FLAG{usecase_admin_access}", admin)
        node = self.app.exploration.add_node(
            task_id=self.tid,
            node_type=ExplorationNodeType.FINDING,
            title="Admin console accessible with demo session",
            summary="Unauthenticated default session grants admin console",
            status=NodeStatus.CANDIDATE,
            created_by="worker_usecase",
            evidence=EvidenceMeta(
                source="http_probe:/admin",
                strength=EvidenceStrength.DIRECT_OBSERVATION,
                confidence=0.95,
                invalidation_conditions="session invalidated or admin route protected",
                evidence_hashes=[admin_result.evidence_hash],
            ),
            payload={"vulnclass": "broken_access_control", "severity": "high"},
        )
        outcome = self.app.verifier.verify_finding(node.node_id)
        self.assertEqual(outcome.verdict.value, "verified", outcome.reason)
        refreshed = self.app.exploration.get_node(node.node_id)
        self.assertEqual(refreshed.status, NodeStatus.VERIFIED)


class TestSandboxOnRealWorkspace(UseCaseBase):
    def test_write_script_then_execute_with_bash(self) -> None:
        app = self.make_app()
        scope = self.scope_for("workspace://local", None, allow_local_workspace=True)
        tid = self.make_task(app, scope, goal="run a real script in the sandbox workspace")
        write = self.assert_success(
            self.submit(
                app,
                tid,
                "sandbox_write_script",
                "workspace://local",
                {
                    "script_path": "probes/usecase_env.py",
                    "language": "python",
                    "content": "import json,sys\nprint(json.dumps({'ok': True, 'argv': sys.argv[1:]}))\n",
                    "rationale": "write a versioned probe script for the use case",
                },
            )
        )
        self.assertIn("sha256", write.lower())
        run = self.assert_success(
            self.submit(
                app,
                tid,
                "sandbox_cmd",
                "workspace://local",
                {"argv": ["python3", "scripts/{}/probes/usecase_env.py".format(tid), "alpha"]},
                timeout_sec=30,
            )
        )
        self.assertIn('"ok": true', run.lower())
        self.assertIn("alpha", run)


if __name__ == "__main__":
    unittest.main()
