"""WebShell broker integration: registration, masking, exec/file, scope and cleanup."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import unittest

from xterfusion.app import XterFusionApp
from xterfusion.models import ActionProposal, ActionStatus, ScopePolicy, TaskStatus


class _FakeShellHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        return

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length:
            self.rfile.read(length)
        body = b"uid=0(root) gid=0(root) groups=0(root)"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        self.do_POST()


def _proposal(tid: str, tool: str, target: str, port: int | None, params: dict, key: str) -> ActionProposal:
    return ActionProposal(
        task_id=tid,
        intent_id="int_ws",
        worker_id="w_ws",
        tool_name=tool,
        target=target,
        port=port,
        params=params,
        rationale="webshell broker integration test",
        estimated_impact="medium",
        idempotency_key=key,
    )


class TestWebShellIntegration(unittest.TestCase):
    def test_full_lifecycle_through_broker(self) -> None:
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _FakeShellHandler)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        port = httpd.server_address[1]
        try:
            with tempfile.TemporaryDirectory() as tmp:
                app = XterFusionApp(Path(tmp) / "data", proxy_port=0)
                try:
                    for tool in ("webshell_add", "webshell_exec", "webshell_file"):
                        app.tool_registry.update_spec(tool, {"default_decision": "allow"})
                    scope = ScopePolicy(
                        allowed_hosts=["127.0.0.1"], allowed_ports=[port]
                    )
                    task = app.control.create_task("WebShell", "manage a webshell", scope)
                    tid = task["task_id"]
                    app.control.set_task_status(tid, TaskStatus.RUNNING)

                    added = app.broker.submit(
                        _proposal(
                            tid,
                            "webshell_add",
                            "127.0.0.1",
                            port,
                            {
                                "url": f"http://127.0.0.1:{port}/shell.php",
                                "shell_type": "php",
                                "password": "s3cret-pass",
                            },
                            "ws_add_1",
                        )
                    )
                    self.assertEqual(added.status, ActionStatus.SUCCEEDED, added.reason)
                    shell_id = json.loads(added.stdout)["shell_id"]

                    listed = app.broker.submit(
                        _proposal(tid, "webshell_list", "127.0.0.1", port, {}, "ws_list_1")
                    )
                    self.assertEqual(listed.status, ActionStatus.SUCCEEDED, listed.reason)
                    payload = json.loads(listed.stdout)
                    self.assertEqual(payload["count"], 1)
                    self.assertEqual(payload["webshells"][0]["shell_id"], shell_id)
                    self.assertNotIn("s3cret-pass", listed.stdout)
                    self.assertIn("masked", json.dumps(payload).lower())

                    executed = app.broker.submit(
                        _proposal(
                            tid,
                            "webshell_exec",
                            "127.0.0.1",
                            port,
                            {"shell_id": shell_id, "command": "id"},
                            "ws_exec_1",
                        )
                    )
                    self.assertEqual(executed.status, ActionStatus.SUCCEEDED, executed.reason)
                    self.assertIn("uid=0", executed.stdout)

                    read = app.broker.submit(
                        _proposal(
                            tid,
                            "webshell_file",
                            "127.0.0.1",
                            port,
                            {"shell_id": shell_id, "operation": "read", "path": "/etc/passwd"},
                            "ws_file_1",
                        )
                    )
                    self.assertEqual(read.status, ActionStatus.SUCCEEDED, read.reason)
                    self.assertIn("uid=0", read.stdout)

                    # Cross-task access is denied by the handler.
                    other = app.control.create_task("Other", "other task", scope)
                    app.control.set_task_status(other["task_id"], TaskStatus.RUNNING)
                    cross = app.broker.submit(
                        _proposal(
                            other["task_id"],
                            "webshell_exec",
                            "127.0.0.1",
                            port,
                            {"shell_id": shell_id, "command": "id"},
                            "ws_exec_cross_1",
                        )
                    )
                    self.assertNotEqual(cross.status, ActionStatus.SUCCEEDED)

                    removed = app.broker.submit(
                        _proposal(
                            tid,
                            "webshell_remove",
                            "127.0.0.1",
                            port,
                            {"shell_id": shell_id},
                            "ws_remove_1",
                        )
                    )
                    self.assertEqual(removed.status, ActionStatus.SUCCEEDED, removed.reason)
                    self.assertTrue(json.loads(removed.stdout)["removed"])
                finally:
                    app.close()
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_out_of_scope_url_denied(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data", proxy_port=0)
            try:
                app.tool_registry.update_spec("webshell_add", {"default_decision": "allow"})
                scope = ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[80])
                task = app.control.create_task("WebShellDeny", "deny add", scope)
                tid = task["task_id"]
                app.control.set_task_status(tid, TaskStatus.RUNNING)
                denied = app.broker.submit(
                    _proposal(
                        tid,
                        "webshell_add",
                        "127.0.0.1",
                        80,
                        {"url": "http://203.0.113.9/shell.php", "shell_type": "php"},
                        "ws_deny_1",
                    )
                )
                self.assertIn(
                    denied.status, (ActionStatus.DENIED, ActionStatus.FAILED)
                )
                self.assertIn(
                    "scope",
                    (denied.stderr or "") + (denied.reason or "") + (denied.stdout or ""),
                )
                shells = app.store.fetchall("SELECT * FROM webshells")
                self.assertEqual(shells, [])
            finally:
                app.close()


if __name__ == "__main__":
    unittest.main()
