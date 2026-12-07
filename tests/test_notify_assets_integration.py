"""Notify + asset integration: event hooks, outbox dispatch, import/DSL/API routes."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

from xterfusion.app import XterFusionApp
from xterfusion.assets import query_assets
from xterfusion.models import ActionProposal, ActionStatus, ScopePolicy, TaskStatus
from xterfusion.web import WebConsoleServer


class _HookHandler(BaseHTTPRequestHandler):
    received: list[dict] = []

    def log_message(self, format, *args):  # noqa: A002
        return

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            self.__class__.received.append(json.loads(raw.decode("utf-8")))
        except ValueError:
            self.__class__.received.append({"_raw": raw.decode("utf-8", "replace")})
        body = b'{"errcode":0}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestNotifyIntegration(unittest.TestCase):
    def test_channel_crud_emit_and_dispatch(self) -> None:
        _HookHandler.received = []
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _HookHandler)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        port = httpd.server_address[1]
        try:
            with mock.patch.dict("os.environ", {"XF_NOTIFY_ALLOW_LOCAL": "1"}, clear=False):
                with tempfile.TemporaryDirectory() as tmp:
                    app = XterFusionApp(Path(tmp) / "data", proxy_port=0)
                    try:
                        channel = app.notify.add_channel(
                            kind="webhook",
                            name="local-hook",
                            config={"url": f"http://127.0.0.1:{port}/hook", "secret": "sig-secret"},
                            rate_per_min=0,
                        )
                        self.assertNotIn("sig-secret", json.dumps(channel))
                        from xterfusion.notify import NotificationEvent

                        emitted = app.notify.emit(
                            NotificationEvent(
                                event_type="finding.verified",
                                severity="high",
                                title="verified finding",
                                summary="test",
                                payload={"x": 1},
                                dedupe_key="test:dedupe:1",
                            )
                        )
                        self.assertGreaterEqual(emitted.get("deliveries_created", 0), 1)
                        # Dedupe: same key returns the existing event, no new deliveries.
                        again = app.notify.emit(
                            NotificationEvent(
                                event_type="finding.verified",
                                severity="high",
                                title="verified finding",
                                summary="test",
                                payload={"x": 1},
                                dedupe_key="test:dedupe:1",
                            )
                        )
                        self.assertEqual(again.get("deliveries_created", 0), 0)
                        dispatched = app.notify.dispatch_pending()
                        self.assertGreaterEqual(dispatched.get("sent", 0), 1)
                        self.assertTrue(_HookHandler.received)
                        self.assertEqual(
                            _HookHandler.received[0].get("event_type"), "finding.verified"
                        )
                    finally:
                        app.close()
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_approval_and_task_status_hooks_emit_events(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data", proxy_port=0)
            try:
                scope = ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[18081])
                task = app.control.create_task("Hooks", "emit events", scope)
                tid = task["task_id"]
                app.control.set_task_status(tid, TaskStatus.RUNNING)
                pending = app.broker.submit(
                    ActionProposal(
                        task_id=tid,
                        intent_id="i",
                        worker_id="w",
                        tool_name="http_probe",
                        target="127.0.0.1",
                        port=18081,
                        params={"method": "DELETE", "path": "/danger"},
                        rationale="needs approval",
                        estimated_impact="high",
                        idempotency_key="hook_approval_1",
                    )
                )
                self.assertEqual(pending.status, ActionStatus.PENDING_APPROVAL)
                events = app.notify.list_events(limit=20)
                self.assertTrue(any(e["event_type"] == "approval.pending" for e in events))
                app.control.set_task_status(tid, TaskStatus.STOPPED, reason="test stop")
                events = app.notify.list_events(limit=20)
                self.assertTrue(any(e["event_type"] == "task.stopped" for e in events))
            finally:
                app.close()


class TestAssetIntegration(unittest.TestCase):
    def test_import_dsl_and_web_api(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data", proxy_port=0)
            srv = WebConsoleServer(app, host="127.0.0.1", port=0)
            host, port = srv.start(blocking=False)
            try:
                result = app.asset_import.import_text(
                    "host,ip,port,type,technologies\n"
                    "app.corp.local,10.0.0.9,443,subdomain,nginx\n"
                    "portal.corp.local,10.0.0.10,8443,app,spring\n",
                    fmt="csv",
                )
                self.assertEqual(result["status"], "completed")
                self.assertGreaterEqual(result["imported"], 2)
                assets = query_assets(app.store, "value contains corp.local")
                self.assertGreaterEqual(len(assets), 2)
                assets2 = query_assets(app.store, "(value contains portal) or (value contains app)")
                self.assertGreaterEqual(len(assets2), 2)

                import urllib.request

                base = f"http://{host}:{port}"
                with urllib.request.urlopen(base + "/api/assets?dsl=value%20contains%20corp", timeout=10) as resp:
                    listed = json.loads(resp.read().decode())
                self.assertGreaterEqual(listed["count"], 2)

                source = app.asset_import.add_source(
                    kind="manual", name="local", config={"api_key": "hidden-secret"}
                )
                self.assertNotIn("hidden-secret", json.dumps(source))
                with urllib.request.urlopen(base + "/api/asset-sources", timeout=10) as resp:
                    sources = json.loads(resp.read().decode())
                self.assertTrue(any(s["source_id"] == source["source_id"] for s in sources["sources"]))

                req = urllib.request.Request(
                    base + "/api/assets/import",
                    data=json.dumps(
                        {
                            "text": "host,ip\napi.corp.local,10.0.0.11\n",
                            "format": "csv",
                        }
                    ).encode(),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=10) as resp:
                    imported = json.loads(resp.read().decode())
                self.assertEqual(imported["status"], "completed")
                self.assertGreaterEqual(imported["imported"], 1)

                counts = app.assets.snapshot()
                self.assertIsInstance(counts, dict)
            finally:
                srv.stop()
                app.close()


if __name__ == "__main__":
    unittest.main()
