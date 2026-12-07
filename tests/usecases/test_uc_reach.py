"""Real-scenario reach use cases: OSINT providers, asset enrichment, notifications, WebShell."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import unittest

from xterfusion.assets import query_assets
from xterfusion.execution.osint_tools import run_osint_tool, set_api_key
from xterfusion.models import ActionStatus, ScopePolicy
from xterfusion.notify import NotificationEvent
from tests.usecases.emulators import NotifyReceivers, ProviderEmulator, SMTPServer
from tests.usecases.support import UseCaseBase
from tests.usecases.web_targets import VulnerableWebApp


class _FakeShellHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):  # noqa: A002
        return

    def _body(self, raw: bytes, ctype: str = "text/plain") -> None:
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        payload = self.rfile.read(length) if length else b""
        if b"passwd" in payload or b"/etc/" in payload:
            self._body(b"root:x:0:0:root:/root:/bin/bash\n")
        else:
            self._body(b"uid=0(root) gid=0(root) groups=0(root)")

    def do_GET(self):  # noqa: N802
        if "passwd" in self.path:
            self._body(b"root:x:0:0:root:/root:/bin/bash\n")
        else:
            self._body(b"uid=0(root) gid=0(root) groups=0(root)")


class TestOSINTRealProtocol(UseCaseBase):
    def setUp(self) -> None:
        super().setUp()
        self.provider = ProviderEmulator().start()
        self.app = self.make_app()
        for provider in ("shodan", "fofa", "quake", "zoomeye", "virustotal"):
            set_api_key(self.app.store, provider, f"use-case-{provider}-key", rpm=120)
        self.scope = ScopePolicy(allowed_hosts=["app.corp.local", "corp.local", "10.0.0.9"])

    def tearDown(self) -> None:
        self.provider.stop()
        super().tearDown()

    def test_five_providers_parse_real_http_responses(self) -> None:
        cases = [
            ("shodan_search", {"query": "app.corp.local"}, "port"),
            ("fofa_search", {"query": "app.corp.local"}, "port"),
            ("quake_search", {"query": "app.corp.local"}, "port"),
            ("zoomeye_search", {"query": "app.corp.local"}, "port"),
            ("virustotal_lookup", {"target": "10.0.0.9"}, "ip"),
        ]
        for tool_name, params, expected_key in cases:
            with self.subTest(tool=tool_name):
                result = run_osint_tool(
                    tool_name, params, self.app.store, get=self.provider.get, scope=self.scope
                )
                self.assertTrue(result.get("ok"), result)
                self.assertTrue(result.get("items"), result)
                self.assertTrue(result.get("passive"))
                self.assertIn(expected_key, json.dumps(result["items"]).lower())
        called_paths = [call["path"] for call in self.provider.calls]
        self.assertTrue(any(path.startswith("/shodan/") for path in called_paths))
        self.assertTrue(any(path.startswith("/fofa/") for path in called_paths))
        self.assertTrue(any(path.startswith("/quake/") for path in called_paths))
        self.assertTrue(any(path.startswith("/zoomeye/") for path in called_paths))
        self.assertTrue(any(path.startswith("/vt/") for path in called_paths))

    def test_passive_scope_gate_denies_out_of_scope_query(self) -> None:
        result = run_osint_tool(
            "shodan_search",
            {"query": "evil.example"},
            self.app.store,
            get=self.provider.get,
            scope=self.scope,
        )
        self.assertFalse(result.get("ok"))
        self.assertEqual(result.get("error"), "scope_denied")
        self.assertFalse(self.provider.calls)

    def test_rate_limit_enforced_on_real_provider_calls(self) -> None:
        set_api_key(self.app.store, "shodan", "rate-limit-key", rpm=1)
        first = run_osint_tool(
            "shodan_search", {"query": "app.corp.local"}, self.app.store, get=self.provider.get, scope=self.scope
        )
        self.assertTrue(first.get("ok"), first)
        second = run_osint_tool(
            "shodan_search", {"query": "app.corp.local"}, self.app.store, get=self.provider.get, scope=self.scope
        )
        self.assertFalse(second.get("ok"))
        self.assertEqual(second.get("error"), "rate_limited")
        calls_before = len(self.provider.calls)
        self.assertEqual(calls_before, 1, "rate-limited call must not reach the provider")

    def test_missing_key_fails_without_network(self) -> None:
        result = run_osint_tool(
            "fofa_search",
            {"query": "app.corp.local"},
            self.app.store,
            get=self.provider.get,
            scope=self.scope,
        )
        # Remove the configured key to prove missing_api_key fails before any network call.
        self.provider.calls.clear()
        app = self.make_app()
        app.store.execute("DELETE FROM api_keys WHERE provider = 'shodan'")
        result = run_osint_tool(
            "shodan_search", {"query": "app.corp.local"}, app.store, get=self.provider.get, scope=self.scope
        )
        self.assertFalse(result.get("ok"))
        self.assertEqual(result.get("error"), "missing_api_key")
        self.assertFalse(self.provider.calls)


class TestAssetEnrichmentRealHTTP(UseCaseBase):
    def test_import_enrich_dsl_and_scope_gate(self) -> None:
        self.target = VulnerableWebApp().start()
        try:
            app = self.make_app()
            imported = app.asset_import.import_text(
                "host,type,owner,url\n"
                f"127.0.0.1,ip,netops,\n"
                f"http://127.0.0.1:{self.target.port}/,endpoint,web,\n",
                fmt="csv",
                source="usecase",
            )
            self.assertEqual(imported["status"], "completed", imported)
            self.assertEqual(imported["imported"], 2)

            scope = ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[self.target.port])
            app.enrich.set_scope(scope)
            endpoint = query_assets(app.store, 'type = endpoint', limit=10)[0]
            self.assertTrue(app.enrich.submit(endpoint["asset_id"], kind="http"))
            app.enrich.drain(timeout=10.0)
            import time

            attrs = {}
            enriched = {}
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                enriched = query_assets(app.store, 'type = endpoint', limit=10)[0]
                attrs = enriched.get("attributes") or {}
                if attrs.get("enrich_kind") == "http":
                    break
                time.sleep(0.1)
            self.assertEqual(attrs.get("enrich_kind"), "http", enriched)
            self.assertEqual(int(attrs.get("http_status", 0)), 200, enriched)
            self.assertIn("Acme", str(attrs.get("http_title", "")) + str(attrs.get("title", "")))

            # Out-of-scope enrichment must fail closed without touching the network.
            app2 = self.make_app()
            app2.asset_import.import_text(
                "ip\n203.0.113.77\n", fmt="csv", source="usecase"
            )
            app2.enrich.set_scope(ScopePolicy(allowed_hosts=["127.0.0.1"]))
            blocked = query_assets(app2.store, 'value = "203.0.113.77"', limit=5)
            if blocked:
                app2.enrich.submit(blocked[0]["asset_id"], kind="http")
                app2.enrich.drain(timeout=5.0)
                stats = app2.enrich.stats()
                self.assertGreaterEqual(int(stats.get("denied", 0)), 1, stats)
                unchanged = query_assets(app2.store, 'value = "203.0.113.77"', limit=5)[0]
                self.assertNotIn("http_status", unchanged.get("attributes") or {})
        finally:
            self.target.stop()


class TestNotificationChannelsRealProtocol(UseCaseBase):
    def test_six_channels_deliver_to_real_endpoints(self) -> None:
        with NotifyReceivers() as receivers, SMTPServer() as smtp:
            with self.env(XF_NOTIFY_ALLOW_LOCAL="1"):
                app = self.make_app()
                base = receivers.base_url
                app.notify.add_channel("webhook", "use-webhook", {"url": base + "/webhook"})
                app.notify.add_channel("dingtalk", "use-dingtalk", {"webhook": base + "/dingtalk", "secret": "SEC123"})
                app.notify.add_channel("feishu", "use-feishu", {"webhook": base + "/feishu", "secret": "feishu-secret"})
                app.notify.add_channel("wecom", "use-wecom", {"webhook": base + "/wecom"})
                app.notify.add_channel(
                    "telegram",
                    "use-telegram",
                    {"bot_token": "123456:ABCDEF", "chat_id": "42", "base_url": base + "/telegram"},
                )
                app.notify.add_channel(
                    "email",
                    "use-email",
                    {
                        "host": "127.0.0.1",
                        "port": smtp.port,
                        "from": "noreply@corp.local",
                        "to": ["soc@corp.local"],
                        "use_tls": False,
                    },
                )
                event = NotificationEvent(
                    event_type="task.completed",
                    severity="high",
                    title="任务完成",
                    summary="真实场景通知链路验证",
                    payload={"task_id": "task_usecase", "status": "completed"},
                    task_id="task_usecase",
                )
                emitted = app.notify.emit(event)
                self.assertGreaterEqual(emitted["deliveries_created"], 6, emitted)
                dispatched = app.notify.dispatch_pending()
                self.assertGreaterEqual(dispatched.get("claimed", 0), 6, dispatched)
                self.assertGreaterEqual(dispatched.get("sent", 0), 6, dispatched)
                self.assertEqual(dispatched.get("failed", 0), 0, dispatched)
                self.assertTrue(receivers.by_path("/webhook"))
                self.assertTrue(receivers.by_path("/dingtalk"))
                self.assertTrue(receivers.by_path("/feishu"))
                self.assertTrue(receivers.by_path("/wecom"))
                self.assertTrue(receivers.by_path("/telegram"))
                self.assertEqual(len(smtp.messages), 1)
                self.assertIn("真实场景通知链路验证", smtp.messages[0]["data"])

    def test_channel_send_test_and_masking(self) -> None:
        with NotifyReceivers() as receivers:
            with self.env(XF_NOTIFY_ALLOW_LOCAL="1"):
                app = self.make_app()
                channel = app.notify.add_channel(
                    "webhook", "mask-check", {"url": receivers.base_url + "/webhook", "secret": "super-secret"}
                )
                masked = app.notify.get_channel(channel["channel_id"])
                self.assertTrue(masked.get("config_masked") or "super-secret" not in json.dumps(masked))
                tested = app.notify.test_channel(channel["channel_id"])
                self.assertTrue(tested.get("ok"), tested)
                self.assertTrue(receivers.by_path("/webhook"))


class TestWebShellRealLifecycle(UseCaseBase):
    def test_add_exec_file_list_remove(self) -> None:
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _FakeShellHandler)
        httpd.daemon_threads = True
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        port = int(httpd.server_address[1])
        try:
            app = self.make_app()
            for tool in ("webshell_add", "webshell_exec", "webshell_file"):
                app.tool_registry.update_spec(tool, {"default_decision": "allow"})
            scope = self.scope_for("127.0.0.1", port)
            tid = self.make_task(app, scope, goal="webshell use case")
            added = self.submit(
                app,
                tid,
                "webshell_add",
                "127.0.0.1",
                {
                    "url": f"http://127.0.0.1:{port}/shell.php",
                    "shell_type": "php",
                    "password": "use-case-pass",
                },
                port=port,
                impact="medium",
            )
            self.assertEqual(added.status, ActionStatus.SUCCEEDED, added.reason)
            shell_id = json.loads(added.stdout)["shell_id"]
            listed = self.submit(app, tid, "webshell_list", "127.0.0.1", {}, port=port)
            self.assertIn("masked", listed.stdout.lower())
            self.assertNotIn("use-case-pass", listed.stdout)
            executed = self.submit(
                app, tid, "webshell_exec", "127.0.0.1", {"shell_id": shell_id, "command": "id"}, port=port
            )
            self.assertEqual(executed.status, ActionStatus.SUCCEEDED, executed.reason)
            self.assertIn("uid=0(root)", executed.stdout)
            read = self.submit(
                app,
                tid,
                "webshell_file",
                "127.0.0.1",
                {"shell_id": shell_id, "operation": "read", "path": "/etc/passwd"},
                port=port,
            )
            self.assertEqual(read.status, ActionStatus.SUCCEEDED, read.reason)
            self.assertIn("root:x:0:0", read.stdout)
            removed = self.submit(
                app, tid, "webshell_remove", "127.0.0.1", {"shell_id": shell_id}, port=port
            )
            self.assertEqual(removed.status, ActionStatus.SUCCEEDED, removed.reason)
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
