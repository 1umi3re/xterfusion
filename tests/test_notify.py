"""Tests for the notification subsystem (channels, rendering, service and delivery).

Everything is self-contained: a temporary SQLite ``StateStore``, a local
``ThreadingHTTPServer`` on 127.0.0.1 as the webhook/receiver fixture, an injectable
fake clock for retry/rate-limit assertions, and ``XF_NOTIFY_ALLOW_LOCAL=1`` for the
loopback fixture (the SSRF guard is tested explicitly with the escape hatch off).
No external network access is performed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock
from urllib.parse import parse_qsl, urlsplit

from xterfusion.notify import (
    CHANNEL_KINDS,
    ChannelConfigError,
    NotificationEvent,
    NotificationService,
    allow_local_targets,
    dingtalk_signed_url,
    get_channel_spec,
    is_blocked_target_address,
    is_masked,
    mask_value,
    prepare_config_update,
    redact_secrets,
    render_event,
    webhook_signature,
)
from xterfusion.storage.db import StateStore


# ---------------------------------------------------------------------------
# local receiver fixture
# ---------------------------------------------------------------------------


class _ReceiverHandler(BaseHTTPRequestHandler):
    """Configurable local HTTP endpoint used as the notification target."""

    requests: list[dict[str, object]] = []
    response_status: int = 200
    response_body: bytes = b'{"ok": true}'
    redirect_map: dict[str, str] = {}

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler naming
        self._handle()

    def do_POST(self) -> None:  # noqa: N802 - stdlib handler naming
        self._handle()

    def do_PUT(self) -> None:  # noqa: N802 - stdlib handler naming
        self._handle()

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        handler = type(self)
        handler.requests.append(
            {
                "method": self.command,
                "path": self.path,
                "headers": {key: value for key, value in self.headers.items()},
                "body": body,
            }
        )
        path = urlsplit(self.path).path
        redirect = handler.redirect_map.get(path)
        if redirect:
            self.send_response(302)
            self.send_header("Location", redirect)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(handler.response_status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(handler.response_body)))
        self.end_headers()
        self.wfile.write(handler.response_body)

    def log_message(self, *args: object) -> None:  # silence test output
        return


def _json_body(request: dict[str, object]) -> dict[str, object]:
    return json.loads(bytes(request["body"]).decode("utf-8"))


class _FakeClock:
    """Controllable ISO-8601 clock for the injectable ``now_fn`` hook."""

    def __init__(self, start: str = "2026-01-01T00:00:00+00:00") -> None:
        self.current = datetime.fromisoformat(start)

    def now(self) -> str:
        return self.current.isoformat()

    def advance(self, seconds: float) -> str:
        self.current = self.current + timedelta(seconds=seconds)
        return self.current.isoformat()


class _NotifyTestBase(unittest.TestCase):
    """Shared temp StateStore + NotificationService + local HTTP receiver."""

    @classmethod
    def setUpClass(cls) -> None:
        _ReceiverHandler.requests = []
        cls.receiver = ThreadingHTTPServer(("127.0.0.1", 0), _ReceiverHandler)
        cls.receiver.daemon_threads = True
        cls.receiver_thread = threading.Thread(
            target=cls.receiver.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        cls.receiver_thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.receiver.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.receiver.shutdown()
        cls.receiver.server_close()
        cls.receiver_thread.join(timeout=5.0)

    def setUp(self) -> None:
        _ReceiverHandler.requests = []
        _ReceiverHandler.response_status = 200
        _ReceiverHandler.response_body = b'{"ok": true}'
        _ReceiverHandler.redirect_map = {}
        self.tmp = tempfile.TemporaryDirectory(prefix="xf_notify_")
        self.store = StateStore(Path(self.tmp.name) / "state.sqlite")
        self.service = NotificationService(self.store)
        self._env_patcher = mock.patch.dict(
            os.environ, {"XF_NOTIFY_ALLOW_LOCAL": "1"}, clear=False
        )
        self._env_patcher.start()

    def tearDown(self) -> None:
        self.service.stop_dispatcher()
        self._env_patcher.stop()
        self.store.close()
        self.tmp.cleanup()

    # -- helpers ---------------------------------------------------------

    def add_webhook(
        self,
        service: NotificationService | None = None,
        *,
        path: str = "/hook",
        secret: str | None = None,
        headers: dict[str, str] | None = None,
        name: str = "测试 Webhook",
        enabled: bool = True,
        min_severity: str = "info",
        event_filter: list[str] | None = None,
        rate_per_min: int | None = 0,
        digest: bool = False,
    ) -> dict:
        target = service or self.service
        config: dict[str, object] = {"url": f"{self.base_url}{path}"}
        if secret is not None:
            config["secret"] = secret
        if headers is not None:
            config["headers"] = headers
        return target.add_channel(
            "webhook",
            name,
            config,
            enabled=enabled,
            min_severity=min_severity,
            event_filter=event_filter,
            rate_per_min=rate_per_min,
            digest=digest,
        )

    @staticmethod
    def make_event(**overrides: object) -> NotificationEvent:
        payload: dict[str, object] = {"task_id": "task_1", "status": "completed"}
        payload.update(overrides.pop("payload", {}) or {})
        fields: dict[str, object] = {
            "event_type": "task.completed",
            "severity": "high",
            "title": "任务完成",
            "summary": "全部目标已验证并生成报告。",
            "payload": payload,
            "task_id": "task_1",
        }
        fields.update(overrides)
        return NotificationEvent(**fields)  # type: ignore[arg-type]

    def dispatch(self, service: NotificationService | None = None, **kwargs: object) -> dict:
        return (service or self.service).dispatch_pending(**kwargs)


# ---------------------------------------------------------------------------
# channel registry / masking / validation
# ---------------------------------------------------------------------------


class TestChannelsAndMasking(_NotifyTestBase):
    def test_channel_kinds_registry(self) -> None:
        self.assertEqual(
            CHANNEL_KINDS, ("dingtalk", "feishu", "wecom", "telegram", "email", "webhook")
        )
        for kind in CHANNEL_KINDS:
            spec = get_channel_spec(kind)
            self.assertEqual(spec.kind, kind)
            self.assertIsInstance(spec.secret_keys(), tuple)
            self.assertIsInstance(spec.destination_keys(), tuple)
            self.assertGreaterEqual(spec.default_rate_per_min(), 0)
            with self.assertRaises(ValueError):
                spec.validate({})
        self.assertEqual(get_channel_spec("dingtalk").default_rate_per_min(), 20)
        self.assertEqual(get_channel_spec("feishu").default_rate_per_min(), 100)
        self.assertEqual(get_channel_spec("webhook").default_rate_per_min(), 0)
        with self.assertRaises(ChannelConfigError):
            get_channel_spec("slack")

    def test_mask_value_and_is_masked(self) -> None:
        self.assertEqual(mask_value("abcdef123456"), "__masked__:123456")
        self.assertEqual(mask_value("short"), "__masked__")
        self.assertEqual(mask_value(""), "")
        self.assertEqual(mask_value({"a": "b"}), "__masked__")
        self.assertTrue(is_masked("__masked__:123456"))
        self.assertTrue(is_masked("__masked__"))
        self.assertFalse(is_masked("plain"))
        self.assertFalse(is_masked(123))

    def test_default_rate_used_when_none(self) -> None:
        channel = self.service.add_channel(
            "telegram", "tg", {"bot_token": "123:abcdef", "chat_id": "42"}, rate_per_min=None
        )
        self.assertEqual(channel["rate_per_min"], 20)
        channel = self.service.add_channel("webhook", "wc", {"url": f"{self.base_url}/h"})
        self.assertEqual(channel["rate_per_min"], 0)  # 0 = explicitly unlimited

    def test_add_channel_masks_secrets_markdown_urls(self) -> None:
        bot_token = "123456:AAH-verysecret-bot-token-value"
        channel = self.service.add_channel(
            "telegram",
            "telegram ops",
            {"bot_token": bot_token, "chat_id": "42", "base_url": "https://api.telegram.org"},
        )
        self.assertEqual(channel["kind"], "telegram")
        self.assertEqual(channel["name"], "telegram ops")
        self.assertEqual(channel["config"]["bot_token"], "__masked__:" + bot_token[-6:])
        self.assertEqual(channel["config"]["chat_id"], "42")
        self.assertNotIn(bot_token, json.dumps(channel, ensure_ascii=False))

        public = self.service.get_channel(channel["channel_id"], public=True)
        assert public is not None
        self.assertTrue(is_masked(public["config"]["bot_token"]))
        raw = self.service.get_channel(channel["channel_id"], public=False)
        assert raw is not None
        self.assertEqual(raw["config"]["bot_token"], bot_token)

        listed = self.service.list_channels()
        self.assertEqual(len(listed), 1)
        self.assertTrue(is_masked(listed[0]["config"]["bot_token"]))

    def test_wecom_webhook_is_secret_and_masked(self) -> None:
        channel = self.service.add_channel(
            "wecom", "wecom", {"webhook": f"{self.base_url}/cgi-bin/webhook/send?key=SECRETKEY123"}
        )
        self.assertTrue(is_masked(channel["config"]["webhook"]))
        raw = self.service.get_channel(channel["channel_id"], public=False)
        assert raw is not None
        self.assertIn("SECRETKEY123", raw["config"]["webhook"])

    def test_add_channel_rejects_masked_sentinel(self) -> None:
        with self.assertRaises(ValueError):
            self.service.add_channel(
                "webhook",
                "bad",
                {"url": "__masked__:abcdef", "secret": "abc"},
            )

    def test_add_channel_validation_errors(self) -> None:
        cases = [
            ("unknown-kind", "webhook", {"url": f"{self.base_url}/h"}, {}),
            ("webhook", "", {"url": f"{self.base_url}/h"}, {}),
            ("webhook", "bad-sev", {"url": f"{self.base_url}/h"}, {"min_severity": "hgih"}),
            ("webhook", "neg-rate", {"url": f"{self.base_url}/h"}, {"rate_per_min": -1}),
            ("webhook", "no-url", {}, {}),
            ("webhook", "ftp", {"url": "ftp://example.com/h"}, {}),
            ("webhook", "userinfo", {"url": "https://u:p@example.com/h"}, {}),
            ("webhook", "host-header", {"url": f"{self.base_url}/h", "headers": {"Host": "x"}}, {}),
            ("webhook", "bad-template", {"url": f"{self.base_url}/h", "body_template": 42}, {}),
            ("telegram", "tg-no-token", {"chat_id": "1"}, {}),
            ("telegram", "tg-no-chat", {"bot_token": "1:a"}, {}),
            ("email", "mail-no-host", {"from": "a@b.c", "to": ["a@b.c"]}, {}),
            ("email", "mail-no-to", {"host": "smtp.example.com", "from": "a@b.c"}, {}),
            ("email", "mail-bad-port", {"host": "smtp.example.com", "port": 0, "from": "a@b.c", "to": ["a@b.c"]}, {}),
            ("email", "mail-bad-from", {"host": "smtp.example.com", "from": "nope", "to": ["a@b.c"]}, {}),
        ]
        for kind, name, config, extra in cases:
            with self.subTest(kind=kind, name=name):
                with self.assertRaises(ValueError):
                    self.service.add_channel(kind, name, config, **extra)
        # Valid email config is accepted.
        channel = self.service.add_channel(
            "email",
            "mail",
            {"host": "smtp.internal", "port": 465, "from": "a@b.c", "to": ["ops@b.c"], "password": "p@ssw0rd!"},
        )
        self.assertTrue(is_masked(channel["config"]["password"]))
        self.assertEqual(channel["config"]["to"], ["ops@b.c"])

    def test_update_validation(self) -> None:
        channel = self.add_webhook()
        channel_id = channel["channel_id"]
        with self.assertRaises(ValueError):
            self.service.update_channel("nch_missing", {"name": "x"})
        with self.assertRaises(ValueError):
            self.service.update_channel(channel_id, {"unknown_field": 1})
        with self.assertRaises(ValueError):
            self.service.update_channel(channel_id, {"kind": "telegram"})
        with self.assertRaises(ValueError):
            self.service.update_channel(channel_id, {"min_severity": "nope"})
        # delete returns False (rather than raising) for unknown channel ids.
        self.assertFalse(self.service.delete_channel("nch_missing"))

    def test_update_channel_fields(self) -> None:
        channel = self.add_webhook()
        channel_id = channel["channel_id"]
        updated = self.service.update_channel(
            channel_id,
            {
                "name": "改名后的渠道",
                "enabled": False,
                "min_severity": "critical",
                "event_filter": ["task.failed", "approval.pending"],
                "rate_per_min": 12,
                "digest": True,
            },
        )
        self.assertEqual(updated["name"], "改名后的渠道")
        self.assertFalse(updated["enabled"])
        self.assertEqual(updated["min_severity"], "critical")
        self.assertEqual(updated["event_filter"], ["task.failed", "approval.pending"])
        self.assertEqual(updated["rate_per_min"], 12)
        self.assertTrue(updated["digest"])

    def test_delete_channel(self) -> None:
        channel = self.add_webhook()
        self.assertTrue(self.service.delete_channel(channel["channel_id"]))
        self.assertIsNone(self.service.get_channel(channel["channel_id"]))
        self.assertEqual(self.service.list_channels(), [])
        self.assertFalse(self.service.delete_channel(channel["channel_id"]))

    def test_masked_sentinel_preserves_stored_secret_on_update(self) -> None:
        bot_token = "999888:AAH-preserved-token-abcdef"
        channel = self.service.add_channel(
            "telegram", "tg", {"bot_token": bot_token, "chat_id": "42"}
        )
        masked = channel["config"]["bot_token"]
        self.service.update_channel(
            channel["channel_id"], {"config": {"bot_token": masked, "chat_id": "777"}}
        )
        raw = self.service.get_channel(channel["channel_id"], public=False)
        assert raw is not None
        self.assertEqual(raw["config"]["bot_token"], bot_token)
        self.assertEqual(raw["config"]["chat_id"], "777")

    def test_destination_change_requires_credential_reentry(self) -> None:
        bot_token = "111222:AAH-destination-test-token"
        channel = self.service.add_channel(
            "telegram",
            "tg",
            {"bot_token": bot_token, "chat_id": "42", "base_url": "https://api.telegram.org"},
        )
        channel_id = channel["channel_id"]

        # Swap destination only -> rejected before the stored token is re-used.
        with self.assertRaises(ValueError) as context:
            self.service.update_channel(
                channel_id, {"config": {"base_url": "https://attacker.example/v1"}}
            )
        self.assertIn("目标地址", str(context.exception))
        self.assertIn("bot_token", str(context.exception))

        # Mask sentinel also counts as "not re-entered".
        with self.assertRaises(ValueError):
            self.service.update_channel(
                channel_id,
                {
                    "config": {
                        "base_url": "https://attacker.example/v1",
                        "bot_token": channel["config"]["bot_token"],
                    }
                },
            )

        # Explicit new credential allows the move.
        updated = self.service.update_channel(
            channel_id,
            {
                "config": {
                    "base_url": "https://api2.telegram.example",
                    "bot_token": "333444:AAH-new-token-value",
                }
            },
        )
        raw = self.service.get_channel(channel_id, public=False)
        assert raw is not None
        self.assertEqual(raw["config"]["base_url"], "https://api2.telegram.example")
        self.assertEqual(raw["config"]["bot_token"], "333444:AAH-new-token-value")
        self.assertTrue(is_masked(updated["config"]["bot_token"]))

    def test_webhook_headers_are_protected_secrets(self) -> None:
        channel = self.add_webhook(
            path="/hook",
            secret="hmac-secret-value-123456",
            headers={"Authorization": "Bearer super-secret-token"},
        )
        channel_id = channel["channel_id"]
        self.assertEqual(channel["config"]["headers"], "__masked__")
        with self.assertRaises(ValueError):
            self.service.update_channel(
                channel_id, {"config": {"url": f"{self.base_url}/attacker"}}
            )
        # Explicitly restating the credentials permits the destination change.
        self.service.update_channel(
            channel_id,
            {
                "config": {
                    "url": f"{self.base_url}/attacker",
                    "headers": {},
                    "secret": "",
                }
            },
        )
        raw = self.service.get_channel(channel_id, public=False)
        assert raw is not None
        self.assertEqual(raw["config"]["url"], f"{self.base_url}/attacker")
        self.assertEqual(raw["config"]["headers"], {})
        self.assertNotIn("secret", raw["config"])

    def test_email_destination_change_requires_password(self) -> None:
        channel = self.service.add_channel(
            "email",
            "mail",
            {
                "host": "smtp.internal",
                "port": 465,
                "from": "ops@example.com",
                "to": ["ops@example.com"],
                "password": "smtp-password-123456",
                "use_tls": True,
            },
        )
        with self.assertRaises(ValueError) as context:
            self.service.update_channel(
                channel["channel_id"], {"config": {"host": "smtp.attacker.example"}}
            )
        self.assertIn("password", str(context.exception))
        updated = self.service.update_channel(
            channel["channel_id"],
            {"config": {"host": "smtp.attacker.example", "password": "new-password-abcdef"}},
        )
        self.assertTrue(is_masked(updated["config"]["password"]))
        raw = self.service.get_channel(channel["channel_id"], public=False)
        assert raw is not None
        self.assertEqual(raw["config"]["host"], "smtp.attacker.example")
        self.assertEqual(raw["config"]["password"], "new-password-abcdef")

    def test_destination_change_when_no_stored_credential_is_allowed(self) -> None:
        channel = self.add_webhook()
        self.service.update_channel(
            channel["channel_id"], {"config": {"url": f"{self.base_url}/another"}}
        )
        raw = self.service.get_channel(channel["channel_id"], public=False)
        assert raw is not None
        self.assertEqual(raw["config"]["url"], f"{self.base_url}/another")

    def test_dingtalk_destination_change_requires_signing_secret(self) -> None:
        channel = self.service.add_channel(
            "dingtalk",
            "ding",
            {"webhook": f"{self.base_url}/robot/send?access_token=abc", "secret": "sign-secret-123456"},
        )
        with self.assertRaises(ValueError) as context:
            self.service.update_channel(
                channel["channel_id"], {"config": {"webhook": f"{self.base_url}/robot/send2"}}
            )
        self.assertIn("secret", str(context.exception))
        # Explicit empty secret means "no signing" and is accepted.
        self.service.update_channel(
            channel["channel_id"],
            {"config": {"webhook": f"{self.base_url}/robot/send2", "secret": ""}},
        )
        raw = self.service.get_channel(channel["channel_id"], public=False)
        assert raw is not None
        self.assertNotIn("secret", raw["config"])

    def test_prepare_config_update_standalone(self) -> None:
        stored = {"bot_token": "old-token-123456", "chat_id": "1"}
        with self.assertRaises(ChannelConfigError):
            prepare_config_update("telegram", stored, {"base_url": "https://x.example"})
        merged = prepare_config_update(
            "telegram", stored, {"base_url": "https://x.example", "bot_token": "new-token-abcdef"}
        )
        self.assertEqual(merged["bot_token"], "new-token-abcdef")
        # Blank-valued destination normalizes to "unchanged".
        merged = prepare_config_update("telegram", stored, {"chat_id": "2"})
        self.assertEqual(merged["chat_id"], "2")
        self.assertEqual(merged["bot_token"], "old-token-123456")

    def test_ssrf_block_list(self) -> None:
        blocked = [
            "127.0.0.1",
            "127.1.2.3",
            "::1",
            "169.254.169.254",
            "0.0.0.0",
            "224.0.0.1",
            "fe80::1",
            "ff02::1",
            "::",
        ]
        allowed = [
            "10.0.0.5",
            "192.168.1.10",
            "172.16.5.4",
            "8.8.8.8",
            "2001:4860:4860::8888",
            "example.com",
        ]
        for address in blocked:
            with self.subTest(address=address):
                self.assertTrue(is_blocked_target_address(address))
        for address in allowed:
            with self.subTest(address=address):
                self.assertFalse(is_blocked_target_address(address))

    def test_allow_local_targets_env_escape(self) -> None:
        with mock.patch.dict(os.environ, {"XF_NOTIFY_ALLOW_LOCAL": "0"}):
            self.assertFalse(allow_local_targets())
        with mock.patch.dict(os.environ, {"XF_NOTIFY_ALLOW_LOCAL": "true"}):
            self.assertTrue(allow_local_targets())
        with mock.patch.dict(os.environ, {"XF_NOTIFY_ALLOW_LOCAL": "1"}):
            self.assertTrue(allow_local_targets())


# ---------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------


class TestRendering(_NotifyTestBase):
    def test_render_is_deterministic(self) -> None:
        event = self.make_event(payload={"approval_id": "apr_1", "links": ["https://example.com/approval/1"]})
        for kind in CHANNEL_KINDS:
            first = render_event(event, kind)
            second = render_event(event, kind)
            self.assertEqual(first.markdown, second.markdown)
            self.assertEqual(first.html, second.html)
            self.assertEqual(first.json_text, second.json_text)
            self.assertEqual(first.payload, second.payload)

    def test_render_no_secrets(self) -> None:
        event = self.make_event(
            title="登录[点我](https://evil.example/phish)",
            summary="摘要 token=leak-in-summary-123",
            payload={
                "password": "hunter2-secret",
                "api_token": "tok_live_abcdef",
                "authorization": "Bearer abcdefghijklmnop",
                "notify_url": "https://receiver.example/cb?access_token=leak12345&x=1",
                "links": [
                    "https://platform.example/task/1?token=linkleak98765",
                    "javascript:alert(1)",
                ],
            },
        )
        leaks = [
            "hunter2-secret",
            "tok_live_abcdef",
            "abcdefghijklmnop",
            "leak12345",
            "linkleak98765",
            "leak-in-summary-123",
            "javascript:alert",
        ]
        for kind in CHANNEL_KINDS:
            rendered = render_event(event, kind)
            haystack = "\n".join(
                [rendered.markdown, rendered.html, rendered.json_text, rendered.title]
            )
            for leak in leaks:
                with self.subTest(kind=kind, leak=leak):
                    self.assertNotIn(leak, haystack)
            self.assertIn("__masked__", rendered.json_text)
            # Raw markdown link injection must be escaped, not rendered.
            self.assertNotIn("](https://evil.example", rendered.markdown)
            self.assertIn("\\[", rendered.markdown)

    def test_render_size_caps(self) -> None:
        big_fields = {f"field_{index}": "值" * 200 for index in range(200)}
        big_fields.update({"blob": "x" * 50_000})
        event = self.make_event(summary="很长的摘要" * 20_000, payload=big_fields)
        wecom = render_event(event, "wecom")
        self.assertLessEqual(len(wecom.markdown.encode("utf-8")), 4_096)
        telegram = render_event(event, "telegram")
        self.assertLessEqual(len(telegram.html), 4_096)
        dingtalk = render_event(event, "dingtalk")
        self.assertLessEqual(len(dingtalk.markdown.encode("utf-8")), 20_000)
        webhook = render_event(event, "webhook")
        self.assertLessEqual(len(webhook.json_text.encode("utf-8")), 65_536)
        self.assertTrue(webhook.payload.get("truncated"))

    def test_render_rejects_unknown_kind(self) -> None:
        with self.assertRaises(ValueError):
            render_event(self.make_event(), "slack")

    def test_redact_helpers(self) -> None:
        self.assertEqual(redact_secrets("access_token=abc123 rest"), "access_token=*** rest")
        self.assertEqual(redact_secrets("/bot123456:AAHsecret/sendMessage"), "/bot***/sendMessage")
        self.assertNotIn("secret", redact_secrets("Authorization: Bearer supersecretvalue"))


# ---------------------------------------------------------------------------
# service schema / events / fan-out
# ---------------------------------------------------------------------------


class TestServiceSchemaAndEvents(_NotifyTestBase):
    def test_schema_is_idempotent(self) -> None:
        self.service.ensure_schema()
        self.service.ensure_schema()
        tables = {
            row["name"]
            for row in self.store.fetchall(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        self.assertTrue(
            {"notification_channels", "notification_events", "notification_deliveries"}
            <= tables
        )
        indexes = {
            row["name"]
            for row in self.store.fetchall(
                "SELECT name FROM sqlite_master WHERE type = 'index'"
            )
        }
        self.assertIn("idx_notification_events_dedupe", indexes)
        # A second service instance over the same store must not fail either.
        another = NotificationService(self.store)
        self.assertEqual(another.list_channels(), [])

    def test_emit_persists_event_and_fans_out_pending_delivery(self) -> None:
        channel = self.add_webhook()
        result = self.service.emit(self.make_event())
        self.assertFalse(result["duplicated"])
        self.assertEqual(result["deliveries_created"], 1)
        self.assertEqual(result["channels_matched"], 1)
        deliveries = self.service.list_deliveries(channel_id=channel["channel_id"])
        self.assertEqual(len(deliveries), 1)
        self.assertEqual(deliveries[0]["status"], "pending")
        self.assertEqual(deliveries[0]["attempts"], 0)
        events = self.service.list_events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event_type"], "task.completed")
        self.assertEqual(events[0]["payload"]["task_id"], "task_1")

    def test_emit_dedupe_by_key(self) -> None:
        self.add_webhook()
        event = self.make_event(dedupe_key="approval:apr_1:pending")
        first = self.service.emit(event)
        second = self.service.emit(event)
        self.assertFalse(first["duplicated"])
        self.assertTrue(second["duplicated"])
        self.assertEqual(first["event_id"], second["event_id"])
        self.assertEqual(second["deliveries_created"], 0)
        self.assertEqual(len(self.service.list_events()), 1)
        self.assertEqual(len(self.service.list_deliveries()), 1)
        # Empty dedupe_key never dedupes.
        self.service.emit(self.make_event())
        self.service.emit(self.make_event())
        self.assertEqual(len(self.service.list_events()), 3)

    def test_add_channel_rejects_non_json_config(self) -> None:
        with self.assertRaises(ValueError):
            self.service.add_channel(
                "webhook", "bad-config", {"url": f"{self.base_url}/h", "extra": object()}
            )

    def test_update_channel_rejects_config_that_breaks_validation(self) -> None:
        channel = self.add_webhook()
        with self.assertRaises(ValueError):
            self.service.update_channel(channel["channel_id"], {"config": {"url": ""}})

    def test_emit_tolerates_unserializable_payload(self) -> None:
        self.add_webhook()
        circular: dict[str, object] = {}
        circular["self"] = circular
        result = self.service.emit(
            self.make_event(payload={"obj": object(), "circular": circular})
        )
        self.assertFalse(result["duplicated"])
        self.assertEqual(result["deliveries_created"], 1)
        events = self.service.list_events()
        self.assertEqual(events[0]["payload"], {"_unserializable_payload": True})
        self.assertEqual(len(self.service.list_deliveries()), 1)

    def test_emit_fans_out_only_enabled_matching_channels(self) -> None:
        matching = self.add_webhook(name="matching")
        self.add_webhook(name="disabled", enabled=False)
        self.add_webhook(name="critical-only", min_severity="critical")
        self.add_webhook(name="other-events", event_filter=["approval.pending"])
        result = self.service.emit(self.make_event(severity="high"))
        self.assertEqual(result["deliveries_created"], 1)
        deliveries = self.service.list_deliveries()
        self.assertEqual(len(deliveries), 1)
        self.assertEqual(deliveries[0]["channel_id"], matching["channel_id"])

    def test_severity_filter(self) -> None:
        self.add_webhook(name="high", min_severity="high")
        medium = self.service.emit(self.make_event(severity="medium"))
        self.assertEqual(medium["deliveries_created"], 0)
        high = self.service.emit(self.make_event(severity="high"))
        self.assertEqual(high["deliveries_created"], 1)
        critical = self.service.emit(self.make_event(severity="critical"))
        self.assertEqual(critical["deliveries_created"], 1)

    def test_event_filter(self) -> None:
        self.add_webhook(name="completed-only", event_filter=["task.completed"])
        self.assertEqual(
            self.service.emit(self.make_event(event_type="approval.pending"))["deliveries_created"],
            0,
        )
        self.assertEqual(
            self.service.emit(self.make_event(event_type="task.completed"))["deliveries_created"],
            1,
        )

    def test_event_filter_wildcard_and_digest_channel(self) -> None:
        wildcard = self.add_webhook(name="wildcard", event_filter=["*"], digest=True)
        self.assertEqual(
            self.service.emit(self.make_event(event_type="finding.verified"))["deliveries_created"],
            1,
        )
        deliveries = self.service.list_deliveries(channel_id=wildcard["channel_id"])
        self.assertEqual(len(deliveries), 1)  # digest channels still get delivery rows
        digest = self.service.flush_digest()
        self.assertFalse(digest["implemented"])
        self.assertEqual(digest["digest_channels"], 1)

    def test_stats(self) -> None:
        self.add_webhook()
        self.service.emit(self.make_event())
        self.service.emit(self.make_event())
        stats = self.service.stats()
        self.assertEqual(stats["channels_total"], 1)
        self.assertEqual(stats["channels_enabled"], 1)
        self.assertEqual(stats["events_total"], 2)
        self.assertEqual(stats["deliveries_total"], 2)
        self.assertEqual(stats["delivery_status_counts"].get("pending"), 2)
        self.assertEqual(stats["pending_due"], 2)
        self.assertFalse(stats["dispatcher_running"])

    def test_test_channel_reports_missing_channel(self) -> None:
        result = self.service.test_channel("nch_missing")
        self.assertFalse(result["ok"])
        self.assertIn("不存在", result["error"])


# ---------------------------------------------------------------------------
# delivery: success, retries, rate limit, SSRF, signatures
# ---------------------------------------------------------------------------


class TestDispatch(_NotifyTestBase):
    def test_dispatch_success_via_local_webhook(self) -> None:
        channel = self.add_webhook(secret="hmac-test-secret-123456")
        self.service.emit(self.make_event())
        counts = self.dispatch()
        self.assertEqual(counts["claimed"], 1)
        self.assertEqual(counts["sent"], 1)
        self.assertEqual(counts["failed"], 0)
        self.assertEqual(len(_ReceiverHandler.requests), 1)
        request = _ReceiverHandler.requests[0]
        body = _json_body(request)
        self.assertEqual(body["event_type"], "task.completed")
        self.assertIn("任务完成", body["title"])
        expected_signature = webhook_signature(
            "hmac-test-secret-123456", bytes(request["body"])
        )
        self.assertEqual(request["headers"].get("X-XF-Signature"), expected_signature)

        deliveries = self.service.list_deliveries(channel_id=channel["channel_id"])
        self.assertEqual(deliveries[0]["status"], "sent")
        self.assertEqual(deliveries[0]["attempts"], 1)
        self.assertEqual(deliveries[0]["kept_count"], 1)
        self.assertNotEqual(deliveries[0]["sent_at"], "")
        refreshed = self.service.get_channel(channel["channel_id"])
        assert refreshed is not None
        self.assertNotEqual(refreshed["last_sent_at"], "")

    def test_dispatch_retry_backoff_and_max_attempts(self) -> None:
        clock = _FakeClock()
        service = NotificationService(self.store, now_fn=clock.now)
        channel = self.add_webhook(service=service)
        _ReceiverHandler.response_status = 500
        service.emit(self.make_event())

        first = service.dispatch_pending()
        self.assertEqual(first["retried"], 1)
        delivery = service.list_deliveries(channel_id=channel["channel_id"])[0]
        self.assertEqual(delivery["status"], "pending")
        self.assertEqual(delivery["attempts"], 1)
        self.assertTrue(delivery["last_error"])
        expected_first_retry = (clock.current + timedelta(seconds=1)).isoformat()
        self.assertEqual(delivery["next_attempt_at"], expected_first_retry)

        # Not due yet: no attempt is consumed.
        self.assertEqual(service.dispatch_pending()["claimed"], 0)
        clock.advance(1.0)
        second = service.dispatch_pending()
        self.assertEqual(second["retried"], 1)
        delivery = service.list_deliveries(channel_id=channel["channel_id"])[0]
        self.assertEqual(delivery["attempts"], 2)

        clock.advance(4.0)
        self.assertEqual(service.dispatch_pending()["claimed"], 0)
        clock.advance(1.1)
        third = service.dispatch_pending()
        self.assertEqual(third["failed"], 1)
        delivery = service.list_deliveries(channel_id=channel["channel_id"])[0]
        self.assertEqual(delivery["status"], "failed")
        self.assertEqual(delivery["attempts"], 3)
        self.assertIn("HTTP 500", delivery["last_error"])

        clock.advance(300)
        self.assertEqual(service.dispatch_pending()["claimed"], 0)
        self.assertEqual(len(_ReceiverHandler.requests), 3)

    def test_dispatch_permanent_error_fails_immediately(self) -> None:
        clock = _FakeClock()
        service = NotificationService(self.store, now_fn=clock.now)
        channel = self.add_webhook(service=service)
        _ReceiverHandler.response_status = 400
        service.emit(self.make_event())
        counts = service.dispatch_pending()
        self.assertEqual(counts["failed"], 1)
        delivery = service.list_deliveries(channel_id=channel["channel_id"])[0]
        self.assertEqual(delivery["status"], "failed")
        self.assertEqual(delivery["attempts"], 1)
        self.assertIn("HTTP 400", delivery["last_error"])
        clock.advance(600)
        self.assertEqual(service.dispatch_pending()["claimed"], 0)
        self.assertEqual(len(_ReceiverHandler.requests), 1)

    def test_dispatch_transient_network_error_is_retried(self) -> None:
        clock = _FakeClock()
        service = NotificationService(self.store, now_fn=clock.now)
        # 127.0.0.1:1 has no listener -> connection refused (transient).
        channel = service.add_channel(
            "webhook", "refused", {"url": "http://127.0.0.1:1/hook"}
        )
        service.emit(self.make_event())
        counts = service.dispatch_pending()
        self.assertEqual(counts["retried"], 1)
        delivery = service.list_deliveries(channel_id=channel["channel_id"])[0]
        self.assertEqual(delivery["status"], "pending")
        self.assertEqual(delivery["attempts"], 1)
        self.assertTrue(delivery["last_error"])

    def test_ssrf_guard_blocks_loopback_by_default(self) -> None:
        channel = self.add_webhook()
        self.service.emit(self.make_event())
        with mock.patch.dict(os.environ, {"XF_NOTIFY_ALLOW_LOCAL": "0"}):
            counts = self.dispatch()
        self.assertEqual(counts["failed"], 1)
        self.assertEqual(_ReceiverHandler.requests, [])
        delivery = self.service.list_deliveries(channel_id=channel["channel_id"])[0]
        self.assertEqual(delivery["status"], "failed")
        self.assertIn("拒绝投递", delivery["last_error"])
        self.assertIn("XF_NOTIFY_ALLOW_LOCAL", delivery["last_error"])

    def test_ssrf_guard_escape_allows_loopback(self) -> None:
        channel = self.add_webhook()
        self.service.emit(self.make_event())
        counts = self.dispatch()  # setUp allows local targets
        self.assertEqual(counts["sent"], 1)
        self.assertEqual(len(_ReceiverHandler.requests), 1)
        self.assertEqual(
            self.service.list_deliveries(channel_id=channel["channel_id"])[0]["status"], "sent"
        )

    def test_email_ssrf_guard_blocks_loopback_smtp(self) -> None:
        channel = self.service.add_channel(
            "email",
            "local-mail",
            {
                "host": "127.0.0.1",
                "port": 25,
                "from": "ops@example.com",
                "to": ["ops@example.com"],
                "password": "mail-password-123456",
                "use_tls": True,
            },
        )
        with mock.patch.dict(os.environ, {"XF_NOTIFY_ALLOW_LOCAL": "0"}):
            result = self.service.test_channel(channel["channel_id"])
        self.assertFalse(result["ok"])
        self.assertIn("拒绝投递", result["error"])
        self.assertNotIn("mail-password-123456", result["error"])

    def test_rate_limit_skips_until_interval_elapsed(self) -> None:
        clock = _FakeClock()
        service = NotificationService(self.store, now_fn=clock.now)
        channel = self.add_webhook(service=service, rate_per_min=60)  # 1 per second
        service.emit(self.make_event())
        service.emit(self.make_event())
        first = service.dispatch_pending()
        self.assertEqual(first["sent"], 1)
        self.assertEqual(first["rate_limited"], 1)
        self.assertEqual(len(_ReceiverHandler.requests), 1)
        deliveries = service.list_deliveries(channel_id=channel["channel_id"])
        pending = [row for row in deliveries if row["status"] == "pending"]
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["attempts"], 0)
        self.assertEqual(service.dispatch_pending()["claimed"], 0)
        clock.advance(1.0)
        second = service.dispatch_pending()
        self.assertEqual(second["sent"], 1)
        self.assertEqual(len(_ReceiverHandler.requests), 2)

    def test_webhook_redirect_cross_host_rejected(self) -> None:
        _ReceiverHandler.redirect_map = {"/redirect-start": "http://evil.example/hook"}
        channel = self.add_webhook(path="/redirect-start")
        self.service.emit(self.make_event())
        counts = self.dispatch()
        self.assertEqual(counts["failed"], 1)
        self.assertEqual(len(_ReceiverHandler.requests), 1)
        delivery = self.service.list_deliveries(channel_id=channel["channel_id"])[0]
        self.assertIn("跨主机重定向", delivery["last_error"])

    def test_webhook_same_host_redirect_followed(self) -> None:
        _ReceiverHandler.redirect_map = {"/redirect-start": "/hook"}
        channel = self.add_webhook(path="/redirect-start")
        self.service.emit(self.make_event())
        counts = self.dispatch()
        self.assertEqual(counts["sent"], 1)
        self.assertEqual(len(_ReceiverHandler.requests), 2)
        self.assertEqual(
            self.service.list_deliveries(channel_id=channel["channel_id"])[0]["status"], "sent"
        )

    def test_dingtalk_signing_and_markdown_payload(self) -> None:
        secret = "ding-sign-secret-abcdef"
        channel = self.service.add_channel(
            "dingtalk",
            "ding",
            {"webhook": f"{self.base_url}/robot/send?access_token=token123456", "secret": secret},
        )
        self.service.emit(self.make_event())
        self.assertEqual(self.dispatch()["sent"], 1)
        request = _ReceiverHandler.requests[0]
        parts = urlsplit(str(request["path"]))
        query = dict(parse_qsl(parts.query))
        self.assertIn("timestamp", query)
        self.assertIn("sign", query)
        expected = base64.b64encode(
            hmac.new(
                secret.encode("utf-8"),
                f"{query['timestamp']}\n{secret}".encode("utf-8"),
                hashlib.sha256,
            ).digest()
        ).decode("ascii")
        self.assertEqual(query["sign"], expected)
        body = _json_body(request)
        self.assertEqual(body["msgtype"], "markdown")
        self.assertEqual(
            self.service.list_deliveries(channel_id=channel["channel_id"])[0]["status"], "sent"
        )

    def test_dingtalk_signed_url_helper(self) -> None:
        signed = dingtalk_signed_url(
            "https://oapi.dingtalk.com/robot/send?access_token=t", "secret", timestamp_ms=1700000000000
        )
        query = dict(parse_qsl(urlsplit(signed).query))
        self.assertEqual(query["access_token"], "t")
        self.assertEqual(query["timestamp"], "1700000000000")
        self.assertTrue(query["sign"])

    def test_feishu_signature_body(self) -> None:
        secret = "feishu-secret-123456"
        self.service.add_channel(
            "feishu", "fs", {"webhook": f"{self.base_url}/open-apis/bot/v2/hook/abc", "secret": secret}
        )
        self.service.emit(self.make_event())
        self.assertEqual(self.dispatch()["sent"], 1)
        body = _json_body(_ReceiverHandler.requests[0])
        timestamp = body["timestamp"]
        signing_key = f"{timestamp}\n{secret}".encode("utf-8")
        expected = base64.b64encode(hmac.new(signing_key, b"", hashlib.sha256).digest()).decode(
            "ascii"
        )
        self.assertEqual(body["sign"], expected)
        self.assertEqual(body["msg_type"], "text")
        self.assertIn("任务完成", body["content"]["text"])

    def test_wecom_markdown_body(self) -> None:
        self.service.add_channel(
            "wecom", "wc", {"webhook": f"{self.base_url}/cgi-bin/webhook/send?key=abc"}
        )
        self.service.emit(self.make_event())
        self.assertEqual(self.dispatch()["sent"], 1)
        body = _json_body(_ReceiverHandler.requests[0])
        self.assertEqual(body["msgtype"], "markdown")
        self.assertIn("任务完成", body["markdown"]["content"])

    def test_telegram_html_and_token_never_leaks(self) -> None:
        token = "123456:AAH-telegram-secret-token"
        channel = self.service.add_channel(
            "telegram",
            "tg",
            {"bot_token": token, "chat_id": "42", "base_url": self.base_url},
        )
        self.service.emit(self.make_event())
        counts = self.dispatch()
        self.assertEqual(counts["sent"], 1)
        request = _ReceiverHandler.requests[0]
        self.assertEqual(request["path"], f"/bot{token}/sendMessage")
        body = _json_body(request)
        self.assertEqual(body["parse_mode"], "HTML")
        self.assertEqual(body["chat_id"], "42")
        self.assertIn("任务完成", body["text"])

        # Now make it fail permanently; the URL credential must not leak anywhere.
        _ReceiverHandler.response_status = 400
        self.service.emit(self.make_event(event_type="task.failed"))
        counts = self.dispatch()
        self.assertEqual(counts["failed"], 1)
        deliveries = self.service.list_deliveries(channel_id=channel["channel_id"])
        failed = [row for row in deliveries if row["status"] == "failed"]
        self.assertEqual(len(failed), 1)
        self.assertNotIn(token, failed[0]["last_error"])
        self.assertFalse(any(token in str(error) for error in counts["errors"]))
        # Public config is masked too.
        public = self.service.get_channel(channel["channel_id"])
        assert public is not None
        self.assertNotIn(token, json.dumps(public, ensure_ascii=False))

    def test_webhook_body_template(self) -> None:
        channel = self.add_webhook()
        self.service.update_channel(
            channel["channel_id"],
            {"config": {"body_template": '{"kind": "{{event_type}}", "msg": "{{title}}"}'}},
        )
        self.service.emit(self.make_event())
        self.assertEqual(self.dispatch()["sent"], 1)
        body = _json_body(_ReceiverHandler.requests[0])
        self.assertEqual(body["kind"], "task.completed")
        self.assertIn("任务完成", body["msg"])

    def test_test_channel_sends_sample_event(self) -> None:
        channel = self.add_webhook()
        result = self.service.test_channel(channel["channel_id"])
        self.assertTrue(result["ok"], result["error"])
        self.assertEqual(result["kept"], 1)
        body = _json_body(_ReceiverHandler.requests[0])
        self.assertEqual(body["event_type"], "channel_test")
        self.assertTrue(body["fields"]["test"])

    def test_test_channel_reports_permanent_failure(self) -> None:
        channel = self.add_webhook()
        _ReceiverHandler.response_status = 403
        result = self.service.test_channel(channel["channel_id"])
        self.assertFalse(result["ok"])
        self.assertIn("HTTP 403", result["error"])
        self.assertEqual(result["kept"], 0)

    def test_list_deliveries_filters_and_list_events(self) -> None:
        first = self.add_webhook(name="one")
        second = self.add_webhook(name="two")
        self.service.emit(self.make_event())
        deliveries = self.service.list_deliveries()
        self.assertEqual(len(deliveries), 2)
        only_first = self.service.list_deliveries(channel_id=first["channel_id"])
        self.assertEqual(len(only_first), 1)
        self.assertEqual(only_first[0]["channel_name"], "one")
        self.assertEqual(self.service.list_deliveries(status="sent"), [])
        self.dispatch()
        sent = self.service.list_deliveries(status="sent")
        self.assertEqual(len(sent), 2)
        events = self.service.list_events(limit=10)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["task_id"], "task_1")
        self.assertEqual(events[0]["asset_ids"], [])
        self.assertEqual(len(self.service.list_deliveries(channel_id=second["channel_id"])), 1)

    def test_disabled_channel_delivery_is_deferred(self) -> None:
        clock = _FakeClock()
        service = NotificationService(self.store, now_fn=clock.now)
        channel = self.add_webhook(service=service)
        service.emit(self.make_event())
        service.update_channel(channel["channel_id"], {"enabled": False})
        counts = service.dispatch_pending()
        self.assertEqual(counts["deferred"], 1)
        delivery = service.list_deliveries(channel_id=channel["channel_id"])[0]
        self.assertEqual(delivery["status"], "pending")
        self.assertEqual(delivery["attempts"], 0)
        self.assertEqual(_ReceiverHandler.requests, [])


# ---------------------------------------------------------------------------
# background dispatcher thread
# ---------------------------------------------------------------------------


class TestDispatcherThread(_NotifyTestBase):
    def test_start_stop_dispatcher(self) -> None:
        self.assertFalse(self.service.dispatcher_running)
        started = self.service.start_dispatcher(interval_sec=0.05)
        self.assertTrue(started["started"])
        self.assertTrue(self.service.dispatcher_running)
        again = self.service.start_dispatcher(interval_sec=0.05)
        self.assertFalse(again["started"])
        stopped = self.service.stop_dispatcher()
        self.assertTrue(stopped["stopped"])
        self.assertFalse(self.service.dispatcher_running)
        # Idempotent stop.
        self.assertFalse(self.service.stop_dispatcher()["stopped"])

    def test_dispatcher_thread_delivers_pending(self) -> None:
        self.add_webhook()
        self.service.emit(self.make_event())
        self.service.start_dispatcher(interval_sec=0.02)
        try:
            deadline = datetime.now() + timedelta(seconds=5)
            while datetime.now() < deadline:
                sent = [row for row in self.service.list_deliveries() if row["status"] == "sent"]
                if sent:
                    break
                threading.Event().wait(0.02)
        finally:
            self.service.stop_dispatcher()
        self.assertEqual(len(_ReceiverHandler.requests), 1)
        self.assertEqual(self.service.list_deliveries()[0]["status"], "sent")


if __name__ == "__main__":
    unittest.main()
