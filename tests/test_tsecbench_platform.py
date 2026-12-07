"""Offline tests for the live TSecBench platform client, settings, and preflight."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.parse

from xterfusion.ctf.tsecbench_platform import (
    DEFAULT_VPN_HEALTH_URL,
    TSECBENCH_FLAG_REGEX,
    TSecBenchAuthError,
    TSecBenchDuplicateError,
    TSecBenchNotFoundError,
    TSecBenchPlatformClient,
    TSecBenchResourceUnavailableError,
    TSecBenchServerError,
    TSecBenchSettings,
    TSecBenchSettingsService,
    TSecBenchStateError,
    TSecBenchValidationError,
    TSecBenchVpnPreflightError,
    probe_endpoint,
)
from xterfusion.storage.db import StateStore


class _RecordingTransport:
    def __init__(self, responder) -> None:
        self.responder = responder
        self.calls: list[dict] = []

    def __call__(self, method, url, headers, body, timeout):
        payload = json.loads(body.decode("utf-8")) if body else None
        self.calls.append(
            {
                "method": method,
                "url": url,
                "headers": dict(headers),
                "body": payload,
                "timeout": timeout,
            }
        )
        return self.responder(method, url, headers, payload, timeout)


class TestTSecBenchSettings(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.store = StateStore(Path(self.tmp.name) / "state.sqlite")
        self.service = TSecBenchSettingsService(self.store)

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def test_defaults_and_token_masking(self) -> None:
        public = self.service.get(include_secret=False)
        self.assertEqual(public["vpn_health_url"], DEFAULT_VPN_HEALTH_URL)
        self.assertFalse(public["has_token"])
        self.assertNotIn("benchmark_token", public)
        self.assertEqual(public["flag_regex"], TSECBENCH_FLAG_REGEX)

        updated = self.service.update(
            {
                "base_url": "http://bench.example/",
                "benchmark_token": "01234567-89ab-cdef-0123-456789abcdef",
                "enabled": True,
                "flag_regex": r"flag\{[^\}]+\}",
            }
        )
        self.assertNotIn("benchmark_token", updated)
        self.assertTrue(updated["has_token"])
        self.assertTrue(updated["enabled"])
        self.assertIn("...", updated["token_masked"])
        with_secret = self.service.get(include_secret=True)
        self.assertEqual(
            with_secret["benchmark_token"], "01234567-89ab-cdef-0123-456789abcdef"
        )

        # A masked placeholder must never overwrite the stored token.
        again = self.service.update({"benchmark_token": "0123...cdef"})
        self.assertTrue(again["has_token"])
        self.assertEqual(
            self.service.get(include_secret=True)["benchmark_token"],
            "01234567-89ab-cdef-0123-456789abcdef",
        )

    def test_env_overrides_db_and_platform_scope_hides_token(self) -> None:
        self.service.update(
            {
                "base_url": "http://db.example",
                "benchmark_token": "db-token-123456",
                "enabled": True,
            }
        )
        with patch.dict(
            os.environ,
            {
                "BENCHMARK_BASE_URL": "http://env.example/",
                "BENCHMARK_TOKEN": "env-token-abcdef",
                "TSECBENCH_VPN_HEALTH_URL": "http://vpn.example",
            },
            clear=False,
        ):
            resolved = self.service.resolve()
            self.assertEqual(resolved.base_url, "http://env.example")
            self.assertEqual(resolved.benchmark_token, "env-token-abcdef")
            self.assertEqual(resolved.vpn_health_url, "http://vpn.example")
            self.assertTrue(resolved.enabled)
            self.assertEqual(resolved.token_source, "env")
            public = resolved.to_dict(include_secret=False)
            self.assertNotIn("benchmark_token", public)
            self.assertNotIn("env-token-abcdef", json.dumps(public))
            self.assertEqual(len(resolved.platform_scope), 16)

            explicit = self.service.resolve(
                {"base_url": "http://cli.example", "token": "cli-token-999999"}
            )
            self.assertEqual(explicit.base_url, "http://cli.example")
            self.assertEqual(explicit.benchmark_token, "cli-token-999999")
            self.assertEqual(explicit.token_source, "cli")


class TestTSecBenchClientContract(unittest.TestCase):
    def _client(self, responder, **kwargs):
        transport = _RecordingTransport(responder)
        client = TSecBenchPlatformClient(
            "http://bench.example",
            "token-abc-123456",
            vpn_health_url="http://10.0.100.58",
            max_retries=0,
            transport=transport,
            sleeper=lambda _d: None,
            **kwargs,
        )
        return client, transport

    def test_preflight_ok_and_failures(self) -> None:
        def ok(method, url, headers, payload, timeout):
            self.assertEqual(method, "GET")
            self.assertEqual(url, "http://10.0.100.58")
            self.assertNotIn("BENCHMARK_TOKEN", headers)
            return 200, {"client_ip": "10.0.0.1", "status": "ok", "time": "2026-06-24 16:27:33"}

        client, _ = self._client(ok)
        result = client.preflight_vpn()
        self.assertTrue(result["ok"])
        self.assertEqual(result["client_ip"], "10.0.0.1")

        bad_status, _ = self._client(lambda *a: (200, {"status": "down"}))
        with self.assertRaises(TSecBenchVpnPreflightError):
            bad_status.preflight_vpn()

        bad_http, _ = self._client(lambda *a: (500, {"status": "ok"}))
        with self.assertRaises(TSecBenchVpnPreflightError):
            bad_http.preflight_vpn()

        def timeout(*_args):
            raise TimeoutError("timed out")

        offline, _ = self._client(timeout)
        with self.assertRaises(TSecBenchVpnPreflightError):
            offline.preflight_vpn()

    def test_five_endpoint_contract_and_token_header(self) -> None:
        def responder(method, url, headers, payload, timeout):
            parsed = urllib.parse.urlparse(url)
            self.assertEqual(headers.get("BENCHMARK_TOKEN"), "token-abc-123456")
            if parsed.path == "/openapi/v1/challenges" and method == "GET":
                return 200, [
                    {
                        "unique_code": "web_01",
                        "description": "SQLi",
                        "difficulty": "easy",
                        "level": 1,
                        "total_score": 100,
                        "flag_count": 2,
                        "correct_flag_count": 1,
                        "is_completed": False,
                        "container_status": "stopped",
                        "container_addr": [],
                    }
                ]
            if parsed.path == "/openapi/v1/challenges/start" and method == "POST":
                self.assertEqual(urllib.parse.parse_qs(parsed.query)["unique_code"], ["web_01"])
                return 200, {"unique_code": "web_01", "container_addr": ["10.0.1.5:8080"]}
            if parsed.path == "/openapi/v1/challenges/hint" and method == "GET":
                self.assertEqual(urllib.parse.parse_qs(parsed.query)["unique_code"], ["web_01"])
                return 200, {"unique_code": "web_01", "hint": "try /debug"}
            if parsed.path == "/openapi/v1/challenges/submit" and method == "POST":
                self.assertEqual(payload, {"unique_code": "web_01", "flag": "flag{abc}"})
                return 200, {
                    "correct": True,
                    "awarded": 50,
                    "cumulative_score": 80,
                    "correct_flag_count": 2,
                    "total_flag_count": 2,
                    "matched_flag_index": 1,
                }
            if parsed.path == "/openapi/v1/challenges/close" and method == "POST":
                self.assertEqual(urllib.parse.parse_qs(parsed.query)["unique_code"], ["web_01"])
                return 200, {"unique_code": "web_01", "closed": True}
            return 500, {"code": "internal_error", "message": "unexpected"}

        client, transport = self._client(responder)
        challenges = client.list_challenges()
        self.assertEqual(len(challenges), 1)
        self.assertEqual(challenges[0].container_addr, [])
        started = client.start_challenge("web_01")
        self.assertEqual(started.container_addr, ["10.0.1.5:8080"])
        hint = client.get_hint("web_01")
        self.assertEqual(hint.hint, "try /debug")
        submitted = client.submit_flag("web_01", "flag{abc}")
        self.assertTrue(submitted.correct)
        self.assertEqual(submitted.correct_flag_count, 2)
        closed = client.close_challenge("web_01")
        self.assertTrue(closed.closed)
        self.assertEqual(len(transport.calls), 5)

    def test_error_mapping_and_no_retry_for_business_errors(self) -> None:
        cases = [
            (404, {"code": "task_not_found", "message": "bad token"}, TSecBenchAuthError),
            (404, {"code": "challenge_not_found", "message": "missing"}, TSecBenchNotFoundError),
            (409, {"code": "invalid_state", "message": "ended"}, TSecBenchStateError),
            (409, {"code": "duplicate", "message": "already"}, TSecBenchDuplicateError),
            (422, {"detail": [{"loc": ["body", "flag"], "msg": "too long"}]}, TSecBenchValidationError),
            (500, {"code": "internal_error", "message": "boom"}, TSecBenchServerError),
            (503, {"code": "resource_unavailable", "message": "busy"}, TSecBenchResourceUnavailableError),
        ]
        for status, body, expected in cases:
            transport = _RecordingTransport(lambda *a, _s=status, _b=body: (_s, _b))
            client = TSecBenchPlatformClient(
                "http://bench.example",
                "token-abc",
                max_retries=0,
                transport=transport,
                sleeper=lambda _d: None,
            )
            with self.assertRaises(expected):
                client.list_challenges()
            self.assertEqual(len(transport.calls), 1, f"should not retry {status}")

    def test_retry_503_then_success(self) -> None:
        delays: list[float] = []
        responses = [
            (503, {"code": "resource_unavailable", "message": "busy"}),
            (503, {"code": "resource_unavailable", "message": "busy"}),
            (200, {"unique_code": "c", "container_addr": ["10.0.0.1:80"]}),
        ]
        calls = {"n": 0}

        def responder(*_args):
            item = responses[min(calls["n"], len(responses) - 1)]
            calls["n"] += 1
            return item

        client = TSecBenchPlatformClient(
            "http://bench.example",
            "token-abc",
            max_retries=3,
            transport=_RecordingTransport(responder),
            sleeper=lambda d: delays.append(d),
        )
        result = client.start_challenge("c")
        self.assertEqual(result.container_addr, ["10.0.0.1:80"])
        self.assertEqual(calls["n"], 3)
        self.assertEqual(len(delays), 2)
        self.assertEqual(client.last_retry_count, 2)

    def test_submit_validation_is_local(self) -> None:
        client, transport = self._client(lambda *a: (200, {}))
        with self.assertRaises(TSecBenchValidationError):
            client.submit_flag("c", "")
        with self.assertRaises(TSecBenchValidationError):
            client.submit_flag("c", "x" * 4097)
        self.assertEqual(transport.calls, [])

    def test_probe_endpoint_falls_back_to_https_before_tcp(self) -> None:
        from unittest.mock import patch
        import urllib.error

        from xterfusion.ctf.tsecbench_platform import probe_endpoint

        class FakeResponse:
            status = 404
            headers = {"Content-Type": "text/html"}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, *args):
                return b"not found"

        class FakeOpener:
            def open(self, request, timeout=None):
                if request.full_url.startswith("http://"):
                    raise urllib.error.URLError("connection refused")
                return FakeResponse()

        with patch(
            "xterfusion.ctf.tsecbench_platform.urllib.request.build_opener",
            return_value=FakeOpener(),
        ):
            probe = probe_endpoint("10.0.164.32:8443", timeout=0.1)
        self.assertTrue(probe.reachable)
        self.assertEqual(probe.protocol, "https")
        self.assertEqual(probe.status_code, 404)

    def test_probe_endpoint_http_and_unreachable(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                return

            def do_GET(self):  # noqa: N802
                self.send_response(404)
                self.end_headers()

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            addr = f"127.0.0.1:{server.server_address[1]}"
            probe = probe_endpoint(addr, timeout=1.0)
            self.assertTrue(probe.reachable)
            self.assertEqual(probe.protocol, "http")
            self.assertEqual(probe.status_code, 404)
        finally:
            server.shutdown()
            server.server_close()
        closed = probe_endpoint("127.0.0.1:1", timeout=0.2)
        self.assertFalse(closed.reachable)
        self.assertEqual(closed.protocol, "unreachable")


class TestTSecBenchSettingsDefaults(unittest.TestCase):
    def test_settings_public_dict_contains_no_secret(self) -> None:
        settings = TSecBenchSettings(base_url="http://x", benchmark_token="secret-value-123456")
        payload = settings.to_dict(include_secret=False)
        self.assertNotIn("secret-value-123456", json.dumps(payload))
        self.assertTrue(payload["has_token"])


if __name__ == "__main__":
    unittest.main()