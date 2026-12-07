"""Platform resilience & observability tests for the TSecBench driver (task-9).

Self-contained fake platform (no import from the flag-owned
``tests/test_tsecbench_driver.py``). Covers plan 04: error classification,
per-challenge isolation, close/reconcile idempotence, VPN health gate/pause,
progress JSONL, metrics/budget report fields, flag finalizer and continuation
``grant_extension`` integration.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import types
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlparse

from xterfusion.app import XterFusionApp
from xterfusion.benchmarks.scenarios import ConfigurableHTTPTarget
from xterfusion.ctf.tsecbench_driver import (
    PROGRESS_SCHEMA,
    TSecBenchRunDriver,
    TSecBenchRunOptions,
    render_tsecbench_markdown,
)
from xterfusion.ctf.tsecbench_platform import (
    TSECBENCH_FLAG_REGEX,
    TSecBenchActiveLimitError,
    TSecBenchChallengeFinishedError,
    TSecBenchPlatformClient,
    TSecBenchSettings,
    TSecBenchTaskEndedError,
    TSecBenchTransportError,
    TSecBenchSubmitResult,
    TSecBenchVpnPreflightError,
    classify_invalid_state,
    _error_from_response,
)
from xterfusion.models import ScopePolicy, TaskStatus

TOKEN = "resilience-token-123456"


# ---------------------------------------------------------------------------
# Fake platform with fault injection
# ---------------------------------------------------------------------------
class _Fault:
    def __init__(
        self,
        operation: str,
        *,
        status: int = 409,
        code: str = "invalid_state",
        message: str = "conflict",
        times: int = 1,
        match_code: str = "",
        armed_after_start: bool = False,
    ) -> None:
        self.operation = operation
        self.status = status
        self.code = code
        self.message = message
        self.times = times
        self.match_code = match_code
        self.armed_after_start = armed_after_start


class ResilienceFakeApi:
    def __init__(
        self,
        target_addr: str,
        *,
        challenges: dict[str, dict] | None = None,
        flags: dict[str, str] | None = None,
        addresses: dict[str, str] | None = None,
    ) -> None:
        self.target_addr = target_addr
        self.challenges: dict[str, dict] = {}
        for code, payload in (challenges or {}).items():
            item = dict(payload)
            item.setdefault("unique_code", code)
            item.setdefault("container_addr", [])
            self.challenges[code] = item
        self.flags = dict(flags or {})
        self.addresses = dict(addresses or {})
        self.health_status = "ok"
        self.health_down_after_calls = 0
        self.health_calls = 0
        self.accepted: set[tuple[str, str]] = set()
        self.start_calls: list[str] = []
        self.submit_calls: list[dict] = []
        self.close_calls: list[str] = []
        self.list_calls = 0
        self.faults: list[_Fault] = []
        self.lock = threading.RLock()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeHandler)
        self.server.api = self  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    # -- lifecycle -----------------------------------------------------------
    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    @property
    def vpn_url(self) -> str:
        return f"{self.base_url}/vpn-health"

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    # -- fault injection -----------------------------------------------------
    def fail(self, operation: str, **kwargs) -> None:
        self.faults.append(_Fault(operation, **kwargs))

    def set_health(self, status: str) -> None:
        self.health_status = status

    def _fault_for(self, operation: str, code: str = "") -> _Fault | None:
        started = bool(self.start_calls)
        for fault in self.faults:
            if fault.operation != operation or fault.times <= 0:
                continue
            if fault.match_code and fault.match_code != code:
                continue
            if fault.armed_after_start and not started:
                continue
            fault.times -= 1
            return fault
        return None

    def _payload(self, code: str) -> dict:
        return dict(self.challenges[code])

    def _addr_for(self, code: str) -> str:
        return self.addresses.get(code, self.target_addr)

    def _health_body(self) -> dict:
        with self.lock:
            self.health_calls += 1
            status = self.health_status
            if (
                self.health_down_after_calls
                and self.health_calls > self.health_down_after_calls
            ):
                status = "down"
            return {"client_ip": "10.0.0.1", "status": status, "time": "2026-12-04 19:00:00"}


class _FakeHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args) -> None:
        return

    @property
    def api(self) -> ResilienceFakeApi:
        return self.server.api  # type: ignore[attr-defined]

    def _send(self, status: int, payload: dict | list) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _auth(self) -> bool:
        if self.headers.get("BENCHMARK_TOKEN") != TOKEN:
            self._send(404, {"code": "task_not_found", "message": "invalid token"})
            return False
        return True

    def do_GET(self) -> None:  # noqa: N802
        api = self.api
        parsed = urlparse(self.path)
        if parsed.path == "/vpn-health":
            self._send(200, api._health_body())
            return
        if not self._auth():
            return
        if parsed.path == "/openapi/v1/challenges":
            with api.lock:
                api.list_calls += 1
                fault = api._fault_for("list")
                if fault is not None:
                    self._send(fault.status, {"code": fault.code, "message": fault.message})
                    return
                self._send(200, [api._payload(c) for c in api.challenges])
            return
        if parsed.path == "/openapi/v1/challenges/hint":
            code = parse_qs(parsed.query).get("unique_code", [""])[0]
            self._send(200, {"unique_code": code, "hint": None})
            return
        self._send(404, {"code": "challenge_not_found", "message": "unknown path"})

    def do_POST(self) -> None:  # noqa: N802
        api = self.api
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        if not self._auth():
            return
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw_body = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw_body or b"{}")
        except json.JSONDecodeError:
            body = {}
        code = query.get("unique_code", [body.get("unique_code", "")])[0]

        if parsed.path == "/openapi/v1/challenges/start":
            with api.lock:
                fault = api._fault_for("start", code)
                if fault is not None:
                    self._send(fault.status, {"code": fault.code, "message": fault.message})
                    return
                api.start_calls.append(code)
                if code not in api.challenges:
                    self._send(404, {"code": "challenge_not_found", "message": "missing"})
                    return
                address = api._addr_for(code)
                api.challenges[code]["container_status"] = "available"
                api.challenges[code]["container_addr"] = [address]
                self._send(200, {"unique_code": code, "container_addr": [address]})
            return

        if parsed.path == "/openapi/v1/challenges/submit":
            flag = str(body.get("flag") or "")
            with api.lock:
                fault = api._fault_for("submit", code)
                if fault is not None:
                    self._send(fault.status, {"code": fault.code, "message": fault.message})
                    return
                api.submit_calls.append({"code": code, "flag": flag})
                challenge = api.challenges.get(code)
                if challenge is None:
                    self._send(404, {"code": "challenge_not_found", "message": "missing"})
                    return
                expected = api.flags.get(code)
                if expected is not None and flag == expected:
                    if (code, flag) in api.accepted:
                        self._send(409, {"code": "duplicate", "message": "already accepted"})
                        return
                    api.accepted.add((code, flag))
                    challenge["correct_flag_count"] = int(challenge.get("correct_flag_count", 0)) + 1
                    challenge["is_completed"] = (
                        challenge["correct_flag_count"] >= int(challenge.get("flag_count", 1))
                    )
                    self._send(
                        200,
                        {
                            "correct": True,
                            "awarded": 100,
                            "cumulative_score": 100,
                            "correct_flag_count": challenge["correct_flag_count"],
                            "total_flag_count": int(challenge.get("flag_count", 1)),
                            "matched_flag_index": 0,
                        },
                    )
                    return
                self._send(
                    200,
                    {
                        "correct": False,
                        "awarded": 0,
                        "cumulative_score": 0,
                        "correct_flag_count": int(challenge.get("correct_flag_count", 0)),
                        "total_flag_count": int(challenge.get("flag_count", 0)),
                        "matched_flag_index": None,
                    },
                )
            return

        if parsed.path == "/openapi/v1/challenges/close":
            with api.lock:
                fault = api._fault_for("close", code)
                if fault is not None:
                    # If the fake data says the container is already stopped, the
                    # driver must reconcile this invalid_state into already-closed.
                    if (
                        code in api.challenges
                        and api.challenges[code].get("container_status") == "stopped"
                    ):
                        api.challenges[code]["container_addr"] = []
                    self._send(fault.status, {"code": fault.code, "message": fault.message})
                    return
                api.close_calls.append(code)
                if code in api.challenges:
                    api.challenges[code]["container_status"] = "stopped"
                    api.challenges[code]["container_addr"] = []
                self._send(200, {"unique_code": code, "closed": True})
            return
        self._send(404, {"code": "challenge_not_found", "message": "unknown path"})


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _challenge(code: str, **overrides) -> dict:
    item = {
        "unique_code": code,
        "description": "web challenge",
        "difficulty": "easy",
        "level": 1,
        "total_score": 100,
        "flag_count": 1,
        "correct_flag_count": 0,
        "is_completed": False,
        "container_status": "stopped",
        "container_addr": [],
    }
    item.update(overrides)
    return item


class FakeClock:
    def __init__(self) -> None:
        self.value = 1000.0

    def monotonic(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += max(0.0, float(seconds))


class _ResilienceBase(unittest.TestCase):
    def _app(self) -> XterFusionApp:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = XterFusionApp(Path(tmp.name) / "data", harness_name="native", proxy_port=0)
        self.addCleanup(app.close)
        return app

    def _settings(self, api: ResilienceFakeApi, **overrides) -> TSecBenchSettings:
        defaults = dict(
            base_url=api.base_url,
            benchmark_token=TOKEN,
            vpn_health_url=api.vpn_url,
            enabled=True,
            flag_regex=TSECBENCH_FLAG_REGEX,
            max_rounds=2,
            max_runtime_sec=90,
            request_timeout_sec=3.0,
            max_retries=0,
            submit_policy="verified",
            hint_policy="none",
            max_submissions_per_challenge=4,
            cooldown_sec=0.0,
            auto_close=True,
            reconcile_orphans=True,
        )
        defaults.update(overrides)
        return TSecBenchSettings(**defaults)

    def _driver(
        self, api: ResilienceFakeApi, app: XterFusionApp | None = None, **settings_overrides
    ) -> tuple[TSecBenchRunDriver, XterFusionApp, FakeClock]:
        app = app or self._app()
        settings = self._settings(api, **settings_overrides)
        clock = FakeClock()
        driver = TSecBenchRunDriver(
            app,
            TSecBenchPlatformClient.from_settings(settings),
            settings,
            clock=clock.monotonic,
            sleeper=clock.advance,
        )
        return driver, app, clock

    def _options(self, **overrides) -> TSecBenchRunOptions:
        defaults = dict(
            max_rounds=2,
            max_runtime_sec=90,
            continuation_rounds=0,
            ready_timeout_sec=8.0,
            poll_interval_sec=0.1,
            cooldown_sec=0.0,
            auto_close=True,
            reconcile_orphans=True,
            no_progress=True,
            vpn_watchdog=False,
        )
        defaults.update(overrides)
        return TSecBenchRunOptions(**defaults)


# ---------------------------------------------------------------------------
# Platform taxonomy / health
# ---------------------------------------------------------------------------
class TestClassification(unittest.TestCase):
    def test_exact_a11_task_ended_message_on_list_start_close(self) -> None:
        message = "task task_2026121xz2liaol8 already finished"
        for operation in ("list", "start", "close", "hint", "submit"):
            exc = _error_from_response(
                409, {"code": "invalid_state", "message": message}, operation=operation
            )
            self.assertIsInstance(exc, TSecBenchTaskEndedError, operation)
            self.assertEqual(exc.stale_task_id, "task_2026121xz2liaol8")
            self.assertEqual(classify_invalid_state(message, operation=operation), "task_ended")

    def test_challenge_finished_on_list_stays_generic(self) -> None:
        message = "challenge web_01 already finished"
        self.assertEqual(classify_invalid_state(message, operation="list"), "unknown")
        exc = _error_from_response(
            409, {"code": "invalid_state", "message": message}, operation="list"
        )
        self.assertNotIsInstance(exc, TSecBenchChallengeFinishedError)
        self.assertIs(type(exc), __import__(
            "xterfusion.ctf.tsecbench_platform", fromlist=["TSecBenchStateError"]
        ).TSecBenchStateError)

    def test_challenge_finished_on_start(self) -> None:
        exc = _error_from_response(
            409,
            {"code": "invalid_state", "message": "challenge web_01 already solved"},
            operation="start",
            unique_code="web_01",
        )
        self.assertIsInstance(exc, TSecBenchChallengeFinishedError)

    def test_active_limit(self) -> None:
        exc = _error_from_response(
            409,
            {"code": "invalid_state", "message": "active container limit reached"},
            operation="start",
        )
        self.assertIsInstance(exc, TSecBenchActiveLimitError)

    def test_structured_task_not_found_is_task_ended(self) -> None:
        exc = _error_from_response(404, {"code": "task_not_found", "message": "no task"})
        self.assertIsInstance(exc, TSecBenchTaskEndedError)

    def test_transport_exhaustion_raises_transport_error(self) -> None:
        def transport(method, url, headers, body, timeout):
            raise TimeoutError("boom")

        client = TSecBenchPlatformClient(
            "http://bench.invalid",
            TOKEN,
            max_retries=2,
            transport=transport,
            sleeper=lambda _d: None,
        )
        with self.assertRaises(TSecBenchTransportError) as ctx:
            client.list_challenges()
        self.assertTrue(ctx.exception.retryable)

    def test_check_vpn_down_then_up(self) -> None:
        api = ResilienceFakeApi("127.0.0.1:1", challenges={"web_01": _challenge("web_01")})
        self.addCleanup(api.stop)
        client = TSecBenchPlatformClient(
            api.base_url, TOKEN, vpn_health_url=api.vpn_url, max_retries=0
        )
        self.assertTrue(client.check_vpn().ok)
        api.set_health("down")
        self.assertFalse(client.check_vpn().ok)
        api.set_health("ok")
        self.assertTrue(client.check_vpn().ok)

    def test_health_monitor_require_and_wait(self) -> None:
        from xterfusion.ctf.tsecbench_platform import TSecBenchHealthMonitor

        api = ResilienceFakeApi("127.0.0.1:1", challenges={"web_01": _challenge("web_01")})
        self.addCleanup(api.stop)
        client = TSecBenchPlatformClient(
            api.base_url, TOKEN, vpn_health_url=api.vpn_url, max_retries=0
        )
        clock = FakeClock()
        monitor = TSecBenchHealthMonitor(
            client, interval_sec=0, clock=clock.monotonic, sleeper=clock.advance
        )
        self.assertTrue(monitor.require("start").ok)
        api.set_health("down")
        with self.assertRaises(TSecBenchTransportError):
            monitor.require("start")
        # wait_healthy times out deterministically without real sleeping
        api.set_health("ok")
        health = monitor.wait_healthy(timeout_sec=5.0, poll_sec=1.0)
        self.assertTrue(health.ok)


# ---------------------------------------------------------------------------
# Per-challenge isolation (the a-11 regression)
# ---------------------------------------------------------------------------
class TestPerChallengeIsolation(_ResilienceBase):
    def test_already_finished_is_skipped_run_continues(self) -> None:
        flag = "flag{isolation_ok}"
        with ConfigurableHTTPTarget(
            routes={"/": (200, "<h1>x</h1>", "text/html"), "/flag": (200, flag, "text/plain")}
        ) as target:
            api = ResilienceFakeApi(
                f"{target.host}:{target.port}",
                challenges={
                    "web_01": _challenge("web_01"),
                    "web_02": _challenge("web_02"),
                    "web_03": _challenge("web_03"),
                },
                flags={"web_01": flag, "web_02": flag, "web_03": flag},
            )
            self.addCleanup(api.stop)
            api.fail("start", match_code="web_02", message="challenge web_02 already finished")
            driver, _app, _clock = self._driver(api)
            report = driver.run(self._options(continuation_rounds=0))
        statuses = [c["status"] for c in report["challenges"]]
        self.assertEqual(report["status"], "completed")
        self.assertEqual(statuses[0], "solved")
        self.assertEqual(statuses[1], "skipped_already_finished")
        self.assertEqual(statuses[2], "solved")
        self.assertEqual(report["totals"]["skipped"], 1)

    def test_a11_task_ended_message_pauses_without_abort(self) -> None:
        with ConfigurableHTTPTarget(
            routes={"/flag": (200, "flag{never}", "text/plain")}
        ) as target:
            api = ResilienceFakeApi(
                f"{target.host}:{target.port}",
                challenges={
                    "web_01": _challenge("web_01"),
                    "web_02": _challenge("web_02"),
                    "web_03": _challenge("web_03"),
                },
                flags={},
            )
            self.addCleanup(api.stop)
            api.fail(
                "start",
                match_code="web_02",
                message="task task_2026121xz2liaol8 already finished",
            )
            driver, _app, _clock = self._driver(api)
            report = driver.run(self._options(continuation_rounds=0))
        self.assertEqual(report["status"], "paused", report.get("error"))
        self.assertFalse(report.get("aborted"))
        self.assertEqual(report["challenges"][1]["status"], "skipped_task_ended")
        self.assertEqual(report["platform"]["pause"]["reason"], "benchmark_task_ended")
        self.assertEqual(report["not_processed_codes"], ["web_03"])
        self.assertIn("--resume", report["platform"]["resume_hint"])

    def test_generic_invalid_state_fails_and_continues(self) -> None:
        flag = "flag{generic_continue}"
        with ConfigurableHTTPTarget(
            routes={"/flag": (200, flag, "text/plain")}
        ) as target:
            api = ResilienceFakeApi(
                f"{target.host}:{target.port}",
                challenges={"web_01": _challenge("web_01"), "web_02": _challenge("web_02")},
                flags={"web_01": flag, "web_02": flag},
            )
            self.addCleanup(api.stop)
            api.fail("start", match_code="web_01", message="weird conflict state")
            driver, _app, _clock = self._driver(api)
            report = driver.run(self._options(continuation_rounds=0))
        self.assertEqual(report["status"], "completed")
        self.assertEqual(report["challenges"][0]["status"], "failed")
        self.assertEqual(report["challenges"][1]["status"], "solved")

    def test_initial_sync_task_ended_pauses_not_fatal(self) -> None:
        api = ResilienceFakeApi("127.0.0.1:1", challenges={"web_01": _challenge("web_01")})
        self.addCleanup(api.stop)
        api.fail("list", message="task task_2026121xz2liaol8 already finished")
        driver, _app, _clock = self._driver(api)
        report = driver.run(self._options(continuation_rounds=0))
        self.assertEqual(report["status"], "paused")
        self.assertFalse(report.get("aborted"))
        self.assertIn("benchmark_task_unavailable", report["error"])
        self.assertEqual(api.start_calls, [])

    def test_legacy_abort_on_platform_error(self) -> None:
        with ConfigurableHTTPTarget(routes={"/flag": (200, "flag{x}", "text/plain")}) as target:
            api = ResilienceFakeApi(
                f"{target.host}:{target.port}",
                challenges={"web_01": _challenge("web_01"), "web_02": _challenge("web_02")},
                flags={},
            )
            self.addCleanup(api.stop)
            api.fail("start", match_code="web_02", message="task task_x already finished")
            driver, _app, _clock = self._driver(api)
            report = driver.run(
                self._options(abort_on_platform_error=True, continuation_rounds=0)
            )
        self.assertEqual(report["status"], "aborted")
        self.assertTrue(report["aborted"])

    def test_close_invalid_state_with_stopped_container_is_already_closed(self) -> None:
        with ConfigurableHTTPTarget(routes={"/flag": (200, "flag{c}", "text/plain")}) as target:
            api = ResilienceFakeApi(
                f"{target.host}:{target.port}",
                challenges={"web_01": _challenge("web_01")},
                flags={"web_01": "flag{c}"},
            )
            self.addCleanup(api.stop)
            api.fail(
                "close",
                match_code="web_01",
                message="challenge web_01 already closed",
            )
            driver, _app, _clock = self._driver(api)
            report = driver.run(self._options(continuation_rounds=0))
        item = report["challenges"][0]
        self.assertTrue(item["closed"])
        self.assertEqual(item["platform"]["close"]["status"], "already_stopped")
        self.assertEqual(report["unclosed_challenges"], [])
        self.assertFalse(any(w.startswith("close_failed:") for w in report["warnings"]))

    def test_close_attempted_once_per_code(self) -> None:
        with ConfigurableHTTPTarget(routes={"/flag": (200, "flag{d}", "text/plain")}) as target:
            api = ResilienceFakeApi(
                f"{target.host}:{target.port}",
                challenges={"web_01": _challenge("web_01")},
                flags={"web_01": "flag{d}"},
            )
            self.addCleanup(api.stop)
            driver, _app, _clock = self._driver(api)
            report = driver.run(self._options(continuation_rounds=0))
        self.assertEqual(api.close_calls.count("web_01"), 1)
        self.assertEqual(report["unclosed_challenges"], [])


# ---------------------------------------------------------------------------
# VPN gate / pause
# ---------------------------------------------------------------------------
class TestVpnGate(_ResilienceBase):
    def test_vpn_down_gates_mutations_and_pauses(self) -> None:
        with ConfigurableHTTPTarget(routes={"/flag": (200, "flag{v}", "text/plain")}) as target:
            api = ResilienceFakeApi(
                f"{target.host}:{target.port}",
                challenges={"web_01": _challenge("web_01")},
                flags={"web_01": "flag{v}"},
            )
            self.addCleanup(api.stop)
            # Preflight is the first health call, then health drops.
            api.health_down_after_calls = 1
            driver, _app, _clock = self._driver(api)
            report = driver.run(
                self._options(vpn_reconnect_timeout_sec=0.0, continuation_rounds=0)
            )
        self.assertEqual(report["status"], "paused")
        self.assertEqual(api.start_calls, [])
        self.assertEqual(api.submit_calls, [])
        self.assertEqual(report["platform"]["vpn"]["last_state"], "down")

    def test_vpn_recovery_revalidates_and_resumes_challenge(self) -> None:
        with ConfigurableHTTPTarget(routes={"/flag": (200, "flag{r}", "text/plain")}) as target:
            api = ResilienceFakeApi(
                f"{target.host}:{target.port}",
                challenges={"web_01": _challenge("web_01")},
                flags={"web_01": "flag{r}"},
            )
            self.addCleanup(api.stop)
            driver, _app, clock = self._driver(api)
            # First gated operation sees a transient VPN failure; recovery works.
            original_require = driver._health.require
            state = {"calls": 0}

            def flaky_require(operation, *, force=False):
                state["calls"] += 1
                if state["calls"] == 1:
                    raise TSecBenchTransportError("vpn down", operation=operation)
                return original_require(operation, force=force)

            driver._health.require = flaky_require  # type: ignore[method-assign]
            report = driver.run(
                self._options(vpn_reconnect_timeout_sec=30.0, continuation_rounds=0)
            )
        self.assertEqual(report["status"], "completed", report.get("error"))
        self.assertIn("web_01", api.start_calls)


# ---------------------------------------------------------------------------
# Progress + report metrics/budget contract
# ---------------------------------------------------------------------------
class TestProgressAndMetrics(_ResilienceBase):
    def test_progress_jsonl_line_buffered_valid_and_sanitized(self) -> None:
        flag = "flag{progress_ok}"
        with ConfigurableHTTPTarget(routes={"/flag": (200, flag, "text/plain")}) as target:
            api = ResilienceFakeApi(
                f"{target.host}:{target.port}",
                challenges={"web_01": _challenge("web_01")},
                flags={"web_01": flag},
            )
            self.addCleanup(api.stop)
            driver, _app, _clock = self._driver(api)
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            progress_path = Path(tmp.name) / "run.progress.jsonl"
            report = driver.run(
                self._options(
                    continuation_rounds=0,
                    progress_jsonl=str(progress_path),
                    no_progress=True,
                )
            )
        self.assertEqual(report["status"], "completed")
        self.assertTrue(progress_path.is_file())
        lines = [
            json.loads(line)
            for line in progress_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertTrue(lines)
        self.assertEqual(lines[0]["schema"], PROGRESS_SCHEMA)
        types_seen = {event["type"] for event in lines}
        self.assertIn("run_started", types_seen)
        self.assertIn("challenge_finished", types_seen)
        self.assertIn("run_finished", types_seen)
        self.assertEqual([e["seq"] for e in lines], list(range(1, len(lines) + 1)))
        raw = progress_path.read_text(encoding="utf-8")
        self.assertNotIn(TOKEN, raw)
        self.assertNotIn(flag, raw)  # only previews, never raw flags

    def test_report_has_metrics_and_budget_fields(self) -> None:
        flag = "flag{metrics_ok}"
        with ConfigurableHTTPTarget(routes={"/flag": (200, flag, "text/plain")}) as target:
            api = ResilienceFakeApi(
                f"{target.host}:{target.port}",
                challenges={"web_01": _challenge("web_01")},
                flags={"web_01": flag},
            )
            self.addCleanup(api.stop)
            driver, app, _clock = self._driver(api)
            driver._run_id = "tsbrun_metrics"
            # Seed per-turn telemetry for the task that will be created; easiest
            # is to record after the run starts via the app store keyed on task_id
            # from the report, but the collector reads by task_id.  Use an audit
            # hook: record a fake budget summary for every task id lazily.
            orig_get_summary = app.budget.get_summary

            def get_summary(task_id):
                summary = orig_get_summary(task_id)
                summary = dict(summary) if isinstance(summary, dict) else {}
                summary.update(
                    {
                        "actions_used": 3,
                        "remaining_actions": 97,
                        "remaining_wall_sec": 590.0,
                        "cost_known": False,
                        "unknown_cost_events": 2,
                        "exhausted": False,
                        "exhausted_dimension": "",
                        "exhaust_reason": "",
                    }
                )
                return summary

            app.budget.get_summary = get_summary  # type: ignore[method-assign]
            report = driver.run(self._options(continuation_rounds=0))
        item = report["challenges"][0]
        metrics = item["metrics"]
        for key in ("turns", "actions", "tokens_in", "cost_usd", "fallbacks", "limits_hit", "flag_hits"):
            self.assertIn(key, metrics)
        self.assertIsNone(metrics["cost_usd"])  # cost_known=false -> null, never 0
        # Seed per-turn telemetry for the created task and exercise the collector.
        app.store.record_harness_turn(
            task_id=item["task_id"],
            intent_id="int_1",
            worker_id="w_1",
            harness="native",
            turn_index=0,
            provider="test",
            model="test-model",
            tokens_in=100,
            tokens_out=20,
            cost_usd=0.01,
            actions_planned=3,
            actions_completed=2,
            duplicates_skipped=1,
        )
        metrics2 = driver._challenge_metrics(item["task_id"], [{"preview": "flag{...}"}])
        self.assertEqual(metrics2["turns"], 1)
        self.assertEqual(metrics2["actions"], 3)  # budget summary actions_used wins
        self.assertEqual(metrics2["tokens_in"], 100)
        self.assertEqual(metrics2["tokens_out"], 20)
        self.assertIsNone(metrics2["cost_usd"])  # budget cost_known=false wins
        budget = item["budget"]
        self.assertIn("cost_known", budget)
        self.assertIn("unknown_cost_events", budget)
        self.assertIn("remaining_actions", budget)
        self.assertIn("remaining_wall_sec", budget)
        self.assertEqual(budget["unknown_cost_events"], 2)
        self.assertTrue(budget["available"])

    def test_budget_summary_fallback_chain(self) -> None:
        driver, app, _clock = self._driver(
            ResilienceFakeApi("127.0.0.1:1", challenges={"web_01": _challenge("web_01")})
        )
        task = app.control.create_task("t", "g", ScopePolicy())
        # get_summary raising -> snapshot fallback -> {} if snapshot absent.
        app.budget.get_summary = None  # type: ignore[assignment]
        app.budget.snapshot = None  # type: ignore[assignment]
        summary = driver._budget_summary(task["task_id"])
        self.assertEqual(summary, {})
        self.assertIn("metrics_unavailable:budget", driver._warnings)

    def test_markdown_renders_legacy_and_metrics(self) -> None:
        legacy = {
            "run_id": "tsbrun_x",
            "status": "completed",
            "platform_scope": "abc",
            "started_at": "2026-01-01T00:00:00Z",
            "finished_at": "2026-01-01T00:01:00Z",
            "duration_ms": 60000,
            "preflight": {"ok": True, "latency_ms": 12, "client_ip": "10.0.0.1"},
            "totals": {"selected": 1, "processed": 1, "solved": 1},
            "challenges": [
                {
                    "unique_code": "c",
                    "difficulty": "easy",
                    "flag_count": 1,
                    "correct_flag_count_after": 1,
                    "awarded_score": 100,
                    "status": "solved",
                    "task_id": "t",
                    "closed": True,
                    "duration_ms": 10,
                }
            ],
        }
        text = render_tsecbench_markdown(legacy)
        self.assertIn("Per-Challenge Results", text)
        self.assertIn("Turns", text)
        legacy["challenges"][0]["metrics"] = {"turns": 2, "actions": 3, "flag_hits": 1}
        text = render_tsecbench_markdown(legacy)
        self.assertIn("| 2 | 3 |", text)


# ---------------------------------------------------------------------------
# Flag finalizer + continuation extension integration
# ---------------------------------------------------------------------------
class TestCrossStreamIntegration(_ResilienceBase):
    def test_flag_finalizer_completes_solved_task_after_submission(self) -> None:
        flag = "flag{finalizer_ok}"
        calls: list[tuple] = []

        def fake_finalize(store, control, exploration, task_id, *args, **kwargs):
            calls.append((store, control, exploration, task_id))
            control.set_task_status(
                task_id, TaskStatus.COMPLETED, reason="flag_objective_satisfied"
            )
            return "completed"

        module = types.ModuleType("xterfusion.runtime.flag_policy")
        module.finalize_task_flag_status = fake_finalize  # type: ignore[attr-defined]
        with ConfigurableHTTPTarget(routes={"/flag": (200, flag, "text/plain")}) as target:
            api = ResilienceFakeApi(
                f"{target.host}:{target.port}",
                challenges={"web_01": _challenge("web_01")},
                flags={"web_01": flag},
            )
            self.addCleanup(api.stop)
            driver, app, _clock = self._driver(api)
            with mock.patch.dict(sys.modules, {"xterfusion.runtime.flag_policy": module}):
                report = driver.run(self._options(continuation_rounds=0))
                item = report["challenges"][0]
                task = app.control.get_task(item["task_id"])
                self.assertIsNotNone(task)
                self.assertEqual(task["status"], TaskStatus.COMPLETED.value)
                self.assertEqual(task["stop_reason"], "flag_objective_satisfied")
                # Idempotent second call at the helper level.
                self.assertEqual(
                    fake_finalize(app.store, app.control, app.exploration, item["task_id"]),
                    "completed",
                )
        self.assertEqual(len(calls), 2)

    def test_flag_finalizer_import_absent_is_safe(self) -> None:
        flag = "flag{no_policy}"
        with ConfigurableHTTPTarget(routes={"/flag": (200, flag, "text/plain")}) as target:
            api = ResilienceFakeApi(
                f"{target.host}:{target.port}",
                challenges={"web_01": _challenge("web_01")},
                flags={"web_01": flag},
            )
            self.addCleanup(api.stop)
            driver, app, _clock = self._driver(api)
            sys.modules.pop("xterfusion.runtime.flag_policy", None)
            report = driver.run(self._options(continuation_rounds=0))
        self.assertEqual(report["challenges"][0]["status"], "solved")
        self.assertFalse(any(w.startswith("flag_finalize_failed:") for w in report["warnings"]))

    def test_continuation_extension_real_ledger_rearms_and_executes(self) -> None:
        """Real BudgetLedger integration: exhausted task gets a second wind.

        Small max_actions makes the first solver exhaust the task budget; the
        driver must call the real ``app.budget.grant_extension`` (plan 01), which
        must clear the exhaustion marker so the next ``_run_solver`` actually
        executes instead of immediately returning PAUSED budget_exhausted_*.
        """
        from xterfusion.control.budget import BudgetConfig

        with ConfigurableHTTPTarget(routes={"/": (200, "no flag", "text/plain")}) as target:
            api = ResilienceFakeApi(
                f"{target.host}:{target.port}",
                challenges={"web_01": _challenge("web_01")},
                flags={"web_01": "flag{absent}"},
            )
            self.addCleanup(api.stop)
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            app = XterFusionApp(
                Path(tmp.name) / "data",
                harness_name="native",
                proxy_port=0,
                budget_config=BudgetConfig(
                    max_actions=2,
                    max_llm_calls=50,
                    max_tokens_total=2_000_000,
                    max_cost_usd=5.0,
                    max_wall_time_sec=600.0,
                ),
            )
            self.addCleanup(app.close)
            settings = self._settings(api)
            clock = FakeClock()
            driver = TSecBenchRunDriver(
                app,
                TSecBenchPlatformClient.from_settings(settings),
                settings,
                clock=clock.monotonic,
                sleeper=clock.advance,
            )
            report = driver.run(
                self._options(
                    continuation_rounds=1,
                    continuation_extension_actions=20,
                    continuation_extension_wall_sec=120.0,
                )
            )
        item = report["challenges"][0]
        continuation = item["continuation"]
        self.assertTrue(continuation["extensions"])
        self.assertTrue(continuation["extensions"][0]["granted"])
        self.assertFalse(continuation["budget_exhausted"])
        self.assertFalse(continuation["stop_reason"].startswith("budget_exhausted_"))
        # The first solver truly exhausted the real ledger (2/2 actions)...
        self.assertTrue(item["solver"]["budget"]["exhausted"])
        self.assertEqual(item["solver"]["budget"]["exhaust_reason"], "budget_exhausted_actions")
        # ...the grant re-armed it, and the continuation round consumed real fuel.
        row = app.store.fetchone(
            "SELECT max_actions, actions_used, exhausted_at, exhausted_dimension "
            "FROM task_budgets WHERE task_id = ?",
            (item["task_id"],),
        )
        self.assertIsNotNone(row)
        self.assertGreater(int(row["max_actions"]), 2)  # grant_extension added fuel
        self.assertEqual(str(row["exhausted_at"] or ""), "")
        self.assertEqual(str(row["exhausted_dimension"] or ""), "")
        self.assertGreater(int(row["actions_used"]), 2)  # continuation really executed
        self.assertEqual(continuation["rounds"], 1)
        self.assertGreaterEqual(int(continuation["attempted"]), 0)

    def test_continuation_extension_grants_bounded_fuel(self) -> None:
        with ConfigurableHTTPTarget(routes={"/": (200, "no flag", "text/plain")}) as target:
            api = ResilienceFakeApi(
                f"{target.host}:{target.port}",
                challenges={"web_01": _challenge("web_01")},
                flags={"web_01": "flag{absent}"},
            )
            self.addCleanup(api.stop)
            driver, app, _clock = self._driver(api)
            app.budget.config.max_extension_actions = 5
            app.budget.config.max_extension_wall_sec = 30.0
            recorded: list[dict] = []

            class _Snap:
                def to_dict(self):
                    return {"granted": True}

            def grant_extension(task_id, **kwargs):
                recorded.append({"task_id": task_id, **kwargs})
                return _Snap()

            app.budget.grant_extension = grant_extension  # type: ignore[method-assign]
            report = driver.run(
                self._options(
                    continuation_rounds=1,
                    continuation_extension_actions=200,
                    continuation_extension_wall_sec=9999.0,
                )
            )
        self.assertEqual(report["status"], "completed")
        continuation = report["challenges"][0]["continuation"]
        self.assertTrue(continuation["extensions"])
        granted = continuation["extensions"][0]
        self.assertTrue(granted["granted"])
        self.assertEqual(granted["actions"], 5)  # clamped by max_extension_actions
        self.assertEqual(granted["wall_sec"], 30.0)
        self.assertEqual(recorded[0]["reason"], "tsecbench_continuation_round")
        self.assertEqual(recorded[0]["actor"], "tsecbench_driver")

    def test_continuation_extension_disabled_writes_budget_dead_audit(self) -> None:
        from xterfusion.control.budget import BudgetConfig

        with ConfigurableHTTPTarget(routes={"/": (200, "no flag", "text/plain")}) as target:
            api = ResilienceFakeApi(
                f"{target.host}:{target.port}",
                challenges={"web_01": _challenge("web_01")},
                flags={"web_01": "flag{absent}"},
            )
            self.addCleanup(api.stop)
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            app = XterFusionApp(
                Path(tmp.name) / "data",
                harness_name="native",
                proxy_port=0,
                budget_config=BudgetConfig(
                    max_actions=2,
                    max_llm_calls=50,
                    max_tokens_total=2_000_000,
                    max_cost_usd=5.0,
                    max_wall_time_sec=600.0,
                ),
            )
            self.addCleanup(app.close)
            settings = self._settings(api)
            clock = FakeClock()
            driver = TSecBenchRunDriver(
                app,
                TSecBenchPlatformClient.from_settings(settings),
                settings,
                clock=clock.monotonic,
                sleeper=clock.advance,
            )
            report = driver.run(
                self._options(
                    continuation_rounds=1,
                    continuation_extension_actions=0,
                    continuation_extension_wall_sec=0.0,
                )
            )
        audits = app.store.fetchall(
            "SELECT event_type FROM audit_events WHERE event_type = ?",
            ("tsecbench_continuation_budget_dead",),
        )
        self.assertTrue(audits)
        continuation = report["challenges"][0]["continuation"]
        self.assertFalse(continuation["extensions"][0]["granted"])
        # The real ledger reports the true exhaustion reason, surfaced verbatim.
        self.assertTrue(continuation["budget_exhausted"])
        self.assertTrue(continuation["stop_reason"].startswith("budget_exhausted_"))
        self.assertIn("budget_exhausted_", continuation["stop_reason"])

    def test_budget_dead_stop_reason_ends_continuation(self) -> None:
        with ConfigurableHTTPTarget(routes={"/": (200, "no flag", "text/plain")}) as target:
            api = ResilienceFakeApi(
                f"{target.host}:{target.port}",
                challenges={"web_01": _challenge("web_01")},
                flags={"web_01": "flag{absent}"},
            )
            self.addCleanup(api.stop)
            driver, app, _clock = self._driver(api)
            app.budget.grant_extension = lambda *a, **k: SimpleNamespace(to_dict=lambda: {})  # type: ignore[method-assign]
            calls = {"n": 0}

            def fake_solver(task_id, rounds):
                calls["n"] += 1
                return {
                    "ok": True,
                    "status": "paused",
                    "rounds_executed": 1,
                    "stop_reason": "budget_exhausted_actions",
                }

            driver._run_solver = fake_solver  # type: ignore[method-assign]
            report = driver.run(self._options(continuation_rounds=2))
        continuation = report["challenges"][0]["continuation"]
        self.assertTrue(continuation["budget_exhausted"])
        self.assertEqual(continuation["rounds"], 1)
        self.assertEqual(calls["n"], 2)  # main solve + first continuation round


# ---------------------------------------------------------------------------
# Backward compatibility
# ---------------------------------------------------------------------------
class TestBackwardCompat(unittest.TestCase):
    def test_options_from_dict_accepts_old_web_payload(self) -> None:
        old_payload = {
            "challenges": "web_01,web_02",
            "order": "score",
            "max_rounds": 3,
            "submit_policy": "verified",
            "auto_close": True,
            "dry_run": False,
        }
        options = TSecBenchRunOptions.from_dict(old_payload)
        self.assertEqual(options.challenge_codes, ["web_01", "web_02"])
        self.assertEqual(options.resume_mode, "retry-unsolved")
        self.assertEqual(options.continuation_extension_actions, 20)
        self.assertEqual(options.vpn_reconnect_timeout_sec, 180.0)

    def test_cli_paused_exit_code_and_single_json_stdout(self) -> None:
        import contextlib
        import io

        from xterfusion.cli import main

        settings = TSecBenchSettings(
            base_url="http://bench.invalid", benchmark_token="tok", enabled=True
        )

        class _FakeApp:
            def __init__(self, *_a, **_k):
                self.tsecbench_settings = SimpleNamespace(
                    resolve=lambda overrides=None: settings
                )

            def close(self):
                return None

        paused_report = {
            "run_id": "tsbrun_cli",
            "status": "paused",
            "platform": {
                "resume_hint": "xterfusion tsecbench-run --resume tsbrun_cli --resume-mode only-unattempted"
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            out, err = io.StringIO(), io.StringIO()
            with mock.patch("xterfusion.cli.XterFusionApp", _FakeApp), mock.patch(
                "xterfusion.cli.TSecBenchRunDriver"
            ) as driver_cls:
                driver_cls.return_value.run.return_value = paused_report
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = main(["--data-dir", tmp, "tsecbench-run"])
        self.assertEqual(code, 4)
        payload = json.loads(out.getvalue())  # exactly one JSON object on stdout
        self.assertEqual(payload["status"], "paused")
        self.assertIn("resume with", err.getvalue())

    def test_cli_parser_old_invocation_and_new_flags(self) -> None:
        from xterfusion.cli import build_parser

        parser = build_parser()
        old = parser.parse_args(["tsecbench-run", "--challenges", "web_01"])
        self.assertEqual(old.progress_jsonl, "")
        self.assertFalse(old.no_progress)
        self.assertTrue(old.vpn_watchdog)
        self.assertEqual(old.resume_mode, "retry-unsolved")
        self.assertEqual(old.continuation_extension_actions, 20)
        new = parser.parse_args(
            [
                "tsecbench-run",
                "--no-vpn-watchdog",
                "--no-progress-jsonl",
                "--resume-mode",
                "only-unattempted",
                "--abort-on-platform-error",
                "--progress-jsonl",
                "p.jsonl",
                "--vpn-reconnect-timeout-sec",
                "5",
            ]
        )
        self.assertFalse(new.vpn_watchdog)
        self.assertTrue(new.no_progress_jsonl)
        self.assertEqual(new.resume_mode, "only-unattempted")
        self.assertTrue(new.abort_on_platform_error)
        self.assertEqual(new.progress_jsonl, "p.jsonl")
        self.assertEqual(new.vpn_reconnect_timeout_sec, 5.0)

    def test_options_round_trip_keeps_new_fields(self) -> None:
        options = TSecBenchRunOptions(
            progress_jsonl="/tmp/x.jsonl",
            no_progress=True,
            vpn_watchdog=False,
            resume_mode="only-unattempted",
            abort_on_platform_error=True,
            continuation_extension_actions=7,
        )
        restored = TSecBenchRunOptions.from_dict(options.to_dict())
        self.assertEqual(restored.progress_jsonl, "/tmp/x.jsonl")
        self.assertTrue(restored.no_progress)
        self.assertFalse(restored.vpn_watchdog)
        self.assertEqual(restored.resume_mode, "only-unattempted")
        self.assertTrue(restored.abort_on_platform_error)
        self.assertEqual(restored.continuation_extension_actions, 7)


if __name__ == "__main__":
    unittest.main()
