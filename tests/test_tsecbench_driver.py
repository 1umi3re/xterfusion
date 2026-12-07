"""Offline end-to-end tests for the live TSecBench run driver."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from urllib.parse import parse_qs, urlparse

from xterfusion.app import XterFusionApp
from xterfusion.benchmarks.scenarios import ConfigurableHTTPTarget
from xterfusion.ctf.tsecbench_driver import (
    TSecBenchRunDriver,
    TSecBenchRunOptions,
    render_tsecbench_markdown,
)
from xterfusion.ctf.tsecbench_platform import (
    TSECBENCH_FLAG_REGEX,
    TSecBenchDuplicateError,
    TSecBenchPlatformClient,
    TSecBenchSettings,
    TSecBenchSubmitResult,
    TSecBenchVpnPreflightError,
)
from xterfusion.models import ScopePolicy


TOKEN = "unit-test-token-123456"


class FakeTSecBenchApi:
    """Minimal but contract-faithful fake of the five TSecBench endpoints."""

    def __init__(
        self,
        target_addr: str,
        challenges: dict[str, dict] | None = None,
        flags: dict[str, str] | None = None,
        hint_text: str = "Try the /flag endpoint.",
        addresses: dict[str, str] | None = None,
        health_status: str = "ok",
    ) -> None:
        self.target_addr = target_addr
        self.addresses = dict(addresses or {})
        self.flags = dict(flags or {})
        self.hint_text = hint_text
        self.health_status = health_status
        self.lock = threading.RLock()
        self.challenges: dict[str, dict] = {}
        for code, payload in (challenges or {}).items():
            self.challenges[code] = dict(payload)
            self.challenges[code].setdefault("unique_code", code)
            self.challenges[code].setdefault("container_addr", [])
        self.accepted: set[str] = set()
        self.accepted_by_code: dict[str, list[str]] = {}
        self.start_calls: list[str] = []
        self.submit_calls: list[dict] = []
        self.close_calls: list[str] = []
        self.hint_calls: list[str] = []
        self.list_calls = 0
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeHandler)
        self.server.api = self  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    @property
    def vpn_url(self) -> str:
        return f"{self.base_url}/vpn-health"

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def _challenge_payload(self, code: str) -> dict:
        return dict(self.challenges[code])

    def _addr_for(self, code: str) -> str:
        return self.addresses.get(code, self.target_addr)

    def expected_flags(self, code: str) -> list[str]:
        """Accept either a single expected flag or a multi-flag list per challenge."""
        raw = self.flags.get(code)
        if raw is None:
            return []
        if isinstance(raw, list):
            return [str(value) for value in raw]
        return [str(raw)]


class _FakeHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args) -> None:
        return

    @property
    def api(self) -> FakeTSecBenchApi:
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
            self._send(
                200,
                {
                    "client_ip": "10.0.0.1",
                    "status": api.health_status,
                    "time": "2026-06-24 16:27:33",
                },
            )
            return
        if not self._auth():
            return
        if parsed.path == "/openapi/v1/challenges":
            with api.lock:
                api.list_calls += 1
                self._send(200, [api._challenge_payload(c) for c in api.challenges])
            return
        if parsed.path == "/openapi/v1/challenges/hint":
            query = parse_qs(parsed.query)
            code = query.get("unique_code", [""])[0]
            with api.lock:
                api.hint_calls.append(code)
                if code not in api.challenges:
                    self._send(404, {"code": "challenge_not_found", "message": "missing"})
                    return
                if api.challenges[code].get("is_completed"):
                    self._send(409, {"code": "invalid_state", "message": "already completed"})
                    return
            self._send(200, {"unique_code": code, "hint": api.hint_text})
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
                if code not in api.challenges:
                    self._send(404, {"code": "challenge_not_found", "message": "missing"})
                    return
                api.start_calls.append(code)
                address = api._addr_for(code)
                api.challenges[code]["container_status"] = "available"
                api.challenges[code]["container_addr"] = [address]
            self._send(200, {"unique_code": code, "container_addr": [address]})
            return

        if parsed.path == "/openapi/v1/challenges/submit":
            flag = str(body.get("flag") or "")
            with api.lock:
                api.submit_calls.append({"code": code, "flag": flag})
                challenge = api.challenges.get(code)
                if challenge is None:
                    self._send(404, {"code": "challenge_not_found", "message": "missing"})
                    return
                expected_flags = api.expected_flags(code)
                if flag in expected_flags:
                    if flag in api.accepted:
                        self._send(409, {"code": "duplicate", "message": "already accepted"})
                        return
                    api.accepted.add(flag)
                    accepted_for_code = api.accepted_by_code.setdefault(code, [])
                    accepted_for_code.append(flag)
                    challenge["correct_flag_count"] = len(accepted_for_code)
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
                            "matched_flag_index": expected_flags.index(flag),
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
                if code not in api.challenges:
                    self._send(404, {"code": "challenge_not_found", "message": "missing"})
                    return
                api.close_calls.append(code)
                api.challenges[code]["container_status"] = "stopped"
                api.challenges[code]["container_addr"] = []
            self._send(200, {"unique_code": code, "closed": True})
            return

        self._send(404, {"code": "challenge_not_found", "message": "unknown path"})


def _challenge(
    code: str,
    *,
    description: str = "web challenge",
    difficulty: str = "easy",
    level: int = 1,
    total_score: int = 100,
    flag_count: int = 1,
    correct_flag_count: int = 0,
    is_completed: bool = False,
    container_status: str = "stopped",
    container_addr: list[str] | None = None,
) -> dict:
    return {
        "unique_code": code,
        "description": description,
        "difficulty": difficulty,
        "level": level,
        "total_score": total_score,
        "flag_count": flag_count,
        "correct_flag_count": correct_flag_count,
        "is_completed": is_completed,
        "container_status": container_status,
        "container_addr": list(container_addr or []),
    }


class TSecBenchDriverTests(unittest.TestCase):
    def _settings(self, api: FakeTSecBenchApi, **overrides) -> TSecBenchSettings:
        defaults = dict(
            base_url=api.base_url,
            benchmark_token=TOKEN,
            vpn_health_url=api.vpn_url,
            enabled=True,
            flag_regex=TSECBENCH_FLAG_REGEX,
            max_rounds=3,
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

    def _app(self) -> XterFusionApp:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = XterFusionApp(Path(tmp.name) / "data", harness_name="native", proxy_port=0)
        self.addCleanup(app.close)
        return app

    def test_run_solves_submits_and_closes(self) -> None:
        flag = "flag{driver_e2e_ok}"
        with ConfigurableHTTPTarget(
            routes={
                "/": (200, "<h1>TSecBench</h1>", "text/html"),
                "/flag": (200, flag, "text/plain"),
            }
        ) as target:
            api = FakeTSecBenchApi(
                f"{target.host}:{target.port}",
                challenges={"web_01": _challenge("web_01")},
                flags={"web_01": flag},
            )
            self.addCleanup(api.stop)
            app = self._app()
            settings = self._settings(api)
            client = TSecBenchPlatformClient.from_settings(settings)
            driver = TSecBenchRunDriver(app, client, settings)
            report = driver.run(
                TSecBenchRunOptions(
                    max_rounds=3,
                    max_runtime_sec=90,
                    continuation_rounds=0,
                    ready_timeout_sec=8.0,
                    poll_interval_sec=0.1,
                    cooldown_sec=0.0,
                    auto_close=True,
                    reconcile_orphans=True,
                )
            )

        self.assertEqual(report["status"], "completed")
        self.assertEqual(report["totals"]["solved"], 1)
        self.assertEqual(report["totals"]["awarded_score"], 100)
        self.assertEqual(report["totals"]["correct_flag_count"], 1)
        self.assertEqual(api.start_calls, ["web_01"])
        self.assertEqual(len(api.submit_calls), 1)
        self.assertIn("web_01", api.close_calls)
        item = report["challenges"][0]
        self.assertEqual(item["status"], "solved")
        self.assertTrue(item["closed"])
        self.assertEqual(item["container_status"], "stopped")
        self.assertNotIn(flag, json.dumps(report))  # report stores previews/hashes only
        ledger = app.store.fetchall(
            "SELECT status FROM ctf_flag_submissions WHERE remote_challenge_id = ?",
            ("web_01",),
        )
        self.assertEqual([r["status"] for r in ledger], ["accepted"])
        task = app.control.get_task(item["task_id"])
        self.assertIsNotNone(task)
        self.assertTrue(task["parsed_goal"]["ctf_meta"]["flag_verified"])
        self.assertNotIn(TOKEN, json.dumps(report))

    def test_preflight_failure_writes_no_challenge_and_never_lists(self) -> None:
        calls: list[str] = []

        def transport(method, url, headers, body, timeout):
            calls.append(url)
            return 200, {"status": "down"}

        app = self._app()
        settings = TSecBenchSettings(
            base_url="http://bench.invalid",
            benchmark_token="token-x",
            vpn_health_url="http://10.0.100.58",
            enabled=True,
        )
        client = TSecBenchPlatformClient(
            settings.base_url,
            settings.benchmark_token,
            vpn_health_url=settings.vpn_health_url,
            max_retries=0,
            transport=transport,
            sleeper=lambda _d: None,
        )
        driver = TSecBenchRunDriver(app, client, settings)
        with self.assertRaises(TSecBenchVpnPreflightError):
            driver.run(TSecBenchRunOptions(max_runtime_sec=60))
        self.assertEqual(len(calls), 1)
        self.assertIn("10.0.100.58", calls[0])
        runs = app.store.fetchall("SELECT status, error FROM tsecbench_runs")
        self.assertEqual(runs[0]["status"], "preflight_failed")
        self.assertIn("VPN preflight failed", runs[0]["error"])
        self.assertEqual(app.store.fetchall("SELECT 1 FROM tsecbench_challenges"), [])

    def test_orphan_reconciliation_closes_unselected_started_range(self) -> None:
        flag = "flag{selected_only}"
        with ConfigurableHTTPTarget(routes={"/flag": (200, flag, "text/plain")}) as target:
            addr = f"{target.host}:{target.port}"
            api = FakeTSecBenchApi(
                addr,
                challenges={
                    "web_01": _challenge("web_01"),
                    "web_02": _challenge(
                        "web_02", container_status="available", container_addr=[addr]
                    ),
                },
                flags={"web_01": flag},
            )
            self.addCleanup(api.stop)
            app = self._app()
            settings = self._settings(api)
            driver = TSecBenchRunDriver(
                app, TSecBenchPlatformClient.from_settings(settings), settings
            )
            report = driver.run(
                TSecBenchRunOptions(
                    challenge_codes=["web_01"],
                    max_rounds=2,
                    max_runtime_sec=90,
                    continuation_rounds=0,
                    ready_timeout_sec=8.0,
                    poll_interval_sec=0.1,
                )
            )
        self.assertEqual(report["totals"]["solved"], 1)
        self.assertIn("web_02", api.close_calls)
        self.assertIn("web_01", api.close_calls)

    def test_unreachable_range_is_reported_and_closed(self) -> None:
        api = FakeTSecBenchApi(
            "127.0.0.1:1",
            challenges={"web_bad": _challenge("web_bad")},
            flags={"web_bad": "flag{never}"},
            addresses={"web_bad": "127.0.0.1:1"},
        )
        self.addCleanup(api.stop)
        app = self._app()
        settings = self._settings(api)
        driver = TSecBenchRunDriver(
            app, TSecBenchPlatformClient.from_settings(settings), settings
        )
        report = driver.run(
            TSecBenchRunOptions(
                max_rounds=1,
                max_runtime_sec=30,
                continuation_rounds=0,
                restart_attempts=0,
                ready_timeout_sec=0.4,
                poll_interval_sec=0.05,
            )
        )
        self.assertEqual(report["status"], "completed")
        item = report["challenges"][0]
        self.assertEqual(item["status"], "unreachable")
        self.assertTrue(item["closed"])
        self.assertEqual(api.submit_calls, [])
        self.assertIn("web_bad", api.close_calls)

    def test_hint_once_on_stall_is_used_once(self) -> None:
        with ConfigurableHTTPTarget(
            routes={"/": (200, "<h1>No flag here</h1>", "text/html")}
        ) as target:
            api = FakeTSecBenchApi(
                f"{target.host}:{target.port}",
                challenges={"web_hint": _challenge("web_hint")},
                flags={"web_hint": "flag{not_present}"},
                hint_text="Try /flag or /debug.",
            )
            self.addCleanup(api.stop)
            app = self._app()
            settings = self._settings(api, hint_policy="once_on_stall")
            driver = TSecBenchRunDriver(
                app, TSecBenchPlatformClient.from_settings(settings), settings
            )
            report = driver.run(
                TSecBenchRunOptions(
                    max_rounds=1,
                    max_runtime_sec=60,
                    continuation_rounds=1,
                    ready_timeout_sec=8.0,
                    poll_interval_sec=0.1,
                )
            )
        self.assertEqual(report["challenges"][0]["status"], "unsolved")
        self.assertEqual(len(api.hint_calls), 1)
        row = app.store.fetchone(
            "SELECT hint_used FROM tsecbench_challenges WHERE unique_code = ?",
            ("web_hint",),
        )
        self.assertEqual(int(row["hint_used"]), 1)
        self.assertEqual(api.submit_calls, [])

    def test_https_probe_is_classified_as_web_not_pwn(self) -> None:
        from xterfusion.ctf.tsecbench_platform import TSecBenchProtocolProbe

        driver = object.__new__(TSecBenchRunDriver)
        probe = TSecBenchProtocolProbe(True, "https", 404)
        inferred = driver._infer_category_and_connection(
            "10.0.164.32:8443",
            "请对目标企业业务管理平台进行安全测试与漏洞挖掘。",
            probe,
        )
        self.assertEqual(inferred["category"], "web")
        self.assertEqual(inferred["kind"], "http")
        self.assertEqual(inferred["connection_info"], "https://10.0.164.32:8443")

    def test_duplicate_and_rejected_flags_are_ledgered(self) -> None:
        app = self._app()
        settings = self._settings(
            SimpleNamespace(base_url="http://127.0.0.1:1", vpn_url="http://127.0.0.1:1/vpn-health")
        )

        class StubClient:
            def list_challenges(self):
                return [
                    type(
                        "C",
                        (),
                        {
                            "unique_code": "c",
                            "correct_flag_count": 0,
                            "flag_count": 1,
                            "is_completed": False,
                            "container_status": "stopped",
                            "container_addr": [],
                            "awarded_score": 0,
                            "total_score": 100,
                            "description": "",
                            "difficulty": "easy",
                            "level": 1,
                        },
                    )()
                ]

            def submit_flag(self, code, flag):
                if flag == "flag{duplicate}":
                    raise TSecBenchDuplicateError(
                        "already", status_code=409, code="duplicate"
                    )
                return TSecBenchSubmitResult(
                    correct=False,
                    awarded=0,
                    cumulative_score=0,
                    correct_flag_count=0,
                    total_flag_count=1,
                    matched_flag_index=None,
                )

        driver = TSecBenchRunDriver(app, StubClient(), settings)
        driver._run_id = "tsbrun_unit"
        driver._deadline = driver._clock() + 60
        task = app.control.create_task("ledger test", "test", ScopePolicy())
        candidates = [
            {"flag": "flag{duplicate}", "finding_id": "f1", "preview": "duplicate"},
            {"flag": "flag{wrong}", "finding_id": "f2", "preview": "wrong"},
        ]
        from xterfusion.ctf.tsecbench_platform import TSecBenchChallenge

        ch = TSecBenchChallenge(unique_code="c", flag_count=1, total_score=100)
        summary = driver._submit_candidates(ch, task["task_id"], candidates)
        self.assertEqual(summary["duplicates"], 1)
        self.assertEqual(summary["rejected"], 1)
        rows = app.store.fetchall(
            "SELECT flag_preview, status FROM ctf_flag_submissions ORDER BY rowid ASC"
        )
        statuses = [r["status"] for r in rows]
        self.assertIn("duplicate", statuses)
        self.assertIn("rejected", statuses)

    def test_markdown_rendering(self) -> None:
        report = {
            "run_id": "tsbrun_x",
            "status": "completed",
            "platform_scope": "abc",
            "started_at": "2026-01-01T00:00:00Z",
            "finished_at": "2026-01-01T00:01:00Z",
            "duration_ms": 60000,
            "preflight": {"ok": True, "latency_ms": 12, "client_ip": "10.0.0.1"},
            "totals": {
                "selected": 1,
                "processed": 1,
                "solved": 1,
                "partial": 0,
                "unsolved": 0,
                "correct_flag_count": 1,
                "flag_count": 1,
                "awarded_score": 100,
                "accepted_flags": 1,
                "rejected_flags": 0,
                "duplicate_flags": 0,
            },
            "challenges": [
                {
                    "unique_code": "web_01",
                    "category": "web",
                    "difficulty": "easy",
                    "correct_flag_count_after": 1,
                    "flag_count": 1,
                    "awarded_score": 100,
                    "status": "solved",
                    "task_id": "task_1",
                    "closed": True,
                    "duration_ms": 50,
                }
            ],
            "warnings": [],
        }
        md = render_tsecbench_markdown(report)
        self.assertIn("TSecBench Live Run Report", md)
        self.assertIn("web_01", md)
        self.assertIn("100", md)


    def test_multi_flag_challenge_continues_until_all_flags_submitted(self) -> None:
        """Plan-02 regression: one accepted flag must not stop a 2-flag challenge."""
        from xterfusion.harnesses.base import HarnessResult
        from xterfusion.models import (
            EvidenceMeta,
            EvidenceStrength,
            ExplorationNodeType,
            NodeStatus,
        )

        flags = ["flag{multi_one}", "flag{multi_two}"]
        with ConfigurableHTTPTarget(
            routes={
                "/": (200, "<h1>multi flag target</h1>", "text/html"),
            }
        ) as target:
            api = FakeTSecBenchApi(
                f"{target.host}:{target.port}",
                challenges={
                    "web_multi": _challenge("web_multi", flag_count=2, description="two flags")
                },
                flags={"web_multi": flags},
            )
            self.addCleanup(api.stop)
            app = self._app()

            class StubMultiFlagHarness:
                """Emits one not-yet-accepted flag as a verifiable finding per run."""

                name = "stub_multiflag"

                def probe_availability(self):
                    return SimpleNamespace(
                        name=self.name, available=True, mode="stub", to_dict=lambda: {}
                    )

                def execute_intent(self, ctx):
                    import hashlib

                    accepted = {
                        str(row.get("flag_sha256") or "")
                        for row in app.store.fetchall(
                            "SELECT flag_sha256, status FROM ctf_flag_submissions WHERE task_id = ?",
                            (ctx.task_id,),
                        )
                        if str(row.get("status") or "") in ("accepted", "duplicate")
                    }
                    pending_verified: list[str] = []
                    for node in app.exploration.list_nodes(
                        ctx.task_id, ExplorationNodeType.FINDING
                    ):
                        if getattr(node.status, "value", "") != NodeStatus.VERIFIED.value:
                            continue
                        captured = str((node.payload or {}).get("captured_flag") or "")
                        if captured and hashlib.sha256(captured.encode("utf-8")).hexdigest() not in accepted:
                            pending_verified.append(captured)
                    if pending_verified:
                        return HarnessResult(
                            harness_name=self.name,
                            intent_id=ctx.intent_id,
                            worker_id=ctx.worker_id,
                            fact_ids=[],
                            finding_ids=[],
                        )
                    remaining = [
                        flag
                        for flag in flags
                        if flag not in api.accepted_by_code.get("web_multi", [])
                    ]
                    if not remaining:
                        return HarnessResult(
                            harness_name=self.name,
                            intent_id=ctx.intent_id,
                            worker_id=ctx.worker_id,
                            fact_ids=[],
                            finding_ids=[],
                        )
                    flag = remaining[0]
                    ev_hash = app.evidence.put_text(
                        ctx.task_id, f"captured {flag}", source="stub_harness"
                    )
                    finding = app.exploration.add_node(
                        task_id=ctx.task_id,
                        node_type=ExplorationNodeType.FINDING,
                        title=f"Flag captured via stub harness ({ctx.intent_id})",
                        summary=f"Stub harness observed flag candidate for {ctx.task_id}.",
                        created_by=ctx.worker_id,
                        status=NodeStatus.CANDIDATE,
                        payload={
                            "intent_id": ctx.intent_id,
                            "captured_flag": flag,
                            "expected_substring": flag,
                        },
                        evidence=EvidenceMeta(
                            source="stub_harness",
                            strength=EvidenceStrength.DIRECT_OBSERVATION,
                            confidence=0.95,
                            invalidation_conditions="target changes",
                            evidence_hashes=[ev_hash],
                        ),
                    )
                    return HarnessResult(
                        harness_name=self.name,
                        intent_id=ctx.intent_id,
                        worker_id=ctx.worker_id,
                        fact_ids=[],
                        finding_ids=[finding.node_id],
                    )

            app.harnesses.register(StubMultiFlagHarness())
            settings = self._settings(api)
            client = TSecBenchPlatformClient.from_settings(settings)
            driver = TSecBenchRunDriver(app, client, settings)
            report = driver.run(
                TSecBenchRunOptions(
                    harness="stub_multiflag",
                    max_rounds=3,
                    max_runtime_sec=120,
                    continuation_rounds=2,
                    ready_timeout_sec=8.0,
                    poll_interval_sec=0.1,
                    cooldown_sec=0.0,
                    auto_close=True,
                    reconcile_orphans=True,
                )
            )

        self.assertEqual(report["status"], "completed")
        self.assertEqual(report["totals"]["solved"], 1)
        self.assertEqual(report["totals"]["correct_flag_count"], 2)
        self.assertEqual(report["totals"]["flag_count"], 2)
        item = report["challenges"][0]
        self.assertEqual(item["status"], "solved")
        self.assertEqual(item["correct_flag_count_after"], 2)
        self.assertGreaterEqual(int(item["continuation"]["rounds"]), 1)
        self.assertEqual(api.accepted_by_code.get("web_multi"), flags)
        self.assertEqual(len(api.submit_calls), 2)
        # Driver finalizer (plan 04 / task-9) must flip the local CTF task to COMPLETED.
        task = app.control.get_task(item["task_id"])
        self.assertEqual(task["status"], "completed")
        self.assertEqual(task["stop_reason"], "flag_objective_satisfied")
        for flag in flags:
            self.assertNotIn(flag, json.dumps(report))


if __name__ == "__main__":
    unittest.main()