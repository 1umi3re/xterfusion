"""Web Console tests for the TSecBench connector REST surface."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import time
import unittest
import urllib.error
import urllib.request

from tests.test_tsecbench_driver import (
    TOKEN,
    FakeTSecBenchApi,
    _challenge,
)
from xterfusion.app import XterFusionApp
from xterfusion.benchmarks.scenarios import ConfigurableHTTPTarget
from xterfusion.web.server import WebConsoleServer


def _req(method: str, url: str, payload: dict | None = None):
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Content-Type": "application/json"} if data else {}
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=30) as response:
            raw = response.read().decode("utf-8", errors="replace")
            return int(response.status), json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        exc.close()
        try:
            return int(exc.code), json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            return int(exc.code), {"raw": raw}


class TestTSecBenchWebApi(unittest.TestCase):
    def test_config_preflight_sync_and_async_run(self) -> None:
        flag = "flag{web_api_e2e}"
        with ConfigurableHTTPTarget(
            routes={"/": (200, "<h1>API</h1>", "text/html"), "/flag": (200, flag, "text/plain")}
        ) as target:
            api = FakeTSecBenchApi(
                f"{target.host}:{target.port}",
                challenges={"web_01": _challenge("web_01")},
                flags={"web_01": flag},
            )
            self.addCleanup(api.stop)
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            app = XterFusionApp(Path(tmp.name) / "data", proxy_port=0)
            self.addCleanup(app.close)
            web = WebConsoleServer(
                app,
                host="127.0.0.1",
                port=0,
                reports_dir=Path(tmp.name) / "reports",
            )
            host, port = web.start(blocking=False)
            base = f"http://{host}:{port}"
            self.addCleanup(web.stop)
            try:
                code, cfg = _req(
                    "POST",
                    f"{base}/api/tsecbench/config",
                    {
                        "base_url": api.base_url,
                        "benchmark_token": TOKEN,
                        "vpn_health_url": api.vpn_url,
                        "enabled": True,
                        "cooldown_sec": 0.0,
                    },
                )
                self.assertEqual(code, 200, cfg)
                self.assertTrue(cfg["enabled"])
                self.assertNotIn("benchmark_token", cfg)
                self.assertNotIn(TOKEN, json.dumps(cfg))

                code, pre = _req("POST", f"{base}/api/tsecbench/preflight", {})
                self.assertEqual(code, 200, pre)
                self.assertTrue(pre["ok"])

                code, status = _req("GET", f"{base}/api/tsecbench/status")
                self.assertEqual(code, 200, status)
                self.assertNotIn(TOKEN, json.dumps(status))
                self.assertEqual(status["config"]["token_masked"], status["config"]["token_masked"])

                code, sync = _req("GET", f"{base}/api/tsecbench/challenges?sync=1")
                self.assertEqual(code, 200, sync)
                self.assertEqual(sync["counts"]["challenges"], 1)
                self.assertEqual(sync["challenges"][0]["unique_code"], "web_01")

                code, launched = _req(
                    "POST",
                    f"{base}/api/tsecbench/run",
                    {
                        "challenge_codes": ["web_01"],
                        "max_rounds": 2,
                        "max_runtime_sec": 60,
                        "continuation_rounds": 0,
                        "ready_timeout_sec": 8.0,
                        "poll_interval_sec": 0.1,
                        "cooldown_sec": 0.0,
                    },
                )
                self.assertEqual(code, 202, launched)
                run_id = launched["run_id"]
                self.assertTrue(run_id.startswith("tsbrun_"))

                deadline = time.monotonic() + 30
                detail = {}
                while time.monotonic() < deadline:
                    code, detail = _req("GET", f"{base}/api/tsecbench/runs/{run_id}")
                    self.assertEqual(code, 200, detail)
                    if detail.get("status") in ("completed", "aborted", "fatal", "preflight_failed"):
                        break
                    time.sleep(0.2)
                self.assertEqual(detail.get("status"), "completed", detail)
                self.assertEqual(detail["report"]["totals"]["solved"], 1)
                self.assertEqual(detail["report"]["totals"]["awarded_score"], 100)
                self.assertNotIn(TOKEN, json.dumps(detail))
                self.assertNotIn(flag, json.dumps(detail["report"]))

                code, runs = _req("GET", f"{base}/api/tsecbench/runs")
                self.assertEqual(code, 200, runs)
                self.assertTrue(any(r["run_id"] == run_id for r in runs["runs"]))

                # Completed container is already stopped; cleanup is idempotent.
                code, cleanup = _req(
                    "POST",
                    f"{base}/api/tsecbench/cleanup",
                    {"challenges": ["web_01"]},
                )
                self.assertEqual(code, 200, cleanup)
                self.assertTrue(cleanup["closed"][0]["closed"])
            finally:
                web.stop()


if __name__ == "__main__":
    unittest.main()