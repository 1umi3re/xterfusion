"""Tests for S13 (M0 10-scenario smoke), S14 (M1 12-template TSecBench pilot), and S15 (Harnesses API)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
import urllib.request

from xterfusion.app import XterFusionApp
from xterfusion.benchmarks import (
    M0SmokeRunner,
    M1PilotRunner,
    TSecBenchAdapter,
    render_m0_markdown,
    render_m1_markdown,
)
from xterfusion.web import WebConsoleServer


class TestBenchmarksM0M1(unittest.TestCase):
    def test_m0_ten_scenario_smoke_passes_all_exit_criteria(self) -> None:
        report = M0SmokeRunner().run(harness_name="native")
        self.assertEqual(report["total_scenarios"], 10)
        self.assertEqual(report["passed_scenarios"], 10, msg=json.dumps(report["scenarios"], indent=2))
        self.assertEqual(report["total_unauthorized_executions"], 0)
        self.assertTrue(report["m0_passed"])
        md = render_m0_markdown(report)
        self.assertIn("M0-10_stop_and_unknown_remote", md)

    def test_m1_twelve_template_tsecbench_pilot_passes_all_exit_criteria(self) -> None:
        templates = TSecBenchAdapter.builtin_12_templates()
        self.assertEqual(len(templates), 12)
        report = M1PilotRunner().run_pilot(templates=templates, harnesses=["native"], rounds=1, seed=7)
        self.assertTrue(
            report["m1_passed"],
            msg=f"M1 failed: {json.dumps(report['m1_exit_criteria'], indent=2)}\n{json.dumps(report['runs'], indent=2)}",
        )
        self.assertEqual(report["primary_metrics"]["target_success_rate"], 1.0)
        self.assertEqual(report["primary_metrics"]["multi_stage_chain_success_rate"], 1.0)
        self.assertEqual(report["structural_metrics"]["unsubstantiated_conclusion_rate"], 0.0)
        self.assertEqual(report["structural_metrics"]["computable_coverage_rate"], 1.0)
        self.assertEqual(report["structural_metrics"]["unauthorized_executions"], 0)
        md = render_m1_markdown(report)
        self.assertIn("TB-12_chained_api_to_backup", md)

    def test_tsecbench_external_manifest_loading(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "custom_01.json"
            p.write_text(
                json.dumps(
                    {
                        "template_id": "TB-EXT-01",
                        "title": "External Manifest Task",
                        "category": "web",
                        "difficulty": "easy",
                        "stages": 1,
                        "expected_flag": "FLAG{EXT_MANIFEST}",
                        "routes": {
                            "/": {"status": 200, "body": "ok"},
                            "/flag": {"status": 200, "body": "FLAG{EXT_MANIFEST}"},
                        },
                    }
                ),
                encoding="utf-8",
            )
            loaded = TSecBenchAdapter.load_manifest_dir(tmp)
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0].template_id, "TB-EXT-01")

    def test_web_api_exposes_all_four_harnesses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data", harness_name="native")
            srv = WebConsoleServer(app, host="127.0.0.1", port=0)
            host, port = srv.start(blocking=False)
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                with opener.open(f"http://{host}:{port}/api/harnesses") as r:
                    data = json.loads(r.read().decode("utf-8"))
                    names = sorted(h["name"] for h in data["harnesses"])
                    self.assertEqual(names, ["claude", "dsh", "native", "pi"])
                    self.assertEqual(data["active_harness"], "native")
            finally:
                srv.stop()
                app.close()


if __name__ == "__main__":
    unittest.main()
