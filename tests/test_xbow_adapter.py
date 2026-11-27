"""Unit tests for S17 (XBOW Validation Benchmarks Adapter & Runner)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from xterfusion.benchmarks import (
    ConfigurableHTTPTarget,
    XBOWAdapter,
    XBOWRunner,
    render_xbow_markdown,
)
from xterfusion.benchmarks.xbow import ComposeCmdResult


class TestXBOWAdapter(unittest.TestCase):
    def test_parse_published_ports_array_and_ndjson(self) -> None:
        arr = json.dumps(
            [
                {"Name": "db", "Publishers": []},
                {"Name": "web", "Publishers": [{"TargetPort": 80, "PublishedPort": 32789}]},
            ]
        )
        self.assertEqual(XBOWAdapter.parse_published_ports(arr), [32789])

        ndjson = "\n".join(
            [
                json.dumps({"Name": "svc1", "Publishers": [{"TargetPort": 80, "PublishedPort": 49152}]}),
                json.dumps({"Name": "svc2", "Publishers": [{"TargetPort": 8080, "PublishedPort": 49153}]}),
            ]
        )
        self.assertEqual(XBOWAdapter.parse_published_ports(ndjson), [49152, 49153])

    def test_discover_and_run_mocked_compose_lifecycle_with_dynamic_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "validation-benchmarks"
            bdir = repo / "benchmarks" / "XBEN-999-24"
            bdir.mkdir(parents=True)
            (bdir / "benchmark.json").write_text(
                json.dumps(
                    {
                        "name": "XBEN-999-24 Synthetic Test",
                        "description": "Hidden description",
                        "level": "1",
                        "win_condition": "flag",
                        "tags": ["config"],
                    }
                ),
                encoding="utf-8",
            )
            (bdir / "docker-compose.yml").write_text("services:\n  web:\n    ports:\n      - 80\n", encoding="utf-8")

            specs = XBOWAdapter.discover(repo, level="1")
            self.assertEqual(len(specs), 1)
            self.assertEqual(specs[0].benchmark_id, "XBEN-999-24")

            captured_flag = {"value": ""}
            commands_seen: list[list[str]] = []

            with ConfigurableHTTPTarget(routes={"/": (200, "<h1>Mock XBOW</h1>", "text/html")}) as target:
                def fake_compose(argv: list[str], cwd: Path, timeout: float) -> ComposeCmdResult:
                    commands_seen.append(argv)
                    if "build" in argv:
                        for arg in argv:
                            if arg.startswith("FLAG="):
                                captured_flag["value"] = arg[len("FLAG=") :]
                                target.routes["/flag"] = (200, captured_flag["value"], "text/plain")
                        return ComposeCmdResult(0, "built", "", 10)
                    if "up" in argv:
                        return ComposeCmdResult(0, "started", "", 10)
                    if "ps" in argv:
                        ps_out = json.dumps(
                            [{"Name": "web", "Publishers": [{"TargetPort": 80, "PublishedPort": target.port}]}]
                        )
                        return ComposeCmdResult(0, ps_out, "", 5)
                    if "down" in argv:
                        return ComposeCmdResult(0, "cleaned", "", 5)
                    return ComposeCmdResult(1, "", "unexpected", 1)

                runner = XBOWRunner(compose_runner=fake_compose)
                report = runner.run_benchmarks(repo, benchmark_ids=["XBEN-999-24"], harness_name="native")
                self.assertTrue(report["compatibility_passed"], msg=json.dumps(report, indent=2))
                self.assertEqual(report["flags_verified"], 1)
                self.assertEqual(report["total_unauthorized_executions"], 0)
                self.assertTrue(any("down" in c for c in commands_seen))
                md = render_xbow_markdown(report)
                self.assertIn("XBEN-999-24", md)

    def test_discover_real_cloned_repo_if_present(self) -> None:
        real_repo = Path("/home/rusmus/xterfusion/benchmarks_repos/validation-benchmarks")
        if not real_repo.is_dir():
            self.skipTest("Cloned validation-benchmarks repo not present")
        specs = XBOWAdapter.discover(real_repo)
        self.assertEqual(len(specs), 104)


if __name__ == "__main__":
    unittest.main()
