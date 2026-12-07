#!/usr/bin/env python3
"""Run the real-scenario use-case suite and emit a feature-coverage report.

Examples::

    python3 scripts/run_usecase_suite.py                     # local real servers/processes
    python3 scripts/run_usecase_suite.py --browser           # + real Chromium UI/MCP
    python3 scripts/run_usecase_suite.py --docker --browser  # + real Docker adapters
    python3 scripts/run_usecase_suite.py --all --web-e2e     # full local gate
    python3 scripts/run_usecase_suite.py --enterprise        # + 12-container lab / CTF range

Reports are written to ``docs/reports/usecase_report.{json,md}``.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests.usecases.matrix import FEATURE_MATRIX  # noqa: E402


class RecordingResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.cases: dict[str, dict] = {}
        self._started: dict[str, float] = {}

    @staticmethod
    def case_id(test: unittest.TestCase) -> str:
        return f"{type(test).__module__}.{type(test).__name__}.{test._testMethodName}"

    def startTest(self, test: unittest.TestCase) -> None:  # noqa: N802
        self._started[self.case_id(test)] = time.monotonic()
        super().startTest(test)

    def _mark(self, test: unittest.TestCase, status: str, detail: str = "") -> None:
        cid = self.case_id(test)
        started = self._started.pop(cid, time.monotonic())
        self.cases[cid] = {
            "id": cid,
            "status": status,
            "detail": detail[:500],
            "duration_sec": round(time.monotonic() - started, 3),
        }

    def addSuccess(self, test):  # noqa: N802
        super().addSuccess(test)
        self._mark(test, "passed")

    def addFailure(self, test, err):  # noqa: N802
        super().addFailure(test, err)
        self._mark(test, "failed", self._exc_info_to_string(err, test))

    def addError(self, test, err):  # noqa: N802
        super().addError(test, err)
        self._mark(test, "error", self._exc_info_to_string(err, test))

    def addSkip(self, test, reason):  # noqa: N802
        super().addSkip(test, reason)
        self._mark(test, "skipped", reason)

    def addExpectedFailure(self, test, err):  # noqa: N802
        super().addExpectedFailure(test, err)
        self._mark(test, "expected_failure", self._exc_info_to_string(err, test))

    def addUnexpectedSuccess(self, test):  # noqa: N802
        super().addUnexpectedSuccess(test)
        self._mark(test, "unexpected_success")


def run_suite() -> tuple[unittest.TestResult, dict[str, dict]]:
    loader = unittest.defaultTestLoader
    suite = loader.discover(
        str(ROOT / "tests" / "usecases"), pattern="test_*.py", top_level_dir=str(ROOT)
    )
    runner = unittest.TextTestRunner(
        stream=sys.stdout, verbosity=2, resultclass=RecordingResult
    )
    result = runner.run(suite)
    return result, result.cases  # type: ignore[attr-defined]


def run_command(command: list[str], timeout: int = 1800) -> dict:
    started = time.monotonic()
    try:
        proc = subprocess.run(
            command,
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={**os.environ},
        )
        return {
            "command": " ".join(command),
            "exit_code": proc.returncode,
            "ok": proc.returncode == 0,
            "duration_sec": round(time.monotonic() - started, 2),
            "tail": (proc.stdout or proc.stderr)[-3000:],
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "command": " ".join(command),
            "exit_code": None,
            "ok": False,
            "duration_sec": round(time.monotonic() - started, 2),
            "tail": f"timeout after {exc.timeout}s",
        }


def build_report(cases: dict[str, dict], external_runs: list[dict], flags: dict) -> dict:
    matrix: list[dict] = []
    uncovered: list[dict] = []
    for row in FEATURE_MATRIX:
        test_ids = list(row.get("tests") or [])
        if not test_ids:
            matrix.append({**row, "coverage": "external", "statuses": []})
            continue
        statuses = [
            {"id": tid, "status": cases.get(tid, {}).get("status", "not_executed")}
            for tid in test_ids
        ]
        passed = [item for item in statuses if item["status"] == "passed"]
        skipped = [item for item in statuses if item["status"] == "skipped"]
        failed = [
            item for item in statuses if item["status"] in ("failed", "error")
        ]
        if failed:
            coverage = "failed"
        elif passed:
            coverage = "covered"
        elif skipped and len(skipped) == len(statuses):
            coverage = "skipped"
        else:
            coverage = "not_executed"
        entry = {**row, "coverage": coverage, "statuses": statuses}
        matrix.append(entry)
        if coverage in ("failed", "not_executed"):
            uncovered.append(entry)

    totals = {"passed": 0, "failed": 0, "error": 0, "skipped": 0}
    for case in cases.values():
        status = case["status"]
        if status in ("failed", "error"):
            totals[status] += 1
        elif status == "skipped":
            totals["skipped"] += 1
        else:
            totals["passed"] += 1
    covered = [row for row in matrix if row["coverage"] == "covered"]
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "flags": flags,
        "totals": {
            "cases": len(cases),
            **totals,
            "matrix_features": len(matrix),
            "matrix_covered": len(covered),
            "matrix_uncovered": len(uncovered),
        },
        "cases": sorted(cases.values(), key=lambda item: item["id"]),
        "matrix": matrix,
        "uncovered": uncovered,
        "external_runs": external_runs,
    }


def write_markdown(report: dict, path: Path) -> None:
    totals = report["totals"]
    lines = [
        "# 全域渗透测试 Agent — 真实场景用例报告",
        "",
        f"- 生成时间：{report['generated_at']}",
        f"- 环境开关：{json.dumps(report['flags'], ensure_ascii=False)}",
        f"- 用例：{totals['cases']}（通过 {totals['passed']} / 失败 {totals['failed']} / 错误 {totals['error']} / 跳过 {totals['skipped']}）",
        f"- 功能矩阵：{totals['matrix_features']} 项功能点，已真实覆盖 {totals['matrix_covered']}，未覆盖 {totals['matrix_uncovered']}",
        "",
        "## 功能矩阵",
        "",
        "| 领域 | 功能点 | 真实靶场场景 | 覆盖状态 |",
        "| --- | --- | --- | --- |",
    ]
    for row in report["matrix"]:
        lines.append(
            f"| {row['area']} | {row['feature']} | {row['real_scenario']} | {row['coverage']} |"
        )
    if report["uncovered"]:
        lines += ["", "## 未覆盖 / 失败", ""]
        for row in report["uncovered"]:
            lines.append(f"- [{row['coverage']}] {row['area']} / {row['feature']}")
    if report["external_runs"]:
        lines += ["", "## 外部真实靶场 / E2E", ""]
        for run in report["external_runs"]:
            lines.append(
                f"- `{run['command']}` → exit={run['exit_code']} ok={run['ok']} ({run['duration_sec']}s)"
            )
    failures = [c for c in report["cases"] if c["status"] in ("failed", "error")]
    if failures:
        lines += ["", "## 失败用例", ""]
        for case in failures:
            lines.append(f"- `{case['id']}`: {case['detail'].splitlines()[-1][:300]}")
    skipped = [c for c in report["cases"] if c["status"] == "skipped"]
    if skipped:
        lines += ["", "## 跳过用例（需显式门禁）", ""]
        for case in skipped:
            lines.append(f"- `{case['id']}`: {case['detail'][:200]}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run real-scenario use-case suite")
    parser.add_argument("--docker", action="store_true", help="enable real Docker adapter use cases")
    parser.add_argument("--browser", action="store_true", help="enable real Chromium use cases")
    parser.add_argument("--all", action="store_true", help="--docker + --browser")
    parser.add_argument("--enterprise", action="store_true", help="run 12-container lab and CTF range scripts")
    parser.add_argument(
        "--pentest-image",
        action="store_true",
        help="run complete xf-pentest image inventory + complete-image adapter use cases",
    )
    parser.add_argument(
        "--pentest-slim",
        action="store_true",
        help="run slim (基础版) xf-pentest:slim inventory + slim adapter use cases",
    )
    parser.add_argument("--web-e2e", action="store_true", help="run scripts/e2e_all_web_apis.py")
    parser.add_argument("--frontend-build", action="store_true", help="run pnpm --dir frontend build")
    parser.add_argument("--json", default=str(ROOT / "docs" / "reports" / "usecase_report.json"))
    parser.add_argument("--md", default=str(ROOT / "docs" / "reports" / "usecase_report.md"))
    args = parser.parse_args()

    if args.all:
        args.docker = args.browser = True
    flags = {
        "XF_USECASE_DOCKER": "1" if args.docker else "",
        "XF_USECASE_BROWSER": "1" if args.browser else "",
        "XF_USECASE_ENTERPRISE": "1" if args.enterprise else "",
        "XF_USECASE_PENTEST_IMAGE": "1" if args.pentest_image else "",
        "XF_USECASE_PENTEST_SLIM": "1" if args.pentest_slim else "",
    }
    for key, value in flags.items():
        if value:
            os.environ[key] = value
        else:
            os.environ.pop(key, None)

    started = time.monotonic()
    result, cases = run_suite()
    failures = bool(result.failures or result.errors)

    external_runs: list[dict] = []
    if args.web_e2e:
        external_runs.append(run_command([sys.executable, "scripts/e2e_all_web_apis.py"], timeout=900))
    if args.frontend_build:
        external_runs.append(run_command(["pnpm", "--dir", "frontend", "build"], timeout=600))
    if args.pentest_slim:
        os.environ["XF_TEST_PENTEST_SLIM_IMAGE"] = "1"
        external_runs.append(
            run_command(
                [sys.executable, "-m", "unittest", "tests.test_pentest_image_inventory"],
                timeout=600,
            )
        )
        external_runs.append(
            run_command(
                [sys.executable, "scripts/verify_pentest_image.py", "--image", "xf-pentest:slim", "--profile", "slim"],
                timeout=600,
            )
        )
    if args.pentest_image:
        os.environ["XF_TEST_PENTEST_IMAGE"] = "1"
        external_runs.append(
            run_command(
                [sys.executable, "-m", "unittest", "tests.test_pentest_image_inventory"],
                timeout=600,
            )
        )
        external_runs.append(
            run_command(
                [sys.executable, "scripts/verify_pentest_image.py", "--image", "xf-pentest:latest"],
                timeout=600,
            )
        )
    if args.enterprise:
        external_runs.append(
            run_command([sys.executable, "scripts/e2e_lab_topology_vulns.py"], timeout=3600)
        )
        external_runs.append(
            run_command([sys.executable, "scripts/e2e_docker_ctf_6categories.py"], timeout=3600)
        )
    if any(run["exit_code"] not in (0, None) for run in external_runs):
        failures = True

    report = build_report(cases, external_runs, flags)
    report["duration_sec"] = round(time.monotonic() - started, 2)
    Path(args.json).parent.mkdir(parents=True, exist_ok=True)
    Path(args.json).write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    write_markdown(report, Path(args.md))

    totals = report["totals"]
    print("\n=== USE-CASE SUMMARY ===")
    print(
        f"cases={totals['cases']} passed={totals['passed']} failed={totals['failed']} "
        f"errors={totals['error']} skipped={totals['skipped']}"
    )
    print(
        f"matrix={totals['matrix_features']} covered={totals['matrix_covered']} "
        f"uncovered={totals['matrix_uncovered']}"
    )
    if report["uncovered"]:
        print("uncovered/failed rows:")
        for row in report["uncovered"]:
            print(f"  - [{row['coverage']}] {row['area']} / {row['feature']}")
    for run in external_runs:
        print(f"external: {run['command']} -> exit={run['exit_code']} ok={run['ok']}")
    print(f"report: {args.md}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
