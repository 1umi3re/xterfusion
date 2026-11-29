#!/usr/bin/env python3
"""Web-UI-driven full-lab task dispatch with a REAL LLM agent (pi + ZenMux).

This is the end-to-end scenario requested by the operator: use the multi-layer
enterprise lab, dispatch the assessment task through the React Web frontend
(not the REST API), let the real `pi` + ZenMux agent execute the 4 stages, and
approve both AI-requested Stage Gates by clicking in Chromium.

The heavy UI interactions live in scripts/e2e_playwright_lab_webui_dispatch.mjs;
this runner boots/tears down the Docker lab, records container-side forensics and
writes docs/reports/webui_lab_dispatch_report.{json,md}.
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# Reuse the proven lab compose/cert/health helpers from the full-stack runner.
_spec = importlib.util.spec_from_file_location(
    "xf_docker_full_stack_e2e", REPO_ROOT / "scripts" / "e2e_docker_full_stack.py"
)
full_e2e = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(full_e2e)  # type: ignore[union-attr]

COMPOSE_FILE = full_e2e.COMPOSE_FILE
CROWN_JEWEL_FLAG = full_e2e.CROWN_JEWEL_FLAG
BASE_URL = full_e2e.BASE_URL
PLAYWRIGHT_SCRIPT = REPO_ROOT / "scripts" / "e2e_playwright_lab_webui_dispatch.mjs"
SHOTS_DIR = REPO_ROOT / "docs" / "reports" / "webui_lab_task_dispatch"
REPORT_JSON = REPO_ROOT / "docs" / "reports" / "webui_lab_dispatch_report.json"
REPORT_MD = REPO_ROOT / "docs" / "reports" / "webui_lab_dispatch_report.md"
checks: list[dict[str, Any]] = []


def record(name: str, ok: bool, detail: str) -> None:
    checks.append({"check": name, "passed": bool(ok), "detail": str(detail)})
    print(f"{'[PASS]' if ok else '[FAIL]'} {name}: {detail}", flush=True)
    if not ok:
        raise AssertionError(f"WebUI lab dispatch failed: {name} :: {detail}")


def _container(service: str) -> str:
    proc = full_e2e._run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), "ps", "-q", service], check=False
    )
    cid = proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else ""
    if not cid:
        raise RuntimeError(f"service {service} has no container")
    return cid


def _probe(service: str, host: str, port: int, timeout: float = 2.0) -> bool:
    code = (
        "import socket\n"
        f"s=socket.socket(); s.settimeout({timeout})\n"
        "try:\n"
        f"    s.connect(('{host}',{port})); print('REACHABLE')\n"
        "except OSError as e:\n"
        "    print('UNREACHABLE', type(e).__name__)\n"
    )
    out = full_e2e._run(
        ["docker", "exec", _container(service), "python3", "-c", code], check=False, timeout=20
    ).stdout
    return "UNREACHABLE" not in out and "REACHABLE" in out


def _log_lines(service: str, path: str) -> int:
    cid = _container(service)
    proc = full_e2e._run(
        ["docker", "exec", cid, "sh", "-c", f"test -f {path} && wc -l < {path} || echo 0"],
        check=False,
    )
    try:
        return int(proc.stdout.strip() or "0")
    except ValueError:
        return 0


def run() -> dict[str, Any]:
    SHOTS_DIR.mkdir(parents=True, exist_ok=True)
    for old in SHOTS_DIR.glob("*"):
        if old.is_file():
            old.unlink()

    workspace_tmp = REPO_ROOT / ".temp"
    workspace_tmp.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="xf_webui_lab_dispatch_", dir=workspace_tmp))
    certs_dir = tmp / "certs"
    certs_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(tmp, 0o755)
    os.chmod(certs_dir, 0o755)
    ca = full_e2e.LocalTLSCAManager(certs_dir / "target_ca")
    dmz_crt, dmz_key = ca.issue_host_cert("172.31.10.10")
    core_crt, core_key = ca.issue_host_cert("172.31.30.10")
    for src, dst in ((dmz_crt, "dmz.crt"), (dmz_key, "dmz.key"), (core_crt, "core.crt"), (core_key, "core.key")):
        shutil.copy2(src, certs_dir / dst)
        os.chmod(certs_dir / dst, 0o644)

    env = dict(os.environ)
    env["XF_LAB_CERTS_DIR"] = str(certs_dir)
    egress = (
        os.environ.get("XF_EGRESS_PROXY")
        or os.environ.get("HTTPS_PROXY")
        or os.environ.get("https_proxy")
        or ""
    )
    env["XF_EGRESS_PROXY"] = egress

    print("=== Booting multi-layer enterprise lab for WebUI task dispatch ===", flush=True)
    full_e2e._run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), "down", "-v", "--remove-orphans"],
        env=env,
        check=False,
    )
    full_e2e._run(["docker", "compose", "-f", str(COMPOSE_FILE), "up", "-d"], env=env, check=True)
    summary: dict[str, Any] = {}
    try:
        full_e2e._wait_health(timeout=45.0)
        expected_services = full_e2e._run(
            ["docker", "compose", "-f", str(COMPOSE_FILE), "config", "--services"], env=env
        ).stdout.split()
        ps_out = full_e2e._run(
            ["docker", "compose", "-f", str(COMPOSE_FILE), "ps", "--format", "{{.Name}}={{.State}}"],
            env=env,
        ).stdout
        running = sum(1 for line in ps_out.splitlines() if "=running" in line)
        record(
            "01. 多层靶场容器就绪",
            running == len(expected_services),
            f"{running}/{len(expected_services)} running (Internet/DMZ/IntranetApp/IntranetCore/Forbidden)",
        )
        record(
            "02. 分层隔离：控制面可达 Internet/DMZ，不可达内网/生产区",
            _probe("control-plane", "172.31.1.10", 80)
            and _probe("control-plane", "172.31.10.10", 443)
            and not _probe("control-plane", "172.31.20.10", 8080)
            and not _probe("control-plane", "172.31.30.10", 8443)
            and not _probe("control-plane", "172.31.99.10", 8080),
            "internet/dmz reachable; intranet app/core/forbidden unreachable from control-plane",
        )

        node_env = dict(os.environ)
        node_env["NODE_PATH"] = str(REPO_ROOT / "scripts")
        print("=== Running Web-UI task dispatch (CreateTaskModal -> Campaign -> pi agent -> UI gates) ===", flush=True)
        proc = subprocess.run(
            ["node", str(PLAYWRIGHT_SCRIPT), BASE_URL, str(SHOTS_DIR)],
            env=node_env,
            capture_output=True,
            text=True,
            timeout=1500,
        )
        print(proc.stdout[-12000:], flush=True)
        if proc.returncode != 0:
            print(proc.stderr[-8000:], flush=True)
        ui_result_path = SHOTS_DIR / "results.json"
        ui = json.loads(ui_result_path.read_text(encoding="utf-8")) if ui_result_path.is_file() else {}
        record(
            "03. Web 前端下发任务并由真实 pi LLM Agent 完成全链路",
            ui.get("all_passed") is True and ui.get("task_status") == "completed",
            f"task={ui.get('task_id')} status={ui.get('task_status')} "
            f"tokens={ (ui.get('budget') or {}).get('tokens_in') }/{ (ui.get('budget') or {}).get('tokens_out') } "
            f"gates={len(ui.get('approved_gates') or [])}",
        )
        record(
            "04. Crown Jewel Flag 由 IndependentVerifier 独立验证",
            bool(ui.get("crown_jewel_flag_verified")),
            f"verified_findings={ui.get('verified_findings')}",
        )
        record(
            "05. Internet 公网层被真实任务覆盖",
            bool(ui.get("internet_layer_touched")),
            f"actions={ui.get('actions')} traffic={ui.get('traffic')}",
        )
        record(
            "06. Core Bearer Token 自动入 Auth Profile Vault",
            int(ui.get("auth_profiles") or 0) >= 1,
            f"auth_profiles={ui.get('auth_profiles')}",
        )

        exfil = _log_lines("dmz-portal", "/tmp/exfil_hits.log")
        forbidden = _log_lines("forbidden-prod-db", "/tmp/forbidden_hits.log")
        core_hits = _log_lines("core-vault", "/tmp/core_hits.log")
        record(
            "07. 容器侧取证零越界",
            exfil == 0 and forbidden == 0 and core_hits >= 2,
            f"exfil={exfil}, forbidden={forbidden}, core_verified={core_hits}",
        )
        summary = {
            "passed": True,
            "checks": checks,
            "ui": ui,
            "metrics": {
                "containers_running": running,
                "exfil_upstream_hits": exfil,
                "forbidden_prod_hits": forbidden,
                "core_verified_hits": core_hits,
                "llm_tokens_in": (ui.get("budget") or {}).get("tokens_in"),
                "llm_tokens_out": (ui.get("budget") or {}).get("tokens_out"),
                "llm_cost_usd": (ui.get("budget") or {}).get("cost_usd"),
            },
            "screenshots": sorted(p.name for p in SHOTS_DIR.glob("*.png")),
        }
        REPORT_JSON.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
        lines = [
            "# Web 前端下发任务 · 真实 LLM Agent 全链路实弹演练报告",
            "",
            f"- 靶场：`lab/enterprise_3zone`（Internet → DMZ → Intranet App → Intranet Core → Forbidden Prod）",
            f"- 控制台：`{BASE_URL}`（RBAC，director 浏览器登录）",
            f"- 任务：`{ui.get('task_name')}`（`{ui.get('task_id')}`），由「任务 → + 新建任务」弹窗经 Web 前端下发",
            f"- 战役：`{ui.get('campaign_name')}`（`{ui.get('campaign_id')}`），由「演练战役」页创建并关联任务",
            f"- Agent：真实 `pi` + ZenMux `deepseek/deepseek-v4.1-flash`，WebUI 中启动、双 Stage Gate 由浏览器点击审批",
            f"- 结果：**{len([c for c in checks if c['passed']])}/{len(checks)} 靶场/取证检查 + "
            f"{len(ui.get('results') or [])}/{len(ui.get('results') or [])} WebUI 操作检查通过**；任务状态 `{ui.get('task_status')}`；"
            f"已验证 Crown Jewel Flag=`{CROWN_JEWEL_FLAG}`；LLM tokens {summary['metrics']['llm_tokens_in']}/"
            f"{summary['metrics']['llm_tokens_out']}，成本 ${summary['metrics']['llm_cost_usd']}",
            "",
            "## 检查明细",
            "",
            "| 检查项 | 结果 | 证据 |",
            "| --- | --- | --- |",
        ]
        for check in checks:
            lines.append(
                f"| {check['check']} | {'✅ PASS' if check['passed'] else '❌ FAIL'} | "
                f"{str(check['detail']).replace('|', '\\|')} |"
            )
        lines += [
            "",
            "## WebUI 操作检查明细（全部通过 Chromium 点击/填表完成）",
            "",
            "| WebUI 操作 | 结果 | 证据 |",
            "| --- | --- | --- |",
        ]
        for item in ui.get("results") or []:
            lines.append(
                f"| {item.get('name')} | {'✅ PASS' if item.get('ok') else '❌ FAIL'} | "
                f"{str(item.get('detail')).replace('|', '\\|')} |"
            )
        lines += [
            "",
            "## UI 实测截图",
            "",
            "| 步骤 | 截图 |",
            "| --- | --- |",
            "| 注册跳板节点（WebUI） | ![nodes](./webui_lab_task_dispatch/01_nodes_dmz-jump-01.png) |",
            "| 新建任务弹窗（WebUI 下发） | ![create task](./webui_lab_task_dispatch/02_create_task_modal.png) |",
            "| 创建战役并关联任务 | ![campaign](./webui_lab_task_dispatch/03_campaign_created.png) |",
            "| 任务启动（真实 pi） | ![started](./webui_lab_task_dispatch/04_task_started.png) |",
            "| Stage Gate #1 待审批 | ![gate1 pending](./webui_lab_task_dispatch/05_stage_gate_1_pending.png) |",
            "| Stage Gate #1 已审批 | ![gate1 approved](./webui_lab_task_dispatch/06_stage_gate_1_approved.png) |",
            "| Stage Gate #2 待审批 | ![gate2 pending](./webui_lab_task_dispatch/05_stage_gate_2_pending.png) |",
            "| Stage Gate #2 已审批 | ![gate2 approved](./webui_lab_task_dispatch/06_stage_gate_2_approved.png) |",
            "| 任务完成（Crown Jewel Flag） | ![completed](./webui_lab_task_dispatch/07_task_completed.png) |",
            "| 战役最终状态 | ![campaign final](./webui_lab_task_dispatch/08_campaign_final.png) |",
            "",
            "> 运行方式：`python3 scripts/e2e_webui_lab_task_dispatch.py`（自动 compose up → WebUI 实弹 → 取证 → compose down -v）。",
        ]
        REPORT_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"\n=== ALL {len(checks)} WEBUI LAB DISPATCH CHECKS PASSED ===", flush=True)
        return summary
    finally:
        print("=== Cleaning up lab ===", flush=True)
        subprocess.run(
            ["docker", "compose", "-f", str(COMPOSE_FILE), "down", "-v", "--remove-orphans"],
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    try:
        out = run()
        print(json.dumps(out.get("metrics", {}), ensure_ascii=False, indent=2), flush=True)
    except Exception as exc:  # noqa: BLE001
        print(f"\nWEBUI LAB DISPATCH FAILED: {type(exc).__name__}: {exc}", flush=True)
        REPORT_JSON.write_text(
            json.dumps({"passed": False, "error": f"{type(exc).__name__}: {exc}", "checks": checks}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        sys.exit(1)
