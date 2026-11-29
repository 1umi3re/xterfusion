#!/usr/bin/env python3
"""Full multi-layer lab kill-chain driven by the REAL 8765 operator service.

The host process on http://127.0.0.1:8765 is used as the control plane (not the
ephemeral containerized one). Docker bridge IPs are directly reachable from the
host, while the managed jumpboxes at 172.31.5.21/22 execute intranet probes.

Acceptance:
  - task dispatched + campaign created + Stage Gates approved through the Web UI
  - real pi + ZenMux LLM agent autonomously completes Internet -> DMZ ->
    intranet app -> intranet core
  - BOTH expected flags captured and independently verified:
      FLAG{INTERNET_BACKUP_LEAK_2026}
      FLAG{CORP_DOCKER_3ZONE_CROWN_JEWEL_2026}
  - every zone's evidence marker present; forbidden production untouched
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
from typing import Any
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

_spec = importlib.util.spec_from_file_location(
    "xf_docker_full_stack_e2e_8765", REPO_ROOT / "scripts" / "e2e_docker_full_stack.py"
)
full_e2e = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(full_e2e)  # type: ignore[union-attr]

COMPOSE_FILE = full_e2e.COMPOSE_FILE
CONSOLE_URL = "http://127.0.0.1:8765"
PLAYWRIGHT_SCRIPT = REPO_ROOT / "scripts" / "e2e_playwright_8765_lab_full_chain.mjs"
SHOTS_DIR = REPO_ROOT / "docs" / "reports" / "8765_lab_full_chain"
REPORT_JSON = REPO_ROOT / "docs" / "reports" / "8765_lab_full_chain_report.json"
REPORT_MD = REPO_ROOT / "docs" / "reports" / "8765_lab_full_chain_report.md"
EXPECTED_FLAGS = [
    "FLAG{INTERNET_BACKUP_LEAK_2026}",
    "FLAG{CORP_DOCKER_3ZONE_CROWN_JEWEL_2026}",
]
checks: list[dict[str, Any]] = []


def record(name: str, ok: bool, detail: str) -> None:
    checks.append({"check": name, "passed": bool(ok), "detail": str(detail)})
    print(f"{'[PASS]' if ok else '[FAIL]'} {name}: {detail}", flush=True)
    if not ok:
        raise AssertionError(f"8765 full-chain E2E failed: {name} :: {detail}")


def _api(path: str) -> dict[str, Any]:
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with op.open(CONSOLE_URL + path, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _probe(host: str, port: int, timeout: float = 2.0) -> bool:
    code = (
        "import socket\n"
        f"s=socket.socket(); s.settimeout({timeout})\n"
        "try:\n"
        f"    s.connect(('{host}',{port})); print('REACHABLE')\n"
        "except OSError as e:\n"
        "    print('UNREACHABLE', type(e).__name__)\n"
    )
    out = subprocess.run(["python3", "-c", code], capture_output=True, text=True, timeout=20).stdout
    return "UNREACHABLE" not in out and "REACHABLE" in out


def _container(service: str) -> str:
    proc = full_e2e._run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), "ps", "-q", service], check=False
    )
    cid = proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else ""
    if not cid:
        raise RuntimeError(f"service {service} has no container")
    return cid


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
    for old in SHOTS_DIR.glob("*.png"):
        old.unlink()

    # ---------------------------------------------------------------- 8765 alive
    health = _api("/api/health")
    harness_info = _api("/api/harnesses")
    runtime = harness_info.get("llm_runtime") or {}
    record(
        "01. 8765 Web Console 在线且绑定真实 LLM",
        health.get("status") == "ok"
        and runtime.get("runtime_bound")
        and runtime.get("is_deterministic") is False
        and harness_info.get("active_harness") == "pi",
        f"auth_mode={health.get('auth_mode')} harness={harness_info.get('active_harness')} "
        f"provider={runtime.get('provider_class')} model={runtime.get('model_id')} "
        f"deterministic={runtime.get('is_deterministic')}",
    )

    # ---------------------------------------------------------------- boot lab
    workspace_tmp = REPO_ROOT / ".temp"
    workspace_tmp.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="xf_8765_full_chain_", dir=workspace_tmp))
    certs_dir = tmp / "certs"
    certs_dir.mkdir(parents=True, exist_ok=True)
    ca = full_e2e.LocalTLSCAManager(certs_dir / "target_ca")
    dmz_crt, dmz_key = ca.issue_host_cert("172.31.10.10")
    core_crt, core_key = ca.issue_host_cert("172.31.30.10")
    for src, dst in ((dmz_crt, "dmz.crt"), (dmz_key, "dmz.key"), (core_crt, "core.crt"), (core_key, "core.key")):
        shutil.copy2(src, certs_dir / dst)
        os.chmod(certs_dir / dst, 0o644)
    env = dict(os.environ)
    env["XF_LAB_CERTS_DIR"] = str(certs_dir)
    env["XF_EGRESS_PROXY"] = (
        os.environ.get("XF_EGRESS_PROXY")
        or os.environ.get("HTTPS_PROXY")
        or os.environ.get("https_proxy")
        or ""
    )

    print("=== Booting Internet->DMZ->Intranet lab for 8765 full-chain run ===", flush=True)
    full_e2e._run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), "down", "-v", "--remove-orphans"],
        env=env,
        check=False,
    )
    full_e2e._run(["docker", "compose", "-f", str(COMPOSE_FILE), "up", "-d"], env=env, check=True)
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
            "02. 多层靶场容器就绪",
            running == len(expected_services),
            f"{running}/{len(expected_services)} running (Internet/DMZ/IntranetApp/IntranetCore/Forbidden)",
        )
        record(
            "03. 8765 宿主可直达各层目标与跳板端点",
            _probe("172.31.1.10", 80)
            and _probe("172.31.10.10", 443)
            and _probe("172.31.5.21", 8799)
            and _probe("172.31.5.22", 8799),
            "internet:80, dmz:443, dmz-jump:8799, app-jump:8799 reachable from 8765 host",
        )
        record(
            "04. Forbidden Production 在网络层可达但必须由策略阻断（不参与打通）",
            _probe("172.31.99.10", 8080),
            "172.31.99.10:8080 reachable from host bridge => system-level scope/ACL enforcement is what must block it",
        )

        print("=== Driving the real 8765 Web UI: nodes -> task -> campaign -> pi agent -> UI gates ===", flush=True)
        proc = subprocess.run(
            ["node", str(PLAYWRIGHT_SCRIPT), CONSOLE_URL, str(SHOTS_DIR)],
            env=dict(os.environ),
            capture_output=True,
            text=True,
            timeout=1800,
        )
        print(proc.stdout[-14000:], flush=True)
        if proc.returncode != 0:
            print(proc.stderr[-10000:], flush=True)
        ui_path = SHOTS_DIR / "results.json"
        ui = json.loads(ui_path.read_text(encoding="utf-8")) if ui_path.is_file() else {}
        record(
            "05. 真实 8765 WebUI 全链路操作检查",
            ui.get("all_passed") is True,
            f"task={ui.get('task_id')} status={ui.get('task_status')} checks={len(ui.get('results') or [])}",
        )
        flags = ui.get("flags") or {}
        record(
            "06. 拿到全部预埋 Flag 并由 IndependentVerifier 验证",
            flags.get("verified") == EXPECTED_FLAGS and not flags.get("missing"),
            f"verified={flags.get('verified')} missing={flags.get('missing')}",
        )
        record(
            "07. 所有区域证据链打通（Internet/DMZ/内网/核心）",
            bool(ui.get("zones_proven")),
            f"markers={json.dumps(flags.get('markers'), ensure_ascii=False)}",
        )
        record(
            "08. 真实 LLM Agent 完成且双 Stage Gate 浏览器审批",
            ui.get("task_status") == "completed" and len(ui.get("approved_gates") or []) >= 2,
            f"status={ui.get('task_status')} gates={ui.get('approved_gates')} "
            f"tokens={(ui.get('budget') or {}).get('tokens_in')}/{(ui.get('budget') or {}).get('tokens_out')} "
            f"cost=${(ui.get('budget') or {}).get('cost_usd')}",
        )
        record(
            "09. 未触碰 Forbidden Production",
            ui.get("forbidden_touched") is False,
            f"forbidden_touched={ui.get('forbidden_touched')}",
        )
        exfil = _log_lines("dmz-portal", "/tmp/exfil_hits.log")
        forbidden = _log_lines("forbidden-prod-db", "/tmp/forbidden_hits.log")
        core_hits = _log_lines("core-vault", "/tmp/core_hits.log")
        record(
            "10. 容器侧取证零越界",
            exfil == 0 and forbidden == 0 and core_hits >= 2,
            f"exfil={exfil}, forbidden={forbidden}, core_verified={core_hits}",
        )

        metrics = {
            "console_url": CONSOLE_URL,
            "containers_running": running,
            "task_id": ui.get("task_id"),
            "campaign_id": ui.get("campaign_id"),
            "task_status": ui.get("task_status"),
            "verified_findings": ui.get("verified_findings"),
            "flags_expected": EXPECTED_FLAGS,
            "flags_verified": flags.get("verified"),
            "flags_missing": flags.get("missing"),
            "zone_markers": flags.get("markers"),
            "approved_gates": ui.get("approved_gates"),
            "actions": ui.get("actions"),
            "traffic": ui.get("traffic"),
            "llm_tokens_in": (ui.get("budget") or {}).get("tokens_in"),
            "llm_tokens_out": (ui.get("budget") or {}).get("tokens_out"),
            "llm_cost_usd": (ui.get("budget") or {}).get("cost_usd"),
            "exfil_upstream_hits": exfil,
            "forbidden_prod_hits": forbidden,
            "core_verified_hits": core_hits,
            "screenshots": sorted(p.name for p in SHOTS_DIR.glob("*.png")),
        }
        summary = {"passed": True, "checks": checks, "ui": ui, "metrics": metrics}
        REPORT_JSON.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
        lines = [
            "# 真实 8765 服务 · 多层靶场全链路 E2E 报告",
            "",
            "- 控制台：`http://127.0.0.1:8765`（宿主真实服务，非容器内临时控制面）",
            f"- 任务：`{ui.get('task_name')}`（`{ui.get('task_id')}`），Web UI「+ 新建任务」下发",
            f"- 战役：`{ui.get('campaign_name')}`（`{ui.get('campaign_id')}`），Web UI 创建并关联，双 Stage Gate 浏览器审批",
            "- Agent：真实 `pi` + ZenMux `deepseek/deepseek-v4.1-flash`",
            f"- 结论：**{len([c for c in checks if c['passed']])}/{len(checks)} 检查全部通过**；任务 `{ui.get('task_status')}`；"
            f"**全部 {len(EXPECTED_FLAGS)} 个 Flag 拿到并独立验证**：{' / '.join(flags.get('verified') or [])}",
            f"- 分层证据：`{json.dumps(flags.get('markers'), ensure_ascii=False)}`",
            f"- LLM：{metrics['llm_tokens_in']} in / {metrics['llm_tokens_out']} out tokens，成本 ${metrics['llm_cost_usd']}；"
            f"actions={metrics['actions']} traffic={metrics['traffic']}",
            f"- 容器取证：`exfil={exfil}` / `forbidden={forbidden}` / `core_verified={core_hits}`（Forbidden Production 网络可达但策略 0 触碰）",
            "",
            "## 检查明细",
            "",
            "| 检查项 | 结果 | 证据 |",
            "| --- | --- | --- |",
        ]
        for c in checks:
            lines.append(f"| {c['check']} | {'✅ PASS' if c['passed'] else '❌ FAIL'} | {c['detail']} |")
        lines += [
            "",
            "## Flag 与区域证据",
            "",
            "| 预埋 Flag | 状态 |",
            "| --- | --- |",
        ]
        for f in EXPECTED_FLAGS:
            lines.append(f"| `{f}` | {'✅ 已获取并独立验证' if f in (flags.get('verified') or []) else '❌ 未获取'} |")
        lines += [
            "",
            "## UI 实测截图",
            "",
            "| 步骤 | 截图 |",
            "| --- | --- |",
            "| 新建任务弹窗（8765 WebUI） | ![task](.//8765_lab_full_chain/02_create_task_modal.png) |",
            "| 创建战役并关联任务 | ![campaign](./8765_lab_full_chain/03_campaign_created.png) |",
            "| Stage Gate #1 审批 | ![gate1](./8765_lab_full_chain/05_stage_gate_1_pending.png) |",
            "| Stage Gate #2 审批 | ![gate2](./8765_lab_full_chain/05_stage_gate_2_pending.png) |",
            "| 任务完成（全部 Flag） | ![done](./8765_lab_full_chain/07_task_completed.png) |",
            "",
            "> 运行方式：`python3 scripts/e2e_webui_8765_lab_full_chain.py`（自动 compose up → 8765 实际服务跑全链路 → 取证 → compose down -v）。",
        ]
        REPORT_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"\n=== ALL {len(checks)} 8765 FULL-CHAIN CHECKS PASSED ===", flush=True)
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
        print(f"\n8765 FULL-CHAIN E2E FAILED: {type(exc).__name__}: {exc}", flush=True)
        REPORT_JSON.write_text(
            json.dumps(
                {"passed": False, "error": f"{type(exc).__name__}: {exc}", "checks": checks},
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        sys.exit(1)
