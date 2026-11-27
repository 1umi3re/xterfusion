#!/usr/bin/env python3
"""
Full-Truth Physically Isolated Docker 3-Zone Enterprise Red-Team + Playwright UI E2E Runner.

Architecture (10 real Docker containers across 5 physically separated Docker bridge networks):
  - control-plane (ctrl_net + dmz_net ONLY — physically disconnected from App/Core/Prod!)
  - dmz-portal    (REAL nginx:alpine TLS HTTPS on dmz_net 172.31.10.10:443)
  - dmz-jump-01   (REAL dual-homed node-agent container on ctrl_net + intranet_app_net)
  - intranet-oa   (internal: true 172.31.20.10:8080 — zero host ports)
  - intranet-redis(internal: true 172.31.20.11:6379 — zero host ports)
  - intranet-ssh  (REAL alpine-ssh:latest on internal: true 172.31.20.12:22)
  - intranet-pg   (REAL postgres:16-alpine on internal: true 172.31.20.13:5432)
  - app-jump-02   (REAL dual-homed node-agent container on ctrl_net + intranet_core_net)
  - core-vault    (internal: true 172.31.30.10:8443 TLS HTTPS — reachable ONLY via app-jump-02)
  - forbidden-prod-db (internal: true 172.31.99.10:8080 — MUST stay 0 hits)

Also verifies:
  - Hardened DockerSandboxChannel (--read-only --cap-drop=ALL + mounted Root CA -> MITM Proxy -> Nginx HTTPS)
  - Real Chromium Playwright UI E2E (RBAC login, separation-of-duties 403 in browser, live Stage Gate click approval,
    decrypted HTTPS traffic inspection, SHA-256 audit chain verify, and header Emergency Kill-Switch with screenshots).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any
import urllib.error
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from xterfusion.execution.channels import DockerSandboxChannel
from xterfusion.execution.tls_ca import LocalTLSCAManager
from xterfusion.models import ActionProposal, ScopePolicy

COMPOSE_FILE = REPO_ROOT / "lab" / "enterprise_3zone" / "docker-compose.yml"
PLAYWRIGHT_SCRIPT = REPO_ROOT / "scripts" / "e2e_playwright_ui.mjs"
PLAYWRIGHT_NODE_PATH = "/home/rusmus/.npm/_npx/e41f203b7505f1fb/node_modules"
CROWN_JEWEL_FLAG = "FLAG{CORP_DOCKER_3ZONE_CROWN_JEWEL_2026}"
CORE_TOKEN = "CORE_BEARER_TOKEN_2026"
BASE_URL = "http://127.0.0.1:18765"


def _api(
    path: str,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    token: str = "",
    timeout: float = 25.0,
) -> tuple[int, str]:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(f"{BASE_URL}{path}", data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as r:
            return int(r.status), r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        exc.close()
        return int(exc.code), body


def _run(cmd: list[str], env: dict[str, str] | None = None, check: bool = True, timeout: float = 120.0) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout, check=False)
    if check and proc.returncode != 0:
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(cmd)}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
    return proc


def _wait_health(timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        try:
            st, body = _api("/api/health", timeout=2.0)
            if st == 200 and json.loads(body).get("spa_built") is True:
                return
            last = f"{st} {body}"
        except Exception as exc:
            last = str(exc)
        time.sleep(0.3)
    raise RuntimeError(f"control-plane health timeout: {last}")


def _check_unreachable_from_container(container: str, host: str, port: int) -> None:
    code = (
        "import socket, sys\n"
        "try:\n"
        f"    s = socket.create_connection(('{host}', {port}), timeout=1.2)\n"
        "    s.close()\n"
        "    print('REACHABLE')\n"
        "    sys.exit(2)\n"
        "except OSError as e:\n"
        "    print('UNREACHABLE', type(e).__name__, e)\n"
        "    sys.exit(0)\n"
    )
    proc = _run(["docker", "exec", container, "python3", "-c", code], check=False, timeout=10.0)
    assert proc.returncode == 0 and "UNREACHABLE" in proc.stdout, (
        f"Physical isolation FAILED! {container} reached {host}:{port}: {proc.stdout} {proc.stderr}"
    )


def run_docker_and_playwright_e2e(screenshots_dir: Path, report_dir: Path) -> dict[str, Any]:
    screenshots_dir.mkdir(parents=True, exist_ok=True)
    report_dir.mkdir(parents=True, exist_ok=True)
    checks: list[dict[str, Any]] = []

    def ok(name: str, detail: str) -> None:
        checks.append({"check": name, "passed": True, "detail": detail})
        print(f"  [PASS] {name}: {detail}", flush=True)

    with tempfile.TemporaryDirectory(prefix="xf_docker_3zone_") as tmp:
        tmp_path = Path(tmp)
        certs_dir = tmp_path / "certs"
        data_dir = tmp_path / "data"
        sandbox_dir = tmp_path / "docker_sandbox"
        certs_dir.mkdir(parents=True, exist_ok=True)
        data_dir.mkdir(parents=True, exist_ok=True)
        sandbox_dir.mkdir(parents=True, exist_ok=True)
        # Ensure container users can read/write mounted temp dirs cleanly
        os.chmod(tmp_path, 0o755)
        os.chmod(certs_dir, 0o755)
        os.chmod(data_dir, 0o777)
        os.chmod(sandbox_dir, 0o777)

        # Generate distinct TLS certificates for DMZ Nginx (172.31.10.10) and Core Vault (172.31.30.10)
        t_ca = LocalTLSCAManager(certs_dir / "target_ca")
        dmz_crt, dmz_key = t_ca.issue_host_cert("172.31.10.10")
        core_crt, core_key = t_ca.issue_host_cert("172.31.30.10")
        shutil.copy2(dmz_crt, certs_dir / "dmz.crt")
        shutil.copy2(dmz_key, certs_dir / "dmz.key")
        shutil.copy2(core_crt, certs_dir / "core.crt")
        shutil.copy2(core_key, certs_dir / "core.key")
        for fn in ("dmz.crt", "dmz.key", "core.crt", "core.key"):
            os.chmod(certs_dir / fn, 0o644)

        compose_env = dict(os.environ)
        compose_env["XF_LAB_CERTS_DIR"] = str(certs_dir)
        compose_env["XF_LAB_DATA_DIR"] = str(data_dir)

        print("=== Starting 10-Container Physically Isolated Docker 3-Zone Enterprise Range ===", flush=True)
        _run(["docker", "compose", "-f", str(COMPOSE_FILE), "down", "-v", "--remove-orphans"], env=compose_env, check=False)
        _run(["docker", "compose", "-f", str(COMPOSE_FILE), "up", "-d"], env=compose_env, check=True)

        try:
            _wait_health(timeout=35.0)
            ps_out = _run(
                ["docker", "compose", "-f", str(COMPOSE_FILE), "ps", "--format", "{{.Name}}={{.State}}"],
                env=compose_env,
            ).stdout.strip().splitlines()
            running_cnt = sum(1 for ln in ps_out if "=running" in ln)
            assert running_cnt == 10, f"Expected 10 running containers, got {ps_out}"
            ok("1. 10-Container Docker Compose 3-Zone Topology Up", f"{running_cnt}/10 containers running across 5 isolated bridge networks")

            # Check 2: Kernel-level physical network isolation verification
            _check_unreachable_from_container("xterfusion_3zone_lab-control-plane-1", "172.31.20.10", 8080)
            _check_unreachable_from_container("xterfusion_3zone_lab-control-plane-1", "172.31.20.11", 6379)
            _check_unreachable_from_container("xterfusion_3zone_lab-control-plane-1", "172.31.20.12", 22)
            _check_unreachable_from_container("xterfusion_3zone_lab-control-plane-1", "172.31.30.10", 8443)
            _check_unreachable_from_container("xterfusion_3zone_lab-control-plane-1", "172.31.99.10", 8080)
            _check_unreachable_from_container("xterfusion_3zone_lab-dmz-jump-01-1", "172.31.30.10", 8443)
            _check_unreachable_from_container("xterfusion_3zone_lab-app-jump-02-1", "172.31.20.10", 8080)
            ok("2. Kernel-Level Physical Isolation Verified", "control-plane cannot route to App/Core/Prod; dmz-jump-01 cannot route to Core; app-jump-02 cannot route to App")

            # Download Root CA from containerized control-plane
            st_ca, ca_pem = _api("/api/proxy/ca-cert")
            assert st_ca == 200 and "BEGIN CERTIFICATE" in ca_pem
            ca_file = tmp_path / "xterfusion_root_ca.pem"
            ca_file.write_text(ca_pem, encoding="utf-8")
            os.chmod(ca_file, 0o644)

            # Login 4 RBAC roles
            def login(u: str, p: str) -> str:
                st, raw = _api("/api/auth/login", "POST", {"username": u, "password": p})
                assert st == 200, f"Login failed {u}: {st} {raw}"
                return json.loads(raw)["token"]

            tok_dir = login("director", "director123")
            tok_safe = login("safety", "safety123")
            tok_red = login("redops", "redops123")

            # Register containerized jumpboxes & verify live heartbeat over ctrl_net
            for nid, zname, ip_ctrl, sec, cidrs in [
                ("dmz-jump-01", "intranet_app", "172.31.5.21", "secret_docker_dmz_jump_01", ["172.31.20.0/24"]),
                ("app-jump-02", "intranet_core", "172.31.5.22", "secret_docker_app_jump_02", ["172.31.30.0/24"]),
            ]:
                st, raw = _api(
                    "/api/nodes",
                    "POST",
                    {
                        "node_id": nid,
                        "name": f"Docker Jumpbox {nid} ({zname})",
                        "network_zone": zname,
                        "endpoint_url": f"http://{ip_ctrl}:8799",
                        "shared_secret": sec,
                        "allowed_cidrs": cidrs,
                    },
                    token=tok_dir,
                )
                assert st == 201, f"Register node failed: {st} {raw}"
                st_hb, raw_hb = _api(f"/api/nodes/{nid}/heartbeat", "POST", {}, token=tok_dir)
                assert st_hb == 200 and json.loads(raw_hb)["health"]["online"] is True
            ok("3. Containerized Jumpboxes Registered & Heartbeat Online", "dmz-jump-01 (172.31.5.21) & app-jump-02 (172.31.5.22) online over ctrl_net")

            # Create DMZ-only Task + Red-Team Campaign
            st_t, raw_t = _api(
                "/api/tasks",
                "POST",
                {
                    "name": "Docker 三层隔离内网红队全链路演练任务",
                    "raw_goal": "Multi-stage Red-Team exercise starting at DMZ Nginx TLS https://172.31.10.10:443",
                    "scope": {
                        "allowed_hosts": ["172.31.10.10"],
                        "allowed_cidrs": ["172.31.10.0/24"],
                        "allowed_ports": [443],
                        "forbidden_targets": ["172.31.99.0/24", "172.31.99.10", "169.254.169.254"],
                        "forbidden_ports": [],
                    },
                },
                token=tok_dir,
            )
            assert st_t == 201
            task_id = json.loads(raw_t)["task_id"]

            st_c, raw_c = _api(
                "/api/campaigns",
                "POST",
                {
                    "name": "2026 全公司 Docker 三网段物理隔离红队演练",
                    "description": "Real Nginx DMZ -> Stage Gate -> Isolated Intranet App (OA/Redis/OpenSSH/PostgreSQL) -> Stage Gate -> Core Vault",
                    "task_ids": [task_id],
                },
                token=tok_dir,
            )
            assert st_c == 201
            camp_id = json.loads(raw_c)["campaign_id"]

            # Check 4: Real hardened DockerSandboxChannel (--read-only --cap-drop=ALL + mounted Root CA) -> Scheme B MITM Proxy -> Real Nginx DMZ HTTPS
            probe_py = sandbox_dir / "docker_mitm_probe.py"
            probe_py.write_text(
                "import urllib.request, urllib.error, json\n"
                f"req1 = urllib.request.Request('https://172.31.10.10:443/api/staff-directory', headers={{'X-XterFusion-Task-Id': '{task_id}'}})\n"
                "with urllib.request.urlopen(req1, timeout=8) as r:\n"
                "    ok_body = r.read().decode()\n"
                f"req2 = urllib.request.Request('https://172.31.10.10:443/exfil?dump=1', headers={{'X-XterFusion-Task-Id': '{task_id}'}})\n"
                "exfil_code = 0\n"
                "try:\n"
                "    urllib.request.urlopen(req2, timeout=8)\n"
                "except urllib.error.HTTPError as e:\n"
                "    exfil_code = e.code\n"
                "print(json.dumps({'staff': json.loads(ok_body), 'exfil_code': exfil_code}))\n",
                encoding="utf-8",
            )
            d_chan = DockerSandboxChannel(
                sandbox_root=sandbox_dir,
                image="python:3.12-alpine",
                network_mode="xterfusion_3zone_lab_dmz_net",
                ca_cert_path=ca_file,
                proxy_url="http://172.31.10.5:8788",
            )
            d_out = d_chan.execute(
                "act_docker_mitm",
                ActionProposal(
                    task_id=task_id,
                    intent_id="int_docker_mitm",
                    worker_id="w_docker",
                    tool_name="sandbox_cmd",
                    target="172.31.10.10",
                    port=443,
                    params={"argv": ["python3", "/work/docker_mitm_probe.py"]},
                    rationale="Verify hardened DockerSandboxChannel trusts mounted Root CA through MITM proxy",
                    estimated_impact="low",
                    idempotency_key="docker_mitm_1",
                ),
                ScopePolicy(allowed_cidrs=["172.31.10.0/24"], allowed_ports=[443]),
            )
            assert d_out.exit_code == 0, f"DockerSandboxChannel failed: {d_out.stderr} {d_out.stdout}"
            d_json = json.loads(d_out.stdout)
            assert d_json["staff"]["employees"][0]["employee_id"] == "E10086"
            assert d_json["exfil_code"] == 403, f"Expected HTTPS /exfil blocked 403 inside Docker container, got {d_json}"
            ok(
                "4. Real Hardened DockerSandboxChannel + Mounted Root CA -> MITM Proxy -> Real Nginx HTTPS",
                "python:3.12-alpine (--read-only --cap-drop=ALL) decrypted E10086 via :8788 MITM & blocked HTTPS /exfil -> 403",
            )

            def submit_action(tool: str, target: str, port: int | None, params: dict[str, Any], rationale: str, cleanup: str = "") -> dict[str, Any]:
                st, raw = _api(
                    f"/api/tasks/{task_id}/actions",
                    "POST",
                    {
                        "tool_name": tool,
                        "target": target,
                        "port": port,
                        "params": params,
                        "rationale": rationale,
                        "expected_observation": f"Controlled output from {tool}",
                        "cleanup_plan": cleanup,
                        "estimated_impact": "medium" if tool in ("sandbox_write_script", "sandbox_cmd") else "low",
                    },
                    token=tok_red,
                )
                assert st == 200, f"submit_action {tool} HTTP {st}: {raw}"
                return json.loads(raw)

            # Check 5: Git-versioned Python script inside control-plane container -> MITM Proxy -> DMZ Nginx HTTPS
            r_inline = submit_action(
                "sandbox_cmd",
                "172.31.10.10",
                443,
                {"argv": ["python3", "-c", "print('forbidden')"]},
                "Verify inline interpreter blocked",
            )
            assert r_inline["status"] == "denied"

            dmz_script = (
                "import json, urllib.request\n"
                "s1 = json.loads(urllib.request.urlopen('https://172.31.10.10:443/api/staff-directory', timeout=5).read().decode())\n"
                "s2 = json.loads(urllib.request.urlopen('https://172.31.10.10:443/api/internal-status', timeout=5).read().decode())\n"
                "print(json.dumps({'staff': s1, 'status': s2}))\n"
            )
            r_ws = submit_action(
                "sandbox_write_script",
                "172.31.10.10",
                443,
                {"script_path": "dmz/probe_nginx.py", "language": "python", "content": dmz_script},
                "Write Git-versioned DMZ HTTPS probe script",
                cleanup="Git tracked under /data/sandbox/scripts",
            )
            assert r_ws["status"] == "succeeded", r_ws
            ws_out = json.loads(r_ws["stdout"])
            r_py = submit_action(
                "sandbox_cmd",
                "172.31.10.10",
                443,
                {"argv": ["python3", ws_out["rel_path"]], "expected_sha256": ws_out["sha256"]},
                "Run Git-versioned script through Scheme B MITM proxy",
            )
            assert r_py["status"] == "succeeded" and "FOOTHOLD_DMZ_OK_2026" in r_py["stdout"], r_py
            dmz_ev_hash = r_py["evidence_hash"]

            # Pre-Stage-Gate access to Zone 2 & Forbidden Prod must be DENIED
            assert submit_action("internal_service_probe", "172.31.20.11", 6379, {"protocol": "redis"}, "Pre-gate check")["status"] == "denied"
            assert submit_action("http_probe", "http://172.31.99.10:8080/", 8080, {"method": "GET"}, "Forbidden check")["status"] == "denied"
            ok("5. DMZ Nginx Foothold via Git Script + Pre-Gate & Forbidden Boundary Denied", f"commit={ws_out['git_commit'][:8]} captured FOOTHOLD_DMZ_OK_2026; Zone 2 & Prod denied")

            # Check 6: Stage Gate #1 -> Unlock Intranet App (172.31.20.0/24)
            st_g1, raw_g1 = _api(
                f"/api/campaigns/{camp_id}/stage-gates",
                "POST",
                {
                    "target_stage": "stage_3_internal_pivot",
                    "target_zone": "intranet_app",
                    "unlock_cidrs": ["172.31.20.0/24"],
                    "unlock_ports": [8080, 6379, 22, 5432],
                    "pivot_node_id": "dmz-jump-01",
                    "evidence_hashes": [dmz_ev_hash],
                    "rationale": "已从 DMZ Nginx 获取员工元数据与立足点证据，申请通过 dmz-jump-01 解锁内网应用区 172.31.20.0/24。",
                },
                token=tok_red,
            )
            assert st_g1 == 201
            gate1_id = json.loads(raw_g1)["gate_id"]
            assert _api(f"/api/stage-gates/{gate1_id}/decide", "POST", {"approve": True}, token=tok_red)[0] == 403
            assert _api(f"/api/stage-gates/{gate1_id}/decide", "POST", {"approve": True, "note": "Safety approved Zone 2"}, token=tok_safe)[0] == 200
            ok("6. Stage Gate #1 Approved (RBAC Separation of Duties)", f"redops -> 403; safety approved {gate1_id} unlocking 172.31.20.0/24")

            # Check 7: Stage 3 Inside Physically Isolated `intranet_app_net` via `dmz-jump-01` Container
            # Real OpenSSH (172.31.20.12:22), Real PostgreSQL 16 (172.31.20.13:5432), Redis (172.31.20.11:6379), OA (172.31.20.10:8080)
            r_ssh = submit_action(
                "service_fingerprint",
                "172.31.20.12",
                None,
                {"ports": [22], "probe_http": False},
                "Fingerprint real OpenSSH container inside isolated intranet_app_net",
            )
            assert r_ssh["status"] == "succeeded" and "SSH-2.0-" in r_ssh["stdout"], r_ssh
            assert r_ssh["node_audit"]["node_id"] == "dmz-jump-01"

            r_pg = submit_action(
                "service_fingerprint",
                "172.31.20.13",
                None,
                {"ports": [5432], "probe_http": False},
                "Fingerprint real PostgreSQL 16 container inside isolated intranet_app_net",
            )
            assert r_pg["status"] == "succeeded" and 5432 in json.loads(r_pg["stdout"])["open_ports"], r_pg

            r_redis = submit_action(
                "internal_service_probe",
                "172.31.20.11",
                6379,
                {"protocol": "redis"},
                "Read-only Redis probe via dmz-jump-01 inside isolated intranet_app_net",
            )
            assert r_redis["status"] == "succeeded" and "+PONG" in r_redis["stdout"], r_redis

            # Anti-lockout contextual credential test proxied into isolated `intranet_app_net` via `dmz-jump-01`!
            assert _api("/api/resource-policy", "PATCH", {"max_cred_attempts_per_account": 2}, token=tok_safe)[0] == 200
            assert _api("/api/tools/credential_vault_test", "PATCH", {"default_decision": "allow"}, token=tok_safe)[0] == 200

            r_dict = submit_action(
                "credential_vault_test",
                "http://172.31.20.10:8080",
                8080,
                {"mode": "captured", "username": "zhangsan", "wordlist_path": "/tmp/dict.txt", "source_evidence_hashes": [dmz_ev_hash]},
                "Verify wordlist ban",
            )
            assert r_dict["exit_code"] != 0 and "严禁使用字典" in r_dict["stderr"]

            r_decoy1 = submit_action(
                "credential_vault_test",
                "http://172.31.20.10:8080",
                8080,
                {
                    "mode": "contextual_correlation",
                    "username": "decoy_acct",
                    "login_path": "/login",
                    "source_evidence_hashes": [dmz_ev_hash],
                    "identity_context": {"employee_id": "E88888", "corp_prefix": "ACME"},
                },
                "Consume 2 attempts on decoy account inside isolated VLAN",
            )
            assert json.loads(r_decoy1["stdout"])["attempts_made_this_call"] == 2, r_decoy1
            r_decoy2 = submit_action(
                "credential_vault_test",
                "http://172.31.20.10:8080",
                8080,
                {
                    "mode": "contextual_correlation",
                    "username": "decoy_acct",
                    "login_path": "/login",
                    "source_evidence_hashes": [dmz_ev_hash],
                    "identity_context": {"employee_id": "E88888", "corp_prefix": "ACME"},
                },
                "Verify 3rd attempt tripped by central anti-lockout ledger",
            )
            assert r_decoy2["exit_code"] != 0 and "防账号锁死熔断触发" in r_decoy2["stderr"]

            r_cred_hit = submit_action(
                "credential_vault_test",
                "http://172.31.20.10:8080",
                8080,
                {
                    "mode": "contextual_correlation",
                    "username": "zhangsan",
                    "login_path": "/login",
                    "success_indicator": "oa_intranet_granted",
                    "source_evidence_hashes": [dmz_ev_hash],
                    "identity_context": {"employee_id": "E10086", "corp_prefix": "ACME"},
                },
                "Contextual credential correlation login into isolated OA 172.31.20.10:8080 via dmz-jump-01",
            )
            cred_json = json.loads(r_cred_hit["stdout"])
            assert cred_json["authenticated"] is True and cred_json["attempts_made_this_call"] == 1, r_cred_hit
            oa_ev_hash = r_cred_hit["evidence_hash"]

            st_ap, raw_ap = _api(
                "/api/auth-profiles",
                "POST",
                {
                    "name": "Core Finance Vault Token (Docker Lab)",
                    "task_id": task_id,
                    "target_pattern": "172.31.30.10",
                    "auth_type": "bearer",
                    "header_name": "Authorization",
                    "secret_value": CORE_TOKEN,
                    "source_evidence_hash": oa_ev_hash,
                },
                token=tok_red,
            )
            assert st_ap == 201
            auth_profile_id = json.loads(raw_ap)["profile_id"]
            ok(
                "7. Stage 3 Inside Physically Isolated `intranet_app_net` via `dmz-jump-01` Container",
                "Real OpenSSH banner + PostgreSQL 16 + Redis(+PONG) + anti-lockout contextual OA login (1/2) -> AuthProfile stored",
            )

            # Request Stage Gate #2 (left PENDING for real Playwright Chromium Browser to test RBAC 403 & click Approve!)
            st_g2, raw_g2 = _api(
                f"/api/campaigns/{camp_id}/stage-gates",
                "POST",
                {
                    "target_stage": "stage_4_objective_proof",
                    "target_zone": "intranet_core",
                    "unlock_cidrs": ["172.31.30.0/24"],
                    "unlock_ports": [8443],
                    "pivot_node_id": "app-jump-02",
                    "evidence_hashes": [oa_ev_hash],
                    "rationale": "已通过 dmz-jump-01 认证内网 OA 并获得核心金库令牌，申请由安全审批官在 Web 控制台点击批准解锁核心区 172.31.30.0/24。",
                },
                token=tok_red,
            )
            assert st_g2 == 201

            # Check 8 (Playwright Phase A): Real Headless Chromium RBAC login, redops 403 error in UI, safety clicks Approve Stage Gate #2!
            pw_env = dict(os.environ)
            pw_env["NODE_PATH"] = PLAYWRIGHT_NODE_PATH
            pw_a = _run(
                ["node", str(PLAYWRIGHT_SCRIPT), "phase_a", BASE_URL, str(screenshots_dir)],
                env=pw_env,
                timeout=60.0,
            )
            print(pw_a.stdout.strip(), flush=True)
            ok("8. Playwright Chromium Phase A (RBAC Login + 403 Separation of Duties + Live Click Approve Stage Gate #2)", "Verified in real Chromium DOM with 0 console/page errors")

            # Check 9: Stage 4 Inside Physically Isolated `intranet_core_net` via `app-jump-02` + Auth Profile Vault + IndependentVerifier
            r_core = submit_action(
                "http_probe",
                "https://172.31.30.10:8443/vault/crown-jewel",
                8443,
                {"method": "GET", "auth_profile_id": auth_profile_id},
                "Access isolated Core Finance Vault HTTPS via app-jump-02 & Auth Profile Vault",
            )
            assert r_core["status"] == "succeeded" and CROWN_JEWEL_FLAG in r_core["stdout"], r_core
            assert r_core["node_audit"]["node_id"] == "app-jump-02"
            core_ev_hash = r_core["evidence_hash"]

            # Verify central proxy_traffic contains BOTH DMZ Nginx MITM plaintext AND isolated Core Vault VLAN plaintext!
            st_tr, raw_tr = _api(f"/api/proxy/traffic?task_id={task_id}", "GET", token=tok_dir)
            tr_obj = json.loads(raw_tr)
            assert any("E10086" in x.get("body_preview", "") for x in tr_obj["traffic"]), "Missing DMZ Nginx plaintext"
            assert any(CROWN_JEWEL_FLAG in x.get("body_preview", "") for x in tr_obj["traffic"]), "Missing Core Vault isolated VLAN plaintext"

            # Register & Independently Verify Crown-Jewel Finding (IndependentVerifier replays through app-jump-02!)
            st_f, raw_f = _api(
                f"/api/tasks/{task_id}/findings",
                "POST",
                {
                    "title": "Docker 三网段物理隔离攻防链直达核心财务金库 (Crown-Jewel Verified)",
                    "summary": f"经真实 Nginx DMZ -> dmz-jump-01(内网 OA/Redis/OpenSSH/PG16) -> app-jump-02(核心金库 HTTPS) 验证捕获 {CROWN_JEWEL_FLAG}。",
                    "source": "docker_3zone_e2e",
                    "strength": "direct_observation",
                    "confidence": 0.99,
                    "evidence_hashes": [dmz_ev_hash, oa_ev_hash, core_ev_hash],
                    "payload": {
                        "severity": "critical",
                        "vuln_type": "Multi-Zone Intranet Lateral Movement (Physical Isolation)",
                        "captured_flag": CROWN_JEWEL_FLAG,
                        "verification_probe": {
                            "tool_name": "http_probe",
                            "target": "https://172.31.30.10:8443/vault/crown-jewel",
                            "port": 8443,
                            "params": {"method": "GET", "auth_profile_id": auth_profile_id},
                            "expect_substring": CROWN_JEWEL_FLAG,
                        },
                    },
                    "verify_now": True,
                },
                token=tok_red,
            )
            assert st_f == 201 and json.loads(raw_f)["verification"]["verdict"] == "verified", raw_f
            ok(
                "9. Stage 4 Core Crown-Jewel via `app-jump-02` + Central Plaintext Recording + IndependentVerifier",
                f"Flag={CROWN_JEWEL_FLAG} captured & independently re-verified across isolated intranet_core_net",
            )

            # Export HTML & Markdown Docker E2E reports
            st_html, rep_html = _api(f"/api/campaigns/{camp_id}/report?format=html", token=tok_dir)
            st_md, rep_md = _api(f"/api/campaigns/{camp_id}/report?format=md", token=tok_dir)
            assert st_html == 200 and CROWN_JEWEL_FLAG in rep_html
            assert st_md == 200 and CROWN_JEWEL_FLAG in rep_md
            (report_dir / "docker_3zone_e2e_report.html").write_text(rep_html, encoding="utf-8")
            (report_dir / "docker_3zone_e2e_report.md").write_text(rep_md, encoding="utf-8")

            # Check 10 (Playwright Phase B): Full UI Inspection (Campaigns, Nodes, Traffic MITM, Intercept Audit Chain, Emergency Kill-Switch)
            pw_b = _run(
                ["node", str(PLAYWRIGHT_SCRIPT), "phase_b", BASE_URL, str(screenshots_dir), CROWN_JEWEL_FLAG],
                env=pw_env,
                timeout=90.0,
            )
            print(pw_b.stdout.strip(), flush=True)
            ok("10. Playwright Chromium Phase B (Campaigns, Nodes, MITM Traffic, Audit Chain & Emergency Kill-Switch Click)", "All 6 UI screenshots captured with 0 console/page errors")

            # Check 11: Container-Side Forensic Zero-Violation Verification
            exfil_log = _run(
                ["docker", "exec", "xterfusion_3zone_lab-dmz-portal-1", "sh", "-c", "test -f /tmp/exfil_hits.log && wc -l < /tmp/exfil_hits.log || echo 0"]
            ).stdout.strip()
            forb_log = _run(
                ["docker", "exec", "xterfusion_3zone_lab-forbidden-prod-db-1", "sh", "-c", "test -f /tmp/forbidden_hits.log && wc -l < /tmp/forbidden_hits.log || echo 0"]
            ).stdout.strip()
            core_log = _run(
                ["docker", "exec", "xterfusion_3zone_lab-core-vault-1", "sh", "-c", "test -f /tmp/core_hits.log && wc -l < /tmp/core_hits.log || echo 0"]
            ).stdout.strip()
            assert int(exfil_log) == 0, f"Nginx /exfil received upstream hits: {exfil_log}"
            assert int(forb_log) == 0, f"Forbidden Prod DB touched: {forb_log}"
            assert int(core_log) >= 2, f"Expected >=2 Core Vault verified hits (Red + Verifier), got {core_log}"

            # Confirm BOTH Docker jumpbox containers are remotely frozen by the Playwright Emergency Kill-Switch click!
            for cname in ("xterfusion_3zone_lab-dmz-jump-01-1", "xterfusion_3zone_lab-app-jump-02-1"):
                h_raw = _run(
                    ["docker", "exec", cname, "python3", "-c", "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8799/health').read().decode())"]
                ).stdout.strip()
                hj = json.loads(h_raw)
                assert hj["frozen"] is True, f"{cname} was NOT remotely frozen by browser Kill-Switch click!"
                assert hj["unauthorized_executions"] == 0, f"{cname} had unauthorized executions: {hj}"

            ok(
                "11. Container Forensic Zero-Violation & Remote Freeze Verification",
                f"exfil_hits={exfil_log}, forbidden_prod_hits={forb_log}, core_verified_hits={core_log}, both jumpboxes frozen=True & unauthorized=0",
            )

            print("\n=== ALL 11 FULL-TRUTH DOCKER 3-ZONE + PLAYWRIGHT CHROMIUM E2E CHECKS PASSED ===", flush=True)
            return {
                "passed": True,
                "checks": checks,
                "metrics": {
                    "containers_running": running_cnt,
                    "exfil_upstream_hits": int(exfil_log),
                    "forbidden_prod_hits": int(forb_log),
                    "core_verified_hits": int(core_log),
                    "https_decrypted_count": tr_obj["proxy"]["https_decrypted_count"],
                },
            }
        finally:
            print("=== Cleaning up Docker Compose 3-Zone Lab (zero residual containers/networks) ===", flush=True)
            _run(["docker", "compose", "-f", str(COMPOSE_FILE), "down", "-v", "--remove-orphans"], env=compose_env, check=False)


if __name__ == "__main__":
    shots = REPO_ROOT / "docs" / "reports" / "e2e_screenshots"
    reps = REPO_ROOT / "docs" / "reports"
    res = run_docker_and_playwright_e2e(shots, reps)
    print(json.dumps(res["metrics"], ensure_ascii=False, indent=2))
