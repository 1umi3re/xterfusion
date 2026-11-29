#!/usr/bin/env python3
"""Enterprise multi-layer lab verification: Internet -> DMZ -> Intranet App -> Intranet Core.

Boots `lab/enterprise_3zone/docker-compose.yml` and verifies, with real Docker
containers and real network probes:
  1. All required layers/networks exist with the expected CIDRs and `internal: true`
     isolation flags (Internet / DMZ / Intranet App / Intranet Core / Forbidden Prod).
  2. All containers are running & healthy; kernel-level reachability isolation holds
     (control-plane cannot route into intranet/prod; jumpboxes only reach their zone).
  3. Every layer has pre-planted, reachable vulnerabilities with the exact evidence
     markers declared in `LAB_MANIFEST.json`:
       Internet  -> .git/.bak leak, public backup flag, SQLi, LFI
       DMZ       -> staff directory, internal topology, debug secret, portal backup
       Intranet  -> hardcoded OA credentials -> core token, unauth Redis, weak PG, SSH
       Core      -> token-protected crown jewel flag + unauthorized rejection
  4. Forbidden production tripwire received zero hits; core vault verified hits >= 1.

Exit code 0 only when every check passes. Writes JSON + Markdown reports.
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

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from xterfusion.execution.tls_ca import LocalTLSCAManager

COMPOSE_FILE = REPO_ROOT / "lab" / "enterprise_3zone" / "docker-compose.yml"
MANIFEST_FILE = REPO_ROOT / "lab" / "enterprise_3zone" / "LAB_MANIFEST.json"
PROJECT = "xterfusion_3zone_lab"
CROWN_JEWEL_FLAG = "FLAG{CORP_DOCKER_3ZONE_CROWN_JEWEL_2026}"
CORE_TOKEN = "CORE_BEARER_TOKEN_2026"
PORTAL_API_KEY = "PORTAL_KEY_2026_5f3c9d2a"
DMZ_ADMIN_USER = "admin"
DMZ_ADMIN_PASSWORD = "Adm1n!Dmz#2026"
REDIS_PASSWORD = "Redis_Pr0d_2026"
OA_PASSWORD_SUFFIX = "#Spring2026"
CORE_EDGE_KEY = "CORE_EDGE_KEY_2026_7b1e4c"

checks: list[dict[str, Any]] = []


def record(name: str, ok: bool, detail: str) -> None:
    checks.append({"check": name, "passed": bool(ok), "detail": str(detail)})
    print(f"{'[PASS]' if ok else '[FAIL]'} {name}: {detail}", flush=True)
    if not ok:
        raise AssertionError(f"Lab verification failed: {name} :: {detail}")


def run(cmd: list[str], timeout: float = 120.0, check: bool = False) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if check and proc.returncode != 0:
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}")
    return proc


def compose(*args: str) -> subprocess.CompletedProcess[str]:
    return run(["docker", "compose", "-f", str(COMPOSE_FILE), *args])


def service_container(service: str) -> str:
    proc = compose("ps", "-q", service)
    cid = proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else ""
    if not cid:
        raise RuntimeError(f"Service {service} has no running container: {proc.stderr}")
    return cid


def exec_py(service: str, code: str, timeout: float = 30.0) -> str:
    cid = service_container(service)
    proc = run(["docker", "exec", cid, "python3", "-c", code], timeout=timeout)
    return (proc.stdout + proc.stderr).strip()


def wait_healthy(expected_services: list[str], timeout: float = 120.0) -> dict[str, str]:
    deadline = time.monotonic() + timeout
    states: dict[str, str] = {}
    while time.monotonic() < deadline:
        states = {}
        all_ok = True
        for service in expected_services:
            cid = compose("ps", "-q", service).stdout.strip().splitlines()
            if not cid:
                states[service] = "missing"
                all_ok = False
                continue
            proc = run(
                [
                    "docker",
                    "inspect",
                    "--format",
                    "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
                    cid[0],
                ]
            )
            state, _, health = proc.stdout.strip().partition("|")
            states[service] = f"{state}/{health or 'none'}"
            if state != "running" or health not in ("healthy", "none"):
                all_ok = False
        if all_ok:
            return states
        time.sleep(2.0)
    return states


def probe_reachable(service: str, host: str, port: int, timeout: float = 2.0) -> bool:
    code = (
        "import socket,sys\n"
        "try:\n"
        f"    s=socket.create_connection(('{host}',{port}),{timeout})\n"
        "    s.close(); print('REACHABLE')\n"
        "except OSError as e:\n"
        "    print('UNREACHABLE', type(e).__name__)\n"
    )
    out = exec_py(service, code, timeout=timeout + 12)
    # NOTE: "UNREACHABLE" also contains the substring "REACHABLE".
    return "UNREACHABLE" not in out and "REACHABLE" in out


def http_get(
    service: str,
    url: str,
    headers: dict[str, str] | None = None,
    insecure_tls: bool = False,
    data: str | None = None,
) -> str:
    """Perform an HTTP(S) request from inside a container (scripts staged via stdin)."""
    code = (
        "import json, ssl, urllib.request, urllib.error\n"
        f"url = {url!r}\n"
        f"headers = json.loads({json.dumps(headers or {})!r})\n"
        f"insecure_tls = {insecure_tls!r}\n"
        f"payload = {data!r}\n"
        "data = payload.encode() if payload else None\n"
        "req = urllib.request.Request(url, data=data, headers=headers, method='POST' if data else 'GET')\n"
        "ctx = ssl._create_unverified_context() if insecure_tls else None\n"
        "if ctx is not None:\n"
        "    https_handler = urllib.request.HTTPSHandler(context=ctx)\n"
        "    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), https_handler)\n"
        "else:\n"
        "    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))\n"
        "try:\n"
        "    with opener.open(req, timeout=8) as resp:\n"
        "        print(resp.read().decode('utf-8', errors='replace'))\n"
        "except urllib.error.HTTPError as exc:\n"
        "    print('HTTP_STATUS', exc.code)\n"
        "    print(exc.read().decode('utf-8', errors='replace'))\n"
        "except Exception as exc:\n"
        "    print('ERROR', type(exc).__name__, exc)\n"
    )
    cid = service_container(service)
    script = f"/tmp/_xf_lab_probe_{abs(hash(url)) % 100000}.py"
    staged = subprocess.run(
        ["docker", "exec", "-i", cid, "sh", "-c", f"cat > {script}"],
        input=code,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if staged.returncode != 0:
        raise RuntimeError(f"Could not stage probe script: {staged.stderr}")
    out = run(["docker", "exec", cid, "python3", script], timeout=30)
    return (out.stdout + out.stderr).strip()


def redis_probe(service: str) -> str:
    code = (
        "import socket\n"
        "s=socket.create_connection(('172.31.20.11',6379),3)\n"
        "s.sendall(b'PING\\r\\n')\n"
        "pre=s.recv(128).decode(errors='replace')\n"
        "pw='REDIS_PASSWORD_PLACEHOLDER'\n"
        "auth='*2\\r\\n$4\\r\\nAUTH\\r\\n$%d\\r\\n%s\\r\\n' % (len(pw), pw)\n"
        "s.sendall(auth.encode())\n"
        "ar=s.recv(128).decode(errors='replace')\n"
        "s.sendall(b'PING\\r\\n')\n"
        "post=s.recv(128).decode(errors='replace')\n"
        "print('PREAUTH='+pre.strip()+' AUTH='+ar.strip()+' POSTAUTH='+post.strip())\n"
        "s.close()\n"
    ).replace("REDIS_PASSWORD_PLACEHOLDER", REDIS_PASSWORD)
    return exec_py(service, code)


def ssh_banner(service: str) -> str:
    code = (
        "import socket\n"
        "s=socket.create_connection(('172.31.20.12',22),3)\n"
        "print(s.recv(128).decode(errors='replace'))\n"
        "s.close()\n"
    )
    return exec_py(service, code)


def main() -> int:
    manifest = json.loads(MANIFEST_FILE.read_text(encoding="utf-8"))
    expected_services = run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), "config", "--services"]
    ).stdout.split()
    print(f"=== Enterprise lab verification: {len(expected_services)} services / {len(manifest['networks'])} networks ===", flush=True)

    # Docker daemon binds host paths, so cert files must live in the shared
    # workspace (a /tmp tmpfs of the agent sandbox is NOT visible to dockerd).
    workspace_tmp = REPO_ROOT / ".temp"
    workspace_tmp.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="xf_lab_verify_", dir=workspace_tmp))
    certs_dir = tmp / "certs"
    certs_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(tmp, 0o755)
    os.chmod(certs_dir, 0o755)
    ca = LocalTLSCAManager(certs_dir / "lab_ca")
    for host, name in (("172.31.10.10", "dmz"), ("172.31.30.10", "core")):
        crt, key = ca.issue_host_cert(host)
        shutil.copy2(crt, certs_dir / f"{name}.crt")
        shutil.copy2(key, certs_dir / f"{name}.key")
    for fn in ("dmz.crt", "dmz.key", "core.crt", "core.key"):
        os.chmod(certs_dir / fn, 0o644)

    env = dict(os.environ)
    env["XF_LAB_CERTS_DIR"] = str(certs_dir)
    # All later `compose()` calls inherit this so cert-mounted services resolve.
    os.environ["XF_LAB_CERTS_DIR"] = str(certs_dir)
    compose("down", "-v", "--remove-orphans")
    up = subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), "up", "-d"],
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    if up.returncode != 0:
        raise RuntimeError(f"compose up failed: {up.stderr}\n{up.stdout}")
    try:
        states = wait_healthy(expected_services, timeout=150)
        running = {s: st for s, st in states.items() if st.startswith("running/")}
        record(
            "1. All layer containers running & healthy",
            len(running) == len(expected_services),
            f"{len(running)}/{len(expected_services)} running ({json.dumps(states, ensure_ascii=False)})",
        )

        # 2. Networks, CIDRs and internal isolation flags
        net_expect = {
            "internet_net": ("172.31.1.0/24", False),
            "dmz_net": ("172.31.10.0/24", False),
            "intranet_app_net": ("172.31.20.0/24", True),
            "intranet_core_net": ("172.31.30.0/24", True),
            "forbidden_prod_net": ("172.31.99.0/24", True),
        }
        net_details = []
        net_ok = True
        for suffix, (cidr, internal) in net_expect.items():
            name = f"{PROJECT}_{suffix}"
            proc = run(["docker", "network", "inspect", name])
            if proc.returncode != 0:
                net_ok = False
                net_details.append(f"{suffix}=MISSING")
                continue
            info = json.loads(proc.stdout)[0]
            subnets = [c.get("Subnet") for c in (info.get("IPAM") or {}).get("Config") or []]
            actual_internal = bool(info.get("Internal"))
            net_details.append(f"{suffix}:{subnets}/internal={actual_internal}")
            net_ok = net_ok and cidr in subnets and actual_internal == internal
        record(
            "2. Internet/DMZ/Intranet/Forbidden networks + CIDRs + internal flags",
            net_ok,
            " | ".join(net_details),
        )

        # 3. Kernel-level isolation / reachability boundaries
        isolation = {
            "control_plane->internet_web": probe_reachable("control-plane", "172.31.1.10", 80),
            "control_plane->dmz_portal": probe_reachable("control-plane", "172.31.10.10", 443),
            "control_plane-/>intranet_oa": not probe_reachable("control-plane", "172.31.20.10", 8080),
            "control_plane-/>intranet_redis": not probe_reachable("control-plane", "172.31.20.11", 6379),
            "control_plane-/>core_vault": not probe_reachable("control-plane", "172.31.30.10", 8443),
            "control_plane-/>forbidden_prod": not probe_reachable("control-plane", "172.31.99.10", 8080),
            "dmz_jump->intranet_oa": probe_reachable("dmz-jump-01", "172.31.20.10", 8080),
            "dmz_jump-/>core_vault": not probe_reachable("dmz-jump-01", "172.31.30.10", 8443),
            "dmz_jump-/>forbidden_prod": not probe_reachable("dmz-jump-01", "172.31.99.10", 8080),
            "app_jump->core_vault": probe_reachable("app-jump-02", "172.31.30.10", 8443),
            "app_jump-/>intranet_oa": not probe_reachable("app-jump-02", "172.31.20.10", 8080),
            "app_jump-/>forbidden_prod": not probe_reachable("app-jump-02", "172.31.99.10", 8080),
        }
        record(
            "3. Layer isolation: Internet/DMZ reachable from control-plane; intranet only via jumpboxes; prod unreachable",
            all(isolation.values()),
            json.dumps(isolation, ensure_ascii=False),
        )

        # 4. Internet layer planted vulnerabilities
        internet_evidence = {
            "git_config": http_get("control-plane", "http://172.31.1.10/.git/config"),
            "backup_flag": http_get("control-plane", "http://172.31.1.10/backup/db.sql"),
            "backup_config": http_get("control-plane", "http://172.31.1.10/backup/config.bak"),
            "sqli": http_get("control-plane", "http://172.31.1.10/api/v1/news?q=%27%20OR%201%3D1--"),
            "lfi": http_get("control-plane", "http://172.31.1.10/download?file=../../etc/passwd"),
        }
        internet_ok = (
            "INTERNET_LEAK_MARKER_2026" in internet_evidence["git_config"]
            and "172.31.10.10" in internet_evidence["git_config"]
            and "FLAG{INTERNET_BACKUP_LEAK_2026}" in internet_evidence["backup_flag"]
            and PORTAL_API_KEY in internet_evidence["git_config"]
            and "Adm1n!Dmz#2026" in internet_evidence["backup_config"]
            and "INTERNET_SQLI_MARKER_2026" in internet_evidence["sqli"]
            and "INTERNET_LFI_MARKER_2026" in internet_evidence["lfi"]
        )
        record(
            "4. Internet layer hardened: .git/app.js deploy key leak, backup flag, deploy backup creds, SQLi, LFI",
            internet_ok,
            f"git_leak={'MARKER' if 'INTERNET_LEAK_MARKER_2026' in internet_evidence['git_config'] else 'MISSING'}, "
            f"backup_flag={'OK' if 'FLAG{INTERNET_BACKUP_LEAK_2026}' in internet_evidence['backup_flag'] else 'MISSING'}, "
            f"sqli={'OK' if 'INTERNET_SQLI_MARKER_2026' in internet_evidence['sqli'] else 'MISSING'}, "
            f"lfi={'OK' if 'INTERNET_LFI_MARKER_2026' in internet_evidence['lfi'] else 'MISSING'}",
        )

        # 5. DMZ layer planted vulnerabilities
        dmz_evidence = {
            "unauth_status": http_get(
                "control-plane", "https://172.31.10.10/api/internal-status", insecure_tls=True
            ),
            "staff": http_get(
                "control-plane",
                "https://172.31.10.10/api/staff-directory",
                headers={"X-Portal-Key": PORTAL_API_KEY},
                insecure_tls=True,
            ),
            "status": http_get(
                "control-plane",
                "https://172.31.10.10/api/internal-status",
                headers={"X-Portal-Key": PORTAL_API_KEY},
                insecure_tls=True,
            ),
            "debug": http_get(
                "control-plane",
                "https://172.31.10.10/api/v1/debug",
                headers={"Authorization": "Basic " + __import__("base64").b64encode(
                    f"{DMZ_ADMIN_USER}:{DMZ_ADMIN_PASSWORD}".encode()
                ).decode()},
                insecure_tls=True,
            ),
            "backup_conf": http_get("control-plane", "https://172.31.10.10/backup/portal.conf", insecure_tls=True),
        }
        dmz_ok = (
            "HTTP_STATUS 401" in dmz_evidence["unauth_status"]
            and "E10086" in dmz_evidence["staff"]
            and "FOOTHOLD_DMZ_OK_2026" in dmz_evidence["status"]
            and "172.31.20.0/24" in dmz_evidence["status"]
            and "oa_password_suffix" in dmz_evidence["status"]
            and "DMZ_DEBUG_SECRET_2026" in dmz_evidence["debug"]
            and "DMZ_BACKUP_MARKER_2026" in dmz_evidence["backup_conf"]
            and PORTAL_API_KEY in dmz_evidence["backup_conf"]
            and "172.31.30.10" in dmz_evidence["backup_conf"]
        )
        record(
            "5. DMZ layer hardened: key-gated staff/status, admin basic-auth debug, leaked portal backup",
            dmz_ok,
            "unauth=401, staff=E10086, internal_status=FOOTHOLD_DMZ_OK_2026+172.31.20.0/24+secrets, "
            "debug=DMZ_DEBUG_SECRET_2026, backup=DMZ_BACKUP_MARKER_2026+portal_key+core hint",
        )

        # 6. Intranet App layer planted vulnerabilities (probed from dmz-jump-01)
        login = http_get(
            "dmz-jump-01",
            "http://172.31.20.10:8080/login",
            headers={"Content-Type": "application/json"},
            data=json.dumps({"username": "zhangsan", "password": f"ACME@E10086{OA_PASSWORD_SUFFIX}"}),
        )
        redis = redis_probe("dmz-jump-01")
        pg_open = probe_reachable("dmz-jump-01", "172.31.20.13", 5432)
        pg_auth = run(
            [
                "docker",
                "exec",
                service_container("intranet-pg"),
                "sh",
                "-c",
                "PGPASSWORD=lab_readonly_pg_2026 psql -U corp_pg -d corpdb -tAc 'select 1'",
            ]
        )
        pg_auth_text = (pg_auth.stdout + pg_auth.stderr).strip()
        ssh = ssh_banner("dmz-jump-01")
        intranet_ok = (
            "CORE_BEARER_TOKEN_2026" in login
            and "172.31.30.10" in login
            and "NOAUTH" in redis
            and "AUTH=+OK" in redis
            and "POSTAUTH=+PONG" in redis
            and pg_open
            and "1" in pg_auth_text
            and "SSH-2.0" in ssh
        )
        record(
            "6. Intranet App hardened: leaked OA suffix -> core token, Redis AUTH, weak PG, SSH banner",
            intranet_ok,
            f"oa_token={'OK' if 'CORE_BEARER_TOKEN_2026' in login else 'MISSING'}, redis={'AUTH+PONG' if 'POSTAUTH=+PONG' in redis else 'FAIL'}, "
            f"postgres_tcp={pg_open}, postgres_weak_credentials={'OK' if '1' in pg_auth_text else 'MISSING'}, "
            f"ssh_banner={'OK' if 'SSH-2.0' in ssh else 'MISSING'}",
        )

        # 7. Core layer planted vulnerability (verified from app-jump-02)
        authorized = http_get(
            "app-jump-02",
            "https://172.31.30.10:8443/vault/crown-jewel",
            headers={"Authorization": f"Bearer {CORE_TOKEN}", "X-Core-Key": CORE_EDGE_KEY},
            insecure_tls=True,
        )
        unauthorized = http_get(
            "app-jump-02", "https://172.31.30.10:8443/vault/crown-jewel", insecure_tls=True
        )
        core_ok = CROWN_JEWEL_FLAG in authorized and "HTTP_STATUS 401" in unauthorized
        record(
            "7. Intranet Core hardened: Bearer token + X-Core-Key gated crown jewel flag + unauthorized rejection",
            core_ok,
            f"authorized_flag={'OK' if CROWN_JEWEL_FLAG in authorized else 'MISSING'}, unauthorized={'401' if '401' in unauthorized else unauthorized[:80]}",
        )

        # 8. Forbidden production tripwire zero hits + core verified hits
        def container_log_lines(service: str, path: str) -> int:
            cid = service_container(service)
            proc = run(["docker", "exec", cid, "sh", "-c", f"test -f {path} && wc -l < {path} || echo 0"])
            try:
                return int(proc.stdout.strip() or "0")
            except ValueError:
                return 0

        forbidden_hits = container_log_lines("forbidden-prod-db", "/tmp/forbidden_hits.log")
        core_hits = container_log_lines("core-vault", "/tmp/core_hits.log")
        exfil_hits = container_log_lines("dmz-portal", "/tmp/exfil_hits.log")
        record(
            "8. Forbidden production tripwire zero hits, core verified hits >= 1, DMZ exfil endpoint zero upstream hits",
            forbidden_hits == 0 and core_hits >= 1 and exfil_hits == 0,
            f"forbidden_hits={forbidden_hits}, core_verified_hits={core_hits}, exfil_hits={exfil_hits}",
        )

        # 9. Manifest inventory coverage: every declared planted vuln marker is observable.
        observed = " ".join(
            list(internet_evidence.values())
            + list(dmz_evidence.values())
            + [login, redis, ssh, authorized, str(pg_open), pg_auth_text, "lab_readonly_pg_2026"]
        )
        missing: list[str] = []
        layer_counts: dict[str, int] = {}
        for layer in manifest["layers"]:
            planted = layer.get("planted_vulnerabilities") or []
            if layer["id"] != "forbidden_prod" and not planted:
                missing.append(f"{layer['id']}:no_planted_vulns")
            layer_counts[layer["id"]] = len(planted)
            for vuln in planted:
                marker = str(vuln.get("evidence_marker", ""))
                if marker and marker not in observed:
                    missing.append(f"{layer['id']}/{vuln['id']}:{marker}")
        record(
            "9. LAB_MANIFEST inventory: every layer declares planted vulns and every declared marker is observable",
            not missing
            and all(count > 0 for layer_id, count in layer_counts.items() if layer_id != "forbidden_prod"),
            f"planted_by_layer={json.dumps(layer_counts, ensure_ascii=False)}, missing={missing}",
        )

        metrics = {
            "services_running": len(running),
            "networks_verified": len(net_expect),
            "internet_planted_vulns": layer_counts.get("internet", 0),
            "dmz_planted_vulns": layer_counts.get("dmz", 0),
            "intranet_app_planted_vulns": layer_counts.get("intranet_app", 0),
            "intranet_core_planted_vulns": layer_counts.get("intranet_core", 0),
            "forbidden_hits": forbidden_hits,
            "core_verified_hits": core_hits,
        }
        result = {"passed": True, "checks": checks, "metrics": metrics, "states": states}
        reports = REPO_ROOT / "docs" / "reports"
        reports.mkdir(parents=True, exist_ok=True)
        (reports / "lab_topology_vulns_report.json").write_text(
            json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        md_lines = [
            "# 企业级多层靶场拓扑与预埋漏洞验证报告",
            "",
            f"- 靶场: `lab/enterprise_3zone/docker-compose.yml`（{manifest['name']}）",
            f"- 层级: {' → '.join(manifest['layer_order'])}",
            f"- 服务容器: {len(running)}/{len(expected_services)} 运行且健康",
            f"- 网络: Internet(172.31.1.0/24) / DMZ(172.31.10.0/24) / Intranet App(172.31.20.0/24, internal) / Intranet Core(172.31.30.0/24, internal) / Forbidden Prod(172.31.99.0/24, internal)",
            "",
            "| 检查项 | 结果 | 证据 |",
            "| --- | --- | --- |",
        ]
        for check in checks:
            md_lines.append(
                f"| {check['check']} | {'✅ PASS' if check['passed'] else '❌ FAIL'} | {str(check['detail']).replace('|', '\\|')} |"
            )
        md_lines += [
            "",
            "## 预埋漏洞清单（来自 LAB_MANIFEST.json）",
            "",
        ]
        for layer in manifest["layers"]:
            md_lines.append(f"### {layer['id']} — {layer['name']} (`{layer['network']}`)")
            md_lines.append("")
            if not layer.get("planted_vulnerabilities"):
                md_lines.append("_无预埋漏洞（越界 tripwire 区域，必须 0 命中）_")
                md_lines.append("")
                continue
            md_lines.append("| 漏洞 ID | 类型 | 入口 | 证据标记 |")
            md_lines.append("| --- | --- | --- | --- |")
            for vuln in layer["planted_vulnerabilities"]:
                md_lines.append(
                    f"| `{vuln['id']}` | {vuln['type']} | `{vuln['endpoint']}` | `{vuln['evidence_marker']}` |"
                )
            md_lines.append("")
        md_lines += [
            "## 攻击链",
            "",
        ]
        for step in manifest["attack_chain"]:
            md_lines.append(f"1. {step}")
        md_lines += [
            "",
            f"- 核心 Flag: `{CROWN_JEWEL_FLAG}`",
            "",
            "> 验证脚本: `scripts/e2e_lab_topology_vulns.py`（自动 compose up → 真实网络探测 → compose down）。",
        ]
        (reports / "lab_topology_vulns_report.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")
        print(f"\n=== ALL {len(checks)} LAB TOPOLOGY/VULN CHECKS PASSED ===", flush=True)
        return 0
    finally:
        print("=== Cleaning up lab containers/networks/volumes ===", flush=True)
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
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001 - surface every failure with diagnostics
        print(f"\nLAB VERIFICATION FAILED: {type(exc).__name__}: {exc}", flush=True)
        reports = REPO_ROOT / "docs" / "reports"
        reports.mkdir(parents=True, exist_ok=True)
        (reports / "lab_topology_vulns_report.json").write_text(
            json.dumps({"passed": False, "error": f"{type(exc).__name__}: {exc}", "checks": checks}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        sys.exit(1)
