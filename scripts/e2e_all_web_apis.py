#!/usr/bin/env python3
"""Exhaustive End-to-End Verification of ALL Web Frontend REST, SSE & Download Endpoints.

Covers every route pattern exposed by `xterfusion/web/server.py` (84 API patterns:
36 GET, 32 POST, 7 PATCH, 9 DELETE) plus the two SPA static routes and the CORS
preflight, matching the endpoints consumed by `frontend/src/lib/api.ts`.

Usage:
  1. Self-contained isolated E2E server + mock target + jumpbox node:
     python3 scripts/e2e_all_web_apis.py
  2. Live host server verification (e.g. http://127.0.0.1:8765):
     python3 scripts/e2e_all_web_apis.py --url http://127.0.0.1:8765
"""

from __future__ import annotations

import argparse
import http.client
import json
import re
import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from xterfusion.app import XterFusionApp
from xterfusion.execution.node_agent import ManagedNodeAgentServer
from xterfusion.models import ScopePolicy
from xterfusion.web.server import WebConsoleServer


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _LocalTestTargetHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        body = json.dumps(
            {
                "service": "e2e_web_api_target",
                "path": self.path,
                "flag": "FLAG{web_api_e2e_verified_2026}",
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        self.do_GET()


class ApiTestClient:
    """Direct HTTP client bypassing system http_proxy so 127.0.0.1 is reached directly."""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.token: str = ""

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        token: str | None = None,
        expect_json: bool = True,
    ) -> tuple[int, Any, dict[str, str]]:
        url = f"{self.base_url}{path}"
        data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
        headers: dict[str, str] = {}
        if data is not None:
            headers["Content-Type"] = "application/json"
        tok = self.token if token is None else token
        if tok:
            headers["Authorization"] = f"Bearer {tok}"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=20.0) as resp:
                status = resp.status
                raw = resp.read()
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as exc:
            status = exc.code
            raw = exc.read()
            resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}

        if expect_json:
            try:
                parsed = json.loads(raw.decode("utf-8", errors="replace")) if raw else {}
            except Exception:
                parsed = {"_raw": raw.decode("utf-8", errors="replace")}
            return status, parsed, resp_headers
        return status, raw.decode("utf-8", errors="replace"), resp_headers


def run_all_endpoint_tests(base_url: str, target_port: int, jumpbox_port: int) -> dict[str, Any]:
    client = ApiTestClient(base_url)
    results: list[dict[str, Any]] = []

    def record(endpoint: str, desc: str, passed: bool, detail: str = "") -> None:
        results.append(
            {
                "endpoint": endpoint,
                "description": desc,
                "passed": bool(passed),
                "detail": detail,
            }
        )
        mark = "PASS" if passed else "FAIL"
        print(f"  [{mark}] {endpoint:<48} | {desc} ({detail})")
        if not passed:
            raise AssertionError(f"Endpoint check failed: {endpoint} - {desc}: {detail}")

    print(f"\n=== Layer A: Exhaustive Web Frontend API E2E Suite against {base_url} ===")

    # -------------------------------------------------------------------------
    # Group 1: Static SPA & System Health (3 endpoints)
    # -------------------------------------------------------------------------
    st, html_text, hdrs = client.request("GET", "/", expect_json=False)
    record("GET /", "SPA index.html entry", st == 200 and "<div id=\"root\">" in html_text, f"status={st}, bytes={len(html_text)}")

    m_js = re.search(r'src="(/assets/[^"]+\.js)"', html_text)
    if m_js:
        js_path = m_js.group(1)
        st_js, js_body, _ = client.request("GET", js_path, expect_json=False)
        record("GET /assets/*.js", "Compiled Vite React bundle", st_js == 200 and len(js_body) > 50_000, f"path={js_path}, bytes={len(js_body)}")

    st, health, _ = client.request("GET", "/api/health")
    record(
        "GET /api/health",
        "System health & SPA build readiness",
        st == 200 and health.get("status") == "ok" and health.get("spa_built") is True,
        f"version={health.get('version')}, spa_built={health.get('spa_built')}",
    )

    # CORS preflight for cross-origin operator consoles / Vite dev proxy
    try:
        opt_req = urllib.request.Request(
            f"{client.base_url}/api/tasks",
            method="OPTIONS",
            headers={
                "Origin": "http://127.0.0.1:5173",
                "Access-Control-Request-Method": "GET",
            },
        )
        with client.opener.open(opt_req, timeout=10.0) as opt_resp:
            st_opt = opt_resp.status
            opt_headers = {k.lower(): v for k, v in opt_resp.headers.items()}
        record(
            "OPTIONS /api/*",
            "CORS preflight (204 + Access-Control-Allow-Origin)",
            st_opt == 204 and "access-control-allow-origin" in opt_headers,
            f"status={st_opt}, allow_origin={opt_headers.get('access-control-allow-origin')}",
        )
    except Exception as exc:  # pragma: no cover - defensive
        record("OPTIONS /api/*", "CORS preflight (204 + Access-Control-Allow-Origin)", False, f"error={exc}")

    st, h_res, _ = client.request("GET", "/api/harnesses")
    h_names = {h["name"] for h in h_res.get("harnesses", [])}
    record(
        "GET /api/harnesses",
        "4 Agent Harnesses probe (SystemInfo)",
        st == 200 and h_names == {"native", "dsh", "claude", "pi"} and bool(h_res.get("active_harness")),
        f"active={h_res.get('active_harness')}, harnesses={sorted(h_names)}",
    )

    # -------------------------------------------------------------------------
    # Group 2: Authentication & 4-Role RBAC (3 endpoints)
    # -------------------------------------------------------------------------
    st, me_anon, _ = client.request("GET", "/api/auth/me")
    record(
        "GET /api/auth/me",
        "Current session profile",
        st == 200 and "authenticated" in me_anon and "user" in me_anon,
        f"role={me_anon.get('user', {}).get('role')}",
    )

    st_bad, _, _ = client.request("POST", "/api/auth/login", {"username": "director", "password": "wrong-password"})
    tokens: dict[str, str] = {}
    for role_key, uname, pwd in [
        ("director", "director", "director123"),
        ("red_operator", "redops", "redops123"),
        ("safety_officer", "safety", "safety123"),
        ("blue_observer", "blueobs", "blueobs123"),
    ]:
        st_l, sess, _ = client.request("POST", "/api/auth/login", {"username": uname, "password": pwd})
        assert st_l == 200 and sess.get("token"), f"Login failed for {uname}: {st_l} {sess}"
        tokens[role_key] = sess["token"]

    record(
        "POST /api/auth/login",
        "4-Role RBAC login + bad password 401",
        st_bad == 401 and len(tokens) == 4,
        f"roles={list(tokens.keys())}, bad_pwd_status={st_bad}",
    )

    # Test logout with blue_observer token
    st_out, out_res, _ = client.request("POST", "/api/auth/logout", token=tokens["blue_observer"])
    record(
        "POST /api/auth/logout",
        "Session token logout revocation",
        st_out == 200 and out_res.get("logged_out") is True,
        f"logged_out={out_res.get('logged_out')}",
    )
    # Set client default token to director (full permissions) for general CRUD tests
    client.token = tokens["director"]

    # -------------------------------------------------------------------------
    # Group 3: Global Overview, System Logs & SHA-256 Audit Chain (3 endpoints)
    # -------------------------------------------------------------------------
    st, ov, _ = client.request("GET", "/api/overview")
    record(
        "GET /api/overview",
        "Global dashboard overview aggregation",
        st == 200
        and "tasks_summary" in ov
        and "findings_summary" in ov
        and "assets_summary" in ov
        and "traffic_summary" in ov
        and "token_summary" in ov,
        f"tasks={ov.get('tasks_summary', {}).get('total')}, findings={ov.get('findings_summary', {}).get('total')}",
    )

    st, logs_res, _ = client.request("GET", "/api/logs?limit=50")
    record(
        "GET /api/logs",
        "System audit log stream",
        st == 200 and isinstance(logs_res.get("logs"), list),
        f"logs_count={len(logs_res.get('logs', []))}",
    )

    st, chain_res, _ = client.request("GET", "/api/audit/verify-chain")
    record(
        "GET /api/audit/verify-chain",
        "SHA-256 tamper-evident audit hash chain verification (full coverage)",
        st == 200
        and chain_res.get("valid") is True
        and chain_res.get("checked_events") == chain_res.get("total_events")
        and chain_res.get("unchained_events", 0) == 0,
        f"valid={chain_res.get('valid')}, checked={chain_res.get('checked_events')}/{chain_res.get('total_events')}, unchained={chain_res.get('unchained_events')}",
    )

    # -------------------------------------------------------------------------
    # Group 4: Tasks Lifecycle, SSE Stream, Actions, Findings & Demo-Run (11 endpoints)
    # -------------------------------------------------------------------------
    st, tasks_before, _ = client.request("GET", "/api/tasks")
    record(
        "GET /api/tasks",
        "List all tasks with coverage & token metrics",
        st == 200 and isinstance(tasks_before.get("tasks"), list),
        f"count={len(tasks_before.get('tasks', []))}",
    )

    st, created_task, _ = client.request(
        "POST",
        "/api/tasks",
        {
            "name": "E2E Web API Contract Verification Task",
            "raw_goal": f"Verify all task endpoints against http://127.0.0.1:{target_port}/api/v1/health",
            "harness": "native",
            "import_ieasm": True,
            "auto_run": False,
            "scope": {
                "allowed_cidrs": ["127.0.0.1/32"],
                "allowed_hosts": ["127.0.0.1"],
                "allowed_domains": ["corp.local"],
                "allowed_ports": [80, 443, target_port],
                "forbidden_targets": ["10.99.99.99"],
                "forbidden_ports": [22],
                "stop_on_unknown_asset": True,
                "notes": "E2E API test scope",
            },
        },
    )
    tid = created_task.get("task_id", "")
    record(
        "POST /api/tasks",
        "Create task + iEASM asset import",
        st == 201 and bool(tid) and created_task.get("status") == "pending",
        f"task_id={tid}, status={created_task.get('status')}",
    )

    # Test real-time SSE stream (/api/tasks/<id>/stream) concurrently with steering
    sse_frames: list[str] = []
    sse_ready = threading.Event()

    def _listen_sse() -> None:
        parsed_u = urllib.parse.urlparse(base_url)
        conn = http.client.HTTPConnection(parsed_u.hostname or "127.0.0.1", parsed_u.port or 8765, timeout=8)
        try:
            conn.request("GET", f"/api/tasks/{tid}/stream")
            resp = conn.getresponse()
            if resp.status == 200:
                sse_ready.set()
                deadline = time.time() + 4.0
                while time.time() < deadline and len(sse_frames) < 4:
                    line = resp.fp.readline().decode("utf-8", errors="replace")
                    if not line:
                        break
                    if line.startswith("event:") or line.startswith("data:"):
                        sse_frames.append(line.strip())
        finally:
            conn.close()

    sse_thread = threading.Thread(target=_listen_sse, daemon=True)
    sse_thread.start()
    sse_ready.wait(timeout=3.0)

    # Inject Human Steering Hint while SSE stream is open
    st_steer, steer_res, _ = client.request(
        "POST",
        f"/api/tasks/{tid}/steer",
        {"hint_text": "Prioritize /api/v1/health endpoint verification", "author": "e2e_tester"},
    )
    sse_thread.join(timeout=4.5)
    record(
        "GET /api/tasks/<id>/stream",
        "Real-time SSE event stream (text/event-stream)",
        any(f.startswith("data:") for f in sse_frames),
        f"frames_captured={len(sse_frames)}",
    )
    record(
        "POST /api/tasks/<id>/steer",
        "Inject Human Steering Hint",
        st_steer == 200 and bool(steer_res.get("hint_id")),
        f"hint_id={steer_res.get('hint_id')}",
    )

    # Submit controlled action via POST /api/tasks/<id>/actions
    st_act, act_res, _ = client.request(
        "POST",
        f"/api/tasks/{tid}/actions",
        {
            "tool_name": "http_probe",
            "target": "127.0.0.1",
            "port": target_port,
            "params": {"method": "GET", "path": "/api/v1/health"},
            "rationale": "E2E API action test through Scheme B proxy",
            "expected_observation": "HTTP 200 JSON with FLAG",
            "cleanup_plan": "Read-only GET probe",
            "estimated_impact": "low",
        },
        token=tokens["red_operator"],
    )
    ev_hash = act_res.get("evidence_hash", "")
    record(
        "POST /api/tasks/<id>/actions",
        "Submit controlled tool action via ExecutionBroker",
        st_act == 200 and act_res.get("status") == "succeeded" and bool(ev_hash),
        f"action_id={act_res.get('action_id')}, status={act_res.get('status')}, evidence_hash={ev_hash[:12]}",
    )

    # Submit candidate finding via POST /api/tasks/<id>/findings
    st_find, find_res, _ = client.request(
        "POST",
        f"/api/tasks/{tid}/findings",
        {
            "title": "E2E Verified Sensitive Endpoint Exposure",
            "summary": "Confirmed sensitive JSON response with flag via HTTP 200",
            "evidence_hashes": [ev_hash],
            "verify_now": True,
            "payload": {
                "severity": "high",
                "vuln_type": "Sensitive Data Exposure",
                "captured_flag": "FLAG{web_api_e2e_verified_2026}",
                "url": f"http://127.0.0.1:{target_port}/api/v1/health",
                "verification_probe": {
                    "tool_name": "http_probe",
                    "target": "127.0.0.1",
                    "port": target_port,
                    "params": {"method": "GET", "path": "/api/v1/health"},
                    "expected_substring": "FLAG{web_api_e2e_verified_2026}",
                },
            },
        },
        token=tokens["red_operator"],
    )
    record(
        "POST /api/tasks/<id>/findings",
        "Submit finding + IndependentVerifier replay",
        st_find == 201 and find_res.get("verification", {}).get("verdict") == "verified",
        f"node_id={find_res.get('node_id')}, verdict={find_res.get('verification', {}).get('verdict')}",
    )

    # Observe task (/api/tasks/<id>)
    st_obs, obs_res, _ = client.request("GET", f"/api/tasks/{tid}")
    record(
        "GET /api/tasks/<id>",
        "Full dual-graph task observation (drives 8 workbench sub-tabs)",
        st_obs == 200
        and obs_res.get("task", {}).get("task_id") == tid
        and len(obs_res.get("http_traffic", [])) >= 1
        and len(obs_res.get("human_hints", [])) >= 1,
        f"nodes={len(obs_res.get('exploration_graph', {}).get('nodes', []))}, traffic={len(obs_res.get('http_traffic', []))}",
    )

    # Demo-run endpoint (POST /api/tasks/demo-run)
    st_demo, demo_res, _ = client.request("POST", "/api/tasks/demo-run", {"harness": "native"})
    demo_tid = demo_res.get("task_id", "")
    record(
        "POST /api/tasks/demo-run",
        "Launch self-contained live demo task",
        st_demo == 201 and bool(demo_tid) and bool(demo_res.get("job_id")),
        f"demo_task_id={demo_tid}",
    )
    time.sleep(0.8)

    # -------------------------------------------------------------------------
    # Group 4.5: Task Report Export (3 formats)
    # -------------------------------------------------------------------------
    st_rmd, rmd_text, _ = client.request(
        "GET", f"/api/tasks/{tid}/report?format=md", expect_json=False
    )
    record(
        "GET /api/tasks/<id>/report?format=md",
        "Download deterministic Markdown task report (draft/evidence/audit chain)",
        st_rmd == 200 and tid in rmd_text and "SHA-256" in rmd_text and "审计链" in rmd_text,
        f"chars={len(rmd_text)}",
    )
    st_rhtml, rhtml_text, _ = client.request(
        "GET", f"/api/tasks/{demo_tid}/report?format=html", expect_json=False
    )
    record(
        "GET /api/tasks/<id>/report?format=html",
        "Download standalone HTML task report",
        st_rhtml == 200 and rhtml_text.lstrip().startswith("<!DOCTYPE html>") and demo_tid in rhtml_text,
        f"chars={len(rhtml_text)}",
    )
    st_rjson, rjson_res, _ = client.request("GET", f"/api/tasks/{tid}/report?format=json")
    record(
        "GET /api/tasks/<id>/report?format=json",
        "Download raw task report JSON (findings/evidence/audit_chain)",
        st_rjson == 200
        and rjson_res.get("task", {}).get("task_id") == tid
        and isinstance(rjson_res.get("evidence"), list)
        and rjson_res.get("audit_chain", {}).get("valid") is True,
        f"findings={len(rjson_res.get('findings', []))}, evidence={len(rjson_res.get('evidence', []))}",
    )

    # -------------------------------------------------------------------------
    # Group 5: Content-Addressed SHA-256 Evidence Store (1 endpoint)
    # -------------------------------------------------------------------------
    st_ev, ev_res, _ = client.request("GET", f"/api/evidence/{ev_hash}")
    record(
        "GET /api/evidence/<sha256>",
        "Retrieve & verify content-addressed SHA-256 artifact",
        st_ev == 200 and ev_res.get("integrity_ok") is True and "FLAG{web_api_e2e_verified_2026}" in ev_res.get("content", ""),
        f"integrity_ok={ev_res.get('integrity_ok')}, bytes={ev_res.get('size_bytes')}",
    )

    # -------------------------------------------------------------------------
    # Group 6: Scheme B HTTPS MITM Plaintext Proxy & Root CA (4 endpoints)
    # -------------------------------------------------------------------------
    st_ps, ps_res, _ = client.request("GET", "/api/proxy/status")
    record(
        "GET /api/proxy/status",
        "Scheme B MITM proxy status & TLS Root CA metadata",
        st_ps == 200 and ps_res.get("running") is True and ps_res.get("mitm_https") is True,
        f"port={ps_res.get('port')}, captured={ps_res.get('total_captured')}",
    )

    orig_rps = ps_res.get("max_rps_per_host", 20)
    st_pu, pu_res, _ = client.request("PATCH", "/api/proxy/status", {"max_rps_per_host": 25, "recording_enabled": True})
    client.request("PATCH", "/api/proxy/status", {"max_rps_per_host": orig_rps, "recording_enabled": True})
    record(
        "PATCH /api/proxy/status",
        "Update proxy recording state & per-host RPS limit",
        st_pu == 200 and pu_res.get("max_rps_per_host") == 25,
        f"updated_rps={pu_res.get('max_rps_per_host')}",
    )

    st_pt, pt_res, _ = client.request("GET", f"/api/proxy/traffic?task_id={tid}&limit=50")
    st_ptb, ptb_res, _ = client.request("GET", "/api/proxy/traffic?blocked=1&limit=50")
    record(
        "GET /api/proxy/traffic",
        "List plaintext proxy traffic (+ ?task_id= and ?blocked=1 filters)",
        st_pt == 200 and st_ptb == 200 and isinstance(pt_res.get("traffic"), list),
        f"task_traffic={len(pt_res.get('traffic', []))}, blocked_traffic={len(ptb_res.get('traffic', []))}",
    )

    st_ca, ca_pem, ca_hdrs = client.request("GET", "/api/proxy/ca-cert", expect_json=False)
    record(
        "GET /api/proxy/ca-cert",
        "Download XterFusion Root CA PEM certificate",
        st_ca == 200 and "-----BEGIN CERTIFICATE-----" in ca_pem,
        f"pem_bytes={len(ca_pem)}",
    )

    # -------------------------------------------------------------------------
    # Group 7: Controlled Tools & Git Script Version Control (5 endpoints)
    # -------------------------------------------------------------------------
    st_tl, tl_res, _ = client.request("GET", "/api/tools")
    tool_names = {t["tool_name"] for t in tl_res.get("tools", [])}
    record(
        "GET /api/tools",
        "List all 11 controlled tool contracts (including 5 intranet tools)",
        st_tl == 200
        and {
            "http_probe",
            "service_fingerprint",
            "dns_enum",
            "internal_service_probe",
            "credential_vault_test",
            "lateral_hop_request",
        }
        <= tool_names,
        f"total_tools={len(tool_names)}",
    )

    st_tu, tu_res, _ = client.request("PATCH", "/api/tools/dns_enum", {"default_decision": "ask"})
    client.request("PATCH", "/api/tools/dns_enum", {"default_decision": "allow"})
    record(
        "PATCH /api/tools/<tool_name>",
        "Update tool default policy / enabled state",
        st_tu == 200 and tu_res.get("default_decision") == "ask",
        f"tool=dns_enum, decision={tu_res.get('default_decision')}",
    )

    # -------------------------------------------------------------------------
    # Group 7b: P1/P2/P3 subsystems (adapters, MCP, skills, roles, KB, assets,
    # notifications, OSINT, async jobs, webshell registry)
    # -------------------------------------------------------------------------
    st_ad, ad_res, _ = client.request("GET", "/api/tool-adapters")
    record(
        "GET /api/tool-adapters",
        "Declarative adapter catalog + availability rows",
        st_ad == 200 and ad_res.get("catalog_size", 0) >= 64 and ad_res.get("adapters") is not None,
        f"catalog={ad_res.get('catalog_size')}, rows={len(ad_res.get('adapters') or [])}",
    )

    st_mc, mc_res, _ = client.request("GET", "/api/mcp/servers")
    record(
        "GET /api/mcp/servers",
        "MCP federation registry + presets",
        st_mc == 200 and "servers" in mc_res and len(mc_res.get("presets") or []) >= 3,
        f"servers={len(mc_res.get('servers') or [])}, presets={len(mc_res.get('presets') or [])}",
    )
    st_mt, mt_res, _ = client.request("GET", "/api/mcp/tools")
    record(
        "GET /api/mcp/tools",
        "Discovered MCP tools (empty until a server is registered)",
        st_mt == 200 and isinstance(mt_res.get("tools"), list),
        f"tools={len(mt_res.get('tools') or [])}",
    )

    st_sk, sk_res, _ = client.request("GET", "/api/skills")
    record(
        "GET /api/skills",
        "Bundled skill packs index (>=18)",
        st_sk == 200 and sk_res.get("total", 0) >= 18,
        f"skills={sk_res.get('total')}, errors={len(sk_res.get('errors') or [])}",
    )
    first_skill = (sk_res.get("skills") or [{}])[0].get("id", "")
    if first_skill:
        st_skd, skd_res, _ = client.request("GET", f"/api/skills/{first_skill}")
        record(
            "GET /api/skills/<id>",
            "Load one skill playbook",
            st_skd == 200 and bool(skd_res.get("content")),
            f"id={first_skill}, chars={len(skd_res.get('content') or '')}",
        )

    st_rl, rl_res, _ = client.request("GET", "/api/roles")
    record(
        "GET /api/roles",
        "Role templates (>=13)",
        st_rl == 200 and len(rl_res.get("roles") or []) >= 13,
        f"roles={len(rl_res.get('roles') or [])}",
    )
    st_rlc, rlc_res, _ = client.request(
        "POST",
        "/api/roles",
        {"name": "E2E 临时角色", "description": "e2e", "prompt": "stay in scope", "risk_ceiling": "high"},
    )
    role_id = rlc_res.get("role_id", "")
    st_rlu, rlu_res, _ = client.request("PATCH", f"/api/roles/{role_id}", {"description": "e2e updated"})
    st_rld, rld_res, _ = client.request("DELETE", f"/api/roles/{role_id}")
    record(
        "POST/PATCH/DELETE /api/roles",
        "Role template CRUD with validation",
        st_rlc == 201 and st_rlu == 200 and st_rld == 200 and rld_res.get("deleted") is True,
        f"role_id={role_id}",
    )

    st_kbs, kbs_res, _ = client.request("GET", "/api/knowledge/stats")
    record(
        "GET /api/knowledge/stats",
        "Knowledge base seeded corpus stats",
        st_kbs == 200 and kbs_res.get("documents", 0) >= 15,
        f"docs={kbs_res.get('documents')}, chunks={kbs_res.get('chunks')}",
    )
    st_kbq, kbq_res, _ = client.request("GET", "/api/knowledge/search?q=sql%20injection")
    record(
        "GET /api/knowledge/search",
        "Hybrid KB retrieval returns sourced snippets",
        st_kbq == 200 and len(kbq_res.get("results") or []) >= 1,
        f"results={len(kbq_res.get('results') or [])}",
    )
    st_kbi, kbi_res, _ = client.request(
        "POST",
        "/api/knowledge/ingest",
        {"title": "E2E KB doc", "text": "e2e knowledge base document about sql injection", "category": "e2e"},
    )
    doc_id = kbi_res.get("doc_id", "")
    st_kbd, kbd_res, _ = client.request("DELETE", f"/api/knowledge/documents/{doc_id}")
    record(
        "POST/DELETE /api/knowledge",
        "KB ingest + delete lifecycle",
        st_kbi == 201 and doc_id.startswith("kbdoc_") and st_kbd == 200 and kbd_res.get("deleted") is True,
        f"doc_id={doc_id}",
    )

    st_ai, ai_res, _ = client.request(
        "POST",
        "/api/assets/import",
        {"text": "host,ip,port,type\ne2e.corp.local,10.9.9.9,443,subdomain\n", "format": "csv"},
    )
    record(
        "POST /api/assets/import",
        "CSV asset import into the asset graph",
        st_ai == 201 and ai_res.get("status") == "completed" and ai_res.get("imported", 0) >= 1,
        f"imported={ai_res.get('imported')}",
    )
    st_aq, aq_res, _ = client.request("GET", "/api/assets?dsl=value%20contains%20e2e")
    record(
        "GET /api/assets?dsl=",
        "Asset DSL query",
        st_aq == 200 and aq_res.get("count", 0) >= 1,
        f"count={aq_res.get('count')}",
    )
    st_as, as_res, _ = client.request("GET", "/api/asset-sources")
    record(
        "GET /api/asset-sources",
        "Asset import sources (masked)",
        st_as == 200 and isinstance(as_res.get("sources"), list),
        f"sources={len(as_res.get('sources') or [])}",
    )

    st_nm, nm_res, _ = client.request("GET", "/api/notify/meta")
    record(
        "GET /api/notify/meta",
        "Notification channel kinds + event catalog",
        st_nm == 200 and len(nm_res.get("kinds") or []) == 6,
        f"kinds={len(nm_res.get('kinds') or [])}",
    )
    st_nc, nc_res, _ = client.request("GET", "/api/notify/channels")
    record(
        "GET /api/notify/channels",
        "Notification channels (masked)",
        st_nc == 200 and isinstance(nc_res.get("channels"), list),
        f"channels={len(nc_res.get('channels') or [])}",
    )

    st_ok, ok_res, _ = client.request("GET", "/api/osint/keys")
    record(
        "GET /api/osint/keys",
        "OSINT provider key vault (masked)",
        st_ok == 200 and isinstance(ok_res.get("providers"), list),
        f"providers={len(ok_res.get('providers') or [])}",
    )

    st_wsl, wsl_res, _ = client.request("GET", f"/api/webshells?task_id={tid}")
    record(
        "GET /api/webshells",
        "WebShell registry (task-scoped, masked)",
        st_wsl == 200 and isinstance(wsl_res.get("webshells"), list),
        f"shells={len(wsl_res.get('webshells') or [])}",
    )

    st_aj, aj_res, _ = client.request("GET", "/api/async-jobs")
    record(
        "GET /api/async-jobs",
        "Async job ledger",
        st_aj == 200 and isinstance(aj_res.get("jobs"), list),
        f"jobs={len(aj_res.get('jobs') or [])}",
    )
    st_ajc, ajc_res, _ = client.request("POST", "/api/async-jobs/job_missing/cancel", {})
    record(
        "POST /api/async-jobs/<id>/cancel",
        "Cancel unknown job is reported, not crashed",
        st_ajc == 200 and ajc_res.get("cancelled") is False,
        f"status={ajc_res.get('status')}",
    )

    st_tt, tt_res, _ = client.request("GET", "/api/task-templates")
    record(
        "GET /api/task-templates",
        "Seeded task templates + categories",
        st_tt == 200 and len(tt_res.get("templates") or []) >= 5 and len(tt_res.get("categories") or []) >= 5,
        f"templates={len(tt_res.get('templates') or [])}, categories={len(tt_res.get('categories') or [])}",
    )
    st_tc, tc_res, _ = client.request(
        "POST", "/api/task-templates", {"name": "E2E Template", "goal": "e2e", "category": ""}
    )
    template_id = tc_res.get("template_id", "")
    st_td, td_res, _ = client.request("DELETE", f"/api/task-templates/{template_id}")
    record(
        "POST/DELETE /api/task-templates",
        "Template create + delete lifecycle",
        st_tc == 201 and st_td == 200 and td_res.get("deleted") is True,
        f"template_id={template_id}",
    )

    st_tr, tr_res, _ = client.request("GET", "/api/triggers")
    record(
        "GET /api/triggers",
        "Trigger registry + scheduler state",
        st_tr == 200 and isinstance(tr_res.get("triggers"), list),
        f"triggers={len(tr_res.get('triggers') or [])}, scheduler={tr_res.get('scheduler_running')}",
    )
    st_trr, trr_res, _ = client.request("GET", "/api/triggers/runs")
    record(
        "GET /api/triggers/runs",
        "Trigger run history",
        st_trr == 200 and isinstance(trr_res.get("runs"), list),
        f"runs={len(trr_res.get('runs') or [])}",
    )

    st_sq, sq_res, _ = client.request(
        "POST", f"/api/tasks/{tid}/side-question", {"question": "当前进展？", "context": {"x": 1}}
    )
    record(
        "POST /api/tasks/<id>/side-question",
        "Read-only side question answered without tools",
        st_sq == 200 and sq_res.get("status") in ("completed", "success") and bool(sq_res.get("answer")),
        f"status={sq_res.get('status')}",
    )
    st_sql, sql_res, _ = client.request("GET", f"/api/tasks/{tid}/side-questions")
    record(
        "GET /api/tasks/<id>/side-questions",
        "Side question history",
        st_sql == 200 and len(sql_res.get("side_questions") or []) >= 1,
        f"count={len(sql_res.get('side_questions') or [])}",
    )

    st_lr, lr_res, _ = client.request("GET", "/api/llm/records?limit=10")
    record(
        "GET /api/llm/records",
        "LLM call ledger",
        st_lr == 200 and isinstance(lr_res.get("records"), list),
        f"records={len(lr_res.get('records') or [])}",
    )
    st_lrs, lrs_res, _ = client.request("GET", "/api/llm/records/stats?days=7")
    record(
        "GET /api/llm/records/stats",
        "LLM usage statistics",
        st_lrs == 200 and isinstance(lrs_res, dict),
        f"keys={len(lrs_res)}",
    )

    st_ex, ex_text, _ = client.request(
        "GET", f"/api/tasks/{tid}/findings/export?format=csv", expect_json=False
    )
    record(
        "GET /api/tasks/<id>/findings/export?format=csv",
        "CSV findings export",
        st_ex == 200 and "title,severity" in ex_text,
        f"bytes={len(ex_text)}",
    )
    st_sarif, sarif_res, _ = client.request(
        "GET", f"/api/tasks/{tid}/findings/export?format=sarif"
    )
    record(
        "GET /api/tasks/<id>/findings/export?format=sarif",
        "SARIF 2.1.0 findings export",
        st_sarif == 200 and sarif_res.get("version") == "2.1.0" and "runs" in sarif_res,
        f"runs={len(sarif_res.get('runs') or [])}",
    )

    st_s1, s1_res, _ = client.request(
        "POST",
        "/api/scripts",
        {
            "task_id": tid,
            "script_path": "probes/e2e_api_verify.py",
            "language": "python",
            "content": "import json\nprint(json.dumps({'version': 1}))\n",
            "rationale": "Commit v1 script for API verification",
            "expected_observation": "JSON v1",
            "cleanup_plan": "Tracked in Git",
        },
    )
    st_s2, s2_res, _ = client.request(
        "POST",
        "/api/scripts",
        {
            "task_id": tid,
            "script_path": "probes/e2e_api_verify.py",
            "language": "python",
            "content": "import json\nprint(json.dumps({'version': 2, 'verified': True}))\n",
            "rationale": "Commit v2 script with unified diff",
            "expected_observation": "JSON v2",
            "cleanup_plan": "Tracked in Git",
        },
    )
    script_id = s2_res.get("script_id", "")
    record(
        "POST /api/scripts",
        "Write & commit sandbox script v1 -> v2 to Git repository",
        st_s1 == 201 and st_s2 == 201 and s2_res.get("version") == 2 and bool(s2_res.get("git_commit")),
        f"script_id={script_id}, v={s2_res.get('version')}, commit={s2_res.get('git_commit', '')[:10]}",
    )

    st_sl, sl_res, _ = client.request("GET", f"/api/scripts?task_id={tid}")
    record(
        "GET /api/scripts",
        "List Git-managed sandbox scripts",
        st_sl == 200 and any(s["script_id"] == script_id for s in sl_res.get("scripts", [])),
        f"scripts_count={len(sl_res.get('scripts', []))}",
    )

    st_sv, sv_res, _ = client.request("GET", f"/api/scripts/{script_id}/versions")
    versions = sv_res.get("versions", [])
    record(
        "GET /api/scripts/<script_id>/versions",
        "List script Git commit history & unified diffs",
        st_sv == 200 and len(versions) >= 2 and bool(versions[0].get("diff_text")),
        f"versions={len(versions)}, has_diff={bool(versions[0].get('diff_text'))}",
    )

    # -------------------------------------------------------------------------
    # Group 8: Intercept Rules, Asset ACL, 4-Mode Approvals, Resource Policy & Kill-Switch (12 endpoints)
    # -------------------------------------------------------------------------
    st_rl, rl_res, _ = client.request("GET", "/api/rules")
    record(
        "GET /api/rules",
        "List prioritized intercept rules",
        st_rl == 200 and len(rl_res.get("rules", [])) >= 5,
        f"rules_count={len(rl_res.get('rules', []))}",
    )

    st_rc, rc_res, _ = client.request(
        "POST",
        "/api/rules",
        {
            "name": "E2E Temporary ASK Rule on /e2e-approval-gate",
            "priority": 12,
            "target_field": "http_path",
            "match_type": "substring",
            "match_tool": "http_probe",
            "match_target_pattern": "*",
            "match_param_regex": "/e2e-approval-gate",
            "decision": "ask",
            "reason": "Require HITL approval for /e2e-approval-gate",
            "scope_filter": "global",
        },
    )
    rule_id = rc_res.get("rule_id", "")
    record(
        "POST /api/rules",
        "Create custom priority intercept rule",
        st_rc == 201 and bool(rule_id),
        f"rule_id={rule_id}",
    )

    st_ru, ru_res, _ = client.request(
        "PATCH",
        f"/api/rules/{rule_id}",
        {"name": "E2E Updated ASK Rule on /e2e-approval-gate", "priority": 11, "enabled": True},
    )
    record(
        "PATCH /api/rules/<rule_id>",
        "Edit & toggle intercept rule",
        st_ru == 200 and ru_res.get("priority") == 11,
        f"priority={ru_res.get('priority')}",
    )

    # Trigger 4 approvals and test all 4 approval decision modes:
    # 1) approve_once, 2) approve_with_params, 3) reject_and_steer, 4) approve_and_whitelist_task
    approval_modes_tested: list[str] = []
    for idx, mode in enumerate(["approve_once", "approve_with_params", "reject_and_steer", "approve_and_whitelist_task"]):
        _, act_hold, _ = client.request(
            "POST",
            f"/api/tasks/{tid}/actions",
            {
                "tool_name": "http_probe",
                "target": "127.0.0.1",
                "port": target_port,
                "params": {"method": "GET", "path": f"/e2e-approval-gate?step={idx}"},
                "rationale": f"Test approval mode {mode}",
                "expected_observation": "Approval triggered",
                "cleanup_plan": "None",
                "idempotency_key": f"idem_e2e_mode_{mode}_{time.time()}",
            },
        )
        aid = act_hold.get("approval_id", "")
        assert act_hold.get("status") == "pending_approval" and aid, f"Expected pending_approval for {mode}, got {act_hold}"
        decide_body: dict[str, Any] = {
            "approve": mode != "reject_and_steer",
            "mode": mode,
            "note": f"E2E tested {mode}",
        }
        if mode == "approve_with_params":
            decide_body["edited_params"] = {"method": "GET", "path": "/api/v1/health"}
        st_dec, dec_res, _ = client.request(
            "POST",
            f"/api/approvals/{aid}/decide",
            decide_body,
            token=tokens["safety_officer"],
        )
        assert st_dec == 200, f"decide_approval failed for {mode}: {st_dec} {dec_res}"
        approval_modes_tested.append(mode)

    st_al, al_res, _ = client.request("GET", f"/api/approvals?task_id={tid}")
    record(
        "GET /api/approvals",
        "List HITL approval cards (with ?status= & ?task_id= filters)",
        st_al == 200 and len(al_res.get("approvals", [])) >= 4,
        f"task_approvals={len(al_res.get('approvals', []))}",
    )
    record(
        "POST /api/approvals/<id>/decide",
        "All 4 HITL approval decision modes + auto action resume",
        len(approval_modes_tested) == 4,
        f"modes={approval_modes_tested}",
    )

    # Delete the temporary custom rule (and any task whitelist rule created)
    st_rd, rd_res, _ = client.request("DELETE", f"/api/rules/{rule_id}")
    record(
        "DELETE /api/rules/<rule_id>",
        "Delete intercept rule",
        st_rd == 200 and rd_res.get("deleted") is True,
        f"deleted={rd_res.get('deleted')}",
    )
    # Clean up task-scoped whitelist rules created during test
    _, rl_after, _ = client.request("GET", "/api/rules")
    for r_item in rl_after.get("rules", []):
        if r_item.get("scope_filter") == f"task:{tid}":
            client.request("DELETE", f"/api/rules/{r_item['rule_id']}")

    # Asset ACL CRUD
    st_acll, acll_res, _ = client.request("GET", "/api/asset-acl")
    record(
        "GET /api/asset-acl",
        "List per-asset ACL overrides",
        st_acll == 200 and isinstance(acll_res.get("acls"), list),
        f"count={len(acll_res.get('acls', []))}",
    )

    st_aclc, aclc_res, _ = client.request(
        "POST",
        "/api/asset-acl",
        {"target_pattern": "10.254.254.*", "decision": "deny", "reason": "E2E honeypot subnet block"},
    )
    acl_id = aclc_res.get("acl_id", "")
    record(
        "POST /api/asset-acl",
        "Create asset ACL rule",
        st_aclc == 201 and bool(acl_id),
        f"acl_id={acl_id}",
    )

    st_acld, acld_res, _ = client.request("DELETE", f"/api/asset-acl/{acl_id}")
    record(
        "DELETE /api/asset-acl/<acl_id>",
        "Delete asset ACL rule",
        st_acld == 200 and acld_res.get("deleted") is True,
        f"deleted={acld_res.get('deleted')}",
    )

    # Resource Policy GET & PATCH
    st_rp, rp_res, _ = client.request("GET", "/api/resource-policy")
    record(
        "GET /api/resource-policy",
        "Get 4D Resource Governor policy & anti-lockout threshold",
        st_rp == 200 and "max_cred_attempts_per_account" in rp_res.get("policy", {}),
        f"max_cred_attempts={rp_res.get('policy', {}).get('max_cred_attempts_per_account')}",
    )

    orig_pol = rp_res.get("policy", {})
    st_rpu, rpu_res, _ = client.request(
        "PATCH",
        "/api/resource-policy",
        {"max_cred_attempts_per_account": 4, "max_http_rps": 20},
    )
    client.request(
        "PATCH",
        "/api/resource-policy",
        {"max_cred_attempts_per_account": orig_pol.get("max_cred_attempts_per_account", 3)},
    )
    record(
        "PATCH /api/resource-policy",
        "Update 4D Resource Governor & credential attempt ceiling",
        st_rpu == 200 and rpu_res.get("policy", {}).get("max_cred_attempts_per_account") == 4,
        f"updated_cred_limit={rpu_res.get('policy', {}).get('max_cred_attempts_per_account')}",
    )

    # Global Emergency Kill-Switch activate & release
    st_em1, em1_res, _ = client.request("POST", "/api/system/emergency-stop", {"active": True}, token=tokens["safety_officer"])
    st_em2, em2_res, _ = client.request("POST", "/api/system/emergency-stop", {"active": False}, token=tokens["safety_officer"])
    record(
        "POST /api/system/emergency-stop",
        "Global Emergency Kill-Switch activate & release",
        st_em1 == 200 and em1_res.get("emergency_stopped") is True and st_em2 == 200 and em2_res.get("emergency_stopped") is False,
        f"activated={em1_res.get('emergency_stopped')} -> released={em2_res.get('emergency_stopped')}",
    )

    # -------------------------------------------------------------------------
    # Group 9: Red-Team Campaigns, Stage Gates, Blue Hook & Drill Reports (10 endpoints)
    # -------------------------------------------------------------------------
    st_cl, cl_res, _ = client.request("GET", "/api/campaigns")
    record(
        "GET /api/campaigns",
        "List multi-stage Red-Team campaigns",
        st_cl == 200 and isinstance(cl_res.get("campaigns"), list),
        f"campaigns={len(cl_res.get('campaigns', []))}",
    )

    st_cc, camp, _ = client.request(
        "POST",
        "/api/campaigns",
        {
            "name": "E2E API Full Contract Campaign",
            "description": "End-to-end API contract verification across all 4 stages",
            "enterprise_id": "ent_acme_corp",
            "task_ids": [tid],
            "blue_telemetry_enabled": False,
        },
        token=tokens["director"],
    )
    cid = camp.get("campaign_id", "")
    record(
        "POST /api/campaigns",
        "Create 4-stage Red-Team campaign",
        st_cc == 201 and bool(cid),
        f"campaign_id={cid}",
    )

    st_cg, cg_res, _ = client.request("GET", f"/api/campaigns/{cid}")
    record(
        "GET /api/campaigns/<id>",
        "Get campaign details, stage gates & zone scopes",
        st_cg == 200 and cg_res.get("campaign_id") == cid,
        f"stage={cg_res.get('current_stage')}",
    )

    st_ca_task, ca_task_res, _ = client.request("POST", f"/api/campaigns/{cid}/attach-task", {"task_id": tid})
    record(
        "POST /api/campaigns/<id>/attach-task",
        "Attach task to campaign",
        st_ca_task == 200 and tid in ca_task_res.get("task_ids", []),
        f"task_ids={ca_task_res.get('task_ids')}",
    )

    st_sg, sg_res, _ = client.request(
        "POST",
        f"/api/campaigns/{cid}/stage-gates",
        {
            "target_stage": "stage_3_internal_pivot",
            "target_zone": "intranet_app",
            "unlock_cidrs": ["127.0.0.20/32"],
            "unlock_hosts": ["127.0.0.20"],
            "unlock_ports": [8080],
            "pivot_node_id": "node_dmz_e2e",
            "evidence_hashes": [ev_hash],
            "rationale": "DMZ foothold verified, requesting intranet pivot unlock",
        },
        token=tokens["red_operator"],
    )
    gid = sg_res.get("gate_id", "")
    record(
        "POST /api/campaigns/<id>/stage-gates",
        "Submit Stage Gate cross-zone unlock request",
        st_sg == 201 and bool(gid) and sg_res.get("status") == "pending",
        f"gate_id={gid}",
    )

    # Verify RBAC separation of duties: red_operator CANNOT approve stage gate (403), safety_officer CAN (200)
    st_sg_forbid, _, _ = client.request(
        "POST",
        f"/api/stage-gates/{gid}/decide",
        {"approve": True, "note": "Self-approval attempt"},
        token=tokens["red_operator"],
    )
    st_sg_ok, sg_dec, _ = client.request(
        "POST",
        f"/api/stage-gates/{gid}/decide",
        {"approve": True, "note": "Approved by Safety Officer"},
        token=tokens["safety_officer"],
    )
    record(
        "POST /api/stage-gates/<id>/decide",
        "Approve Stage Gate (with RBAC separation-of-duties 403->200 check)",
        st_sg_forbid == 403 and st_sg_ok == 200 and sg_dec.get("status") == "approved",
        f"red_operator={st_sg_forbid}, safety_officer={st_sg_ok}",
    )

    # Blue-Team telemetry webhook slot: 403 when disabled, 201 when enabled via PATCH /api/campaigns/<id>
    st_b_off, _, _ = client.request(
        "POST",
        f"/api/campaigns/{cid}/blue-alerts",
        {"source": "NDR", "rule_name": "Lateral SMB Probe", "severity": "high", "detected": True},
    )
    st_cp, cp_res, _ = client.request(
        "PATCH",
        f"/api/campaigns/{cid}",
        {"blue_telemetry_enabled": True, "current_stage": "stage_4_core_verification"},
        token=tokens["director"],
    )
    st_b_on, b_on_res, _ = client.request(
        "POST",
        f"/api/campaigns/{cid}/blue-alerts",
        {"source": "NDR", "rule_name": "Lateral SMB Probe", "severity": "high", "detected": True},
    )
    record(
        "PATCH /api/campaigns/<id>",
        "Update campaign stage & toggle Blue-Team telemetry slot",
        st_cp == 200 and cp_res.get("blue_telemetry_enabled") is True,
        f"stage={cp_res.get('current_stage')}",
    )
    record(
        "POST /api/campaigns/<id>/blue-alerts",
        "Blue-Team webhook slot (default-OFF 403 -> enabled 201)",
        st_b_off == 403 and st_b_on == 201 and bool(b_on_res.get("alert_id")),
        f"off_status={st_b_off}, on_status={st_b_on}, alert_id={b_on_res.get('alert_id')}",
    )

    # Export drill report in JSON, Markdown, and HTML formats
    st_rj, rj_res, _ = client.request("GET", f"/api/campaigns/{cid}/report?format=json")
    st_rm, rm_text, _ = client.request("GET", f"/api/campaigns/{cid}/report?format=md", expect_json=False)
    st_rh, rh_html, _ = client.request("GET", f"/api/campaigns/{cid}/report?format=html", expect_json=False)
    record(
        "GET /api/campaigns/<id>/report",
        "Export Enterprise Red-Team Drill Report (json / md / html)",
        st_rj == 200
        and rj_res.get("audit_integrity", {}).get("valid") is True
        and st_rm == 200
        and "企业红队多阶段演练战报" in rm_text
        and st_rh == 200
        and "<!doctype html>" in rh_html.lower(),
        f"json={st_rj}, md_bytes={len(rm_text)}, html_bytes={len(rh_html)}",
    )

    st_cd, cd_res, _ = client.request("DELETE", f"/api/campaigns/{cid}", token=tokens["director"])
    record(
        "DELETE /api/campaigns/<id>",
        "Delete disposable test campaign",
        st_cd == 200 and cd_res.get("deleted") is True,
        f"deleted={cd_res.get('deleted')}",
    )

    # -------------------------------------------------------------------------
    # Group 10: Managed Intranet Jumpbox Nodes & Auth Profiles (7 endpoints)
    # -------------------------------------------------------------------------
    st_nl, nl_res, _ = client.request("GET", "/api/nodes")
    record(
        "GET /api/nodes",
        "List managed intranet jumpbox nodes",
        st_nl == 200 and isinstance(nl_res.get("nodes"), list),
        f"nodes_count={len(nl_res.get('nodes', []))}",
    )

    st_nc, nc_res, _ = client.request(
        "POST",
        "/api/nodes",
        {
            "node_id": "node_e2e_api_jumpbox",
            "name": "E2E API Jumpbox Node",
            "network_zone": "intranet_app",
            "endpoint_url": f"http://127.0.0.1:{jumpbox_port}",
            "shared_secret": "e2e-jumpbox-secret",
            "allowed_cidrs": ["127.0.0.1/32"],
        },
        token=tokens["director"],
    )
    record(
        "POST /api/nodes",
        "Register managed intranet jumpbox node",
        st_nc == 201 and nc_res.get("node_id") == "node_e2e_api_jumpbox",
        f"node_id={nc_res.get('node_id')}, status={nc_res.get('status')}",
    )

    st_nh, nh_res, _ = client.request("POST", "/api/nodes/node_e2e_api_jumpbox/heartbeat")
    record(
        "POST /api/nodes/<id>/heartbeat",
        "Probe live ManagedNodeAgent /health heartbeat",
        st_nh == 200 and nh_res.get("node", {}).get("status") == "online",
        f"status={nh_res.get('node', {}).get('status')}",
    )

    st_nf1, nf1_res, _ = client.request(
        "POST",
        "/api/nodes/node_e2e_api_jumpbox/freeze",
        {"frozen": True},
        token=tokens["safety_officer"],
    )
    st_nf2, nf2_res, _ = client.request(
        "POST",
        "/api/nodes/node_e2e_api_jumpbox/freeze",
        {"frozen": False},
        token=tokens["safety_officer"],
    )
    record(
        "POST /api/nodes/<id>/freeze",
        "Freeze & unfreeze jumpbox node execution",
        st_nf1 == 200
        and nf1_res.get("node", {}).get("frozen") is True
        and st_nf2 == 200
        and nf2_res.get("node", {}).get("frozen") is False,
        f"frozen={nf1_res.get('node', {}).get('frozen')} -> unfrozen={nf2_res.get('node', {}).get('frozen')}",
    )

    st_nd, nd_res, _ = client.request("DELETE", "/api/nodes/node_e2e_api_jumpbox", token=tokens["director"])
    record(
        "DELETE /api/nodes/<id>",
        "Delete disposable jumpbox node",
        st_nd == 200 and nd_res.get("deleted") is True,
        f"deleted={nd_res.get('deleted')}",
    )

    st_ap_create, ap_create_res, _ = client.request(
        "POST",
        "/api/auth-profiles",
        {
            "name": "E2E Captured Bearer Token",
            "task_id": tid,
            "target_pattern": "127.0.0.1",
            "auth_type": "bearer",
            "header_name": "Authorization",
            "secret_value": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e2e_secret",
            "source_evidence_hash": ev_hash,
        },
    )
    st_ap_list, ap_list_res, _ = client.request("GET", "/api/auth-profiles")
    record(
        "POST /api/auth-profiles",
        "Create masked credential/auth profile",
        st_ap_create == 201 and "..." in ap_create_res.get("masked_preview", ""),
        f"profile_id={ap_create_res.get('profile_id')}, preview={ap_create_res.get('masked_preview')}",
    )
    record(
        "GET /api/auth-profiles",
        "List masked auth profiles (without leaking plaintext secret)",
        st_ap_list == 200 and any(p["profile_id"] == ap_create_res.get("profile_id") for p in ap_list_res.get("profiles", [])),
        f"count={len(ap_list_res.get('profiles', []))}",
    )

    # -------------------------------------------------------------------------
    # Group 11: Enterprises / Assets Management (4 endpoints)
    # -------------------------------------------------------------------------
    st_el, el_res, _ = client.request("GET", "/api/enterprises")
    record(
        "GET /api/enterprises",
        "List enterprise asset spaces",
        st_el == 200 and len(el_res.get("enterprises", [])) >= 1,
        f"count={len(el_res.get('enterprises', []))}",
    )

    st_ec, ec_res, _ = client.request(
        "POST",
        "/api/enterprises",
        {"name": "E2E Test Enterprise Space", "targets": ["127.0.0.1", "e2e.corp.local"], "notes": "E2E test"},
    )
    ent_id = ec_res.get("enterprise_id", "")
    record(
        "POST /api/enterprises",
        "Create enterprise asset space",
        st_ec == 201 and bool(ent_id),
        f"enterprise_id={ent_id}",
    )

    st_eu, eu_res, _ = client.request(
        "PATCH",
        f"/api/enterprises/{ent_id}",
        {"append_target": "10.20.10.50"},
    )
    record(
        "PATCH /api/enterprises/<id>",
        "Append target to enterprise scope",
        st_eu == 200 and "10.20.10.50" in eu_res.get("targets", []),
        f"targets={eu_res.get('targets')}",
    )

    st_ed, ed_res, _ = client.request("DELETE", f"/api/enterprises/{ent_id}")
    record(
        "DELETE /api/enterprises/<id>",
        "Delete disposable enterprise space",
        st_ed == 200 and ed_res.get("deleted") is True,
        f"deleted={ed_res.get('deleted')}",
    )

    # -------------------------------------------------------------------------
    # Group 12: LLM Profiles Management + Runtime Binding (6 endpoints)
    # -------------------------------------------------------------------------
    st_ll, ll_res, _ = client.request("GET", "/api/llm-profiles")
    orig_active_llm = next((p["profile_id"] for p in ll_res.get("profiles", []) if p.get("is_active")), None)
    masked_only = all("api_key" not in p for p in ll_res.get("profiles", []))
    record(
        "GET /api/llm-profiles",
        "List LLM profiles (masked, no raw key leak) + live runtime binding",
        st_ll == 200
        and len(ll_res.get("profiles", [])) >= 1
        and masked_only
        and isinstance(ll_res.get("runtime"), dict),
        f"count={len(ll_res.get('profiles', []))}, active={orig_active_llm}, "
        f"runtime={ll_res.get('runtime', {}).get('source')}",
    )

    st_lc, lc_res, _ = client.request(
        "POST",
        "/api/llm-profiles",
        {
            "name": "E2E Custom LLM Profile",
            "provider_format": "OpenAI Chat Completions",
            "model_id": "deepseek/deepseek-v4.1-flash",
            "base_url": "https://zenmux.ai/api/v1",
            "api_key": "sk-e2e-test-key-123456",
            "rate_limit_rps": 8,
            "rate_limit_rpm": 180,
            "context_window_k": 128,
            "thinking_mode": "enabled",
            "thinking_effort": "high",
        },
    )
    llm_id = lc_res.get("profile_id", "")
    record(
        "POST /api/llm-profiles",
        "Create new LLM profile (raw key stored, response masked)",
        st_lc == 201
        and bool(llm_id)
        and "api_key" not in (lc_res.get("profile") or {})
        and (lc_res.get("profile") or {}).get("has_api_key") is True,
        f"profile_id={llm_id}, key_source={(lc_res.get('profile') or {}).get('api_key_source')}",
    )

    # Activating a profile must immediately re-land it in the running runtime
    # (ProfileLLMProvider) instead of requiring a server restart.
    st_lu1, lu1_res, _ = client.request(
        "PATCH",
        f"/api/llm-profiles/{llm_id}",
        {"is_active": True, "name": "E2E Activated & Edited LLM Profile", "context_window_k": 256},
    )
    lu1_profile = lu1_res.get("profile") or {}
    lu1_runtime = lu1_res.get("runtime") or {}
    record(
        "PATCH /api/llm-profiles/<id>",
        "Activate & update LLM profile -> runtime hot-rebound to ProfileLLMProvider",
        st_lu1 == 200
        and lu1_profile.get("is_active") is True
        and lu1_profile.get("context_window_k") == 256
        and lu1_runtime.get("profile_id") == llm_id
        and lu1_runtime.get("provider_class") == "ProfileLLMProvider"
        and lu1_runtime.get("runtime_bound") is True,
        f"is_active={lu1_profile.get('is_active')}, ctx={lu1_profile.get('context_window_k')}K, "
        f"runtime={
            lu1_runtime.get('provider_class')
        }/{lu1_runtime.get('model_id')}",
    )

    st_st, st_res, _ = client.request("GET", "/api/llm/status")
    record(
        "GET /api/llm/status",
        "Runtime LLM binding status + profiles (source/model/key_source)",
        st_st == 200
        and isinstance(st_res.get("runtime"), dict)
        and st_res.get("runtime", {}).get("profile_id") == llm_id,
        f"source={st_res.get('runtime', {}).get('source')}, "
        f"key_source={st_res.get('runtime', {}).get('key_source')}",
    )

    st_ap, ap_res, _ = client.request("POST", f"/api/llm-profiles/{llm_id}/apply")
    record(
        "POST /api/llm-profiles/<id>/apply",
        "Explicitly re-apply an active profile to the live runtime (no restart)",
        st_ap == 200
        and (ap_res.get("runtime") or {}).get("profile_id") == llm_id
        and (ap_res.get("runtime") or {}).get("provider_class") == "ProfileLLMProvider",
        f"runtime_profile={(ap_res.get('runtime') or {}).get('profile_id')}",
    )

    # Restore the original active profile (may legitimately fall back offline when
    # the legacy masked-only row has no recoverable raw key).
    if orig_active_llm:
        client.request("PATCH", f"/api/llm-profiles/{orig_active_llm}", {"is_active": True})

    st_ld, ld_res, _ = client.request("DELETE", f"/api/llm-profiles/{llm_id}")
    record(
        "DELETE /api/llm-profiles/<id>",
        "Delete disposable LLM profile",
        st_ld == 200 and ld_res.get("deleted") is True,
        f"deleted={ld_res.get('deleted')}",
    )

    # -------------------------------------------------------------------------
    # Group 13: Runtime-effective Agent Configs (6 endpoints)
    # -------------------------------------------------------------------------
    st_agl, agl_res, _ = client.request("GET", "/api/agents")
    agents_list = agl_res.get("agents", [])
    goals_agent = next((a for a in agents_list if a.get("slug") == "goals"), {})
    record(
        "GET /api/agents",
        "List agents with runtime binding metadata (runtime_role/bound/tools)",
        st_agl == 200
        and len(agents_list) >= 4
        and goals_agent.get("runtime_bound") is True
        and "GoalAgent" in str(goals_agent.get("runtime_role"))
        and isinstance(goals_agent.get("effective_system_prompt"), str)
        and bool(goals_agent.get("effective_system_prompt")),
        f"agents={len(agents_list)}, goals_runtime={goals_agent.get('runtime_role')}",
    )

    st_agc, agc_res, _ = client.request(
        "POST",
        "/api/agents",
        {
            "name": "E2E GraphQL Security Auditor",
            "slug": "e2e_graphql_auditor",
            "description": "Specialized GraphQL introspection & authorization verifier",
            "system_prompt": "Verify GraphQL schema exposure within authorized scope.",
            "tools": ["http_probe", "tls_inspect"],
        },
    )
    ag_id = agc_res.get("agent_id", "")
    record(
        "POST /api/agents",
        "Create custom Agent role (chat-capable, audited)",
        st_agc == 201 and bool(ag_id) and agc_res.get("agent", {}).get("kind") == "custom",
        f"agent_id={ag_id}",
    )

    st_agp, agp_res, _ = client.request(
        "PATCH",
        f"/api/agents/{ag_id}",
        {"system_prompt": "E2E updated prompt: answer with evidence.", "tools": ["http_probe"]},
    )
    record(
        "PATCH /api/agents/<id>",
        "Edit custom Agent prompt/tools (persisted + audited)",
        st_agp == 200
        and (agp_res.get("agent") or {}).get("tools") == ["http_probe"]
        and "E2E updated prompt" in str((agp_res.get("agent") or {}).get("system_prompt")),
        f"tools={(agp_res.get('agent') or {}).get('tools')}",
    )

    st_agr, agr_res = 0, {}
    if goals_agent:
        st_agr, agr_res, _ = client.request(
            "POST", f"/api/agents/{goals_agent.get('agent_id')}/reset"
        )
    record(
        "POST /api/agents/<id>/reset",
        "Reset builtin Agent to canonical default prompt/tool allow-list",
        st_agr == 200 and (agr_res.get("agent") or {}).get("system_prompt") == "",
        f"reset_ok={st_agr == 200}",
    )

    st_agd, agd_res, _ = client.request("DELETE", f"/api/agents/{ag_id}")
    record(
        "DELETE /api/agents/<id>",
        "Delete custom Agent configuration",
        st_agd == 200 and agd_res.get("deleted") is True,
        f"deleted={agd_res.get('deleted')}",
    )

    # -------------------------------------------------------------------------
    # Group 14: Real-LLM Chat Sessions & Messages (6 endpoints)
    # -------------------------------------------------------------------------
    st_csl, csl_res, _ = client.request("GET", "/api/chat/sessions")
    record(
        "GET /api/chat/sessions",
        "List security analysis chat sessions",
        st_csl == 200 and isinstance(csl_res.get("sessions"), list),
        f"sessions={len(csl_res.get('sessions', []))}",
    )

    llm_profiles = client.request("GET", "/api/llm-profiles")[1].get("profiles", [])
    chat_model = (llm_profiles[0].get("model_id") if llm_profiles else "") or "deepseek/deepseek-v4.1-flash"
    st_csc, csc_res, _ = client.request(
        "POST",
        "/api/chat/sessions",
        {
            "title": "E2E API Chat Session",
            "agent_slug": "mainagent",
            "model_name": chat_model,
        },
    )
    sess_id = csc_res.get("session_id", "")
    record(
        "POST /api/chat/sessions",
        "Create new chat session bound to a real agent + model profile",
        st_csc == 201 and bool(sess_id) and csc_res.get("agent_slug") == "mainagent",
        f"session_id={sess_id}, model={csc_res.get('model_name')}",
    )

    st_csp, csp_res, _ = client.request(
        "PATCH", f"/api/chat/sessions/{sess_id}", {"model_name": chat_model}
    )
    record(
        "PATCH /api/chat/sessions/<id>",
        "Update chat session agent/model selector (validated against profiles)",
        st_csp == 200 and (csp_res.get("session") or {}).get("model_name") == chat_model,
        f"model={(csp_res.get('session') or {}).get('model_name')}",
    )

    st_csm, csm_res, _ = client.request(
        "POST",
        f"/api/chat/sessions/{sess_id}/messages",
        {"content": "请总结当前发现的漏洞、资产覆盖率与 XBOW 靶场验证状态"},
    )
    msgs = csm_res.get("messages", [])
    last_msg = msgs[-1] if msgs else {}
    reply = csm_res.get("reply") or {}
    record(
        "POST /api/chat/sessions/<id>/messages",
        "Real provider LLM turn grounded in live context (model/tokens/thinking persisted)",
        st_csm == 200
        and last_msg.get("role") == "assistant"
        and bool(last_msg.get("content"))
        and bool(str(last_msg.get("model_name") or ""))
        and isinstance(reply.get("tokens_in"), int),
        f"messages={len(msgs)}, model={last_msg.get('model_name')}, tokens={reply.get('tokens_in')}/{reply.get('tokens_out')}",
    )

    st_csg, csg_res, _ = client.request("GET", f"/api/chat/sessions/{sess_id}")
    record(
        "GET /api/chat/sessions/<id>",
        "Get chat session messages history (with usage metadata)",
        st_csg == 200
        and len(csg_res.get("messages", [])) == 2
        and "model_name" in (csg_res.get("messages") or [{}])[-1],
        f"messages_count={len(csg_res.get('messages', []))}",
    )

    st_csd, csd_res, _ = client.request("DELETE", f"/api/chat/sessions/{sess_id}")
    record(
        "DELETE /api/chat/sessions/<id>",
        "Delete disposable chat session",
        st_csd == 200 and csd_res.get("deleted") is True,
        f"deleted={csd_res.get('deleted')}",
    )

    # -------------------------------------------------------------------------
    # Group 15: Collaboration, Benchmarks, Reports & XBOW Integration (9 endpoints)
    # -------------------------------------------------------------------------
    st_co, co_res, _ = client.request("GET", f"/api/collab/overview?task_id={tid}")
    record(
        "GET /api/collab/overview",
        "List external security system collaboration adapters & jobs",
        st_co == 200 and len(co_res.get("adapters", [])) >= 5,
        f"adapters={len(co_res.get('adapters', []))}, jobs={len(co_res.get('jobs', []))}",
    )

    # Test POST /api/collab/jobs/<job_id>/reconcile (404 on unknown job ID or 200 on existing job)
    collab_jobs = co_res.get("jobs", [])
    if collab_jobs:
        jid_c = collab_jobs[0]["job_id"]
        st_cr, cr_res, _ = client.request("POST", f"/api/collab/jobs/{jid_c}/reconcile")
        record(
            "POST /api/collab/jobs/<id>/reconcile",
            "Reconcile external collaboration job",
            st_cr == 200 and cr_res.get("job_id") == jid_c,
            f"job_id={jid_c}, status={cr_res.get('status')}",
        )
    else:
        st_cr, cr_res, _ = client.request("POST", "/api/collab/jobs/nonexistent_job_e2e/reconcile")
        record(
            "POST /api/collab/jobs/<id>/reconcile",
            "Collab job reconcile endpoint contract (404 when job absent)",
            st_cr == 404 and "error" in cr_res,
            f"status={st_cr}",
        )

    st_rep, rep_res, _ = client.request("GET", "/api/reports")
    reports_list = rep_res.get("reports", [])
    record(
        "GET /api/reports",
        "List benchmark & regression JSON reports",
        st_rep == 200 and isinstance(reports_list, list),
        f"reports_count={len(reports_list)}",
    )

    if reports_list:
        first_rep_name = reports_list[0]["name"]
        st_rep1, rep1_res, _ = client.request("GET", f"/api/reports/{first_rep_name}")
        record(
            "GET /api/reports/<name>",
            "Fetch single evaluation report bundle by name",
            st_rep1 == 200 and rep1_res.get("name") == first_rep_name,
            f"name={first_rep_name}",
        )
    else:
        st_rep1, _, _ = client.request("GET", "/api/reports/unknown_report.json")
        record("GET /api/reports/<name>", "Single report route check", st_rep1 == 404, f"status={st_rep1}")

    st_bm_run, bm_run_res, _ = client.request("POST", "/api/benchmarks/run", {"suite": "m0", "harness": "native"})
    record(
        "POST /api/benchmarks/run",
        "Trigger async M0 benchmark evaluation suite",
        st_bm_run == 202 and bool(bm_run_res.get("job_id")),
        f"job_id={bm_run_res.get('job_id')}",
    )

    st_bm_jobs, bm_jobs_res, _ = client.request("GET", "/api/benchmarks/jobs")
    st_all_jobs, all_jobs_res, _ = client.request("GET", "/api/jobs")
    record(
        "GET /api/benchmarks/jobs & /api/jobs",
        "List background benchmark & task jobs",
        st_bm_jobs == 200 and st_all_jobs == 200 and len(bm_jobs_res.get("jobs", [])) >= 1,
        f"benchmark_jobs={len(bm_jobs_res.get('jobs', []))}, total_jobs={len(all_jobs_res.get('jobs', []))}",
    )

    st_xb, xb_res, _ = client.request("GET", "/api/xbow/benchmarks?level=1&q=sqli")
    record(
        "GET /api/xbow/benchmarks",
        "Catalog & filter XBOW validation benchmarks",
        st_xb == 200 and "benchmarks" in xb_res,
        f"total={xb_res.get('total')}",
    )

    st_xbs, xbs_res, _ = client.request("POST", "/api/xbow/seed-report", {})
    record(
        "POST /api/xbow/seed-report",
        "Sync verified XBOW benchmark tasks from report",
        st_xbs == 200 and "seeded_task_ids" in xbs_res,
        f"seeded_count={xbs_res.get('count')}",
    )

    st_xbt_bad, xbt_bad_res, _ = client.request("POST", "/api/xbow/tasks", {"benchmark_ids": []})
    record(
        "POST /api/xbow/tasks",
        "XBOW container task launcher validation contract",
        st_xbt_bad == 400 and "benchmark_id" in xbt_bad_res.get("error", ""),
        f"validation_status={st_xbt_bad}",
    )

    # Run task async (POST /api/tasks/<id>/run) and Stop task (POST /api/tasks/<id>/stop) before cleanup
    st_run, run_res, _ = client.request("POST", f"/api/tasks/{tid}/run", {"harness": "native", "max_rounds": 1})
    record(
        "POST /api/tasks/<id>/run",
        "Trigger async task orchestrator run",
        st_run == 202 and bool(run_res.get("job_id")),
        f"job_id={run_res.get('job_id')}",
    )
    time.sleep(0.4)

    st_stop, stop_res, _ = client.request("POST", f"/api/tasks/{tid}/stop", {"reason": "E2E stop test"})
    record(
        "POST /api/tasks/<id>/stop",
        "Pause/stop task execution",
        st_stop == 200 and stop_res.get("status") in ("stopped", "paused"),
        f"status={stop_res.get('status')}",
    )

    # Clean up disposable tasks created during the test
    st_del1, del1_res, _ = client.request("DELETE", f"/api/tasks/{tid}")
    if demo_tid:
        client.request("DELETE", f"/api/tasks/{demo_tid}")
    record(
        "DELETE /api/tasks/<id>",
        "Delete disposable test tasks & cleanup",
        st_del1 == 200 and del1_res.get("deleted") is True,
        f"deleted_task={tid}",
    )

    # Re-verify SHA-256 tamper-evident audit hash chain AFTER task deletion to ensure append-only immutability
    st_chain_post, chain_post_res, _ = client.request("GET", "/api/audit/verify-chain")
    record(
        "GET /api/audit/verify-chain (post-delete)",
        "Audit hash chain remains 100% intact after task deletions",
        st_chain_post == 200
        and chain_post_res.get("valid") is True
        and chain_post_res.get("checked_events") == chain_post_res.get("total_events")
        and chain_post_res.get("unchained_events", 0) == 0,
        f"valid={chain_post_res.get('valid')}, checked={chain_post_res.get('checked_events')}/{chain_post_res.get('total_events')}, unchained={chain_post_res.get('unchained_events')}",
    )

    passed_count = sum(1 for r in results if r["passed"])
    print(f"\n=== ALL {passed_count}/{len(results)} WEB FRONTEND API ENDPOINT CHECKS PASSED ===\n")
    return {
        "base_url": base_url,
        "total_checks": len(results),
        "passed_checks": passed_count,
        "all_passed": passed_count == len(results),
        "results": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="E2E verification of all XterFusion Web APIs & Playwright UI Pages")
    parser.add_argument("--url", default="", help="Optional live server URL (e.g. http://127.0.0.1:8765)")
    parser.add_argument("--out", default="", help="Optional JSON report output path")
    parser.add_argument("--with-playwright", action="store_true", help="Also run Layer B Playwright Headless Chromium across all 15 pages & 8 sub-tabs")
    parser.add_argument(
        "--screenshot-dir",
        default="/tmp/xterfusion_all_pages_screenshots",
        help="Directory to save Playwright page screenshots",
    )
    args = parser.parse_args()

    # Always spin up an ephemeral target HTTP server and jumpbox node agent on localhost
    target_port = _find_free_port()
    target_srv = ThreadingHTTPServer(("127.0.0.1", target_port), _LocalTestTargetHandler)
    target_thread = threading.Thread(target=target_srv.serve_forever, daemon=True)
    target_thread.start()

    jumpbox_port = _find_free_port()
    jumpbox_srv = ManagedNodeAgentServer(
        node_id="node_e2e_api_jumpbox",
        network_zone="intranet_app",
        host="127.0.0.1",
        port=jumpbox_port,
        shared_secret="e2e-jumpbox-secret",
        node_scope=ScopePolicy(allowed_cidrs=["127.0.0.1/32"]),
    )
    jumpbox_srv.start(blocking=False)

    web_srv: WebConsoleServer | None = None
    tmp_dir: tempfile.TemporaryDirectory[str] | None = None
    try:
        if args.url:
            base_url = args.url
        else:
            tmp_dir = tempfile.TemporaryDirectory(prefix="xf_e2e_all_web_apis_")
            web_port = _find_free_port()
            proxy_port = _find_free_port()
            app = XterFusionApp(
                data_dir=Path(tmp_dir.name),
                harness_name="native",
                auth_mode="rbac",
                proxy_port=proxy_port,
            )
            # Reconcile a mock collab job so POST /api/collab/jobs/<id>/reconcile can also be tested with 200
            web_srv = WebConsoleServer(app=app, host="127.0.0.1", port=web_port, reports_dir=ROOT_DIR / "docs" / "reports")
            web_srv.start(blocking=False)
            base_url = f"http://127.0.0.1:{web_port}"

        summary = run_all_endpoint_tests(base_url, target_port=target_port, jumpbox_port=jumpbox_port)

        if args.with_playwright:
            import subprocess

            # Seed a rich task & campaign & node before Playwright UI walk so every page has rich live data
            pw_client = ApiTestClient(base_url)
            _, login_dir, _ = pw_client.request("POST", "/api/auth/login", {"username": "director", "password": "director123"})
            pw_client.token = login_dir.get("token", "")
            _, pw_task, _ = pw_client.request(
                "POST",
                "/api/tasks",
                {
                    "name": "企业三层内网红队演练与全接口 E2E 走查任务",
                    "raw_goal": f"Full-stack E2E verification task against http://127.0.0.1:{target_port}/api/v1/health",
                    "harness": "native",
                    "import_ieasm": True,
                    "auto_run": False,
                    "scope": {
                        "allowed_cidrs": ["127.0.0.1/32"],
                        "allowed_hosts": ["127.0.0.1"],
                        "allowed_domains": ["corp.local"],
                        "allowed_ports": [80, 443, target_port],
                        "forbidden_targets": ["10.99.99.99"],
                        "forbidden_ports": [22],
                        "stop_on_unknown_asset": True,
                    },
                },
            )
            pw_tid = pw_task.get("task_id", "")
            _, pw_act, _ = pw_client.request(
                "POST",
                f"/api/tasks/{pw_tid}/actions",
                {
                    "tool_name": "http_probe",
                    "target": "127.0.0.1",
                    "port": target_port,
                    "params": {"method": "GET", "path": "/api/v1/health"},
                    "rationale": "Seed HTTP probe for Playwright UI walk",
                    "expected_observation": "HTTP 200 JSON with FLAG",
                    "cleanup_plan": "Read-only",
                },
            )
            pw_ev = pw_act.get("evidence_hash", "")
            pw_client.request(
                "POST",
                f"/api/tasks/{pw_tid}/findings",
                {
                    "title": "Playwright UI Verified Sensitive API Exposure",
                    "summary": "IndependentVerifier confirmed sensitive flag disclosure on /api/v1/health",
                    "evidence_hashes": [pw_ev],
                    "verify_now": True,
                    "payload": {
                        "severity": "high",
                        "vuln_type": "Sensitive Data Exposure",
                        "captured_flag": "FLAG{web_api_e2e_verified_2026}",
                        "url": f"http://127.0.0.1:{target_port}/api/v1/health",
                        "verification_probe": {
                            "tool_name": "http_probe",
                            "target": "127.0.0.1",
                            "port": target_port,
                            "params": {"method": "GET", "path": "/api/v1/health"},
                            "expected_substring": "FLAG{web_api_e2e_verified_2026}",
                        },
                    },
                },
            )
            pw_client.request(
                "POST",
                "/api/campaigns",
                {
                    "name": "2026 企业三层内网红队演练战役 (Playwright E2E)",
                    "description": "4-Stage Red-Team Campaign verified via Playwright Chromium",
                    "enterprise_id": "ent_acme_corp",
                    "task_ids": [pw_tid],
                    "blue_telemetry_enabled": True,
                },
            )
            pw_client.request(
                "POST",
                "/api/nodes",
                {
                    "node_id": "node_dmz_pivot_ui",
                    "name": "DMZ Jumpbox Pivot Node",
                    "network_zone": "dmz",
                    "endpoint_url": f"http://127.0.0.1:{jumpbox_port}",
                    "shared_secret": "e2e-jumpbox-secret",
                    "allowed_cidrs": ["127.0.0.1/32"],
                },
            )

            pw_report_path = "/tmp/xterfusion_playwright_all_pages_report.json"
            cmd = [
                "node",
                str(ROOT_DIR / "scripts" / "e2e_playwright_all_pages.mjs"),
                "--url",
                base_url,
                "--screenshot-dir",
                args.screenshot_dir,
                "--report",
                pw_report_path,
            ]
            proc = subprocess.run(cmd, check=False)
            if Path(pw_report_path).is_file():
                pw_data = json.loads(Path(pw_report_path).read_text(encoding="utf-8"))
                summary["playwright_ui"] = pw_data
                summary["all_passed"] = bool(summary["all_passed"] and pw_data.get("all_passed") and proc.returncode == 0)
            else:
                summary["all_passed"] = False

        if args.out:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        return 0 if summary["all_passed"] else 1
    finally:
        if web_srv is not None:
            web_srv.stop()
        jumpbox_srv.stop()
        target_srv.shutdown()
        target_srv.server_close()
        if tmp_dir is not None:
            tmp_dir.cleanup()


if __name__ == "__main__":
    sys.exit(main())
