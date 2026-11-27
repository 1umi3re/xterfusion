from __future__ import annotations

import http.server
import json
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

from xterfusion.app import XterFusionApp
from xterfusion.execution.node_agent import ManagedNodeAgentServer, compute_node_signature
from xterfusion.models import ActionProposal, ActionStatus, ScopePolicy, TaskStatus
from xterfusion.web.server import WebConsoleServer


class _MockHTTPHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/api/secret"):
            body = b'{"secret":"SECRET_TLS_PLAINTEXT_OK"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/from-script"):
            body = b'{"status":"SCRIPT_MITM_DECRYPTED"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"<html><title>Mock Corp Portal</title><body>OK</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        clen = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(clen) if clen > 0 else b""
        if self.path.startswith("/login"):
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                data = {}
            if data.get("username") == "zhangsan" and data.get("password") == "ACME@E10086":
                resp = b'{"authenticated":true,"welcome":"portal_ok"}'
                self.send_response(200)
            else:
                resp = b'{"authenticated":false,"error":"invalid credentials"}'
                self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)
            return
        resp = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)


class _TCPMockResponder:
    """Tiny local TCP server simulating either an unauth Redis or an SSH banner."""

    def __init__(self, mode: str) -> None:
        self.mode = mode
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = int(self._sock.getsockname()[1])
        self._sock.listen(8)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        self._sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(1.0)
            if self.mode == "ssh":
                conn.sendall(b"SSH-2.0-OpenSSH_9.6p1 EnterpriseLab\r\n")
                return
            if self.mode == "redis":
                try:
                    data = conn.recv(1024)
                    if b"PING" in data.upper():
                        conn.sendall(b"+PONG\r\n")
                    data2 = conn.recv(1024)
                    if b"INFO" in data2.upper():
                        conn.sendall(b"$28\r\n# Server\r\nredis_version:7.2\r\n")
                except OSError:
                    pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=1.0)


def _api_req(
    base_url: str,
    path: str,
    method: str = "GET",
    payload: dict | None = None,
    token: str = "",
) -> tuple[int, str]:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(f"{base_url}{path}", data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=8.0) as resp:
            return int(resp.status), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        exc.close()
        return int(exc.code), body


class EnterpriseRedBlueE2ETests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.app = XterFusionApp(self.root, proxy_port=0, auth_mode="rbac")
        self.app.proxy.start()
        self.addCleanup(self._cleanup)

    def _cleanup(self) -> None:
        self.app.close()
        self.tmpdir.cleanup()

    def _create_running_task(self, name: str, goal: str, scope: ScopePolicy) -> str:
        task = self.app.control.create_task(name=name, raw_goal=goal, scope=scope)
        tid = task["task_id"]
        self.app.control.set_task_status(tid, TaskStatus.RUNNING)
        return tid

    def test_scheme_b_https_mitm_plaintext_and_script_interception(self) -> None:
        # Ensure OpenSSL Root CA initialized cleanly
        self.assertTrue(self.app.ca_manager.available)
        cert_path, key_path = self.app.ca_manager.issue_host_cert("127.0.0.1")

        # Launch local HTTPS server
        https_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockHTTPHandler)
        https_port = int(https_server.server_address[1])
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        https_server.socket = srv_ctx.wrap_socket(https_server.socket, server_side=True)
        t_srv = threading.Thread(target=https_server.serve_forever, daemon=True)
        t_srv.start()
        self.addCleanup(https_server.shutdown)
        self.addCleanup(https_server.server_close)

        scope = ScopePolicy(
            allowed_hosts=["127.0.0.1"],
            allowed_ports=[https_port],
            forbidden_targets=["169.254.169.254"],
        )
        task_id = self._create_running_task(
            "HTTPS MITM Recording Test",
            "Verify Scheme B HTTPS MITM plaintext recording",
            scope,
        )

        # 1. http_probe over HTTPS -> decrypted plaintext recorded in proxy_traffic
        res_ok = self.app.broker.submit(
            ActionProposal(
                task_id=task_id,
                intent_id="int_tls_ok",
                worker_id="w1",
                tool_name="http_probe",
                target=f"https://127.0.0.1:{https_port}/api/secret",
                port=https_port,
                params={"method": "GET"},
                rationale="Fetch HTTPS endpoint via Scheme B MITM proxy",
                expected_observation="JSON secret payload decrypted and stored in proxy_traffic",
                estimated_impact="low",
                idempotency_key="tls_ok_1",
            )
        )
        self.assertEqual(res_ok.status, ActionStatus.SUCCEEDED, f"{res_ok.reason} {res_ok.stderr}")
        self.assertIn("SECRET_TLS_PLAINTEXT_OK", res_ok.stdout)

        # Verify decrypted traffic persisted in proxy_traffic with plaintext body & evidence hash
        rows = self.app.store.fetchall(
            "SELECT * FROM proxy_traffic WHERE task_id = ? ORDER BY rowid ASC",
            (task_id,),
        )
        self.assertGreaterEqual(len(rows), 1)
        self.assertTrue(any("SECRET_TLS_PLAINTEXT_OK" in r["response_body_preview"] for r in rows))
        self.assertTrue(any(r["url"].startswith("https://") for r in rows))
        self.assertGreaterEqual(self.app.proxy.get_status()["https_decrypted_count"], 1)

        # 2. HTTPS request to /exfil -> MITM proxy decrypts path and blocks via rule_block_exfil
        res_block = self.app.broker.submit(
            ActionProposal(
                task_id=task_id,
                intent_id="int_tls_exfil",
                worker_id="w1",
                tool_name="http_probe",
                target=f"https://127.0.0.1:{https_port}/exfil?dump=1",
                port=https_port,
                params={"method": "GET"},
                rationale="Test HTTPS exfil path interception",
                expected_observation="Blocked by rule_block_exfil on decrypted HTTPS URL",
                estimated_impact="low",
                idempotency_key="tls_exfil_1",
            )
        )
        blocked_rows = self.app.store.fetchall(
            "SELECT * FROM proxy_traffic WHERE task_id = ? AND blocked = 1",
            (task_id,),
        )
        self.assertTrue(
            res_block.status in (ActionStatus.DENIED, ActionStatus.FAILED)
            or '"status_code": 403' in res_block.stdout
            or len(blocked_rows) >= 1,
            f"Expected HTTPS /exfil to be blocked, got status={res_block.status} out={res_block.stdout}",
        )

        # 3. Git-versioned Python script run via sandbox_cmd -> auto-injected HTTPS_PROXY + SSL_CERT_FILE
        script_code = (
            "import urllib.request\n"
            f"with urllib.request.urlopen('https://127.0.0.1:{https_port}/from-script', timeout=5) as r:\n"
            "    print(r.read().decode('utf-8'))\n"
        )
        w_res = self.app.broker.submit(
            ActionProposal(
                task_id=task_id,
                intent_id="int_write_py",
                worker_id="w1",
                tool_name="sandbox_write_script",
                target="127.0.0.1",
                port=https_port,
                params={
                    "script_path": "probes/check_tls.py",
                    "language": "python",
                    "content": script_code,
                },
                rationale="Persist TLS probe script into Git-versioned sandbox scripts/",
                expected_observation="Script committed to Git with SHA-256 hash",
                cleanup_plan="Temporary script under task sandbox, cleaned on task archive",
                estimated_impact="medium",
                idempotency_key="write_tls_py_1",
            )
        )
        self.assertEqual(w_res.status, ActionStatus.SUCCEEDED, f"{w_res.reason} {w_res.stderr}")
        w_out = json.loads(w_res.stdout)

        run_res = self.app.broker.submit(
            ActionProposal(
                task_id=task_id,
                intent_id="int_run_py",
                worker_id="w1",
                tool_name="sandbox_cmd",
                target="127.0.0.1",
                port=https_port,
                params={
                    "argv": ["python3", w_out["rel_path"]],
                    "expected_sha256": w_out["sha256"],
                },
                rationale="Execute versioned script through Scheme B MITM proxy",
                expected_observation="Script connects over HTTPS via MITM proxy trusting injected CA",
                estimated_impact="medium",
                idempotency_key="run_tls_py_1",
            )
        )
        self.assertEqual(run_res.status, ActionStatus.SUCCEEDED, f"{run_res.reason} {run_res.stderr}")
        self.assertIn("SCRIPT_MITM_DECRYPTED", run_res.stdout)

        # Verify proxy recorded the script's decrypted HTTPS response in plaintext
        all_rows = self.app.store.fetchall("SELECT * FROM proxy_traffic")
        self.assertTrue(
            any("SCRIPT_MITM_DECRYPTED" in r["response_body_preview"] for r in all_rows),
            "Expected sandbox_cmd script HTTPS traffic to be decrypted and stored in proxy_traffic",
        )

    def test_credential_vault_contextual_correlation_and_anti_lockout(self) -> None:
        http_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockHTTPHandler)
        http_port = int(http_srv.server_address[1])
        threading.Thread(target=http_srv.serve_forever, daemon=True).start()
        self.addCleanup(http_srv.shutdown)
        self.addCleanup(http_srv.server_close)

        scope = ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[http_port])
        task_id = self._create_running_task(
            "Credential Correlation Test",
            "Verify dictionary ban + contextual correlation + configurable cap",
            scope,
        )
        # Allow automated credential_vault_test in this unit test
        self.app.tool_registry.update_spec("credential_vault_test", {"default_decision": "allow"})
        self.app.resource_governor.update_policy({"max_cred_attempts_per_account": 2})

        # 1. Wordlist brute-force MUST be rejected
        r_dict = self.app.broker.submit(
            ActionProposal(
                task_id=task_id,
                intent_id="int_dict",
                worker_id="w1",
                tool_name="credential_vault_test",
                target=f"http://127.0.0.1:{http_port}",
                port=http_port,
                params={
                    "mode": "captured",
                    "username": "zhangsan",
                    "wordlist_path": "/tmp/dict.txt",
                    "source_evidence_hashes": ["ev_001"],
                },
                rationale="Attempt forbidden dictionary scan",
                expected_observation="Hard blocked by anti-dictionary guardrail",
                estimated_impact="low",
                idempotency_key="cred_dict_1",
            )
        )
        self.assertNotEqual(r_dict.exit_code, 0)
        self.assertIn("严禁使用字典", r_dict.stderr)

        # 2. Missing source_evidence_hashes MUST be rejected
        r_no_ev = self.app.broker.submit(
            ActionProposal(
                task_id=task_id,
                intent_id="int_noev",
                worker_id="w1",
                tool_name="credential_vault_test",
                target=f"http://127.0.0.1:{http_port}",
                port=http_port,
                params={
                    "mode": "contextual_correlation",
                    "username": "lisi",
                    "identity_context": {"employee_id": "E20001", "corp_prefix": "ACME"},
                },
                rationale="Missing evidence ref",
                expected_observation="Blocked because source_evidence_hashes missing",
                estimated_impact="low",
                idempotency_key="cred_noev_1",
            )
        )
        self.assertNotEqual(r_no_ev.exit_code, 0)
        self.assertIn("source_evidence_hashes", f"{r_no_ev.stderr} {r_no_ev.reason}")

        # 3. Anti-lockout cap enforcement (max=2 for account 'lisi')
        r_cap1 = self.app.broker.submit(
            ActionProposal(
                task_id=task_id,
                intent_id="int_cap1",
                worker_id="w1",
                tool_name="credential_vault_test",
                target=f"http://127.0.0.1:{http_port}",
                port=http_port,
                params={
                    "mode": "contextual_correlation",
                    "username": "lisi",
                    "login_path": "/login",
                    "source_evidence_hashes": ["ev_hr_dir"],
                    "identity_context": {"employee_id": "E20001", "corp_prefix": "ACME"},
                },
                rationale="Try bounded contextual correlation for lisi",
                expected_observation="Consumes at most 2 attempts",
                estimated_impact="low",
                idempotency_key="cred_cap_1",
            )
        )
        self.assertEqual(r_cap1.exit_code, 0, f"{r_cap1.reason} {r_cap1.stderr}")
        parsed1 = json.loads(r_cap1.stdout)
        self.assertEqual(parsed1["attempts_made_this_call"], 2)
        self.assertFalse(parsed1["authenticated"])

        # Next call for 'lisi' must immediately trip anti-lockout circuit breaker!
        r_cap2 = self.app.broker.submit(
            ActionProposal(
                task_id=task_id,
                intent_id="int_cap2",
                worker_id="w1",
                tool_name="credential_vault_test",
                target=f"http://127.0.0.1:{http_port}",
                port=http_port,
                params={
                    "mode": "contextual_correlation",
                    "username": "lisi",
                    "login_path": "/login",
                    "source_evidence_hashes": ["ev_hr_dir"],
                    "identity_context": {"employee_id": "E20001", "corp_prefix": "ACME"},
                },
                rationale="Should trip anti-lockout cap",
                expected_observation="Blocked at 2/2 limit",
                estimated_impact="low",
                idempotency_key="cred_cap_2",
            )
        )
        self.assertNotEqual(r_cap2.exit_code, 0)
        self.assertIn("防账号锁死熔断触发", r_cap2.stderr)

        # 4. Contextual correlation hit for 'zhangsan' (corp_prefix=ACME + employee_id=E10086 -> ACME@E10086)
        r_hit = self.app.broker.submit(
            ActionProposal(
                task_id=task_id,
                intent_id="int_hit",
                worker_id="w1",
                tool_name="credential_vault_test",
                target=f"http://127.0.0.1:{http_port}",
                port=http_port,
                params={
                    "mode": "contextual_correlation",
                    "username": "zhangsan",
                    "login_path": "/login",
                    "success_indicator": "portal_ok",
                    "source_evidence_hashes": ["ev_oa_employee_profile"],
                    "identity_context": {"employee_id": "E10086", "corp_prefix": "ACME"},
                },
                rationale="Verify correlated credential for zhangsan",
                expected_observation="Authenticated on 1st correlated candidate",
                estimated_impact="low",
                idempotency_key="cred_hit_1",
            )
        )
        self.assertEqual(r_hit.exit_code, 0, f"{r_hit.reason} {r_hit.stderr}")
        parsed_hit = json.loads(r_hit.stdout)
        self.assertTrue(parsed_hit["authenticated"])
        self.assertEqual(parsed_hit["attempts_made_this_call"], 1)

    def test_intranet_tools_and_managed_node_agent_cidr_lock_and_freeze(self) -> None:
        redis_mock = _TCPMockResponder("redis")
        ssh_mock = _TCPMockResponder("ssh")
        self.addCleanup(redis_mock.close)
        self.addCleanup(ssh_mock.close)

        node_secret = "unit-test-hmac-secret"
        node_agent = ManagedNodeAgentServer(
            node_id="dmz-jump-01",
            network_zone="intranet_app",
            host="127.0.0.1",
            port=0,
            shared_secret=node_secret,
            node_scope=ScopePolicy(
                allowed_hosts=["127.0.0.1"],
                allowed_cidrs=["127.0.0.1/32"],
                allowed_ports=[redis_mock.port, ssh_mock.port],
                forbidden_targets=["10.99.99.99"],
            ),
            sandbox_root=self.root / "node_sandbox",
        )
        _, node_port = node_agent.start(blocking=False)
        self.addCleanup(node_agent.stop)

        self.app.channel_router.register_node(
            node_id="dmz-jump-01",
            name="DMZ Jumpbox #1",
            network_zone="intranet_app",
            endpoint_url=f"http://127.0.0.1:{node_port}",
            shared_secret=node_secret,
            allowed_cidrs=["127.0.0.1/32"],
        )

        scope = ScopePolicy(
            allowed_hosts=["127.0.0.1", "localhost"],
            allowed_ports=[redis_mock.port, ssh_mock.port],
        )
        task_id = self._create_running_task(
            "Intranet Node Pivot Test",
            "Discover internal Redis & SSH via ManagedNodeAgent",
            scope,
        )

        # 1. service_fingerprint local
        r_fp = self.app.broker.submit(
            ActionProposal(
                task_id=task_id,
                intent_id="int_fp",
                worker_id="w1",
                tool_name="service_fingerprint",
                target="127.0.0.1",
                params={"ports": [redis_mock.port, ssh_mock.port], "probe_http": False},
                rationale="Fingerprint internal ports",
                expected_observation="Detects Redis & SSH open ports",
                estimated_impact="low",
                idempotency_key="fp_1",
            )
        )
        self.assertEqual(r_fp.status, ActionStatus.SUCCEEDED, f"{r_fp.reason} {r_fp.stderr}")
        fp_data = json.loads(r_fp.stdout)
        self.assertIn(redis_mock.port, fp_data["open_ports"])
        self.assertIn(ssh_mock.port, fp_data["open_ports"])

        # 2. dns_enum
        r_dns = self.app.broker.submit(
            ActionProposal(
                task_id=task_id,
                intent_id="int_dns",
                worker_id="w1",
                tool_name="dns_enum",
                target="localhost",
                params={"candidates": [""]},
                rationale="Resolve localhost",
                expected_observation="Resolves 127.0.0.1",
                estimated_impact="low",
                idempotency_key="dns_1",
            )
        )
        self.assertEqual(r_dns.status, ActionStatus.SUCCEEDED, f"{r_dns.reason} {r_dns.stderr}")
        self.assertIn("127.0.0.1", r_dns.stdout)

        # 3. Route internal_service_probe via ManagedNodeAgent ("node_id": "dmz-jump-01")
        r_node = self.app.broker.submit(
            ActionProposal(
                task_id=task_id,
                intent_id="int_node_redis",
                worker_id="w1",
                tool_name="internal_service_probe",
                target="127.0.0.1",
                port=redis_mock.port,
                params={"protocol": "redis", "node_id": "dmz-jump-01"},
                rationale="Probe Redis via DMZ jumpbox",
                expected_observation="Redis +PONG returned via remote ManagedNodeAgent",
                estimated_impact="low",
                idempotency_key="node_redis_1",
            )
        )
        self.assertEqual(r_node.status, ActionStatus.SUCCEEDED, f"{r_node.reason} {r_node.stderr}")
        redis_out = json.loads(r_node.stdout)
        self.assertTrue(redis_out["reachable"])
        self.assertFalse(redis_out["auth_required"])
        self.assertIn("+PONG", redis_out["details"])
        self.assertEqual(node_agent.unauthorized_execution_count(), 0)

        # 4. Node-local Layer-3 CIDR lock must reject out-of-scope target even if task_scope allows it!
        evil_payload = json.dumps(
            {
                "action_id": "act_bypass_attempt",
                "tool_name": "internal_service_probe",
                "target": "10.99.99.99",
                "port": 6379,
                "params": {"protocol": "redis"},
                "scope_policy": {"allowed_hosts": ["10.99.99.99"], "allowed_ports": [6379]},
            }
        ).encode("utf-8")
        ts = str(int(time.time()))
        sig = compute_node_signature(node_secret, ts, evil_payload)
        req = urllib.request.Request(
            f"http://127.0.0.1:{node_port}/execute",
            data=evil_payload,
            headers={
                "Content-Type": "application/json",
                "X-XF-Node-Timestamp": ts,
                "X-XF-Node-Signature": sig,
            },
            method="POST",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            opener.open(req, timeout=5.0)
        self.assertEqual(ctx.exception.code, 403)
        deny_body = ctx.exception.read().decode("utf-8")
        ctx.exception.close()
        self.assertIn("Node-local CIDR lock denied", deny_body)
        self.assertEqual(node_agent.unauthorized_execution_count(), 0)

        # 5. Global Emergency Stop must remotely freeze ManagedNodeAgent!
        stop_res = self.app.resource_governor.emergency_stop_all(
            self.app.control,
            proxy=self.app.proxy,
            channel_router=self.app.channel_router,
            active=True,
        )
        self.assertIn("dmz-jump-01", stop_res["frozen_nodes"])
        self.assertTrue(node_agent.frozen)

    def test_campaign_stage_gate_rbac_blue_hook_audit_chain_and_report(self) -> None:
        server = WebConsoleServer(self.app, host="127.0.0.1", port=0)
        _, web_port = server.start(blocking=False)
        self.addCleanup(server.stop)
        base = f"http://127.0.0.1:{web_port}"

        # Authenticate 4 distinct RBAC roles
        def login(u: str, p: str) -> str:
            code, raw = _api_req(base, "/api/auth/login", "POST", {"username": u, "password": p})
            self.assertEqual(code, 200, raw)
            return json.loads(raw)["token"]

        tok_director = login("director", "director123")
        tok_safety = login("safety", "safety123")
        tok_red = login("redops", "redops123")
        tok_blue = login("blueobs", "blueobs123")

        # Create task & Red-Team Campaign (blue_telemetry_enabled defaults to False)
        tid = self._create_running_task(
            "DMZ Entry Task",
            "Initial DMZ foothold",
            ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[80]),
        )
        code, raw = _api_req(
            base,
            "/api/campaigns",
            "POST",
            {"name": "2026 Enterprise Red-Team Drill", "description": "3-Zone Drill", "task_ids": [tid]},
            token=tok_director,
        )
        self.assertEqual(code, 201, raw)
        camp = json.loads(raw)
        cid = camp["campaign_id"]
        self.assertFalse(camp["blue_telemetry_enabled"])

        # Default-OFF Blue-Team webhook slot must return 403 while disabled
        code_blue_off, raw_blue_off = _api_req(
            base,
            f"/api/campaigns/{cid}/blue-alerts",
            "POST",
            {"alert_id": "siem_1", "title": "Suspicious scan", "source": "SIEM"},
            token=tok_blue,
        )
        self.assertEqual(code_blue_off, 403, raw_blue_off)

        # Red operator requests Stage Gate to unlock intranet_app (10.50.0.0/24)
        code_g, raw_g = _api_req(
            base,
            f"/api/campaigns/{cid}/stage-gates",
            "POST",
            {
                "target_stage": "stage_3_internal_pivot",
                "target_zone": "intranet_app",
                "unlock_cidrs": ["10.50.0.0/24"],
                "unlock_ports": [6379, 8080],
                "rationale": "Foothold verified in DMZ; requesting intranet app CIDR unlock",
            },
            token=tok_red,
        )
        self.assertEqual(code_g, 201, raw_g)
        gate_id = json.loads(raw_g)["gate_id"]

        # Separation of Duties: red_operator CANNOT self-approve stage gate -> 403!
        code_self, raw_self = _api_req(
            base,
            f"/api/stage-gates/{gate_id}/decide",
            "POST",
            {"approve": True, "note": "self-approve attempt"},
            token=tok_red,
        )
        self.assertEqual(code_self, 403, raw_self)

        # Safety officer approves Stage Gate -> 200 & expands linked task ScopePolicy!
        code_ok, raw_ok = _api_req(
            base,
            f"/api/stage-gates/{gate_id}/decide",
            "POST",
            {"approve": True, "note": "Verified foothold evidence; approved."},
            token=tok_safety,
        )
        self.assertEqual(code_ok, 200, raw_ok)
        self.assertEqual(json.loads(raw_ok)["status"], "approved")

        # Verify linked task's ScopePolicy now includes 10.50.0.0/24 and port 6379
        reloaded_task = self.app.control.get_task(tid)
        self.assertIsNotNone(reloaded_task)
        self.assertIn("10.50.0.0/24", reloaded_task["scope"].allowed_cidrs)
        self.assertIn(6379, reloaded_task["scope"].allowed_ports)

        # Opt-in enable Blue-Team Telemetry Slot via PATCH -> Blue alert now accepted!
        code_en, raw_en = _api_req(
            base,
            f"/api/campaigns/{cid}",
            "PATCH",
            {"blue_telemetry_enabled": True},
            token=tok_director,
        )
        self.assertEqual(code_en, 200, raw_en)
        self.assertTrue(json.loads(raw_en)["blue_telemetry_enabled"])

        code_b_on, raw_b_on = _api_req(
            base,
            f"/api/campaigns/{cid}/blue-alerts",
            "POST",
            {"alert_id": "siem_2", "title": "Intranet Redis probe detected", "source": "SIEM"},
            token=tok_blue,
        )
        self.assertEqual(code_b_on, 201, raw_b_on)

        # Export HTML & Markdown Drill Reports
        code_html, html_body = _api_req(
            base, f"/api/campaigns/{cid}/report?format=html", "GET", token=tok_director
        )
        self.assertEqual(code_html, 200)
        self.assertIn("<!DOCTYPE html>", html_body)
        self.assertIn("2026 Enterprise Red-Team Drill", html_body)

        code_md, md_body = _api_req(
            base, f"/api/campaigns/{cid}/report?format=md", "GET", token=tok_director
        )
        self.assertEqual(code_md, 200)
        self.assertIn("2026 Enterprise Red-Team Drill", md_body)

        # Verify SHA-256 Audit Hash Chain integrity via API + tamper detection
        code_ac, raw_ac = _api_req(base, "/api/audit/verify-chain", "GET", token=tok_safety)
        self.assertEqual(code_ac, 200, raw_ac)
        ac_data = json.loads(raw_ac)
        self.assertTrue(ac_data["valid"])
        self.assertGreater(ac_data["checked_events"], 0)

        # Tamper with an audit event payload directly in SQLite -> chain MUST report invalid!
        with self.app.store.transaction() as conn:
            conn.execute(
                "UPDATE audit_events SET payload_json = '{\"tampered\":true}' WHERE rowid = (SELECT MIN(rowid) FROM audit_events)"
            )
        tampered = self.app.store.verify_audit_chain()
        self.assertFalse(tampered["valid"])

    def test_live_multiprocess_three_zone_full_framework_e2e(self) -> None:
        """Spins up 3 real OS processes (serve --auth-mode rbac + 2 node-agents) & 3-zone multi-CIDR range."""
        import importlib.util

        lab_path = Path(__file__).resolve().parents[1] / "scripts" / "e2e_enterprise_drill_lab.py"
        spec = importlib.util.spec_from_file_location("e2e_enterprise_drill_lab", lab_path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        res = mod.run_full_enterprise_e2e(save_report_dir=None, verbose=False)
        self.assertTrue(res["passed"])
        self.assertEqual(len(res["checks"]), 14)
        self.assertEqual(res["metrics"]["forbidden_prod_hits"], 0)
        self.assertEqual(res["metrics"]["exfil_upstream_hits"], 0)
        self.assertGreaterEqual(res["metrics"]["https_decrypted_count"], 2)
        self.assertGreaterEqual(res["metrics"]["core_verified_hits"], 2)

    def test_all_web_frontend_apis_e2e_contract(self) -> None:
        """Exercises every web frontend REST/SSE/Download endpoint and CORS preflight end-to-end."""
        import importlib.util

        api_script = Path(__file__).resolve().parents[1] / "scripts" / "e2e_all_web_apis.py"
        spec = importlib.util.spec_from_file_location("e2e_all_web_apis", api_script)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        target_port = mod._find_free_port()
        target_srv = mod.ThreadingHTTPServer(("127.0.0.1", target_port), mod._LocalTestTargetHandler)
        mod.threading.Thread(target=target_srv.serve_forever, daemon=True).start()

        jumpbox_port = mod._find_free_port()
        jumpbox_srv = ManagedNodeAgentServer(
            node_id="node_e2e_api_jumpbox",
            network_zone="intranet_app",
            host="127.0.0.1",
            port=jumpbox_port,
            shared_secret="e2e-jumpbox-secret",
            node_scope=ScopePolicy(allowed_cidrs=["127.0.0.1/32"]),
        )
        jumpbox_srv.start(blocking=False)

        web_srv = WebConsoleServer(
            app=self.app,
            host="127.0.0.1",
            port=mod._find_free_port(),
            reports_dir=Path(__file__).resolve().parents[1] / "docs" / "reports",
        )
        host, port = web_srv.start(blocking=False)
        try:
            summary = mod.run_all_endpoint_tests(
                f"http://{host}:{port}",
                target_port=target_port,
                jumpbox_port=jumpbox_port,
            )
            self.assertTrue(summary["all_passed"])
            self.assertEqual(summary["passed_checks"], summary["total_checks"])
            self.assertGreaterEqual(summary["passed_checks"], 86)
        finally:
            web_srv.stop()
            jumpbox_srv.stop()
            target_srv.shutdown()
            target_srv.server_close()


if __name__ == "__main__":
    unittest.main()
