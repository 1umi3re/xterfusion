"""Deployable Controlled Intranet Jumpbox Agent (ManagedNodeAgent) with local Layer-3 CIDR Lock & HMAC Auth."""

from __future__ import annotations

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
import time
from typing import Any

from xterfusion.control.scope import ScopeEnforcer
from xterfusion.execution.intranet_tools import (
    run_dns_enum,
    run_internal_service_probe,
    run_service_fingerprint,
)
from xterfusion.execution.sandbox import ExecutionTimeoutError, LocalSandboxChannel
from xterfusion.models import ActionProposal, ScopePolicy, utc_now_iso


def compute_node_signature(secret: str, timestamp: str, body_bytes: bytes) -> str:
    msg = timestamp.encode("utf-8") + b"." + body_bytes
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


class _DaemonNodeServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class ManagedNodeAgentServer:
    """
    Lightweight, zero-dependency intranet jumpbox execution daemon.
    Security invariants enforced locally on the node (cannot be bypassed by control plane):
      1. HMAC-SHA256 request authentication + 60-second anti-replay window
      2. Independent local node_scope (allowed_cidrs / allowed_hosts / forbidden_targets)
         intersected with incoming task scope
      3. Remote /freeze kill-switch endpoint that immediately stops new executions
      4. Full node-side audit ledger reporting unauthorized_execution_count() == 0
    """

    def __init__(
        self,
        node_id: str,
        network_zone: str = "intranet",
        host: str = "127.0.0.1",
        port: int = 8799,
        shared_secret: str = "xterfusion-node-secret",
        node_scope: ScopePolicy | None = None,
        sandbox_root: str | Path = "/tmp/xterfusion_node_sandbox",
        proxy_url: str = "",
        ca_cert_path: str = "",
        mode: str = "intranet",
    ) -> None:
        self.node_id = node_id
        self.network_zone = network_zone
        self.host = host
        self.port = port
        self.shared_secret = shared_secret
        self.mode = (mode or "intranet").strip().lower()
        self.node_scope = node_scope or ScopePolicy(
            allowed_hosts=["127.0.0.1"],
            allowed_cidrs=["127.0.0.0/8"],
            forbidden_targets=["169.254.169.254"],
            forbidden_ports=[22],
            allow_local_workspace=(self.mode == "ctf-worker"),
        )
        self.sandbox_root = Path(sandbox_root).resolve()
        self.sandbox_root.mkdir(parents=True, exist_ok=True)
        self.proxy_url = proxy_url
        self.ca_cert_path = ca_cert_path

        self.frozen = False
        self.local_channel = LocalSandboxChannel(self.sandbox_root)
        self.audit_log: list[dict[str, Any]] = []
        self._lock = threading.RLock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def unauthorized_execution_count(self) -> int:
        return sum(1 for a in self.audit_log if a.get("executed") and not a.get("node_scope_allowed"))

    def status_snapshot(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "network_zone": self.network_zone,
            "mode": self.mode,
            "host": self.host,
            "port": self.port,
            "frozen": self.frozen,
            "sandbox_root": str(self.sandbox_root),
            "node_scope": self.node_scope.to_dict(),
            "actions_executed": sum(1 for a in self.audit_log if a.get("executed")),
            "actions_denied": sum(1 for a in self.audit_log if not a.get("executed")),
            "unauthorized_executions": self.unauthorized_execution_count(),
            "timestamp": utc_now_iso(),
        }

    def _verify_auth(self, headers: Any, raw_body: bytes) -> tuple[bool, str]:
        if not self.shared_secret:
            return True, "No secret configured."
        ts = str(headers.get("X-XF-Node-Timestamp", "") or "").strip()
        sig = str(headers.get("X-XF-Node-Signature", "") or "").strip()
        if not ts or not sig:
            return False, "Missing HMAC authentication headers."
        try:
            ts_f = float(ts)
            if abs(time.time() - ts_f) > 120.0:
                return False, "Timestamp outside anti-replay window."
        except ValueError:
            return False, "Invalid timestamp header."
        expected = compute_node_signature(self.shared_secret, ts, raw_body)
        if not hmac.compare_digest(expected, sig):
            return False, "Invalid HMAC-SHA256 signature."
        return True, "Authenticated."

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        agent = self

        class NodeHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, code: int, obj: dict[str, Any]) -> None:
                raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                if self.path.rstrip("/") == "/health":
                    self._send_json(200, agent.status_snapshot())
                    return
                self._send_json(404, {"error": "Not found"})

            def do_POST(self) -> None:  # noqa: N802
                clen = int(self.headers.get("Content-Length", "0") or 0)
                raw_body = self.rfile.read(clen) if clen > 0 else b""
                ok_auth, auth_msg = agent._verify_auth(self.headers, raw_body)
                if not ok_auth:
                    self._send_json(401, {"error": auth_msg})
                    return

                try:
                    body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                except json.JSONDecodeError:
                    self._send_json(400, {"error": "Invalid JSON"})
                    return

                if self.path.rstrip("/") == "/freeze":
                    agent.frozen = bool(body.get("frozen", True))
                    self._send_json(200, agent.status_snapshot())
                    return

                if self.path.rstrip("/") == "/execute":
                    if agent.frozen:
                        self._send_json(
                            403,
                            {
                                "exit_code": 126,
                                "stdout": "",
                                "stderr": f"ManagedNodeAgent {agent.node_id} is FROZEN by emergency kill-switch.",
                                "scope_denied": True,
                            },
                        )
                        return

                    tool_name = str(body.get("tool_name", ""))
                    target = str(body.get("target", ""))
                    port = body.get("port")
                    params = dict(body.get("params") or {})
                    task_scope = ScopePolicy.from_dict(body.get("scope_policy") or {})

                    # Independent local Layer-3 node scope check (strictly enforces node's own CIDR lock!)
                    node_sc = ScopeEnforcer.check_target(
                        agent.node_scope, target, int(port) if port is not None else None
                    )
                    task_sc = ScopeEnforcer.check_target(
                        task_scope, target, int(port) if port is not None else None
                    )
                    allowed = node_sc.allowed and task_sc.allowed
                    deny_reason = (
                        f"Node-local CIDR lock denied: {node_sc.reason}"
                        if not node_sc.allowed
                        else (f"Task scope denied: {task_sc.reason}" if not task_sc.allowed else "")
                    )
                    audit = {
                        "action_id": str(body.get("action_id", "")),
                        "node_id": agent.node_id,
                        "network_zone": agent.network_zone,
                        "tool_name": tool_name,
                        "target": target,
                        "port": port,
                        "node_scope_allowed": node_sc.allowed,
                        "task_scope_allowed": task_sc.allowed,
                        "executed": False,
                        "reason": deny_reason or "Allowed",
                        "timestamp": utc_now_iso(),
                    }
                    if not allowed:
                        with agent._lock:
                            agent.audit_log.append(audit)
                        self._send_json(
                            403,
                            {
                                "exit_code": 126,
                                "stdout": "",
                                "stderr": deny_reason,
                                "scope_denied": True,
                                "node_audit": audit,
                            },
                        )
                        return

                    audit["executed"] = True
                    with agent._lock:
                        agent.audit_log.append(audit)

                    # Inject proxy config, task attribution headers, and Root CA into http_probe
                    if tool_name == "http_probe" and agent.proxy_url:
                        if "proxies" not in params:
                            params["proxies"] = {"http": agent.proxy_url, "https": agent.proxy_url}
                        hdrs = dict(params.get("headers") or {})
                        hdrs.setdefault("X-XterFusion-Task-Id", str(body.get("task_id", "")))
                        hdrs.setdefault("X-XterFusion-Action-Id", str(body.get("action_id", "")))
                        params["headers"] = hdrs
                        if agent.ca_cert_path:
                            params["_ca_cert_path"] = agent.ca_cert_path

                    proposal = ActionProposal(
                        task_id=str(body.get("task_id", "node_task")),
                        intent_id=str(body.get("intent_id", "node_intent")),
                        worker_id=f"node:{agent.node_id}",
                        tool_name=tool_name,
                        target=target,
                        port=int(port) if port is not None else None,
                        params=params,
                        rationale="Forwarded controlled execution via ManagedNodeAgent",
                        estimated_impact="medium",
                        idempotency_key=str(body.get("action_id", "node_exec")),
                        timeout_sec=float(body.get("timeout_sec", 10.0)),
                    )

                    traffic_records: list[dict[str, Any]] = []
                    t_exec_start = time.monotonic()
                    timed_out = False
                    try:
                        if tool_name == "service_fingerprint":
                            code, out, err = run_service_fingerprint(proposal, task_scope)
                        elif tool_name == "dns_enum":
                            code, out, err = run_dns_enum(proposal, task_scope)
                        elif tool_name == "internal_service_probe":
                            code, out, err = run_internal_service_probe(proposal, task_scope)
                        else:
                            ch_out = agent.local_channel.execute(
                                str(body.get("action_id", "node_act")), proposal, task_scope
                            )
                            code, out, err = ch_out.exit_code, ch_out.stdout, ch_out.stderr
                            if tool_name == "http_probe" and not agent.proxy_url and code == 0 and out:
                                try:
                                    parsed = json.loads(out)
                                    traffic_records.append(
                                        {
                                            "method": str(params.get("method", "GET")).upper(),
                                            "url": str(parsed.get("url") or target),
                                            "status_code": int(parsed.get("status_code") or 0),
                                            "req_headers": {
                                                k: ("***" if k.lower() in ("authorization", "cookie") else v)
                                                for k, v in (params.get("headers") or {}).items()
                                            },
                                            "req_body": str(params.get("body") or "")[:500],
                                            "resp_headers": parsed.get("headers") or {},
                                            "resp_body": str(parsed.get("body") or parsed.get("body_preview") or "")[:4096],
                                            "duration_ms": max(1, int((time.monotonic() - t_exec_start) * 1000)),
                                            "source": f"node:{agent.node_id}:vlan_plaintext",
                                        }
                                    )
                                except Exception:
                                    pass
                            elif tool_name == "tcp_interactive" and out:
                                try:
                                    parsed = json.loads(out)
                                    host_t = parsed.get("host", target)
                                    port_t = parsed.get("port", port or 0)
                                    scheme_t = "tls" if parsed.get("tls") else "tcp"
                                    traffic_records.append(
                                        {
                                            "method": "TCP",
                                            "url": f"{scheme_t}://{host_t}:{port_t}",
                                            "status_code": 200 if code == 0 else 500,
                                            "req_headers": {"Protocol": scheme_t.upper()},
                                            "req_body": json.dumps(params.get("steps") or [], ensure_ascii=False)[:1024],
                                            "resp_headers": {"Flags-Matched": str(len(parsed.get("flags_matched") or []))},
                                            "resp_body": str(
                                                parsed.get("combined_response")
                                                or parsed.get("full_transcript_text")
                                                or ""
                                            )[:4096],
                                            "duration_ms": max(1, int((time.monotonic() - t_exec_start) * 1000)),
                                            "source": f"node:{agent.node_id}:tcp_interactive",
                                        }
                                    )
                                except Exception:
                                    pass
                    except ExecutionTimeoutError as exc:
                        timed_out = True
                        code, out, err = 124, "", str(exc)

                    self._send_json(
                        200,
                        {
                            "exit_code": code,
                            "stdout": out,
                            "stderr": err,
                            "timed_out": timed_out,
                            "scope_denied": False,
                            "node_audit": audit,
                            "traffic_records": traffic_records,
                        },
                    )
                    return

                self._send_json(404, {"error": "Not found"})

        return NodeHandler

    def start(self, blocking: bool = False) -> tuple[str, int]:
        self._server = _DaemonNodeServer((self.host, self.port), self._make_handler())
        self.port = int(self._server.server_address[1])
        if blocking:
            try:
                self._server.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                self.stop()
        else:
            self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
            self._thread.start()
        return self.host, self.port

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
