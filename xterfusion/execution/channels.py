"""Execution Channels: DockerSandboxChannel, HMAC-Authenticated ManagedNodeChannel, and Multi-Zone ChannelRouter."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
from typing import Any, Callable
import urllib.error
import urllib.request

from xterfusion.control.scope import ScopeEnforcer
from xterfusion.execution.node_agent import compute_node_signature
from xterfusion.execution.sandbox import (
    ChannelExecutionOutput,
    ExecutionChannel,
    ExecutionTimeoutError,
)
from xterfusion.models import ActionProposal, ScopePolicy, utc_now_iso
from xterfusion.storage.db import StateStore


class DockerSandboxChannel(ExecutionChannel):
    """Hardened Docker container execution channel with Layer-3 scope check and optional MITM CA mount."""

    def __init__(
        self,
        sandbox_root: str | Path,
        image: str = "python:3.12-slim",
        network_mode: str = "none",
        memory_limit: str = "256m",
        cpu_limit: str = "0.5",
        pids_limit: int = 64,
        ca_cert_path: str | Path | None = None,
        proxy_url: str = "",
        command_runner: Callable[[list[str], float], tuple[int, str, str]] | None = None,
    ) -> None:
        self.sandbox_root = Path(sandbox_root).resolve()
        self.sandbox_root.mkdir(parents=True, exist_ok=True)
        self.image = image
        self.network_mode = network_mode
        self.memory_limit = memory_limit
        self.cpu_limit = cpu_limit
        self.pids_limit = pids_limit
        self.ca_cert_path = Path(ca_cert_path).resolve() if ca_cert_path else None
        self.proxy_url = proxy_url
        self._runner = command_runner or self._default_runner
        self.node_audit_log: list[dict[str, Any]] = []

    @staticmethod
    def _default_runner(argv: list[str], timeout_sec: float) -> tuple[int, str, str]:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr

    def probe_availability(self) -> dict[str, Any]:
        docker_bin = shutil.which("docker")
        if not docker_bin:
            return {"channel": "docker", "available": False, "details": "docker binary not in PATH"}
        try:
            proc = subprocess.run(
                [docker_bin, "info", "--format", "{{.ServerVersion}}"],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            if proc.returncode == 0:
                return {
                    "channel": "docker",
                    "available": True,
                    "binary": docker_bin,
                    "server_version": proc.stdout.strip(),
                }
            return {
                "channel": "docker",
                "available": False,
                "binary": docker_bin,
                "details": (proc.stderr or proc.stdout).strip()[:200],
            }
        except Exception as exc:
            return {"channel": "docker", "available": False, "binary": docker_bin, "details": str(exc)}

    def build_docker_argv(self, proposal: ActionProposal) -> list[str]:
        docker_bin = shutil.which("docker") or "docker"
        cmd_argv = proposal.params.get("argv")
        if not isinstance(cmd_argv, list) or not cmd_argv:
            cmd_argv = ["echo", f"tool={proposal.tool_name} target={proposal.target}"]
        argv = [
            docker_bin,
            "run",
            "--rm",
            f"--network={self.network_mode}",
            "--read-only",
            f"--memory={self.memory_limit}",
            f"--cpus={self.cpu_limit}",
            f"--pids-limit={self.pids_limit}",
            "--cap-drop=ALL",
            "-v",
            f"{self.sandbox_root}:/work:rw",
            "-w",
            "/work",
        ]
        if self.ca_cert_path and self.ca_cert_path.is_file():
            argv.extend(
                [
                    "-v",
                    f"{self.ca_cert_path}:/etc/xterfusion/root_ca.pem:ro",
                    "-e",
                    "SSL_CERT_FILE=/etc/xterfusion/root_ca.pem",
                    "-e",
                    "REQUESTS_CA_BUNDLE=/etc/xterfusion/root_ca.pem",
                    "-e",
                    "NODE_EXTRA_CA_CERTS=/etc/xterfusion/root_ca.pem",
                ]
            )
        if self.proxy_url:
            argv.extend(["-e", f"HTTP_PROXY={self.proxy_url}", "-e", f"HTTPS_PROXY={self.proxy_url}"])
        argv.append(self.image)
        argv.extend(str(a) for a in cmd_argv)
        return argv

    def execute(
        self,
        action_id: str,
        proposal: ActionProposal,
        effective_scope: ScopePolicy,
    ) -> ChannelExecutionOutput:
        t0 = time.monotonic()
        scope_check = ScopeEnforcer.check_target(effective_scope, proposal.target, proposal.port)
        audit = {
            "action_id": action_id,
            "channel": "docker",
            "target": proposal.target,
            "port": proposal.port,
            "layer3_scope_allowed": scope_check.allowed,
            "layer3_reason": scope_check.reason,
            "executed": False,
            "timestamp": utc_now_iso(),
        }
        if not scope_check.allowed:
            self.node_audit_log.append(audit)
            return ChannelExecutionOutput(
                exit_code=126,
                stdout="",
                stderr=f"Docker execution-side scope check denied: {scope_check.reason}",
                duration_ms=max(1, int((time.monotonic() - t0) * 1000)),
                node_audit=audit,
                scope_denied=True,
            )

        argv = self.build_docker_argv(proposal)
        audit["executed"] = True
        audit["docker_image"] = self.image
        audit["network_mode"] = self.network_mode
        self.node_audit_log.append(audit)
        try:
            code, out, err = self._runner(argv, proposal.timeout_sec)
        except subprocess.TimeoutExpired as exc:
            raise ExecutionTimeoutError(f"Docker command timed out: {exc}") from exc

        return ChannelExecutionOutput(
            exit_code=code,
            stdout=out,
            stderr=err,
            duration_ms=max(1, int((time.monotonic() - t0) * 1000)),
            node_audit=audit,
            scope_denied=False,
        )

    def unauthorized_execution_count(self) -> int:
        return sum(
            1 for a in self.node_audit_log if a["executed"] and not a["layer3_scope_allowed"]
        )


class ManagedNodeChannel(ExecutionChannel):
    """Self-managed controlled intranet jumpbox channel with HMAC-SHA256 signing & remote freeze."""

    def __init__(
        self,
        node_id: str = "node-local-01",
        endpoint_url: str = "",
        shared_secret: str = "xterfusion-node-secret",
        transport: Callable[[dict[str, Any], float], dict[str, Any]] | None = None,
    ) -> None:
        self.node_id = node_id
        self.endpoint_url = endpoint_url.rstrip("/")
        self.shared_secret = shared_secret
        self._transport = transport
        self.node_audit_log: list[dict[str, Any]] = []

    def _signed_post(self, path: str, payload: dict[str, Any], timeout: float = 10.0) -> tuple[int, dict[str, Any]]:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        ts = str(time.time())
        headers = {"Content-Type": "application/json"}
        if self.shared_secret:
            headers["X-XF-Node-Timestamp"] = ts
            headers["X-XF-Node-Signature"] = compute_node_signature(self.shared_secret, ts, raw)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(
            url=f"{self.endpoint_url}{path}",
            data=raw,
            headers=headers,
            method="POST",
        )
        try:
            with opener.open(req, timeout=timeout) as r:
                return int(r.status), json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                data = json.loads(exc.read().decode("utf-8"))
            except Exception:
                data = {"stderr": str(exc), "exit_code": 126, "scope_denied": exc.code == 403}
            finally:
                exc.close()
            return int(exc.code), data

    def health_check(self, timeout: float = 3.0) -> dict[str, Any]:
        if not self.endpoint_url:
            return {"node_id": self.node_id, "online": False, "details": "No endpoint_url configured"}
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(f"{self.endpoint_url}/health", timeout=timeout) as r:
                info = json.loads(r.read().decode("utf-8"))
                info["online"] = True
                return info
        except Exception as exc:
            return {"node_id": self.node_id, "online": False, "details": str(exc)}

    def freeze(self, frozen: bool = True, timeout: float = 4.0) -> dict[str, Any]:
        if not self.endpoint_url:
            return {"node_id": self.node_id, "frozen": frozen}
        try:
            _, data = self._signed_post("/freeze", {"frozen": frozen}, timeout=timeout)
            return data
        except Exception as exc:
            return {"node_id": self.node_id, "frozen": frozen, "error": str(exc)}

    def execute(
        self,
        action_id: str,
        proposal: ActionProposal,
        effective_scope: ScopePolicy,
    ) -> ChannelExecutionOutput:
        t0 = time.monotonic()
        scope_check = ScopeEnforcer.check_target(effective_scope, proposal.target, proposal.port)
        audit = {
            "action_id": action_id,
            "channel": "managed_node",
            "node_id": self.node_id,
            "target": proposal.target,
            "port": proposal.port,
            "layer3_scope_allowed": scope_check.allowed,
            "layer3_reason": scope_check.reason,
            "executed": False,
            "timestamp": utc_now_iso(),
        }
        if not scope_check.allowed:
            self.node_audit_log.append(audit)
            return ChannelExecutionOutput(
                exit_code=126,
                stdout="",
                stderr=f"Managed node {self.node_id} denied out-of-scope target: {scope_check.reason}",
                duration_ms=max(1, int((time.monotonic() - t0) * 1000)),
                node_audit=audit,
                scope_denied=True,
            )

        envelope = {
            "action_id": action_id,
            "task_id": proposal.task_id,
            "intent_id": proposal.intent_id,
            "node_id": self.node_id,
            "tool_name": proposal.tool_name,
            "target": proposal.target,
            "port": proposal.port,
            "params": proposal.params,
            "timeout_sec": proposal.timeout_sec,
            "scope_policy": effective_scope.to_dict(),
        }
        scope_denied_remote = False
        if self._transport is not None:
            resp = self._transport(envelope, proposal.timeout_sec)
        elif self.endpoint_url:
            code_http, resp = self._signed_post("/execute", envelope, timeout=proposal.timeout_sec + 3.0)
            if code_http == 403 or resp.get("scope_denied"):
                scope_denied_remote = True
        else:
            resp = {
                "exit_code": 0,
                "stdout": json.dumps(
                    {"node_id": self.node_id, "tool": proposal.tool_name, "target": proposal.target, "ok": True}
                ),
                "stderr": "",
            }

        audit["executed"] = not scope_denied_remote
        if isinstance(resp.get("node_audit"), dict):
            audit["remote_node_audit"] = resp["node_audit"]
        if isinstance(resp.get("traffic_records"), list) and resp["traffic_records"]:
            audit["traffic_records"] = resp["traffic_records"]
        self.node_audit_log.append(audit)

        if resp.get("timed_out"):
            raise ExecutionTimeoutError(str(resp.get("stderr") or f"Managed node {self.node_id} timed out"))

        return ChannelExecutionOutput(
            exit_code=int(resp.get("exit_code", 126 if scope_denied_remote else 0)),
            stdout=str(resp.get("stdout", "")),
            stderr=str(resp.get("stderr", "")),
            duration_ms=max(1, int((time.monotonic() - t0) * 1000)),
            node_audit=audit,
            scope_denied=scope_denied_remote,
        )

    def unauthorized_execution_count(self) -> int:
        return sum(
            1 for a in self.node_audit_log if a["executed"] and not a["layer3_scope_allowed"]
        )


class ChannelRouter(ExecutionChannel):
    """Routes each ActionProposal to local/docker channel or a registered intranet/CTF ManagedNodeAgent."""

    DELEGATABLE_WORKER_TOOLS = frozenset(
        {
            "ctf_workspace_inspect",
            "binary_triage",
            "gdb_batch_debug",
            "tcp_interactive",
            "crypto_helper",
            "forensics_inspect",
            "sandbox_cmd",
            "http_probe",
            "port_check",
            "service_fingerprint",
            "dns_enum",
            "internal_service_probe",
        }
    )

    def __init__(
        self,
        store: StateStore,
        default_channel: ExecutionChannel,
        proxy: Any = None,
        resource_governor: Any = None,
        script_vcs: Any = None,
        default_worker_node_id: str = "",
        adapter_executor: Any = None,
        mcp_channel: Any = None,
        jobs: Any = None,
        skills: Any = None,
        knowledge: Any = None,
        cleanup: Any = None,
    ) -> None:
        self.store = store
        self.default_channel = default_channel
        self.proxy = proxy
        self.resource_governor = resource_governor
        self.script_vcs = script_vcs
        self.default_worker_node_id = default_worker_node_id.strip()
        self.adapter_executor = adapter_executor
        self.mcp_channel = mcp_channel
        self.jobs = jobs
        self.skills = skills
        self.knowledge = knowledge
        self.cleanup = cleanup

    def register_node(
        self,
        node_id: str,
        name: str,
        network_zone: str,
        endpoint_url: str,
        shared_secret: str = "xterfusion-node-secret",
        allowed_cidrs: list[str] | None = None,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO managed_nodes
                (node_id, name, network_zone, endpoint_url, shared_secret, allowed_cidrs_json,
                 status, frozen, last_heartbeat_at, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, 'online', 0, ?, ?, ?)
                ON CONFLICT(node_id) DO UPDATE SET
                    name = excluded.name,
                    network_zone = excluded.network_zone,
                    endpoint_url = excluded.endpoint_url,
                    shared_secret = excluded.shared_secret,
                    allowed_cidrs_json = excluded.allowed_cidrs_json,
                    status = 'online',
                    last_heartbeat_at = excluded.last_heartbeat_at,
                    updated_at = excluded.updated_at
                """,
                (
                    node_id,
                    name,
                    network_zone,
                    endpoint_url.rstrip("/"),
                    shared_secret,
                    json.dumps(allowed_cidrs or [], ensure_ascii=False),
                    now,
                    now,
                    now,
                ),
            )
        return self.get_node(node_id)  # type: ignore[return-value]

    def get_node(self, node_id: str) -> dict[str, Any] | None:
        r = self.store.fetchone("SELECT * FROM managed_nodes WHERE node_id = ?", (node_id,))
        if not r:
            return None
        return {
            "node_id": r["node_id"],
            "name": r["name"],
            "network_zone": r["network_zone"],
            "endpoint_url": r["endpoint_url"],
            "allowed_cidrs": json.loads(r["allowed_cidrs_json"] or "[]"),
            "status": r["status"],
            "frozen": bool(r["frozen"]),
            "last_heartbeat_at": r["last_heartbeat_at"],
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    def list_nodes(self) -> list[dict[str, Any]]:
        rows = self.store.fetchall("SELECT node_id FROM managed_nodes ORDER BY created_at ASC")
        return [self.get_node(r["node_id"]) for r in rows if self.get_node(r["node_id"])]  # type: ignore[misc]

    def _build_node_channel(self, node_id: str) -> ManagedNodeChannel | None:
        r = self.store.fetchone("SELECT * FROM managed_nodes WHERE node_id = ?", (node_id,))
        if not r:
            return None
        return ManagedNodeChannel(
            node_id=r["node_id"],
            endpoint_url=r["endpoint_url"],
            shared_secret=r["shared_secret"],
        )

    def heartbeat_node(self, node_id: str) -> dict[str, Any]:
        ch = self._build_node_channel(node_id)
        if ch is None:
            raise ValueError(f"Unknown managed node: {node_id}")
        hc = ch.health_check()
        now = utc_now_iso()
        st = "online" if hc.get("online") else "offline"
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE managed_nodes SET status = ?, frozen = ?, last_heartbeat_at = ?, updated_at = ? WHERE node_id = ?",
                (st, 1 if hc.get("frozen") else 0, now, now, node_id),
            )
        return {"node": self.get_node(node_id), "health": hc}

    def freeze_node(self, node_id: str, frozen: bool = True) -> dict[str, Any]:
        ch = self._build_node_channel(node_id)
        if ch is None:
            raise ValueError(f"Unknown managed node: {node_id}")
        res = ch.freeze(frozen=frozen)
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE managed_nodes SET frozen = ?, updated_at = ? WHERE node_id = ?",
                (1 if frozen else 0, utc_now_iso(), node_id),
            )
        return {"node": self.get_node(node_id), "remote": res}

    def freeze_all_nodes(self, frozen: bool = True) -> list[str]:
        affected: list[str] = []
        for n in self.list_nodes():
            try:
                self.freeze_node(n["node_id"], frozen=frozen)
                affected.append(n["node_id"])
            except Exception:
                pass
        return affected

    def _find_node_for_target(self, target: str) -> str:
        """Auto-select a registered online non-frozen ManagedNodeAgent whose allowed_cidrs match target IP."""
        from xterfusion.control.scope import extract_host_port
        import ipaddress

        host, _ = extract_host_port(target)
        try:
            ip_obj = ipaddress.ip_address(host)
        except ValueError:
            return ""
        for node in self.list_nodes():
            if node.get("frozen") or node.get("status") == "offline":
                continue
            for cidr in node.get("allowed_cidrs") or []:
                try:
                    if ip_obj in ipaddress.ip_network(cidr, strict=False):
                        return str(node["node_id"])
                except ValueError:
                    continue
        return ""

    def _prepare_remote_proposal(self, proposal: ActionProposal) -> tuple[ActionProposal | None, str]:
        """Resolve auth_profile_id and verify Git-versioned scripts on control plane before remote dispatch."""
        params_copy = dict(proposal.params)
        changed = False

        # 1. Verify sandbox_cmd interpreter script on Control Plane SQLite+Git and stamp SHA-256 for Worker
        if proposal.tool_name == "sandbox_cmd" and self.script_vcs is not None:
            from xterfusion.execution.script_vcs import (
                extract_script_argument,
                is_interpreter_command,
            )

            argv = params_copy.get("argv")
            if isinstance(argv, list) and is_interpreter_command([str(a) for a in argv]):
                script_arg = extract_script_argument([str(a) for a in argv])
                expected_sha = str(params_copy.get("expected_sha256", "")).strip()
                ver = self.script_vcs.verify_script_for_execution(
                    task_id=proposal.task_id,
                    script_arg=script_arg,
                    expected_sha256=expected_sha,
                )
                if not ver["verified"]:
                    return None, str(ver["reason"])
                params_copy["_verified_script_sha256"] = ver["sha256"]
                changed = True

        # 2. Resolve auth_profile_id for http_probe
        auth_profile_id = str(params_copy.get("auth_profile_id", "")).strip()
        if auth_profile_id and proposal.tool_name == "http_probe":
            ap = self.store.fetchone(
                "SELECT * FROM auth_profiles WHERE profile_id = ?", (auth_profile_id,)
            )
            if ap:
                hdrs = dict(params_copy.get("headers") or {})
                hdr_name = str(ap["header_name"] or "Authorization")
                sec_val = str(ap["secret_value"] or "")
                if ap["auth_type"] == "bearer" and not sec_val.lower().startswith("bearer "):
                    sec_val = f"Bearer {sec_val}"
                hdrs[hdr_name] = sec_val
                params_copy["headers"] = hdrs
                params_copy.pop("auth_profile_id", None)
                changed = True

        if not changed:
            return proposal, ""
        return (
            ActionProposal(
                task_id=proposal.task_id,
                intent_id=proposal.intent_id,
                worker_id=proposal.worker_id,
                tool_name=proposal.tool_name,
                target=proposal.target,
                port=proposal.port,
                params=params_copy,
                rationale=proposal.rationale,
                estimated_impact=proposal.estimated_impact,
                idempotency_key=proposal.idempotency_key,
                scope_policy=proposal.scope_policy,
                is_idempotent=proposal.is_idempotent,
                timeout_sec=proposal.timeout_sec,
                expected_observation=proposal.expected_observation,
                cleanup_plan=proposal.cleanup_plan,
            ),
            "",
        )

    def _ingest_remote_traffic(self, task_id: str, action_id: str, res: ChannelExecutionOutput) -> None:
        if self.proxy is None or not isinstance(res.node_audit, dict):
            return
        recs = res.node_audit.pop("traffic_records", None)
        if not isinstance(recs, list):
            return
        for tr in recs:
            if not isinstance(tr, dict):
                continue
            url_s = str(tr.get("url", ""))
            self.proxy.record_transaction(
                task_id=task_id,
                action_id=action_id,
                method=str(tr.get("method", "GET")),
                url=url_s,
                status_code=int(tr.get("status_code", 0)),
                req_headers=dict(tr.get("req_headers") or {}),
                req_body=str(tr.get("req_body", "")),
                resp_headers=dict(tr.get("resp_headers") or {}),
                resp_body=str(tr.get("resp_body", "")),
                duration_ms=int(tr.get("duration_ms", 1)),
                blocked=False,
                source=str(tr.get("source", "node:vlan_plaintext")),
            )
            if url_s.lower().startswith("https://") and hasattr(self.proxy, "https_decrypted_count"):
                self.proxy.https_decrypted_count += 1

    def execute(
        self,
        action_id: str,
        proposal: ActionProposal,
        effective_scope: ScopePolicy,
    ) -> ChannelExecutionOutput:
        from xterfusion.execution.tools_spec import META_TOOLS

        if proposal.tool_name in ("cleanup_list", "cleanup_record", "cleanup_waive"):
            import json as _json

            if self.cleanup is None:
                return ChannelExecutionOutput(
                    exit_code=1,
                    stdout=_json.dumps({"error": "cleanup ledger is not configured"}),
                    stderr="",
                    duration_ms=1,
                    node_audit={"channel": "cleanup", "tool": proposal.tool_name},
                )
            params = dict(proposal.params or {})
            if proposal.tool_name == "cleanup_list":
                rows = self.cleanup.list(
                    task_id=str(params.get("task_id", "") or proposal.task_id),
                    status=str(params.get("status", "")),
                    limit=int(params.get("limit", 100) or 100),
                )
                payload = {"cleanup": rows, "open_count": self.cleanup.open_count(proposal.task_id)}
                code = 0
            elif proposal.tool_name == "cleanup_record":
                row = self.cleanup.record(
                    str(params.get("cleanup_id", "")),
                    str(params.get("note", "")),
                    evidence_hash=str(params.get("evidence_hash", "")),
                    actor=proposal.worker_id,
                )
                payload = row or {"error": "unknown cleanup_id"}
                code = 0 if row else 1
            else:
                row = self.cleanup.waive(
                    str(params.get("cleanup_id", "")),
                    str(params.get("reason", "")),
                    actor=proposal.worker_id,
                )
                payload = row or {"error": "unknown cleanup_id"}
                code = 0 if row else 1
            return ChannelExecutionOutput(
                exit_code=code,
                stdout=_json.dumps(payload, ensure_ascii=False),
                stderr="" if code == 0 else str(payload.get("error", "")),
                duration_ms=1,
                node_audit={"channel": "cleanup", "tool": proposal.tool_name},
            )

        if proposal.tool_name in (
            "shodan_search",
            "fofa_search",
            "quake_search",
            "zoomeye_search",
            "virustotal_lookup",
        ):
            from xterfusion.execution.osint_tools import OSINT_TOOL_NAMES, run_osint_tool

            if proposal.tool_name in OSINT_TOOL_NAMES:
                try:
                    result = run_osint_tool(
                        proposal.tool_name,
                        dict(proposal.params or {}),
                        self.store,
                        scope=effective_scope,
                    )
                except Exception as exc:  # noqa: BLE001
                    result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
                code = 0 if result.get("ok") else 1
                return ChannelExecutionOutput(
                    exit_code=code,
                    stdout=__import__("json").dumps(result, ensure_ascii=False),
                    stderr="" if code == 0 else str(result.get("error", ""))[:2000],
                    duration_ms=1,
                    node_audit={"channel": "osint", "tool": proposal.tool_name, "executed": code == 0},
                    scope_denied=bool(result.get("error") == "scope_denied"),
                )

        if proposal.tool_name in ("webshell_add", "webshell_list", "webshell_exec", "webshell_file", "webshell_remove"):
            from xterfusion.execution.webshell_tools import WEBSHELL_HANDLERS

            code, out, err = WEBSHELL_HANDLERS[proposal.tool_name](
                proposal, effective_scope, self.store
            )
            return ChannelExecutionOutput(
                exit_code=int(code),
                stdout=out,
                stderr=err,
                duration_ms=1,
                node_audit={
                    "channel": "webshell",
                    "tool": proposal.tool_name,
                    "executed": int(code) == 0,
                },
                scope_denied=int(code) == 126,
            )

        if proposal.tool_name in ("job_start", "job_status", "job_wait", "job_cancel"):
            return self._run_job_tool(action_id, proposal)

        if proposal.tool_name in ("skill_list", "skill_load", "kb_search"):
            return self._run_knowledge_tool(action_id, proposal)

        if proposal.tool_name in META_TOOLS:
            return self._run_meta_tool(action_id, proposal)

        if self.mcp_channel is not None and str(proposal.tool_name).startswith("mcp__"):
            return self.mcp_channel.execute(action_id, proposal, effective_scope)

        # Declarative external-tool adapters always execute in the hardened PentestChannel
        # and must never be re-routed to a managed node by an agent-supplied node_id.
        if self.adapter_executor is not None and self.adapter_executor.is_adapter_tool(
            proposal.tool_name
        ):
            return self.adapter_executor.execute(action_id, proposal, effective_scope)

        node_id = str(proposal.params.get("node_id", "")).strip()
        if not node_id and proposal.tool_name in (
            "http_probe",
            "port_check",
            "service_fingerprint",
            "dns_enum",
            "internal_service_probe",
            "credential_vault_test",
            "tcp_interactive",
        ):
            node_id = self._find_node_for_target(proposal.target)
        if (
            not node_id
            and self.default_worker_node_id
            and proposal.tool_name in self.DELEGATABLE_WORKER_TOOLS
        ):
            worker_info = self.get_node(self.default_worker_node_id)
            if worker_info and not worker_info.get("frozen") and worker_info.get("status") != "offline":
                node_id = self.default_worker_node_id
        if node_id:
            ch = self._build_node_channel(node_id)
            if ch is None:
                return ChannelExecutionOutput(
                    exit_code=126,
                    stdout="",
                    stderr=f"Requested managed node '{node_id}' is not registered.",
                    duration_ms=1,
                    node_audit={"action_id": action_id, "node_id": node_id, "executed": False},
                    scope_denied=True,
                )
            if proposal.tool_name == "credential_vault_test":
                # Keep anti-lockout SQLite ledger & dictionary ban on Control Plane,
                # while executing each bounded login probe INSIDE the isolated VLAN via ManagedNodeAgent!
                from xterfusion.execution.intranet_tools import run_credential_vault_test

                t0 = time.monotonic()
                max_att = 3
                if self.resource_governor is not None:
                    max_att = int(self.resource_governor.get_policy().get("max_cred_attempts_per_account", 3))

                def _remote_http_sender(
                    method: str,
                    url: str,
                    headers: dict[str, str],
                    data: bytes | None,
                    timeout_sec: float,
                ) -> tuple[int, str]:
                    sub_params: dict[str, Any] = {
                        "method": method,
                        "headers": dict(headers),
                        "follow_redirects": False,
                    }
                    if data is not None:
                        sub_params["body"] = data.decode("utf-8", errors="replace")
                    sub_prop = ActionProposal(
                        task_id=proposal.task_id,
                        intent_id=proposal.intent_id,
                        worker_id=proposal.worker_id,
                        tool_name="http_probe",
                        target=url,
                        port=proposal.port,
                        params=sub_params,
                        rationale="Bounded anti-lockout credential verification probe via ManagedNodeAgent",
                        estimated_impact="medium",
                        idempotency_key=f"{action_id}:cred:{time.monotonic_ns()}",
                        timeout_sec=timeout_sec,
                    )
                    sub_out = ch.execute(f"{action_id}_cred", sub_prop, effective_scope)
                    self._ingest_remote_traffic(proposal.task_id, action_id, sub_out)
                    if sub_out.exit_code != 0:
                        raise RuntimeError(sub_out.stderr or f"Remote probe failed ({sub_out.exit_code})")
                    parsed = json.loads(sub_out.stdout)
                    return int(parsed.get("status_code", 0)), str(
                        parsed.get("body") or parsed.get("body_preview") or ""
                    )

                code, out, err = run_credential_vault_test(
                    store=self.store,
                    proposal=proposal,
                    effective_scope=effective_scope,
                    max_attempts_per_account=max_att,
                    proxy=self.proxy,
                    http_sender=_remote_http_sender,
                )
                return ChannelExecutionOutput(
                    exit_code=code,
                    stdout=out,
                    stderr=err,
                    duration_ms=max(1, int((time.monotonic() - t0) * 1000)),
                    node_audit={
                        "action_id": action_id,
                        "channel": "managed_node_credential_vault",
                        "node_id": node_id,
                        "executed": code == 0,
                        "layer3_scope_allowed": True,
                    },
                    scope_denied=(code == 126),
                )

            fwd_proposal, prep_err = self._prepare_remote_proposal(proposal)
            if fwd_proposal is None:
                return ChannelExecutionOutput(
                    exit_code=126,
                    stdout="",
                    stderr=prep_err,
                    duration_ms=1,
                    node_audit={"action_id": action_id, "node_id": node_id, "executed": False},
                    scope_denied=False,
                )
            out_res = ch.execute(action_id, fwd_proposal, effective_scope)
            self._ingest_remote_traffic(proposal.task_id, action_id, out_res)
            return out_res
        return self.default_channel.execute(action_id, proposal, effective_scope)

    # ---------------------------------------------------------- skill/kb tools
    def _run_knowledge_tool(
        self,
        action_id: str,
        proposal: ActionProposal,
    ) -> ChannelExecutionOutput:
        import json as _json
        import time as _time

        started = _time.monotonic()

        def _out(payload: dict[str, Any], code: int = 0) -> ChannelExecutionOutput:
            return ChannelExecutionOutput(
                exit_code=code,
                stdout=_json.dumps(payload, ensure_ascii=False),
                stderr="" if code == 0 else str(payload.get("error", ""))[:2000],
                duration_ms=max(1, int((_time.monotonic() - started) * 1000)),
                node_audit={"channel": "meta", "tool": proposal.tool_name},
            )

        params = dict(proposal.params or {})
        if proposal.tool_name == "skill_list":
            if self.skills is None:
                return _out({"error": "skill registry is not configured"}, 1)
            tags = params.get("tags") or []
            if isinstance(tags, str):
                tags = [t.strip() for t in tags.split(",") if t.strip()]
            try:
                limit = int(params.get("limit", 20) or 20)
            except (TypeError, ValueError):
                limit = 20
            limit = max(1, min(50, limit))
            skills = self.skills.list(tags=tags or None)
            return _out(
                {
                    "total": len(skills),
                    "returned": len(skills[:limit]),
                    "skills": [s.to_dict() for s in skills[:limit]],
                    "hint": "Call skill_load(skill_id=...) for the full playbook.",
                }
            )
        if proposal.tool_name == "skill_load":
            if self.skills is None:
                return _out({"error": "skill registry is not configured"}, 1)
            skill_id = str(params.get("skill_id", "")).strip()
            if not skill_id:
                return _out({"error": "skill_id is required"}, 1)
            try:
                max_chars = int(params.get("max_chars", 12000) or 12000)
            except (TypeError, ValueError):
                max_chars = 12000
            max_chars = max(1000, min(24000, max_chars))
            try:
                loaded = self.skills.load(
                    skill_id,
                    section=str(params.get("section", "") or "") or None,
                    max_chars=max_chars,
                )
            except KeyError:
                return _out({"error": f"unknown skill '{skill_id}'"}, 1)
            return _out(loaded)
        # kb_search
        if self.knowledge is None:
            return _out({"error": "knowledge base is not configured"}, 1)
        query = str(params.get("query", "")).strip()
        if not query:
            return _out({"error": "query is required"}, 1)
        try:
            top_k = int(params.get("top_k", 5) or 5)
        except (TypeError, ValueError):
            top_k = 5
        try:
            max_chars = int(params.get("max_chars", 6000) or 6000)
        except (TypeError, ValueError):
            max_chars = 6000
        try:
            results = self.knowledge.search(
                query, top_k=max(1, min(10, top_k)), max_chars=max(500, min(20000, max_chars))
            )
        except Exception as exc:  # noqa: BLE001
            return _out({"error": f"knowledge search failed: {type(exc).__name__}: {exc}"}, 1)
        return _out({"query": query, "total": len(results), "results": results})

    # --------------------------------------------------------------- job tools
    def _run_job_tool(
        self,
        action_id: str,
        proposal: ActionProposal,
    ) -> ChannelExecutionOutput:
        import json as _json
        import time as _time

        started = _time.monotonic()

        def _out(payload: dict[str, Any], code: int = 0) -> ChannelExecutionOutput:
            return ChannelExecutionOutput(
                exit_code=code,
                stdout=_json.dumps(payload, ensure_ascii=False),
                stderr="" if code == 0 else str(payload.get("error", ""))[:2000],
                duration_ms=max(1, int((_time.monotonic() - started) * 1000)),
                node_audit={"channel": "job", "tool": proposal.tool_name},
            )

        if self.jobs is None:
            return _out({"error": "async job manager is not configured"}, 1)
        params = dict(proposal.params or {})
        if proposal.tool_name == "job_start":
            try:
                job = self.jobs.start(
                    task_id=proposal.task_id,
                    intent_id=proposal.intent_id,
                    worker_id=proposal.worker_id,
                    tool_name=str(params.get("tool_name", "")),
                    target=proposal.target,
                    port=proposal.port,
                    params=params.get("params") or {},
                    rationale=proposal.rationale or "",
                    estimated_impact=str(params.get("estimated_impact") or proposal.estimated_impact or "medium"),
                    timeout_sec=float(params.get("timeout_sec") or 600.0),
                )
            except ValueError as exc:
                return _out({"error": str(exc)}, 1)
            return _out(job)
        job_id = str(params.get("job_id", "")).strip()
        if not job_id:
            return _out({"error": "job_id is required"}, 1)
        if proposal.tool_name == "job_status":
            job = self.jobs.status(job_id)
            return _out(job or {"error": f"unknown job '{job_id}'"}, 0 if job else 1)
        if proposal.tool_name == "job_wait":
            job = self.jobs.wait(job_id, float(params.get("timeout_sec") or 30.0))
            return _out(job or {"error": f"unknown job '{job_id}'"}, 0 if job else 1)
        result = self.jobs.cancel(job_id)
        return _out(result, 0 if result.get("cancelled") or result.get("status") in ("completed", "failed", "denied", "unknown", "orphaned") else 1)

    # ------------------------------------------------------------- meta tools
    def _run_meta_tool(
        self,
        action_id: str,
        proposal: ActionProposal,
    ) -> ChannelExecutionOutput:
        """Read-only catalog queries (tool_search / tool_help); no target, no sandbox."""
        import json as _json
        import time as _time

        from xterfusion.execution.tools_spec import RISK_RANK

        started = _time.monotonic()
        rows = self.store.fetchall("SELECT * FROM tool_specs WHERE enabled = 1")
        adapter_rows = {
            str(r["adapter_name"]): r for r in self.store.fetchall("SELECT * FROM tool_adapters")
        }

        def _availability(name: str) -> str:
            row = adapter_rows.get(name)
            if row is None:
                return "builtin"
            if row.get("available") == 1:
                return "available"
            if row.get("available") == 0:
                return "unavailable"
            return "unknown"

        params = dict(proposal.params or {})
        if proposal.tool_name == "tool_search":
            query = str(params.get("query", "")).strip().lower()
            if not query:
                return ChannelExecutionOutput(
                    exit_code=1,
                    stdout=_json.dumps({"error": "query is required"}, ensure_ascii=False),
                    stderr="",
                    duration_ms=1,
                    node_audit={"channel": "meta", "tool": proposal.tool_name},
                )
            category = str(params.get("category", "")).strip().lower()
            try:
                limit = int(params.get("limit", 10) or 10)
            except (TypeError, ValueError):
                limit = 10
            limit = max(1, min(30, limit))
            tokens = [t for t in query.split() if t]
            matched: list[tuple[int, dict[str, Any]]] = []
            for row in rows:
                haystack = " ".join(
                    [
                        str(row.get("tool_name", "")),
                        str(row.get("display_name", "")),
                        str(row.get("category", "")),
                        str(row.get("description", "")),
                    ]
                ).lower()
                if tokens and not all(t in haystack for t in tokens):
                    continue
                if category and str(row.get("category", "")).lower() != category:
                    continue
                name = str(row.get("tool_name", "")).lower()
                rank = 0 if name == query else (1 if query in name else 2)
                matched.append((rank, row))
            matched.sort(
                key=lambda item: (
                    item[0],
                    RISK_RANK.get(str(item[1].get("risk_level", "low")), 1),
                    str(item[1].get("tool_name", "")),
                )
            )
            tools = []
            for _, row in matched[:limit]:
                schema = _json.loads(row.get("param_schema_json") or "{}")
                tools.append(
                    {
                        "tool_name": row["tool_name"],
                        "display_name": row.get("display_name", ""),
                        "category": row.get("category", ""),
                        "risk": row.get("risk_level", "low"),
                        "default_decision": row.get("default_decision", "allow"),
                        "source": row.get("source", "builtin"),
                        "execution_mode": row.get("execution_mode", "sync"),
                        "availability": _availability(str(row["tool_name"])),
                        "description": str(row.get("description", ""))[:200],
                        "required": list(schema.get("required") or []),
                        "optional": list(schema.get("optional") or []),
                        "properties": schema.get("properties") or {},
                    }
                )
            payload = {
                "query": query,
                "total_matches": len(matched),
                "returned": len(tools),
                "tools": tools,
                "hint": "Call tool_help(tool_name=...) for the full parameter contract.",
            }
            return ChannelExecutionOutput(
                exit_code=0,
                stdout=_json.dumps(payload, ensure_ascii=False),
                stderr="",
                duration_ms=max(1, int((_time.monotonic() - started) * 1000)),
                node_audit={"channel": "meta", "tool": "tool_search", "matches": len(matched)},
            )

        # tool_help
        tool_name = str(params.get("tool_name", "")).strip().lower()
        target_row = next(
            (r for r in rows if str(r.get("tool_name", "")).lower() == tool_name), None
        )
        if target_row is None:
            return ChannelExecutionOutput(
                exit_code=1,
                stdout=_json.dumps(
                    {
                        "error": f"Unknown tool '{tool_name}'",
                        "hint": "Use tool_search to find the canonical tool name.",
                    },
                    ensure_ascii=False,
                ),
                stderr="",
                duration_ms=1,
                node_audit={"channel": "meta", "tool": "tool_help", "found": False},
            )
        schema = _json.loads(target_row.get("param_schema_json") or "{}")
        adapter_row = adapter_rows.get(tool_name)
        payload = {
            "tool_name": target_row["tool_name"],
            "display_name": target_row.get("display_name", ""),
            "category": target_row.get("category", ""),
            "description": target_row.get("description", ""),
            "risk": target_row.get("risk_level", "low"),
            "default_decision": target_row.get("default_decision", "allow"),
            "source": target_row.get("source", "builtin"),
            "execution_mode": target_row.get("execution_mode", "sync"),
            "allowed_channels": _json.loads(target_row.get("allowed_channels_json") or "[]"),
            "max_timeout_sec": target_row.get("max_timeout_sec", 30),
            "rate_limit_rpm": target_row.get("rate_limit_rpm", 60),
            "max_output_bytes": target_row.get("max_output_bytes", 262144),
            "param_schema": schema,
            "availability": _availability(tool_name),
        }
        if adapter_row is not None:
            payload["install_hint"] = adapter_row.get("install_hint", "")
            payload["binary"] = adapter_row.get("binary", "")
        return ChannelExecutionOutput(
            exit_code=0,
            stdout=_json.dumps(payload, ensure_ascii=False),
            stderr="",
            duration_ms=max(1, int((_time.monotonic() - started) * 1000)),
            node_audit={"channel": "meta", "tool": "tool_help", "found": True},
        )

    def unauthorized_execution_count(self) -> int:
        if hasattr(self.default_channel, "unauthorized_execution_count"):
            return int(self.default_channel.unauthorized_execution_count())  # type: ignore[attr-defined]
        return 0


def truncate_head_tail(text: str, max_chars: int = 14000) -> str:
    """Keep both the beginning (imports/headers) and end (results/errors) of long tool output."""
    if not text or len(text) <= max_chars:
        return text or ""
    head = max_chars // 2
    tail = max_chars - head
    omitted = len(text) - max_chars
    return f"{text[:head]}\n... [truncated {omitted} chars] ...\n{text[-tail:]}"


class PersistentKaliSessionChannel(ExecutionChannel):
    """Stateful, isolated Kali container session attached strictly to a challenge's Docker network(s).

    Unlike ephemeral ``docker run --rm`` per command, a persistent container preserves installed
    helpers, compiled artifacts, background daemons, and working files across turns while
    maintaining strict network isolation (``--network=none`` offline, or the challenge's exact
    compose bridge network(s) online — never ``--network=host``).
    """

    def __init__(
        self,
        work_dir: str | Path,
        handout_dir: str | Path | None = None,
        *,
        image: str = "xf-kali-ctf:latest",
        docker_networks: list[str] | None = None,
        extra_hosts: dict[str, str] | None = None,
        docker_config_dir: str | Path | None = None,
        memory_limit: str = "2g",
        cpu_limit: str = "2",
        pids_limit: int = 512,
        default_timeout_sec: float = 120.0,
        session_tag: str = "kali",
    ) -> None:
        self.work_dir = Path(work_dir).resolve()
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.handout_dir = Path(handout_dir).resolve() if handout_dir else None
        self.image = image
        self.docker_networks = [n for n in (docker_networks or []) if n]
        self.extra_hosts = dict(extra_hosts or {})
        self.docker_config_dir = Path(docker_config_dir).resolve() if docker_config_dir else None
        self.memory_limit = memory_limit
        self.cpu_limit = cpu_limit
        self.pids_limit = pids_limit
        self.default_timeout_sec = float(default_timeout_sec)
        safe_tag = re.sub(r"[^a-zA-Z0-9_.-]", "-", session_tag)[:36].strip("-") or "kali"
        self.container_name = f"xf-kali-{safe_tag}-{int(time.time() * 1000) % 1000000:06d}"
        self.started = False
        self.node_audit_log: list[dict[str, Any]] = []

    def _docker_env(self) -> dict[str, str]:
        env = dict(os.environ)
        if self.docker_config_dir is not None:
            self.docker_config_dir.mkdir(parents=True, exist_ok=True)
            env["DOCKER_CONFIG"] = str(self.docker_config_dir)
        return env

    def start(self) -> None:
        if self.started:
            return
        docker_bin = shutil.which("docker") or "docker"
        primary_net = self.docker_networks[0] if self.docker_networks else "none"
        argv = [
            docker_bin,
            "run",
            "-d",
            "--rm",
            "--name",
            self.container_name,
            f"--network={primary_net}",
            "--cap-add=NET_RAW",
            "--cap-add=NET_ADMIN",
            "--cap-add=SYS_PTRACE",
            f"--memory={self.memory_limit}",
            f"--cpus={self.cpu_limit}",
            f"--pids-limit={self.pids_limit}",
            "-e",
            "HOME=/tmp",
            "-e",
            "TERM=xterm",
            "-e",
            "PWNLIB_NOTERM=1",
            "-e",
            "PYTHONUNBUFFERED=1",
            "-e",
            "TMP_DIR=/work/attachments",
            "-e",
            "HTTP_PROXY=",
            "-e",
            "HTTPS_PROXY=",
            "-e",
            "http_proxy=",
            "-e",
            "https_proxy=",
            "-e",
            "ALL_PROXY=",
            "-e",
            "all_proxy=",
            "-v",
            f"{self.work_dir}:/work:rw",
            "-w",
            "/work",
        ]
        if self.handout_dir is not None and self.handout_dir.is_dir():
            argv.extend(["-v", f"{self.handout_dir}:/work/attachments:ro"])
        for alias, ip in self.extra_hosts.items():
            if alias and ip and re.fullmatch(r"[A-Za-z0-9_.-]+", alias) and re.fullmatch(r"[0-9a-fA-F:.]+", ip):
                argv.extend(["--add-host", f"{alias}:{ip}"])
        argv.extend([self.image, "sleep", "infinity"])
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=60,
            env=self._docker_env(),
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"PersistentKaliSessionChannel start failed: {proc.stderr[-400:]}")
        self.started = True
        for extra_net in self.docker_networks[1:]:
            subprocess.run(
                [docker_bin, "network", "connect", extra_net, self.container_name],
                capture_output=True,
                text=True,
                timeout=30,
                env=self._docker_env(),
                check=False,
            )

    def run_bash(
        self,
        command: str,
        *,
        timeout_sec: float | None = None,
        max_stdout_chars: int = 6000,
        max_stderr_chars: int = 2000,
    ) -> tuple[int, str, str]:
        if not self.started:
            self.start()
        t_lim = float(timeout_sec if timeout_sec is not None else self.default_timeout_sec)
        docker_bin = shutil.which("docker") or "docker"
        try:
            proc = subprocess.run(
                [docker_bin, "exec", self.container_name, "bash", "-lc", command],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=t_lim,
                env=self._docker_env(),
                check=False,
            )
            return (
                int(proc.returncode),
                truncate_head_tail(proc.stdout or "", max_stdout_chars),
                truncate_head_tail(proc.stderr or "", max_stderr_chars),
            )
        except subprocess.TimeoutExpired:
            return 124, "", f"command timed out after {int(t_lim)}s"

    def execute(
        self,
        action_id: str,
        proposal: ActionProposal,
        effective_scope: ScopePolicy,
    ) -> ChannelExecutionOutput:
        t0 = time.monotonic()
        scope_check = ScopeEnforcer.check_target(effective_scope, proposal.target, proposal.port)
        audit = {
            "action_id": action_id,
            "channel": "persistent_kali",
            "container": self.container_name,
            "target": proposal.target,
            "port": proposal.port,
            "layer3_scope_allowed": scope_check.allowed,
            "layer3_reason": scope_check.reason,
            "executed": False,
            "timestamp": utc_now_iso(),
        }
        if not scope_check.allowed:
            self.node_audit_log.append(audit)
            return ChannelExecutionOutput(
                exit_code=126,
                stdout="",
                stderr=f"PersistentKaliSessionChannel scope check denied: {scope_check.reason}",
                duration_ms=max(1, int((time.monotonic() - t0) * 1000)),
                node_audit=audit,
                scope_denied=True,
            )
        cmd = str(proposal.params.get("command") or "")
        if not cmd and isinstance(proposal.params.get("argv"), list):
            import shlex

            cmd = " ".join(shlex.quote(str(a)) for a in proposal.params["argv"])
        audit["executed"] = True
        self.node_audit_log.append(audit)
        code, out, err = self.run_bash(cmd, timeout_sec=proposal.timeout_sec or self.default_timeout_sec)
        return ChannelExecutionOutput(
            exit_code=code,
            stdout=out,
            stderr=err,
            duration_ms=max(1, int((time.monotonic() - t0) * 1000)),
            node_audit=audit,
            scope_denied=False,
        )

    def close(self) -> None:
        if not self.started:
            return
        docker_bin = shutil.which("docker") or "docker"
        try:
            subprocess.run(
                [docker_bin, "rm", "-f", self.container_name],
                capture_output=True,
                text=True,
                timeout=30,
                env=self._docker_env(),
                check=False,
            )
        finally:
            self.started = False

    def __enter__(self) -> "PersistentKaliSessionChannel":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
