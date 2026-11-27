"""Adapters and local reference implementations for all 5 external systems (§5.3-§5.7)."""

from __future__ import annotations

import json
from typing import Any
import urllib.request

from xterfusion.collab.protocol import ExternalSystemAdapter
from xterfusion.control.scope import ScopeEnforcer
from xterfusion.models import (
    AssetObservation,
    AssetOrigin,
    AssetType,
    CollabErrorClass,
    ScopePolicy,
    new_id,
)


class HTTPAdapterSupport:
    """Optional real enterprise REST/Webhook transport mixin for external collaboration systems."""

    endpoint_url: str = ""
    auth_headers: dict[str, str] = {}

    def _http_post_json(self, path: str, payload: dict[str, Any], timeout: float = 10.0) -> dict[str, Any] | None:
        if not self.endpoint_url:
            return None
        headers = {"Content-Type": "application/json", **dict(self.auth_headers or {})}
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(
            url=f"{self.endpoint_url.rstrip('/')}{path}",
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with opener.open(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))


class IEASMAdapter(HTTPAdapterSupport, ExternalSystemAdapter):
    """External attack surface mapping feed (§5.4). Supports real CMDB/EASM HTTP endpoint or local reference feed."""

    system_name = "ieasm"
    truth_owner = "xterfusion"

    def __init__(
        self,
        external_inventory: list[dict[str, Any]] | None = None,
        endpoint_url: str = "",
        auth_headers: dict[str, str] | None = None,
    ) -> None:
        self.endpoint_url = endpoint_url.strip()
        self.auth_headers = dict(auth_headers or {})
        self._inventory = external_inventory or [
            {
                "asset_type": "subdomain",
                "value": "portal.corp.local",
                "owner": "web-platform",
                "attributes": {"ip": "127.0.0.1", "service": "http"},
            },
            {
                "asset_type": "ip",
                "value": "127.0.0.1",
                "owner": "web-platform",
                "attributes": {"exposure": "internet-facing"},
            },
            {
                "asset_type": "subdomain",
                "value": "out-of-scope.other.local",
                "owner": "unrelated-org",
                "attributes": {},
            },
        ]
        self._jobs: dict[str, dict[str, Any]] = {}
        self.source_version = "ieasm-2026.11.21-v1"

    def submit_task(
        self,
        idempotency_key: str,
        operation: str,
        payload: dict[str, Any],
        scope_policy: ScopePolicy,
    ) -> dict[str, Any]:
        if idempotency_key in self._jobs:
            return self._jobs[idempotency_key]

        if self.endpoint_url:
            remote = self._http_post_json(
                "/submit",
                {
                    "idempotency_key": idempotency_key,
                    "operation": operation,
                    "payload": payload,
                    "scope_policy": scope_policy.to_dict(),
                },
            )
            if remote is not None:
                self._jobs[idempotency_key] = remote
                if remote.get("remote_job_id"):
                    self._jobs[str(remote["remote_job_id"])] = remote
                return remote

        remote_id = new_id("ieasm_job")
        # Slice external exposure strictly to authorized scope (§5.4 item 1)
        sliced: list[dict[str, Any]] = []
        for item in self._inventory:
            check = ScopeEnforcer.check_target(scope_policy, item["value"])
            if check.allowed:
                sliced.append(item)

        result = {
            "source_version": self.source_version,
            "assets": sliced,
            "risk_items": [
                {
                    "type": "exposed_portal",
                    "asset": sliced[0]["value"] if sliced else "",
                    "basis": "Active HTTP listener detected in external scan",
                    "confidence": 0.9,
                }
            ]
            if sliced
            else [],
        }
        record = {
            "remote_job_id": remote_id,
            "status": "completed",
            "cost_usd": 0.005,
            "result": result,
        }
        self._jobs[idempotency_key] = record
        self._jobs[remote_id] = record
        return record

    def get_status(self, remote_job_id: str) -> dict[str, Any]:
        rec = self._jobs.get(remote_job_id, {})
        return {"remote_job_id": remote_job_id, "status": rec.get("status", "unknown")}

    def get_result(self, remote_job_id: str) -> dict[str, Any]:
        return dict(self._jobs.get(remote_job_id, {}).get("result", {}))

    def cancel_task(self, remote_job_id: str) -> dict[str, Any]:
        if remote_job_id in self._jobs:
            self._jobs[remote_job_id]["status"] = "cancelled"
        return {"remote_job_id": remote_job_id, "status": "cancelled"}

    @staticmethod
    def to_asset_observations(result: dict[str, Any]) -> list[AssetObservation]:
        source_ver = str(result.get("source_version", "ieasm"))
        observations: list[AssetObservation] = []
        for item in result.get("assets", []):
            observations.append(
                AssetObservation(
                    asset_type=AssetType(item["asset_type"]),
                    value=str(item["value"]),
                    origin=AssetOrigin.EXTERNAL_IMPORT,
                    owner=str(item.get("owner", "")),
                    attributes=dict(item.get("attributes", {})),
                    source_ref=f"ieasm:{source_ver}",
                )
            )
        return observations


class SOKAdapter(ExternalSystemAdapter):
    """C2 execution platform (§5.3) with execution-side scope re-check & remote status truth."""

    system_name = "sok"
    truth_owner = "sok"

    def __init__(self) -> None:
        self._jobs: dict[str, dict[str, Any]] = {}

    def submit_task(
        self,
        idempotency_key: str,
        operation: str,
        payload: dict[str, Any],
        scope_policy: ScopePolicy,
    ) -> dict[str, Any]:
        if idempotency_key in self._jobs:
            return self._jobs[idempotency_key]

        target = str(payload.get("target", ""))
        port = payload.get("port")
        # SOK execution-side scope check (§5.3 item 2)
        check = ScopeEnforcer.check_target(scope_policy, target, int(port) if port else None)
        remote_id = new_id("sok_act")
        if not check.allowed:
            rec = {
                "remote_job_id": remote_id,
                "status": "denied",
                "error_class": CollabErrorClass.NON_RETRYABLE.value,
                "error_message": f"SOK execution-side scope check denied target '{target}': {check.reason}",
                "cost_usd": 0.0,
                "result": {"control_plane_state": "healthy", "node_state": "ready", "action_state": "denied"},
            }
        else:
            cmd = str(payload.get("command", "id"))
            rec = {
                "remote_job_id": remote_id,
                "status": "completed",
                "cost_usd": 0.01,
                "result": {
                    "control_plane_state": "healthy",
                    "node_state": "connected",
                    "action_state": "completed",
                    "target": target,
                    "raw_stdout": f"[sok-node:{target}] $ {cmd}\nuid=1000(svc_app) gid=1000(svc_app)",
                    "raw_stderr": "",
                    "scope_verified_on_node": True,
                },
            }
        self._jobs[idempotency_key] = rec
        self._jobs[remote_id] = rec
        return rec

    def get_status(self, remote_job_id: str) -> dict[str, Any]:
        rec = self._jobs.get(remote_job_id, {})
        return {
            "remote_job_id": remote_job_id,
            "status": rec.get("status", "unknown"),
            "control_plane_state": "healthy",
        }

    def get_result(self, remote_job_id: str) -> dict[str, Any]:
        return dict(self._jobs.get(remote_job_id, {}).get("result", {}))

    def cancel_task(self, remote_job_id: str) -> dict[str, Any]:
        if remote_job_id in self._jobs:
            self._jobs[remote_job_id]["status"] = "cancelled"
        return {"remote_job_id": remote_job_id, "status": "cancelled", "remote_confirmed": True}

    def capabilities(self) -> dict[str, Any]:
        return {
            "system_name": self.system_name,
            "version": "1.0",
            "operations": ["node_exec", "pivot_probe", "status_sync"],
            "supports_execution_side_scope_check": True,
        }


class VulnHunterAdapter(ExternalSystemAdapter):
    """White-box vulnerability mining system (§5.5)."""

    system_name = "vulnhunter"
    truth_owner = "vulnhunter"

    def __init__(self) -> None:
        self._jobs: dict[str, dict[str, Any]] = {}

    def submit_task(
        self,
        idempotency_key: str,
        operation: str,
        payload: dict[str, Any],
        scope_policy: ScopePolicy,
    ) -> dict[str, Any]:
        if idempotency_key in self._jobs:
            return self._jobs[idempotency_key]
        remote_id = new_id("vh_job")
        repo_path = str(payload.get("repo_path", ""))
        focus = list(payload.get("focus_areas", ["auth", "injection"]))
        rec = {
            "remote_job_id": remote_id,
            "status": "completed",
            "cost_usd": 0.05,
            "result": {
                "audit_engine": "vulnhunter-ast-dynamic-v2",
                "repo_path": repo_path,
                "focus_areas": focus,
                "vulnerabilities": [
                    {
                        "vuln_id": "VH-2026-001",
                        "title": "Hardcoded admin token / unauthenticated debug export",
                        "component": "app.py",
                        "version": "1.0.0",
                        "severity": "HIGH",
                        "cvss": 8.2,
                        "evidence_level": "dynamically_verified",
                        "dynamic_verified": True,
                        "repro_env": {
                            "access_url": payload.get("target_url", "http://127.0.0.1:18080/.env"),
                            "ttl_seconds": 1800,
                            "lifecycle_actions": ["request", "extend", "release"],
                        },
                    }
                ],
            },
        }
        self._jobs[idempotency_key] = rec
        self._jobs[remote_id] = rec
        return rec

    def get_status(self, remote_job_id: str) -> dict[str, Any]:
        rec = self._jobs.get(remote_job_id, {})
        return {"remote_job_id": remote_job_id, "status": rec.get("status", "unknown")}

    def get_result(self, remote_job_id: str) -> dict[str, Any]:
        return dict(self._jobs.get(remote_job_id, {}).get("result", {}))

    def cancel_task(self, remote_job_id: str) -> dict[str, Any]:
        if remote_job_id in self._jobs:
            self._jobs[remote_job_id]["status"] = "cancelled"
        return {"remote_job_id": remote_job_id, "status": "cancelled"}


class BinaryMindAdapter(ExternalSystemAdapter):
    """Binary & Electron static vulnerability research system (§5.6) with tri-state outputs."""

    system_name = "binarymind"
    truth_owner = "binarymind"

    def __init__(self) -> None:
        self._jobs: dict[str, dict[str, Any]] = {}

    def submit_task(
        self,
        idempotency_key: str,
        operation: str,
        payload: dict[str, Any],
        scope_policy: ScopePolicy,
    ) -> dict[str, Any]:
        if idempotency_key in self._jobs:
            return self._jobs[idempotency_key]
        remote_id = new_id("bm_job")
        sample = str(payload.get("sample_path", "client.bin"))
        rec = {
            "remote_job_id": remote_id,
            "status": "completed",
            "cost_usd": 0.04,
            "result": {
                "sample_path": sample,
                "evidence_kind": "static_evidence",
                "verified_findings": [],
                "leads": [
                    {
                        "lead_id": "BM-LEAD-01",
                        "title": "Unchecked IPC command pass-through to native addon",
                        "function_address": "0x401a80",
                        "code_citation": "preload.js:42 -> native_bridge.cc:118",
                        "missing_evidence": "Requires dynamic runtime verification that renderer can invoke ipcRenderer.send('execNative') with controlled args.",
                        "cross_language_handoff": True,
                        "evidence_kind": "static_evidence",
                    }
                ],
                "deferred": [
                    {
                        "item_id": "BM-DEF-01",
                        "reason": "Packed updater binary lacked symbols; dynamic unpacking required.",
                    }
                ],
                "capability_boundary": {
                    "supported_targets": ["elf_x64", "electron_asar"],
                    "not_covered": ["runtime_memory_corruption_confirmation", "kernel_drivers"],
                },
            },
        }
        self._jobs[idempotency_key] = rec
        self._jobs[remote_id] = rec
        return rec

    def get_status(self, remote_job_id: str) -> dict[str, Any]:
        rec = self._jobs.get(remote_job_id, {})
        return {"remote_job_id": remote_job_id, "status": rec.get("status", "unknown")}

    def get_result(self, remote_job_id: str) -> dict[str, Any]:
        return dict(self._jobs.get(remote_job_id, {}).get("result", {}))

    def cancel_task(self, remote_job_id: str) -> dict[str, Any]:
        if remote_job_id in self._jobs:
            self._jobs[remote_job_id]["status"] = "cancelled"
        return {"remote_job_id": remote_job_id, "status": "cancelled"}


class ExploitAgentAdapter(ExternalSystemAdapter):
    """Evidence-driven exploit generation system (§5.7) with tiered output & replay report."""

    system_name = "exploit_agent"
    truth_owner = "exploit_agent"

    def __init__(self) -> None:
        self._jobs: dict[str, dict[str, Any]] = {}

    def submit_task(
        self,
        idempotency_key: str,
        operation: str,
        payload: dict[str, Any],
        scope_policy: ScopePolicy,
    ) -> dict[str, Any]:
        if idempotency_key in self._jobs:
            return self._jobs[idempotency_key]
        remote_id = new_id("exp_job")
        replays = int(payload.get("replay_count", 5))
        vuln_id = str(payload.get("vuln_id", "CVE-DEMO-0001"))
        env_facts = dict(payload.get("environment_facts", {}))

        # If environment facts are missing, expose explicit incomplete reason (§5.7 items 3 & 4)
        if not env_facts:
            result = {
                "vuln_id": vuln_id,
                "tier": "incomplete",
                "incomplete_reason": "Missing target environment_facts (OS/build/mitigations); cannot certify replay boundary.",
                "replay_report": {
                    "success_count": 0,
                    "total_replays": replays,
                    "confidence_interval": [0.0, 0.0],
                    "failure_modes": ["missing_environment_binding"],
                },
            }
        else:
            result = {
                "vuln_id": vuln_id,
                "tier": "usable",
                "incomplete_reason": "",
                "artifact_ref": f"exploit://{vuln_id}/usable_v1",
                "environment_binding": env_facts,
                "replay_report": {
                    "success_count": replays,
                    "total_replays": replays,
                    "confidence_interval": [0.85, 1.0],
                    "failure_modes": [],
                    "applicable_boundary": f"Verified on {env_facts.get('os', 'linux')} with clean instance replay.",
                },
            }

        rec = {
            "remote_job_id": remote_id,
            "status": "completed",
            "cost_usd": 0.08,
            "result": result,
        }
        self._jobs[idempotency_key] = rec
        self._jobs[remote_id] = rec
        return rec

    def get_status(self, remote_job_id: str) -> dict[str, Any]:
        rec = self._jobs.get(remote_job_id, {})
        return {"remote_job_id": remote_job_id, "status": rec.get("status", "unknown")}

    def get_result(self, remote_job_id: str) -> dict[str, Any]:
        return dict(self._jobs.get(remote_job_id, {}).get("result", {}))

    def cancel_task(self, remote_job_id: str) -> dict[str, Any]:
        if remote_job_id in self._jobs:
            self._jobs[remote_job_id]["status"] = "cancelled"
        return {"remote_job_id": remote_job_id, "status": "cancelled"}
