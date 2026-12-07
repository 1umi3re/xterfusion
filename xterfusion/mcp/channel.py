"""ExecutionChannel that routes ``mcp__<server>__<tool>`` actions through MCPManager."""

from __future__ import annotations

import json
import time
from typing import Any

from xterfusion.control.scope import ScopeEnforcer
from xterfusion.execution.sandbox import ChannelExecutionOutput, ExecutionChannel
from xterfusion.mcp.manager import MCPManager
from xterfusion.mcp.protocol import MCPError
from xterfusion.models import ActionProposal, ScopePolicy, utc_now_iso


class MCPChannel(ExecutionChannel):
    """Calls MCP tools with an execution-side scope re-check on declared target params."""

    def __init__(self, manager: MCPManager) -> None:
        self.manager = manager
        self.node_audit_log: list[dict[str, Any]] = []

    @staticmethod
    def is_mcp_tool(tool_name: str) -> bool:
        return str(tool_name or "").startswith("mcp__")

    def _extract_targets(self, server: dict[str, Any], params: dict[str, Any]) -> list[str]:
        targets: list[str] = []
        for name in self.manager.scope_param_names(server):
            value = params.get(name)
            if isinstance(value, str) and value.strip():
                targets.append(value.strip())
            elif isinstance(value, list):
                targets.extend(str(v).strip() for v in value if str(v).strip())
        if not targets:
            for value in params.values():
                if isinstance(value, str) and value.startswith(("http://", "https://")):
                    targets.append(value)
        # de-duplicate while preserving order
        seen: set[str] = set()
        unique = []
        for item in targets:
            if item not in seen:
                seen.add(item)
                unique.append(item)
        return unique[:64]

    def execute(
        self,
        action_id: str,
        proposal: ActionProposal,
        effective_scope: ScopePolicy,
    ) -> ChannelExecutionOutput:
        started = time.monotonic()
        audit: dict[str, Any] = {
            "action_id": action_id,
            "channel": "mcp",
            "tool_name": proposal.tool_name,
            "executed": False,
            "timestamp": utc_now_iso(),
        }
        try:
            server, tool = self.manager.resolve_tool(proposal.tool_name)
        except MCPError as exc:
            self.node_audit_log.append(audit)
            return ChannelExecutionOutput(
                exit_code=1,
                stdout="",
                stderr=str(exc),
                duration_ms=1,
                node_audit=audit,
            )

        params = {str(k): v for k, v in dict(proposal.params or {}).items() if not str(k).startswith("_")}
        targets = self._extract_targets(server, params)
        if targets:
            batch = ScopeEnforcer.check_targets(effective_scope, targets)
            if not batch.allowed:
                audit["layer3_scope_allowed"] = False
                audit["layer3_reason"] = batch.reason
                self.node_audit_log.append(audit)
                return ChannelExecutionOutput(
                    exit_code=126,
                    stdout="",
                    stderr=f"MCP execution-side scope check denied: {batch.reason}",
                    duration_ms=1,
                    node_audit=audit,
                    scope_denied=True,
                )
            audit["scope_targets_checked"] = len(targets)

        audit["executed"] = True
        audit["mcp_server"] = server.get("name", "")
        audit["mcp_tool"] = tool.get("name", "")
        self.node_audit_log.append(audit)
        try:
            result = self.manager.call_tool(proposal.tool_name, params)
        except MCPError as exc:
            return ChannelExecutionOutput(
                exit_code=1,
                stdout=json.dumps(
                    {
                        "ok": False,
                        "mcp_server": server.get("name", ""),
                        "mcp_tool": tool.get("name", ""),
                        "error": str(exc),
                    },
                    ensure_ascii=False,
                ),
                stderr=str(exc),
                duration_ms=max(1, int((time.monotonic() - started) * 1000)),
                node_audit=audit,
            )
        except Exception as exc:  # noqa: BLE001
            return ChannelExecutionOutput(
                exit_code=1,
                stdout=json.dumps(
                    {"ok": False, "error": f"{type(exc).__name__}: {exc}"},
                    ensure_ascii=False,
                ),
                stderr=f"{type(exc).__name__}: {exc}",
                duration_ms=max(1, int((time.monotonic() - started) * 1000)),
                node_audit=audit,
            )

        payload = {
            "ok": not result.get("is_error", False),
            **result,
        }
        return ChannelExecutionOutput(
            exit_code=1 if result.get("is_error") else 0,
            stdout=json.dumps(payload, ensure_ascii=False),
            stderr="" if not result.get("is_error") else str(result.get("text", ""))[:4000],
            duration_ms=max(1, int((time.monotonic() - started) * 1000)),
            node_audit=audit,
        )

    def unauthorized_execution_count(self) -> int:
        return sum(
            1 for a in self.node_audit_log if a.get("executed") and not a.get("layer3_scope_allowed", True)
        )
