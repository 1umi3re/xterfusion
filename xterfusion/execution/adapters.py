"""Adapter execution: argv building, workspace confinement, batch scope gate, parsing."""

from __future__ import annotations

from dataclasses import replace
import json
from typing import Any

from xterfusion.control.scope import ScopeEnforcer
from xterfusion.execution.sandbox import ChannelExecutionOutput, ExecutionChannel
from xterfusion.execution.toolpacks_bridge import AdapterCatalogLike
from xterfusion.models import ActionProposal, ScopePolicy
from xterfusion.toolpacks import (
    AdapterArgError,
    AdapterCatalog,
    build_argv,
    parse_output,
    scope_targets,
)


_PATH_PARAM_NAMES = frozenset(
    {
        "file",
        "path",
        "directory",
        "dir",
        "wordlist",
        "image",
        "input",
        "source",
        "binary_path",
        "apk_path",
        "hash_file",
        "pcap_file",
        "stego_file",
        "stego",
        "out",
        "out_dir",
        "config",
    }
)


def _looks_like_path_param(name: str) -> bool:
    return (
        name in _PATH_PARAM_NAMES
        or name.endswith("_path")
        or name.endswith("_file")
        or name.endswith("_dir")
    )


def _iter_strings(value: Any) -> list[str]:
    if isinstance(value, (list, tuple)):
        out: list[str] = []
        for item in value:
            out.extend(_iter_strings(item))
        return out
    if isinstance(value, str):
        return [value]
    return []


def _confine_workspace_params(spec: Any, params: dict[str, Any]) -> str:
    """Reject workspace-tool paths outside the container's /work mount."""
    if spec.scope.target_kind != "workspace":
        return ""
    for name, value in params.items():
        if name.startswith("_"):
            continue
        is_path = _looks_like_path_param(name)
        candidates = _iter_strings(value)
        if not is_path and name != "additional_args":
            # Still catch traversal in any string token supplied by the agent.
            if any(".." in text for text in candidates):
                return f"param '{name}' contains a path-traversal sequence"
            continue
        for text in candidates:
            if ".." in text:
                return f"param '{name}' contains a path-traversal sequence"
            if text.startswith("/") and not (text == "/work" or text.startswith("/work/")):
                return f"param '{name}' path '{text}' is outside /work"
    return ""


class AdapterExecutor(ExecutionChannel):
    """ExecutionChannel that renders and runs declarative external-tool adapters."""

    def __init__(
        self,
        store: Any,
        catalog: AdapterCatalog | AdapterCatalogLike,
        channel: ExecutionChannel,
        *,
        sandbox_root: Any = None,
    ) -> None:
        self.store = store
        self.catalog = catalog
        self.channel = channel
        self.sandbox_root = sandbox_root
        self.node_audit_log: list[dict[str, Any]] = []

    def is_adapter_tool(self, tool_name: str) -> bool:
        return self.catalog.get(tool_name) is not None

    def execute(
        self,
        action_id: str,
        proposal: ActionProposal,
        effective_scope: ScopePolicy,
    ) -> ChannelExecutionOutput:
        spec = self.catalog.get(proposal.tool_name)
        if spec is None:
            return ChannelExecutionOutput(
                exit_code=127,
                stdout="",
                stderr=f"Unknown adapter '{proposal.tool_name}'.",
                duration_ms=1,
                node_audit={"adapter": proposal.tool_name, "executed": False},
                scope_denied=False,
            )

        params = {
            str(k): v for k, v in dict(proposal.params).items() if not str(k).startswith("_")
        }
        # The broker-validated proposal target is authoritative for single-target adapters.
        # URL-target adapters (ffuf/gobuster/...) must keep the worker-provided URL so the
        # scheme, port and FUZZ keyword survive; its host is pinned to the authorized target
        # and the adapter layer-3 batch scope check re-validates host/port.
        if spec.scope.target_param:
            if spec.scope.target_kind == "url":
                provided_url = str(params.get(spec.scope.target_param) or "").strip()
                if provided_url:
                    from urllib.parse import urlparse

                    provided_host = (urlparse(provided_url).hostname or "").strip()
                    if not provided_host:
                        return ChannelExecutionOutput(
                            exit_code=126,
                            stdout="",
                            stderr=(
                                f"Adapter parameter error: {spec.scope.target_param} must be an "
                                "absolute http(s) URL including the authorized host."
                            ),
                            duration_ms=1,
                            node_audit={"adapter": spec.name, "executed": False},
                        )
                    if provided_host.lower() != proposal.target.lower():
                        return ChannelExecutionOutput(
                            exit_code=126,
                            stdout="",
                            stderr=(
                                f"Adapter parameter error: URL host {provided_host!r} must equal "
                                f"the authorized target {proposal.target!r}."
                            ),
                            duration_ms=1,
                            node_audit={"adapter": spec.name, "executed": False},
                        )
                else:
                    params[spec.scope.target_param] = proposal.target
            else:
                params[spec.scope.target_param] = proposal.target

        confinement_error = _confine_workspace_params(spec, params)
        if confinement_error:
            audit = {
                "action_id": action_id,
                "adapter": spec.name,
                "executed": False,
                "layer3_scope_allowed": False,
                "layer3_reason": confinement_error,
            }
            self.node_audit_log.append(audit)
            return ChannelExecutionOutput(
                exit_code=126,
                stdout="",
                stderr=f"Adapter workspace confinement denied: {confinement_error}",
                duration_ms=1,
                node_audit=audit,
                scope_denied=True,
            )

        try:
            targets, ports, port_ranges = scope_targets(spec, params, proposal.target)
        except AdapterArgError as exc:
            return ChannelExecutionOutput(
                exit_code=126,
                stdout="",
                stderr=f"Adapter parameter error: {exc}",
                duration_ms=1,
                node_audit={"adapter": spec.name, "executed": False},
            )

        if targets:
            batch = ScopeEnforcer.check_targets(
                effective_scope,
                targets,
                ports=ports or None,
                port_ranges=port_ranges or None,
            )
            if not batch.allowed:
                audit = {
                    "action_id": action_id,
                    "adapter": spec.name,
                    "executed": False,
                    "layer3_scope_allowed": False,
                    "layer3_reason": batch.reason,
                }
                self.node_audit_log.append(audit)
                return ChannelExecutionOutput(
                    exit_code=126,
                    stdout="",
                    stderr=f"Adapter scope check denied: {batch.reason}",
                    duration_ms=1,
                    node_audit=audit,
                    scope_denied=True,
                )

        try:
            argv = build_argv(spec, params, target=proposal.target)
        except AdapterArgError as exc:
            return ChannelExecutionOutput(
                exit_code=126,
                stdout="",
                stderr=f"Adapter parameter error: {exc}",
                duration_ms=1,
                node_audit={"adapter": spec.name, "executed": False},
            )

        channel_params = dict(params)
        channel_params.update(
            {
                "argv": argv,
                "_adapter": spec.name,
                "_adapter_network": spec.network,
                "_adapter_privileged": spec.privileged,
            }
        )
        channel_proposal = replace(proposal, params=channel_params)
        out = self.channel.execute(action_id, channel_proposal, effective_scope)

        parsed = parse_output(spec, out.stdout, out.stderr, out.exit_code)
        parsed["adapter"] = spec.name
        parsed["category"] = spec.category
        parsed["target"] = proposal.target
        parsed["binary"] = argv[0]
        parsed["scope_targets"] = targets
        if ports:
            parsed["scope_ports"] = ports
        if port_ranges:
            parsed["scope_port_ranges"] = port_ranges

        node_audit = dict(out.node_audit or {})
        node_audit["adapter"] = spec.name
        node_audit["binary"] = argv[0]
        node_audit["scope_targets_checked"] = len(targets)
        node_audit["scope_ports_checked"] = len(ports)
        node_audit["scope_port_ranges_checked"] = list(port_ranges)
        return ChannelExecutionOutput(
            exit_code=out.exit_code,
            stdout=json.dumps(parsed, ensure_ascii=False),
            stderr=out.stderr,
            duration_ms=out.duration_ms,
            node_audit=node_audit,
            scope_denied=out.scope_denied,
        )

    def unauthorized_execution_count(self) -> int:
        if hasattr(self.channel, "unauthorized_execution_count"):
            return int(self.channel.unauthorized_execution_count())  # type: ignore[attr-defined]
        return 0
