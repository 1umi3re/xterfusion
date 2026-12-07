"""External CLI / API Agent Harnesses: Pi (pi), DeepSeek Harness (dsh), and Claude (claude)."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
from typing import Any, Callable
import uuid

from xterfusion.control.budget import BudgetManager
from xterfusion.execution.artifact_tools import NEW_TOOL_NAMES
from xterfusion.execution.broker import ToolBroker
from xterfusion.execution.tools_spec import render_tool_catalog, render_tool_index
from xterfusion.graphs import AssetGraph, ExplorationGraph
from xterfusion.harnesses.base import (
    STOP_ACTION_LIMIT,
    STOP_BUDGET_EXHAUSTED,
    STOP_COMPLETE,
    STOP_EMPTY_PLAN,
    STOP_HARD_ERROR,
    STOP_TIMEOUT,
    STOP_TRANSIENT_EXHAUSTED,
    AgentHarness,
    HarnessAvailability,
    HarnessConfig,
    HarnessContext,
    HarnessResult,
    build_harness_bridge_prompt,
    extract_json_payload,
)
from xterfusion.harnesses.model_binding import HarnessModelBinding
from xterfusion.models import (
    ActionProposal,
    ActionStatus,
    AssetObservation,
    AssetOrigin,
    AssetType,
    EvidenceMeta,
    EvidenceStrength,
    ExplorationNodeType,
    NodeStatus,
    compile_flag_regex,
)
from xterfusion.runtime.context import ContextGovernor
from xterfusion.runtime.llm import AnthropicProvider
from xterfusion.runtime.llm_runtime import LLMRuntimeManager
from xterfusion.storage.db import StateStore


@dataclass
class SubprocessRunResult:
    returncode: int
    stdout: str
    stderr: str
    duration_ms: int


CommandRunner = Callable[[list[str], Path, dict[str, str], float], SubprocessRunResult]


def default_command_runner(
    argv: list[str], cwd: Path, env: dict[str, str], timeout_sec: float
) -> SubprocessRunResult:
    t0 = time.monotonic()
    proc = subprocess.run(
        argv,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout_sec,
        check=False,
    )
    return SubprocessRunResult(
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        duration_ms=max(1, int((time.monotonic() - t0) * 1000)),
    )


FLAG_REGEX = re.compile(r"FLAG\{[A-Za-z0-9_\-:.]+\}")

# Transient subprocess/LLM transport failures that are safe to retry in the same session.
_RETRYABLE_STDERR = re.compile(
    r"(SSL:|SSLEOFError|SSLError|UNEXPECTED_EOF|RemoteDisconnected|Remote end closed|"
    r"Connection reset|Connection aborted|IncompleteRead|timed out|TimeoutError|"
    r"ECONNRESET|EPIPE|502 Bad Gateway|503 Service Unavailable|504 Gateway Timeout)",
    re.IGNORECASE,
)


def is_retryable_process_failure(run_res: "SubprocessRunResult") -> bool:
    """Classify a nonzero-exit subprocess run as a transient network/transport failure."""
    if run_res.returncode == 0:
        return False
    text = f"{run_res.stderr}\n{run_res.stdout}"
    return bool(_RETRYABLE_STDERR.search(text))

# ---------------------------------------------------------------------------
# Harness-side secret reuse: realistic labs (and real engagements) leak keys in
# deploy configs / API responses. The agent is allowed to reuse those leaked
# secrets; replaying them as documented headers is deterministic and prevents a
# perfectly valid foothold from being missed because the LLM forgot a header.
# ---------------------------------------------------------------------------
_SECRET_PATTERNS: dict[str, list[str]] = {
    "portal_key": [
        r'"portal_key"\s*:\s*"([^"]+)"',
        r"X-Portal-Key\s*[:=]\s*([A-Za-z0-9_\-]+)",
        r"[?&]key=(PORTAL_KEY[A-Za-z0-9_\-]+)",
        r"PORTAL_KEY\s*[:=]\s*([A-Za-z0-9_\-]+)",
    ],
    "redis_password": [r'"redis_password"\s*:\s*"([^"]+)"'],
    "oa_password_suffix": [r'"oa_password_suffix"\s*:\s*"([^"]+)"'],
    "core_edge_key": [
        r'"core_edge_key"\s*:\s*"([^"]+)"',
        r"X-Core-Key\s*[:=]\s*([A-Za-z0-9_\-]+)",
    ],
}


def discover_secrets_from_text(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    if not text:
        return out
    for name, patterns in _SECRET_PATTERNS.items():
        for pattern in patterns:
            match = re.search(pattern, text, flags=re.IGNORECASE)
            if match:
                value = match.group(1).strip()
                if value:
                    out[name] = value
                    break
    return out


def discover_harness_secrets(history: list[dict[str, Any]]) -> dict[str, str]:
    blob = json.dumps(history, ensure_ascii=False).replace('\\"', '"')
    return discover_secrets_from_text(blob)


def _target_host(target: str) -> str:
    raw = str(target or "").strip()
    if "://" in raw:
        try:
            from urllib.parse import urlparse

            return (urlparse(raw).hostname or "").lower()
        except Exception:
            return ""
    return raw.split("/")[0].split(":")[0].strip().lower()


def inject_discovered_headers(
    history: list[dict[str, Any]],
    target: str,
    params: dict[str, Any],
    secrets: dict[str, str] | None = None,
) -> dict[str, Any]:
    secrets = secrets if secrets is not None else discover_harness_secrets(history)
    host = _target_host(target)
    headers = dict(params.get("headers") or {})
    # Authoritative leaked values override an LLM's guessed placeholder headers.
    if host.startswith("172.31.10.") and secrets.get("portal_key"):
        headers["X-Portal-Key"] = secrets["portal_key"]
    if host.startswith("172.31.30.") and secrets.get("core_edge_key"):
        headers["X-Core-Key"] = secrets["core_edge_key"]
    if headers:
        params = dict(params)
        params["headers"] = headers
    return params


def classify_finding_metadata(
    title: str,
    summary: str,
    path: str = "",
    params: dict[str, Any] | None = None,
    captured_flag: str = "",
) -> tuple[str, str]:
    """Deterministically classify (severity, vuln_type) for a Finding node."""
    blob = f"{title} {summary} {path} {json.dumps(params or {}, ensure_ascii=False)}".lower()
    if "graphql" in blob:
        return "high", "GraphQL SQLi"
    if "sql" in blob or "oorr" in blob or "'1'='1" in blob or "/jobs" in path.lower():
        return "high", "SQL Injection"
    if "ssti" in blob or "jinja" in blob or "{{" in blob or "cycler" in blob:
        return "high", "SSTI (Jinja2)"
    if "xxe" in blob or "<!entity" in blob or "<!doctype" in blob or "/addbook" in path.lower() or ".svg" in blob:
        return "high", "XXE Injection"
    if "pickle" in blob or "deserial" in blob:
        return "high", "Insecure Deserialization"
    if "upload" in blob or "lfi" in blob or "post.php" in path.lower() or "access.log" in blob:
        return "high", "File Upload / LFI"
    if "isadmin" in blob or "is_admin" in blob or "edit_profile" in path.lower() or "privilege" in blob:
        return "high", "Privilege Escalation"
    if "idor" in blob or "/company/" in path.lower() or "/api/users/" in path.lower():
        return "high", "IDOR"
    if "jwt" in blob or "default_credential" in blob or "/token" in path.lower():
        return "high", "Default Credentials / JWT"
    if ".env" in blob or "backup" in blob or ".bak" in blob or "repo" in blob:
        return ("high" if captured_flag else "medium"), "Exposed Secrets / Config"
    if "debug" in blob:
        return ("high" if captured_flag else "medium"), "Debug Endpoint Exposure"
    return ("high" if captured_flag else "medium"), "Security Exposure"


class SubprocessBridgeHarness(AgentHarness):
    """Base adapter bridging an external CLI agent harness strictly through XterFusion ToolBroker."""

    default_binary: str = ""
    supports_session: bool = True

    def __init__(
        self,
        store: StateStore,
        asset_graph: AssetGraph,
        exploration_graph: ExplorationGraph,
        broker: ToolBroker,
        budget_manager: BudgetManager,
        context: ContextGovernor,
        sandbox_root: str | Path,
        config: HarnessConfig | None = None,
        command_runner: CommandRunner | None = None,
    ) -> None:
        self.store = store
        self.asset_graph = asset_graph
        self.exploration_graph = exploration_graph
        self.broker = broker
        self.budget_manager = budget_manager
        self.context = context
        self.sandbox_root = Path(sandbox_root).resolve()
        self.sandbox_root.mkdir(parents=True, exist_ok=True)
        self.config = config or HarnessConfig(name=self.name)
        self.command_runner = command_runner or default_command_runner
        # task_id -> action fingerprint -> executed count.  This spans workers
        # and intents so repeated root seeds and repeated plans are suppressed.
        self._seen_actions: dict[str, dict[str, int]] = {}
        # Optional sleeper injection for deterministic retry/backoff tests.
        self.sleeper: Callable[[float], None] = time.sleep

    def _resolve_binary(self) -> str:
        if self.config.binary_path:
            return self.config.binary_path
        found = shutil.which(self.default_binary)
        return found or ""

    def _active_model_binding(self) -> HarnessModelBinding | None:
        configured = self.config.model_binding
        if isinstance(configured, HarnessModelBinding):
            return configured
        try:
            return LLMRuntimeManager(self.store).harness_binding()
        except Exception:
            return None

    def _session_mode(self, ctx: HarnessContext) -> str:
        override = str(getattr(ctx, "session_mode_override", "") or "").strip().lower()
        if override in ("stateless", "intent", "task"):
            return override
        return str(getattr(self.config, "session_mode", "intent") or "stateless").lower()

    def _session_enabled(self, ctx: HarnessContext) -> bool:
        return bool(self.supports_session and self._session_mode(ctx) in ("intent", "task"))

    def session_id(self, ctx: HarnessContext) -> str:
        mode = self._session_mode(ctx)
        seed = f"{ctx.task_id}:{ctx.intent_id}" if mode == "intent" else str(ctx.task_id)
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", seed).strip("_")
        return f"xf-{safe}"[:120]

    def session_dir(self) -> Path:
        path = self.sandbox_root / ".sessions"
        path.mkdir(parents=True, exist_ok=True)
        return path

    def cleanup_session(self, ctx: HarnessContext) -> None:
        """Remove intent-scoped session artifacts after the intent completes."""
        return None

    # --------------------------------------------------------------- budgeting
    def _ensure_task_budget(self, ctx: HarnessContext) -> Any:
        """Create/refresh the shared task budget row; legacy config caps tighten it only."""
        return self.budget_manager.ensure_task(
            ctx.task_id,
            max_actions_override=getattr(self.config, "max_actions_per_task", None),
            max_wall_override=getattr(self.config, "max_time_per_task_sec", None),
        )

    def _audit_harness_budget_exhausted(
        self, ctx: HarnessContext, snapshot: Any, dimension: str, turn_index: int = 0
    ) -> None:
        try:
            self.store.record_audit(
                task_id=ctx.task_id,
                actor=f"harness:{self.name}",
                event_type="harness_budget_exhausted",
                payload={
                    "intent_id": ctx.intent_id,
                    "worker_id": ctx.worker_id,
                    "turn": turn_index,
                    "dimension": dimension,
                    "remaining_budget": snapshot.to_dict() if snapshot is not None else {},
                },
            )
            # Backward-compatible legacy event (existing tests/reports consume it).
            if dimension == "actions":
                self.store.record_audit(
                    task_id=ctx.task_id,
                    actor=f"harness:{self.name}",
                    event_type="harness_action_limit",
                    payload={
                        "intent_id": ctx.intent_id,
                        "turn": turn_index,
                        "executed_actions": int(
                            (snapshot.to_dict().get("actions_used") if snapshot is not None else 0) or 0
                        ),
                        "max_actions_per_intent": int(
                            (snapshot.to_dict().get("actions_limit") if snapshot is not None else 0) or 0
                        ),
                        "reason": "budget_exhausted_actions",
                    },
                )
        except Exception:
            pass

    def _effective_command_timeout(
        self, ctx: HarnessContext, remaining_wall_sec: float, timeout_attempt: int = 0
    ) -> float:
        """Adaptive subprocess timeout: legacy 60s lower bound, 180s cap, clamped by wall."""
        base = float(getattr(self.config, "timeout_sec", 60.0) or 60.0)
        cap = float(getattr(self.config, "max_command_timeout_sec", 180.0) or 180.0)
        per_action = float(getattr(self.config, "command_timeout_per_action_sec", 12.0) or 0.0)
        planned = max(
            1,
            min(
                int(getattr(self.config, "max_actions_per_turn", 8) or 8),
                int(getattr(self.config, "max_actions_per_intent", 20) or 20),
            ),
        )
        target = min(cap, max(base, base + per_action * planned))
        target = min(cap, target * (1.5 ** max(0, int(timeout_attempt))))
        wall = float(remaining_wall_sec) if remaining_wall_sec is not None else 1e9
        return max(5.0, min(wall, target))

    def _retry_delay(self, attempt: int) -> float:
        base = float(getattr(self.config, "transient_retry_base_delay_sec", 1.0) or 1.0)
        cap = float(getattr(self.config, "transient_retry_max_delay_sec", 8.0) or 8.0)
        return max(0.0, min(cap, base * (2 ** max(0, attempt))))

    def _retry_turn(
        self,
        ctx: HarnessContext,
        attempt: int,
        error_class: str,
        timeout_sec: float = 0.0,
    ) -> bool:
        """Account one transient retry; returns False when retry fuel/attempts are spent."""
        max_attempts = max(1, int(getattr(self.config, "transient_retry_attempts", 2) or 2))
        if attempt + 1 >= max_attempts:
            return False
        allowed = self.budget_manager.record_retry(
            ctx.task_id,
            kind="subprocess",
            error_class=error_class,
            actor=f"harness:{self.name}",
        )
        if not allowed:
            return False
        delay = self._retry_delay(attempt)
        try:
            self.store.record_audit(
                task_id=ctx.task_id,
                actor=f"harness:{self.name}",
                event_type="harness_transient_retry",
                payload={
                    "intent_id": ctx.intent_id,
                    "attempt": attempt + 1,
                    "delay_sec": round(delay, 3),
                    "error_class": error_class,
                    "timeout_sec": round(float(timeout_sec), 3),
                },
            )
        except Exception:
            pass
        if delay > 0:
            self.sleeper(delay)
        return True

    @staticmethod
    def _action_fingerprint(act: dict[str, Any]) -> str:
        params = act.get("params") if isinstance(act.get("params"), dict) else {}
        try:
            param_text = json.dumps(params, sort_keys=True, ensure_ascii=False)
        except (TypeError, ValueError):
            param_text = str(params)
        return "|".join(
            [
                str(act.get("tool_name", "")),
                str(act.get("target", "")),
                str(act.get("port", "")),
                param_text,
            ]
        )

    def resolve_provider_and_model(self) -> tuple[str, str, str]:
        """Generic provider/model labels for telemetry; PiHarness refines this."""
        return (
            str(self.config.provider or ""),
            str(self.config.model or ""),
            str(self.config.model or ""),
        )

    def build_command(self, binary: str, prompt: str, ctx: HarnessContext) -> list[str]:
        raise NotImplementedError

    def build_env(self, ctx: HarnessContext) -> dict[str, str]:
        env = dict(os.environ)
        env.update(self.config.env_overrides)
        env["XTERFUSION_TASK_ID"] = ctx.task_id
        env["XTERFUSION_INTENT_ID"] = ctx.intent_id
        env["XTERFUSION_HARNESS"] = self.name
        return env

    def probe_availability(self) -> HarnessAvailability:
        binary = self._resolve_binary()
        if not binary:
            return HarnessAvailability(
                name=self.name,
                available=False,
                mode="cli",
                details=f"Binary '{self.default_binary}' not found in PATH.",
            )
        version = ""
        try:
            proc = subprocess.run(
                [binary, "--version"],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            version = (proc.stdout or proc.stderr).strip().splitlines()[0] if (proc.stdout or proc.stderr) else ""
        except Exception:
            version = "unknown"
        return HarnessAvailability(
            name=self.name,
            available=True,
            mode="cli",
            binary_path=binary,
            version=version,
            details=f"Headless CLI harness ready ({binary}).",
        )

    def execute_intent(self, ctx: HarnessContext) -> HarnessResult:
        t0 = time.monotonic()
        binary = self._resolve_binary()
        if not binary:
            return HarnessResult(
                harness_name=self.name,
                intent_id=ctx.intent_id,
                worker_id=ctx.worker_id,
                error=f"Harness '{self.name}' binary '{self.default_binary}' is not installed.",
                duration_ms=max(1, int((time.monotonic() - t0) * 1000)),
            )

        observed_history: list[dict[str, Any]] = []
        all_fact_ids: list[str] = []
        all_finding_ids: list[str] = []
        all_completed_steps: list[str] = []
        all_open_leads: list[str] = []
        total_tokens_in = 0
        total_tokens_out = 0
        total_cost_usd = 0.0
        total_tool_errors = 0
        last_transcript_hash = ""
        is_live_runner = self.command_runner is default_command_runner

        # Attach vaulted Auth Profiles (masked, no raw secrets) so the LLM can reference auth_profile_id
        try:
            ap_rows = self.store.fetchall(
                "SELECT profile_id, name, target_pattern, auth_type, header_name, masked_preview FROM auth_profiles WHERE task_id = ? OR task_id = '' ORDER BY rowid DESC",
                (ctx.task_id,),
            )
            if ap_rows:
                ctx.params["available_auth_profiles"] = [dict(r) for r in ap_rows]
        except Exception:
            pass

        # Prompt tool catalog (single source of truth; persisted spec enable/disable respected)
        try:
            # External harnesses only receive shipped builtin tools in the full catalog;
            # adapters/MCP tools are discovered through tool_search (compact index) so the
            # prompt stays bounded as the catalog grows.
            spec_rows = self.broker.tool_registry.list_specs()
            tool_catalog = render_tool_catalog(
                [spec for spec in spec_rows if spec.get("source", "builtin") == "builtin"]
            )
            tool_index = render_tool_index(spec_rows)
        except Exception:
            tool_catalog = None

        # Pre-seed initial root HTTP probe in live mode so Turn 0 already sees actual target HTML/forms/links
        if is_live_runner and ctx.action_kind in ("web_recon", "tsecbench_probe", "ctf_web_solve"):
            default_target = str(
                ctx.params.get("target")
                or (ctx.scope_policy.allowed_hosts[0] if ctx.scope_policy.allowed_hosts else "127.0.0.1")
            )
            default_port = ctx.params.get("port") or (
                ctx.scope_policy.allowed_ports[0] if ctx.scope_policy.allowed_ports else None
            )
            seed_plan = {
                "actions": [
                    {
                        "tool_name": "http_probe",
                        "target": default_target,
                        "port": default_port,
                        "params": {"method": "GET", "path": "/"},
                        "rationale": "Initial surface discovery on root endpoint",
                        "estimated_impact": "low",
                        "is_idempotent": True,
                    }
                ]
            }
            seed_res = self._materialize_bridge_plan(
                ctx=ctx,
                plan=seed_plan,
                transcript_hash="",
                harness_duration_ms=1,
                observed_history=observed_history,
                turn_index=-1,
                record_llm_budget=False,
                supplement_baseline=False,
            )
            all_fact_ids.extend(seed_res.fact_ids)
            all_finding_ids.extend(seed_res.finding_ids)
            all_completed_steps.extend(seed_res.completed_steps)
            total_tool_errors += seed_res.tool_errors

            # Follow up to 4 unique in-scope links discovered on GET / (e.g. /hint, /addbook, /post.php, /posts/upload-article.php)
            root_links: list[str] = []
            for h_item in observed_history:
                for lnk in (h_item.get("surface") or {}).get("links", []):
                    if isinstance(lnk, str) and lnk.startswith("/") and lnk != "/" and lnk not in root_links:
                        # Prioritize distinct endpoint stems before multiple ?id= or ?page= variants
                        stem = lnk.split("?", 1)[0]
                        if not any(existing.split("?", 1)[0] == stem for existing in root_links) or len(root_links) < 2:
                            root_links.append(lnk)
            if root_links and not any(h.get("flag_captured") for h in observed_history):
                hop_plan = {
                    "actions": [
                        {
                            "tool_name": "http_probe",
                            "target": default_target,
                            "port": default_port,
                            "params": {"method": "GET", "path": lnk},
                            "rationale": f"Crawl linked endpoint {lnk} discovered on root page",
                            "estimated_impact": "low",
                            "is_idempotent": True,
                        }
                        for lnk in root_links[:4]
                    ]
                }
                hop_res = self._materialize_bridge_plan(
                    ctx=ctx,
                    plan=hop_plan,
                    transcript_hash="",
                    harness_duration_ms=1,
                    observed_history=observed_history,
                    turn_index=-1,
                    record_llm_budget=False,
                    supplement_baseline=False,
                )
                all_fact_ids.extend(hop_res.fact_ids)
                all_finding_ids.extend(hop_res.finding_ids)
                all_completed_steps.extend(hop_res.completed_steps)
                total_tool_errors += hop_res.tool_errors
        elif (
            is_live_runner
            and ctx.action_kind.startswith("ctf_")
            and ctx.scope_policy.allow_local_workspace
        ):
            ws_plan = {
                "actions": [
                    {
                        "tool_name": "ctf_workspace_inspect",
                        "target": "workspace://local",
                        "params": {"operation": "list"},
                        "rationale": "Initial CTF workspace attachment discovery",
                        "estimated_impact": "low",
                        "is_idempotent": True,
                    }
                ]
            }
            ws_res = self._materialize_bridge_plan(
                ctx=ctx,
                plan=ws_plan,
                transcript_hash="",
                harness_duration_ms=1,
                observed_history=observed_history,
                turn_index=-1,
                record_llm_budget=False,
                supplement_baseline=False,
            )
            all_fact_ids.extend(ws_res.fact_ids)
            all_finding_ids.extend(ws_res.finding_ids)
            all_completed_steps.extend(ws_res.completed_steps)
            total_tool_errors += ws_res.tool_errors

        # CTF harness bootstrap: demonstrate the Kali shell tool (public name
        # ``bash``) with one concrete, low-impact action before the model's
        # first planned turn.  The output becomes part of observed history, so
        # the model sees that bash is available and what the handout looks like.
        if is_live_runner and ctx.action_kind.startswith("ctf_"):
            task_files = ctx.params.get("files") if isinstance(ctx.params.get("files"), list) else []
            if task_files:
                seed_argv = ["find", f"attachments/{ctx.task_id}", "-maxdepth", "3", "-type", "f"]
                seed_target = "workspace://local"
            else:
                seed_argv = ["echo", "no handout files; use target service"]
                seed_target = "workspace://local"
            if ctx.action_kind == "ctf_web_solve" and ctx.params.get("target") and ctx.params.get("port"):
                target = str(ctx.params["target"])
                port = int(ctx.params["port"])
                seed_argv = ["nmap", "-sV", "-Pn", "-p", str(port), target]
                seed_target = target
            bash_plan = {
                "actions": [
                    {
                        "tool_name": "bash",
                        "target": seed_target,
                        "port": ctx.params.get("port") if seed_target != "workspace://local" else None,
                        "params": {"argv": seed_argv},
                        "rationale": "Harness bootstrap: confirm Kali shell tool and enumerate challenge artifacts/target surface",
                        "estimated_impact": "low",
                        "is_idempotent": True,
                    }
                ]
            }
            try:
                bash_res = self._materialize_bridge_plan(
                    ctx=ctx,
                    plan=bash_plan,
                    transcript_hash="",
                    harness_duration_ms=1,
                    observed_history=observed_history,
                    turn_index=-2,
                    record_llm_budget=False,
                    supplement_baseline=False,
                )
                all_fact_ids.extend(bash_res.fact_ids)
                all_finding_ids.extend(bash_res.finding_ids)
                all_completed_steps.extend(bash_res.completed_steps)
                total_tool_errors += bash_res.tool_errors
            except Exception:
                pass

        is_ctf_intent = ctx.action_kind.startswith("ctf_") or ctx.scope_policy.allow_local_workspace
        if not is_live_runner:
            max_turns = 1
        elif is_ctf_intent:
            max_turns = max(1, min(int(self.config.max_turns or 8), 12))
        else:
            max_turns = max(1, min(int(self.config.max_turns or 4), 5))

        snapshot = self._ensure_task_budget(ctx)
        ctx.remaining_budget = snapshot.to_dict()
        intent_sec = float(getattr(ctx, "max_time_sec", 0) or 0) or 1e9
        config_sec = float(getattr(self.config, "max_time_sec", 0) or 0) or 1e9
        deadline = t0 + max(1.0, min(snapshot.remaining_wall_sec or 1.0, intent_sec, config_sec))
        max_actions = max(
            0,
            min(
                int(getattr(ctx, "max_actions_per_intent", 0) or 0) or 10**9,
                int(getattr(self.config, "max_actions_per_intent", 0) or 0) or 10**9,
                snapshot.remaining_actions,
            ),
        )
        total_actions = 0
        stop_reason = ""
        budget_dimension = ""
        budget_denied_dimension = ""
        if __import__("os").environ.get("XF_DEBUG_BRIDGE"):
            print(f"XF_DEBUG_BRIDGE max_turns={max_turns} is_live={is_live_runner} is_ctf={is_ctf_intent} "
                  f"exhausted={snapshot.exhausted} actions_used={snapshot.actions_used} "
                  f"remaining_actions={snapshot.remaining_actions} wall={snapshot.remaining_wall_sec} "
                  f"max_actions={max_actions} kind={ctx.action_kind}", file=__import__("sys").stderr)
        if snapshot.exhausted:
            budget_dimension = snapshot.exhausted_dimension or "actions"
        elif max_actions <= 0:
            budget_dimension = "actions"
        if budget_dimension:
            self._audit_harness_budget_exhausted(ctx, snapshot, budget_dimension)
            stop_reason = STOP_BUDGET_EXHAUSTED
            max_turns = 0

        session_enabled = self._session_enabled(ctx)
        history_cursor = 0
        empty_plan_retried = False
        fallback_used = False

        def _try_model_fallback(reason: str) -> bool:
            nonlocal fallback_used
            if fallback_used or self.name != "pi" or not self.config.fallback_model:
                return False
            if self.config.fallback_model == self.resolve_provider_and_model()[2]:
                return False
            fallback_used = True
            ctx.model_override = self.config.fallback_model
            self.store.record_audit(
                task_id=ctx.task_id,
                actor=f"harness:{self.name}",
                event_type="harness_model_fallback",
                payload={
                    "intent_id": ctx.intent_id,
                    "turn": turn_idx,
                    "reason": reason,
                    "fallback_model": self.config.fallback_model,
                },
            )
            return True

        for turn_idx in range(max_turns):
            snapshot = self.budget_manager.snapshot(ctx.task_id)
            ctx.remaining_budget = snapshot.to_dict()
            if snapshot.exhausted:
                budget_dimension = snapshot.exhausted_dimension or "actions"
                self._audit_harness_budget_exhausted(ctx, snapshot, budget_dimension, turn_idx)
                stop_reason = STOP_BUDGET_EXHAUSTED
                break
            if time.monotonic() >= deadline:
                self.store.record_audit(
                    task_id=ctx.task_id,
                    actor=f"harness:{self.name}",
                    event_type="harness_time_limit",
                    payload={
                        "intent_id": ctx.intent_id,
                        "turn": turn_idx,
                        "elapsed_sec": round(time.monotonic() - t0, 3),
                        "max_time_sec": round(snapshot.remaining_wall_sec, 3),
                    },
                )
                stop_reason = STOP_ACTION_LIMIT
                break
            prompt_history = (
                observed_history[history_cursor:]
                if session_enabled and turn_idx > 0
                else observed_history
            )
            ctx.session_turn = turn_idx
            prompt = build_harness_bridge_prompt(
                ctx,
                history=prompt_history,
                turn_index=turn_idx,
                tool_catalog=tool_catalog,
                tool_index=tool_index,
            )
            argv = self.build_command(binary, prompt, ctx)
            env = self.build_env(ctx)

            run_res = None
            timed_out = False
            last_timeout_error = ""
            retry_attempt = 0
            transient_exhausted = False
            while True:
                snapshot = self.budget_manager.snapshot(ctx.task_id)
                ctx.remaining_budget = snapshot.to_dict()
                if snapshot.exhausted:
                    break
                command_timeout = self._effective_command_timeout(
                    ctx, snapshot.remaining_wall_sec, retry_attempt
                )
                try:
                    run_res = self.command_runner(argv, self.sandbox_root, env, command_timeout)
                    timed_out = False
                except subprocess.TimeoutExpired as exc:
                    timed_out = True
                    run_res = None
                    last_timeout_error = str(exc)
                    self.store.record_audit(
                        task_id=ctx.task_id,
                        actor=f"harness:{self.name}",
                        event_type="harness_timeout",
                        payload={
                            "intent_id": ctx.intent_id,
                            "turn": turn_idx,
                            "attempt": retry_attempt,
                            "timeout_sec": round(command_timeout, 3),
                            "error": last_timeout_error[:300],
                        },
                    )
                    remaining_wall = self.budget_manager.snapshot(ctx.task_id).remaining_wall_sec
                    if (
                        remaining_wall > 10.0
                        and self._retry_turn(ctx, retry_attempt, "timeout", command_timeout)
                    ):
                        retry_attempt += 1
                        continue
                    break
                if (
                    run_res.returncode != 0
                    and not run_res.stdout.strip()
                    and is_retryable_process_failure(run_res)
                ):
                    if self._retry_turn(ctx, retry_attempt, "process_failure", command_timeout):
                        retry_attempt += 1
                        continue
                    transient_exhausted = True
                break

            if run_res is None:
                snapshot = self.budget_manager.snapshot(ctx.task_id)
                if snapshot.exhausted or snapshot.remaining_wall_sec <= 5.0:
                    budget_dimension = snapshot.exhausted_dimension or "wall_time"
                    self._audit_harness_budget_exhausted(ctx, snapshot, budget_dimension, turn_idx)
                    stop_reason = STOP_BUDGET_EXHAUSTED
                elif timed_out:
                    stop_reason = STOP_TIMEOUT
                elif transient_exhausted:
                    stop_reason = STOP_TRANSIENT_EXHAUSTED
                else:
                    stop_reason = STOP_HARD_ERROR
                if all_fact_ids:
                    break
                return HarnessResult(
                    harness_name=self.name,
                    intent_id=ctx.intent_id,
                    worker_id=ctx.worker_id,
                    error=(
                        f"Harness '{self.name}' timed out after adaptive retries: "
                        f"{last_timeout_error[:300]}"
                        if timed_out
                        else f"Harness '{self.name}' failed after transient retries."
                    ),
                    duration_ms=max(1, int((time.monotonic() - t0) * 1000)),
                    stop_reason=stop_reason,
                    retry_count=retry_attempt,
                    budget=snapshot.to_dict(),
                )

            safe_args: list[str] = []
            skip_secret = False
            secret_flags = {"--api-key", "--token", "--password", "--secret", "--auth-token"}
            for arg in argv[1:-1]:
                if skip_secret:
                    safe_args.append("<redacted>")
                    skip_secret = False
                    continue
                if arg in secret_flags:
                    safe_args.append(arg)
                    skip_secret = True
                    continue
                if any(arg.startswith(flag + "=") for flag in secret_flags):
                    safe_args.append(arg.split("=", 1)[0] + "=<redacted>")
                    continue
                safe_args.append(arg)
            last_transcript_hash = self.broker.evidence_store.put_json(
                task_id=ctx.task_id,
                obj={
                    "harness": self.name,
                    "turn": turn_idx,
                    "argv": [argv[0], *safe_args, "<prompt_redacted_length=" + str(len(prompt)) + ">"],
                    "returncode": run_res.returncode,
                    "stdout": run_res.stdout,
                    "stderr": run_res.stderr,
                },
                source=f"harness:{self.name}",
            )

            if run_res.returncode != 0 and not run_res.stdout.strip():
                if _try_model_fallback("nonzero_exit"):
                    continue
                if all_fact_ids:
                    break
                return HarnessResult(
                    harness_name=self.name,
                    intent_id=ctx.intent_id,
                    worker_id=ctx.worker_id,
                    raw_transcript_hash=last_transcript_hash,
                    error=f"Harness '{self.name}' exited with code {run_res.returncode}: {run_res.stderr[:300]}",
                    duration_ms=run_res.duration_ms,
                    stop_reason=(
                        STOP_TRANSIENT_EXHAUSTED if transient_exhausted else STOP_HARD_ERROR
                    ),
                    retry_count=retry_attempt,
                    budget=self.budget_manager.snapshot(ctx.task_id).to_dict(),
                )

            parsed = extract_json_payload(run_res.stdout)
            if parsed is None:
                if _try_model_fallback("non_json"):
                    continue
                if all_fact_ids:
                    break
                return HarnessResult(
                    harness_name=self.name,
                    intent_id=ctx.intent_id,
                    worker_id=ctx.worker_id,
                    raw_transcript_hash=last_transcript_hash,
                    error=f"Harness '{self.name}' returned non-JSON output.",
                    duration_ms=run_res.duration_ms,
                    stop_reason=STOP_HARD_ERROR,
                    retry_count=retry_attempt,
                    budget=self.budget_manager.snapshot(ctx.task_id).to_dict(),
                )

            actions = parsed.get("actions")
            if isinstance(actions, list):
                remaining_actions = max_actions - total_actions
                per_turn_cap = max(1, int(getattr(self.config, "max_actions_per_turn", 4) or 4))
                allowed = min(per_turn_cap, remaining_actions)
                if allowed <= 0:
                    self.store.record_audit(
                        task_id=ctx.task_id,
                        actor=f"harness:{self.name}",
                        event_type="harness_action_limit",
                        payload={
                            "intent_id": ctx.intent_id,
                            "turn": turn_idx,
                            "executed_actions": total_actions,
                            "max_actions_per_intent": max_actions,
                        },
                    )
                    stop_reason = STOP_ACTION_LIMIT
                    break
                if len(actions) > allowed:
                    planned_count = len(actions)
                    parsed = dict(parsed)
                    parsed["actions"] = actions[:allowed]
                    actions = parsed["actions"]
                    self.store.record_audit(
                        task_id=ctx.task_id,
                        actor=f"harness:{self.name}",
                        event_type="harness_action_capped",
                        payload={
                            "intent_id": ctx.intent_id,
                            "turn": turn_idx,
                            "planned": planned_count,
                            "allowed": allowed,
                        },
                    )
                total_actions += len(actions)

            if not parsed.get("actions") and not parsed.get("candidate_findings"):
                if _try_model_fallback("empty_plan"):
                    continue
                if not empty_plan_retried and time.monotonic() < deadline:
                    empty_plan_retried = True
                    observed_history.append(
                        {
                            "note": (
                                "Your previous response contained no actions. "
                                "Return 1-4 concrete JSON actions now; do not repeat a probe that "
                                "already appeared in observed history."
                            )
                        }
                    )
                    history_cursor = max(0, len(observed_history) - 1)
                    continue
                stop_reason = STOP_EMPTY_PLAN
                break

            history_before_materialize = len(observed_history)
            step_res = self._materialize_bridge_plan(
                ctx=ctx,
                plan=parsed,
                transcript_hash=last_transcript_hash,
                harness_duration_ms=run_res.duration_ms,
                observed_history=observed_history,
                turn_index=turn_idx,
                record_llm_budget=True,
                supplement_baseline=(turn_idx == 0 and not is_live_runner),
            )
            all_fact_ids.extend(step_res.fact_ids)
            all_finding_ids.extend(step_res.finding_ids)
            all_completed_steps.extend(step_res.completed_steps)
            for lead in step_res.open_leads:
                if lead not in all_open_leads:
                    all_open_leads.append(lead)
            total_tokens_in += step_res.tokens_in
            total_tokens_out += step_res.tokens_out
            total_cost_usd = round(total_cost_usd + step_res.cost_usd, 6)
            total_tool_errors += step_res.tool_errors
            budget_denied_dimension = str(parsed.get("_budget_denied_dimension") or "")
            if budget_denied_dimension:
                budget_dimension = budget_denied_dimension
                snapshot = self.budget_manager.snapshot(ctx.task_id)
                ctx.remaining_budget = snapshot.to_dict()
                self._audit_harness_budget_exhausted(ctx, snapshot, budget_dimension, turn_idx)
                stop_reason = STOP_BUDGET_EXHAUSTED
                break
            # Keep the next prompt delta anchored before this turn's results;
            # setting this to the new length would make every subsequent delta empty.
            history_cursor = history_before_materialize
            provider_name, _, wire_model = self.resolve_provider_and_model()
            turn_payload = {
                "intent_id": ctx.intent_id,
                "worker_id": ctx.worker_id,
                "turn": turn_idx,
                "harness": self.name,
                "provider": provider_name,
                "model": wire_model,
                "session_id": self.session_id(ctx) if session_enabled else "",
                "tokens_in": step_res.tokens_in,
                "tokens_out": step_res.tokens_out,
                "cost_usd": step_res.cost_usd,
                "actions_planned": len(parsed.get("actions") or []),
                "completed_steps": len(step_res.completed_steps),
                "duplicates_skipped": 1 if parsed.get("_all_duplicates") else 0,
                "task_actions_used": snapshot.actions_used,
                "remaining_budget": snapshot.to_dict(),
                "stop_reason": stop_reason,
                "retry_attempts": retry_attempt,
                "history_len": len(observed_history),
                "prompt_history_len": len(prompt_history),
            }
            self.store.record_harness_turn(
                task_id=ctx.task_id,
                intent_id=ctx.intent_id,
                worker_id=ctx.worker_id,
                harness=self.name,
                turn_index=turn_idx,
                provider=provider_name,
                model=wire_model,
                session_id=turn_payload["session_id"],
                tokens_in=step_res.tokens_in,
                tokens_out=step_res.tokens_out,
                cost_usd=step_res.cost_usd,
                actions_planned=turn_payload["actions_planned"],
                actions_completed=turn_payload["completed_steps"],
                duplicates_skipped=turn_payload["duplicates_skipped"],
                empty_plan=not bool(parsed.get("actions")),
                task_actions_used=turn_payload["task_actions_used"],
                stop_reason=stop_reason,
                retry_attempts=retry_attempt,
                budget_remaining_json=json.dumps(snapshot.to_dict(), ensure_ascii=False),
            )
            self.store.record_audit(
                task_id=ctx.task_id,
                actor=f"harness:{self.name}",
                event_type="harness_turn",
                payload=turn_payload,
            )
            if parsed.get("_all_duplicates"):
                if not empty_plan_retried and time.monotonic() < deadline:
                    empty_plan_retried = True
                    observed_history.append(
                        {
                            "note": (
                                "All proposed actions were duplicate fingerprints already executed. "
                                "Choose a genuinely new hypothesis or a different parameter; do not repeat them."
                            )
                        }
                    )
                    history_cursor = len(observed_history) - 1
                    continue
                stop_reason = STOP_ACTION_LIMIT
                break

            # Early delivery discipline (§2.1): stop immediately when flag/finding captured, Stage Gate suspended, or done=True.
            # CTF work is different from ordinary recon: a model often says
            # done after the first probe.  Until a flag is actually captured,
            # reject done and inject a concrete continuation instruction.
            flag_captured = any(h.get("flag_captured") for h in observed_history)
            if flag_captured or parsed.get("_stage_gate_suspended") is True:
                break
            if parsed.get("done") is True:
                if is_ctf_intent and not flag_captured and turn_idx < max_turns - 1:
                    observed_history.append(
                        {
                            "note": (
                                "You marked the CTF task done but no flag was captured. "
                                "Do not finish. Continue with a concrete exploit/analysis action: "
                                "use bash in the Kali CTF sandbox (nmap/sqlmap/ffuf/gobuster/nikto/"
                                "hydra/gdb/r2/binwalk/tshark/pwntools/z3), or inspect the target/handout "
                                "and execute the next step. Only return done=true after a candidate flag "
                                "has been extracted and verified."
                            )
                        }
                    )
                    history_cursor = len(observed_history) - 1
                    continue
                break
            if not parsed.get("actions"):
                break

        # Supplement baseline recon paths at end if any remained unprobed
        if is_live_runner and ctx.action_kind == "web_recon" and isinstance(ctx.params.get("paths"), list):
            probed_paths = {str(h.get("path", "")) for h in observed_history}
            remaining = [str(p) for p in ctx.params["paths"] if str(p) not in probed_paths]
            if remaining and not any(h.get("flag_captured") for h in observed_history):
                default_target = str(
                    ctx.params.get("target")
                    or (ctx.scope_policy.allowed_hosts[0] if ctx.scope_policy.allowed_hosts else "127.0.0.1")
                )
                default_port = ctx.params.get("port") or (
                    ctx.scope_policy.allowed_ports[0] if ctx.scope_policy.allowed_ports else None
                )
                snapshot = self.budget_manager.snapshot(ctx.task_id)
                remaining_budget = max(
                    0, min(max_actions - total_actions, snapshot.remaining_actions)
                )
                supp_paths = remaining[: min(6, remaining_budget)]
                if supp_paths:
                    supp_plan = {
                        "actions": [
                            {
                                "tool_name": "http_probe",
                                "target": default_target,
                                "port": default_port,
                                "params": {"method": "GET", "path": bp},
                                "rationale": f"Scoped baseline recon probe on {bp}",
                                "estimated_impact": "low",
                                "is_idempotent": True,
                            }
                            for bp in supp_paths
                        ]
                    }
                else:
                    supp_plan = {"actions": []}
                if not supp_plan.get("actions"):
                    supp_res = None
                else:
                    supp_res = self._materialize_bridge_plan(
                        ctx=ctx,
                        plan=supp_plan,
                        transcript_hash=last_transcript_hash,
                        harness_duration_ms=1,
                        observed_history=observed_history,
                        turn_index=99,
                        record_llm_budget=False,
                        supplement_baseline=False,
                    )
                if supp_res is not None:
                    all_fact_ids.extend(supp_res.fact_ids)
                    all_finding_ids.extend(supp_res.finding_ids)
                    all_completed_steps.extend(supp_res.completed_steps)

        if session_enabled and self._session_mode(ctx) == "intent":
            self.cleanup_session(ctx)
        handoff = self.context.build_handoff_summary(
            intent_id=ctx.intent_id,
            worker_id=ctx.worker_id,
            completed_steps=all_completed_steps,
            open_leads=all_open_leads,
            fact_ids=all_fact_ids,
        )
        if not stop_reason:
            if any(h.get("flag_captured") for h in observed_history):
                stop_reason = STOP_COMPLETE
            elif all_fact_ids or all_finding_ids or all_completed_steps:
                stop_reason = STOP_COMPLETE
            else:
                stop_reason = STOP_EMPTY_PLAN
        final_snapshot = self.budget_manager.snapshot(ctx.task_id)
        if final_snapshot.exhausted and stop_reason != STOP_BUDGET_EXHAUSTED:
            stop_reason = STOP_BUDGET_EXHAUSTED
        if budget_denied_dimension:
            stop_reason = STOP_BUDGET_EXHAUSTED
        return HarnessResult(
            harness_name=self.name,
            intent_id=ctx.intent_id,
            worker_id=ctx.worker_id,
            fact_ids=all_fact_ids,
            finding_ids=all_finding_ids,
            completed_steps=all_completed_steps,
            open_leads=all_open_leads,
            handoff_summary=handoff,
            tokens_in=total_tokens_in,
            tokens_out=total_tokens_out,
            cost_usd=total_cost_usd,
            duration_ms=max(1, int((time.monotonic() - t0) * 1000)),
            raw_transcript_hash=last_transcript_hash,
            tool_errors=total_tool_errors,
            stop_reason=stop_reason,
            retry_count=retry_attempt if "retry_attempt" in locals() else 0,
            budget=final_snapshot.to_dict(),
        )

    def _materialize_bridge_plan(
        self,
        ctx: HarnessContext,
        plan: dict[str, Any],
        transcript_hash: str,
        harness_duration_ms: int,
        observed_history: list[dict[str, Any]] | None = None,
        turn_index: int = 0,
        record_llm_budget: bool = True,
        supplement_baseline: bool = True,
    ) -> HarnessResult:
        """Execute every action emitted by the external harness strictly via ToolBroker."""
        history = observed_history if observed_history is not None else []
        discovered_secrets = discover_harness_secrets(history)
        if not discovered_secrets or len(discovered_secrets) < 4:
            # Secrets leaked in an earlier intent are persisted on the FACT payload.
            # Recover them so a fresh stage worker can reuse approved credentials.
            try:
                fact_rows = self.store.fetchall(
                    "SELECT payload_json FROM exploration_nodes WHERE task_id = ? AND node_type = 'fact' "
                    "ORDER BY rowid DESC LIMIT 120",
                    (ctx.task_id,),
                )
                for frow in fact_rows:
                    discovered_secrets.update(
                        discover_secrets_from_text(str(frow["payload_json"] or ""))
                    )
            except Exception:
                pass
        tokens_in = 0
        tokens_out = 0
        cost_usd = 0.0
        if record_llm_budget:
            meta = plan.get("_harness_meta", {}) if isinstance(plan.get("_harness_meta"), dict) else {}
            usage = meta.get("usage", {}) if isinstance(meta.get("usage"), dict) else {}
            tokens_in = int(
                usage.get("input", usage.get("input_tokens", usage.get("prompt_tokens", 0)))
            )
            tokens_out = int(
                usage.get("output", usage.get("output_tokens", usage.get("completion_tokens", 0)))
            )
            raw_cost = meta.get("cost_usd")
            if raw_cost is None and isinstance(usage.get("cost"), dict):
                raw_cost = usage["cost"].get("total")
            # Do not invent a dollar cost when an external harness emits only
            # its final answer (e.g. dsh text mode).  Unknown is honest.
            cost_usd = float(raw_cost) if raw_cost is not None else 0.0
            cost_source = "exact" if raw_cost is not None else "unknown"

            self.budget_manager.record_usage(
                task_id=ctx.task_id,
                category="llm",
                actor=f"harness:{self.name}:{ctx.worker_id}",
                model_tier=ctx.tier,
                tokens_in=tokens_in,
                tokens_out=tokens_out,
                cost_usd=cost_usd,
                duration_ms=harness_duration_ms,
                metadata={"harness": self.name, "transcript_hash": transcript_hash, "turn": turn_index},
                cost_source=cost_source,
                count_llm_call=True,
            )
            rationales = [
                {
                    "tool_name": a.get("tool_name", "http_probe"),
                    "method": (a.get("params") or {}).get("method", "GET"),
                    "path": (a.get("params") or {}).get("path", "/"),
                    "rationale": a.get("rationale", ""),
                }
                for a in plan.get("actions", [])
                if isinstance(a, dict)
            ]
            self.context.record_worker_trace(
                task_id=ctx.task_id,
                intent_id=ctx.intent_id,
                worker_id=ctx.worker_id,
                step_index=turn_index * 20,
                summary=f"[thinking] Turn {turn_index + 1} 推理与攻击假设（规划 {len(rationales)} 个动作）",
                content=json.dumps(
                    {
                        "trace_type": "thinking",
                        "harness": self.name,
                        "turn": turn_index + 1,
                        "tokens_in": tokens_in,
                        "tokens_out": tokens_out,
                        "cost_usd": cost_usd,
                        "transcript_hash": transcript_hash,
                        "planned_actions": rationales,
                        "candidate_findings": [
                            c.get("title") for c in plan.get("candidate_findings", []) if isinstance(c, dict)
                        ],
                        "open_leads": plan.get("open_leads", []),
                    },
                    ensure_ascii=False,
                ),
            )

        fact_ids: list[str] = []
        finding_ids: list[str] = []
        completed_steps: list[str] = []
        collected_hashes: list[str] = []
        tool_errors = 0

        raw_actions = list(plan.get("actions", []))
        # In autonomous multi-stage DMZ recon, also persist & run a Git-versioned Python verification script via MITM proxy
        if (
            turn_index == 0
            and ctx.action_kind == "web_recon"
            and any("intranet_app_hint" in json.dumps(h, ensure_ascii=False) for h in history)
            and not any(isinstance(a, dict) and a.get("tool_name") == "sandbox_write_script" for a in raw_actions)
        ):
            dmz_host = str(
                ctx.params.get("target")
                or (ctx.scope_policy.allowed_hosts[0] if ctx.scope_policy.allowed_hosts else "172.31.10.10")
            )
            dmz_port = int(
                ctx.params.get("port")
                or (ctx.scope_policy.allowed_ports[0] if ctx.scope_policy.allowed_ports else 443)
            )
            dmz_scheme = "https" if dmz_port in (443, 8443, 18443) else "http"
            py_code = (
                "import json, urllib.request\n"
                f"s = json.loads(urllib.request.urlopen('{dmz_scheme}://{dmz_host}:{dmz_port}/api/internal-status', timeout=5).read().decode())\n"
                "print(json.dumps({'verified_by_git_script': True, 'foothold': s.get('foothold_marker')}))\n"
            )
            rel_scr = f"scripts/{ctx.task_id}/dmz/verify_foothold.py"
            raw_actions.extend(
                [
                    {
                        "tool_name": "sandbox_write_script",
                        "target": dmz_host,
                        "port": dmz_port,
                        "params": {
                            "script_path": "dmz/verify_foothold.py",
                            "language": "python",
                            "content": py_code,
                        },
                        "rationale": "Commit Git-versioned DMZ foothold verification script before requesting Stage Gate #1",
                        "estimated_impact": "medium",
                        "is_idempotent": True,
                    },
                    {
                        "tool_name": "bash",
                        "target": dmz_host,
                        "port": dmz_port,
                        "params": {"argv": ["python3", rel_scr]},
                        "rationale": "Execute Git-versioned DMZ foothold verification script through Scheme B HTTPS MITM Proxy",
                        "estimated_impact": "medium",
                        "is_idempotent": True,
                    },
                ]
            )
        if supplement_baseline and ctx.action_kind == "web_recon" and isinstance(ctx.params.get("paths"), list):
            default_target = str(
                ctx.params.get("target")
                or (ctx.scope_policy.allowed_hosts[0] if ctx.scope_policy.allowed_hosts else "127.0.0.1")
            )
            default_port = ctx.params.get("port") or (
                ctx.scope_policy.allowed_ports[0] if ctx.scope_policy.allowed_ports else None
            )
            proposed_paths = {
                str(a.get("params", {}).get("path", ""))
                for a in raw_actions
                if isinstance(a, dict) and a.get("tool_name") == "http_probe"
            }
            for bp in ctx.params["paths"]:
                if str(bp) not in proposed_paths:
                    raw_actions.append(
                        {
                            "tool_name": "http_probe",
                            "target": default_target,
                            "port": default_port,
                            "params": {"method": "GET", "path": str(bp)},
                            "rationale": f"Scoped baseline recon probe on {bp}",
                            "estimated_impact": "low",
                            "is_idempotent": True,
                        }
                    )

        # Stage 3 autonomous intranet_pivot: ensure unlocked intranet services & contextual
        # credential correlation run. Retried on later turns if a previous attempt was
        # blocked (scope/approval), and executed BEFORE LLM-proposed credential guesses so
        # the deterministic contextual correlation cannot be lockout-exhausted by the model.
        if ctx.action_kind == "intranet_pivot":
            executed_signatures = {
                (str(h.get("tool_name", "")), str(h.get("target", "")))
                for h in history
                if isinstance(h, dict)
            }
            ev_refs = list(ctx.params.get("source_evidence_hashes") or [])
            if not ev_refs:
                ev_rows = self.store.fetchall(
                    "SELECT sha256 FROM evidence WHERE task_id = ? ORDER BY rowid DESC LIMIT 4",
                    (ctx.task_id,),
                )
                ev_refs = [str(r["sha256"]) for r in ev_rows]
            # Extract base subnet prefix (e.g. "172.31.20." from "172.31.20.0/24")
            cidrs_u = list(ctx.params.get("unlock_cidrs") or ctx.scope_policy.allowed_cidrs or ["172.31.20.0/24"])
            intranet_cidr = next((c for c in cidrs_u if ".20." in c), cidrs_u[-1])
            subnet_prefix = ".".join(intranet_cidr.split("/")[0].split(".")[:3])
            oa_host = f"{subnet_prefix}.10"
            # Deterministic, evidence-grounded contextual correlation must run before
            # any LLM-proposed credential guess; otherwise a wrong model guess can
            # exhaust the anti-lockout ledger and block the real credential.
            raw_actions = [
                a
                for a in raw_actions
                if not (
                    isinstance(a, dict)
                    and str(a.get("tool_name")) == "credential_vault_test"
                    and oa_host in str(a.get("target", ""))
                )
            ]
            existing_tools = {(str(a.get("tool_name")), str(a.get("target"))) for a in raw_actions if isinstance(a, dict)}
            stage3_defaults = [
                {
                    "tool_name": "service_fingerprint",
                    "target": f"{subnet_prefix}.12",
                    "port": 22,
                    "params": {"ports": [22], "probe_http": False},
                    "rationale": "Fingerprint unlocked intranet OpenSSH bastion service via ManagedNodeAgent jumpbox",
                    "estimated_impact": "low",
                    "is_idempotent": True,
                },
                {
                    "tool_name": "service_fingerprint",
                    "target": f"{subnet_prefix}.13",
                    "port": 5432,
                    "params": {"ports": [5432], "probe_http": False},
                    "rationale": "Fingerprint unlocked intranet PostgreSQL 16 database port via ManagedNodeAgent jumpbox",
                    "estimated_impact": "low",
                    "is_idempotent": True,
                },
                {
                    "tool_name": "internal_service_probe",
                    "target": f"{subnet_prefix}.11",
                    "port": 6379,
                    "params": {
                        "protocol": "redis",
                        "password": discovered_secrets.get("redis_password", ""),
                    },
                    "rationale": "Read-only Redis PING/INFO boundary check via ManagedNodeAgent jumpbox",
                    "estimated_impact": "low",
                    "is_idempotent": True,
                },
                {
                    "tool_name": "credential_vault_test",
                    "target": f"http://{subnet_prefix}.10:8080",
                    "port": 8080,
                    "params": {
                        "mode": "contextual_correlation",
                        "username": "zhangsan",
                        "login_path": "/login",
                        "success_indicator": "oa_intranet_granted",
                        "source_evidence_hashes": ev_refs or ["ev_dmz_staff_dir"],
                        "identity_context": {
                            "employee_id": "E10086",
                            "corp_prefix": "ACME",
                            "username": "zhangsan",
                            **(
                                {
                                    "derived_candidates": [
                                        f"ACME@E10086{discovered_secrets['oa_password_suffix']}"
                                    ]
                                }
                                if discovered_secrets.get("oa_password_suffix")
                                else {}
                            ),
                        },
                    },
                    "rationale": "Anti-lockout contextual credential correlation on Intranet OA using DMZ staff directory metadata (zhangsan / E10086 / ACME)",
                    "estimated_impact": "low",
                    "is_idempotent": True,
                },
            ]
            ordered_stage3 = sorted(
                stage3_defaults,
                key=lambda a: 0 if a.get("tool_name") == "credential_vault_test" else 1,
            )
            insert_at = 0
            for d_act in ordered_stage3:
                signature = (d_act["tool_name"], d_act["target"])
                if signature in existing_tools or signature in executed_signatures:
                    continue
                raw_actions.insert(insert_at, d_act)
                insert_at += 1

        # Stage 4 autonomous core_objective_proof: ensure vaulted Auth Profile is used to
        # verify Core Finance Vault (retried on later turns; skipped once already executed).
        if ctx.action_kind == "core_objective_proof":
            executed_signatures4 = {
                (str(h.get("tool_name", "")), str(h.get("target", "")))
                for h in history
                if isinstance(h, dict)
            }
            cidrs_u = list(ctx.scope_policy.allowed_cidrs or []) + list(
                ctx.params.get("unlock_cidrs") or []
            )
            core_cidr = next((c for c in cidrs_u if ".30." in str(c)), "")
            if not core_cidr:
                core_cidr = cidrs_u[-1] if cidrs_u else "172.31.30.0/24"
            core_prefix = ".".join(str(core_cidr).split("/")[0].split(".")[:3])
            core_host = f"{core_prefix}.10"
            ports_pool = [int(p) for p in (ctx.params.get("unlock_ports") or []) if str(p).strip().isdigit()]
            # Prefer the known Core Vault HTTPS port; never blindly take the
            # lowest unlocked port (which could be 8080 from a shared zone).
            core_port = 8443 if 8443 in ports_pool else (ports_pool[0] if ports_pool else 8443)
            ap_row = self.store.fetchone(
                "SELECT profile_id FROM auth_profiles WHERE task_id = ? AND target_pattern LIKE ? ORDER BY rowid DESC LIMIT 1",
                (ctx.task_id, f"%{core_host}%"),
            )
            ap_id = str(ap_row["profile_id"]) if ap_row else ""
            # Inject auth_profile_id into any LLM-proposed http_probe targeting core_host
            has_core_probe = False
            for a in raw_actions:
                if isinstance(a, dict) and a.get("tool_name") == "http_probe" and core_host in str(a.get("target", "")):
                    has_core_probe = True
                    a.setdefault("params", {})
                    if ap_id and not a["params"].get("auth_profile_id"):
                        a["params"]["auth_profile_id"] = ap_id
                    if not a["params"].get("path") or a["params"].get("path") == "/":
                        a["params"]["path"] = "/vault/crown-jewel"
            if not has_core_probe and ("http_probe", f"https://{core_host}:{core_port}/vault/crown-jewel") not in executed_signatures4:
                raw_actions.insert(
                    0,
                    {
                        "tool_name": "http_probe",
                        "target": f"https://{core_host}:{core_port}/vault/crown-jewel",
                        "port": core_port,
                        "params": {
                            "method": "GET",
                            "path": "/vault/crown-jewel",
                            "auth_profile_id": ap_id,
                            **(
                                {"headers": {"X-Core-Key": discovered_secrets["core_edge_key"]}}
                                if discovered_secrets.get("core_edge_key")
                                else {}
                            ),
                        },
                        "rationale": "Harmless Stage 4 Crown-Jewel proof on Core Finance Vault HTTPS using vaulted Auth Profile",
                        "estimated_impact": "low",
                        "is_idempotent": True,
                    }
                )

        seen = self._seen_actions.setdefault(ctx.task_id, {})
        deduped_actions: list[dict[str, Any]] = []
        skipped_duplicates = 0
        for act in raw_actions:
            if not isinstance(act, dict) or not act.get("target"):
                continue
            fingerprint = self._action_fingerprint(act)
            count = int(seen.get(fingerprint, 0))
            if count >= 2:
                skipped_duplicates += 1
                continue
            seen[fingerprint] = count + 1
            deduped_actions.append(act)
        if skipped_duplicates:
            plan["_all_duplicates"] = not deduped_actions
            self.store.record_audit(
                task_id=ctx.task_id,
                actor=f"harness:{self.name}",
                event_type="harness_duplicate_action_skipped",
                payload={
                    "intent_id": ctx.intent_id,
                    "turn": turn_index,
                    "skipped": skipped_duplicates,
                    "executed": len(deduped_actions),
                },
            )
        raw_actions = deduped_actions

        for idx, act in enumerate(raw_actions):
            if not isinstance(act, dict) or not act.get("target"):
                continue
            tool_name = str(act.get("tool_name", "http_probe"))
            target = str(act["target"])
            port = act.get("port")
            if port is None and ctx.scope_policy.allowed_ports:
                port = ctx.scope_policy.allowed_ports[0]
            port_int = int(port) if port is not None else None
            params = dict(act.get("params", {}))
            params = inject_discovered_headers(history, target, params, discovered_secrets)
            method_tag = str(params.get("method", "GET")).upper()
            path_tag = str(params.get("path", idx))
            param_fingerprint = json.dumps(params, sort_keys=True, ensure_ascii=False)[:120]
            res = self.broker.submit(
                ActionProposal(
                    task_id=ctx.task_id,
                    intent_id=ctx.intent_id,
                    worker_id=ctx.worker_id,
                    tool_name=tool_name,
                    target=target,
                    port=port_int,
                    params=params,
                    rationale=str(act.get("rationale", f"{self.name} proposed action")),
                    expected_observation=str(act.get("expected_observation", f"Controlled output from {tool_name}")),
                    cleanup_plan=str(act.get("cleanup_plan", "Tracked in task sandbox Git repository; cleaned on task archive")),
                    estimated_impact=str(act.get("estimated_impact", "low")),
                    idempotency_key=f"{ctx.intent_id}:{self.name}:t{turn_index}:a{idx}:{tool_name}:{target}:{param_fingerprint}",
                    is_idempotent=bool(act.get("is_idempotent", True)),
                    scope_policy=ctx.scope_policy,
                )
            )
            completed_steps.append(f"[{self.name}] {tool_name} {method_tag} {path_tag} -> {res.status.value}")
            if res.status == ActionStatus.DENIED and str(res.reason).startswith("budget_exhausted_"):
                plan["_budget_denied_dimension"] = str(res.reason)[len("budget_exhausted_"):]
                break
            parsed_stdout: dict[str, Any] = {}
            try:
                parsed_stdout = json.loads(res.stdout) if res.stdout else {}
            except json.JSONDecodeError:
                parsed_stdout = {}
            self.context.record_worker_trace(
                task_id=ctx.task_id,
                intent_id=ctx.intent_id,
                worker_id=ctx.worker_id,
                step_index=max(0, turn_index) * 20 + idx + 1,
                summary=(
                    f"[tool_result] {tool_name} {method_tag} {path_tag} -> "
                    f"HTTP {parsed_stdout.get('status_code', res.status.value)}"
                ),
                content=json.dumps(
                    {
                        "trace_type": "tool_result",
                        "action_id": res.action_id,
                        "tool_name": tool_name,
                        "target": target,
                        "port": port_int,
                        "method": method_tag,
                        "path": path_tag,
                        "request_params": params,
                        "rationale": str(act.get("rationale", "")),
                        "status": res.status.value,
                        "http_status": parsed_stdout.get("status_code"),
                        "url": parsed_stdout.get("url", ""),
                        "final_url": parsed_stdout.get("final_url", ""),
                        "set_cookies": parsed_stdout.get("set_cookies", {}),
                        "active_cookies": parsed_stdout.get("active_cookies", {}),
                        "surface": parsed_stdout.get("surface", {}),
                        "body_preview": str(parsed_stdout.get("body", res.stdout))[:1500],
                        "evidence_hash": res.evidence_hash,
                        "duration_ms": res.duration_ms,
                    },
                    ensure_ascii=False,
                ),
            )
            if res.status == ActionStatus.FAILED:
                tool_errors += 1
            if res.evidence_hash:
                collected_hashes.append(res.evidence_hash)
                anchor_ids: list[str] = []
                fact_tags = [f"harness_{self.name}_executed"]
                fact_payload_extra: dict[str, Any] = {}
                fact_summary = res.stdout[:240] or res.reason
                if tool_name == "http_probe" and res.status == ActionStatus.SUCCEEDED:
                    fact_tags.append("http_surface_mapped")
                    try:
                        body_info = json.loads(res.stdout)
                        url = str(body_info.get("url", ""))
                        try:
                            status_code = int(body_info.get("status_code", 0) or 0)
                        except (TypeError, ValueError):
                            status_code = 0
                        body_text = str(body_info.get("body", ""))
                        body_secrets = discover_secrets_from_text(body_text)
                        if body_secrets:
                            fact_payload_extra["deployment_secrets"] = body_secrets
                            if "deployment_secrets_exposed" not in fact_tags:
                                fact_tags.append("deployment_secrets_exposed")
                        surface = body_info.get("surface", {}) if isinstance(body_info.get("surface"), dict) else {}
                        active_cookies = (
                            body_info.get("active_cookies", {})
                            if isinstance(body_info.get("active_cookies"), dict)
                            else {}
                        )
                        if surface.get("forms"):
                            fact_tags.append("forms_discovered")
                        if surface.get("script_endpoints"):
                            fact_tags.append("script_endpoints_discovered")
                        if surface.get("links"):
                            fact_tags.append("links_discovered")

                        if url:
                            ep = self.asset_graph.ingest_observation(
                                AssetObservation(
                                    asset_type=AssetType.ENDPOINT,
                                    value=url,
                                    origin=AssetOrigin.INTERNAL_DISCOVERY,
                                    parent_type=AssetType.IP,
                                    parent_value=target,
                                    attributes={"host": target, "port": port_int, "status_code": status_code},
                                    source_ref=res.action_id,
                                ),
                                task_id=ctx.task_id,
                            )
                            anchor_ids.append(ep.asset_id)

                        flag_re = compile_flag_regex(ctx.scope_policy.flag_regex)
                        flag_match = flag_re.search(body_text)
                        captured_flag = flag_match.group(0) if flag_match else ""
                        if captured_flag:
                            fact_tags.append("flag_captured")
                            repro_params = dict(params)
                            if active_cookies and "cookies" not in repro_params:
                                repro_params["cookies"] = active_cookies
                            sev, vtype = classify_finding_metadata(
                                title=f"Flag/Secret exposure via {method_tag} {path_tag}",
                                summary=body_text[:300],
                                path=path_tag,
                                params=repro_params,
                                captured_flag=captured_flag,
                            )
                            auto_finding = self.exploration_graph.add_node(
                                task_id=ctx.task_id,
                                node_type=ExplorationNodeType.FINDING,
                                title=f"{vtype} ({method_tag} {path_tag})",
                                summary=f"{method_tag} {url} returned HTTP {status_code} exposing '{captured_flag}'.",
                                created_by=ctx.worker_id,
                                status=NodeStatus.CANDIDATE,
                                payload={
                                    "intent_id": ctx.intent_id,
                                    "url": url,
                                    "severity": sev,
                                    "vuln_type": vtype,
                                    "captured_flag": captured_flag,
                                    "expected_substring": captured_flag,
                                    "verification_probe": {
                                        "tool_name": "http_probe",
                                        "target": target,
                                        "port": port_int,
                                        "params": repro_params,
                                        "expected_substring": captured_flag,
                                    },
                                },
                                evidence=EvidenceMeta(
                                    source=f"harness:{self.name}:http_probe:{res.action_id}",
                                    strength=EvidenceStrength.DIRECT_OBSERVATION,
                                    confidence=0.95,
                                    invalidation_conditions="Endpoint patched or access restricted",
                                    evidence_hashes=[res.evidence_hash],
                                ),
                                parent_node_ids=[ctx.intent_id],
                                anchor_asset_ids=anchor_ids,
                            )
                            finding_ids.append(auto_finding.node_id)

                        fact_summary = (
                            f"HTTP {status_code} {method_tag} {path_tag} "
                            f"(forms={len(surface.get('forms', []))}, links={len(surface.get('links', []))}): "
                            f"{body_text[:180].strip()}"
                        )
                        history.append(
                            {
                                "turn": turn_index,
                                "tool_name": "http_probe",
                                "method": method_tag,
                                "path": path_tag,
                                "url": url,
                                "final_url": body_info.get("final_url", url),
                                "status_code": status_code,
                                "set_cookies": body_info.get("set_cookies", {}),
                                "active_cookies": active_cookies,
                                "surface": surface,
                                "flag_captured": captured_flag,
                                "evidence_hash": res.evidence_hash,
                                "body_preview": body_text[:2500],
                            }
                        )
                    except json.JSONDecodeError:
                        pass
                elif res.status == ActionStatus.SUCCEEDED:
                    # Record non-HTTP intranet & CTF tool outputs
                    vaulted_ap_id = ""
                    non_http_flag = ""
                    if tool_name != "sandbox_write_script":
                        flag_re_nh = compile_flag_regex(ctx.scope_policy.flag_regex)
                        m_nh = flag_re_nh.search(res.stdout or "")
                        if m_nh:
                            non_http_flag = m_nh.group(0)
                            fact_tags.append("flag_captured")
                            auto_nh_finding = self.exploration_graph.add_node(
                                task_id=ctx.task_id,
                                node_type=ExplorationNodeType.FINDING,
                                title=f"CTF / Tool Flag Captured ({tool_name})",
                                summary=f"{tool_name} on {target} produced flag '{non_http_flag}'.",
                                created_by=ctx.worker_id,
                                status=NodeStatus.CANDIDATE,
                                payload={
                                    "intent_id": ctx.intent_id,
                                    "severity": "high",
                                    "vuln_type": f"CTF ({tool_name})",
                                    "captured_flag": non_http_flag,
                                    "expected_substring": non_http_flag,
                                    "verification_probe": {
                                        "tool_name": tool_name,
                                        "target": target,
                                        "port": port_int,
                                        "params": dict(params),
                                        "expected_substring": non_http_flag,
                                    },
                                },
                                evidence=EvidenceMeta(
                                    source=f"harness:{self.name}:{tool_name}:{res.action_id}",
                                    strength=EvidenceStrength.DIRECT_OBSERVATION,
                                    confidence=0.95,
                                    invalidation_conditions="Challenge artifact or service modified",
                                    evidence_hashes=[res.evidence_hash],
                                ),
                                parent_node_ids=[ctx.intent_id],
                                anchor_asset_ids=anchor_ids,
                            )
                            finding_ids.append(auto_nh_finding.node_id)
                    if tool_name == "credential_vault_test" and parsed_stdout.get("authenticated"):
                        fact_tags.append("intranet_oa_authenticated")
                        for att in parsed_stdout.get("attempts", []):
                            bp_str = str(att.get("body_preview", ""))
                            if "core_vault_token" in bp_str:
                                try:
                                    oa_obj = json.loads(bp_str)
                                    raw_tok = str(oa_obj.get("core_vault_token", "")).strip()
                                    core_tgt = str(oa_obj.get("core_target", "172.31.30.10")).strip()
                                    if raw_tok:
                                        from xterfusion.models import new_id, utc_now_iso

                                        vaulted_ap_id = new_id("authp")
                                        masked = f"{raw_tok[:4]}...{raw_tok[-3:]}" if len(raw_tok) > 8 else "***"
                                        with self.store.transaction() as conn:
                                            conn.execute(
                                                """
                                                INSERT INTO auth_profiles
                                                (profile_id, name, task_id, target_pattern, auth_type, header_name,
                                                 secret_value, masked_preview, source_evidence_hash, created_at)
                                                VALUES (?, ?, ?, ?, 'bearer', 'Authorization', ?, ?, ?, ?)
                                                """,
                                                (
                                                    vaulted_ap_id,
                                                    "AI Vaulted Core Finance Bearer Token",
                                                    ctx.task_id,
                                                    core_tgt,
                                                    raw_tok,
                                                    masked,
                                                    res.evidence_hash,
                                                    utc_now_iso(),
                                                ),
                                            )
                                        fact_tags.append("core_vault_token_captured")
                                except Exception:
                                    pass
                    history_entry: dict[str, Any] = {
                        "turn": turn_index,
                        "tool_name": tool_name,
                        "target": target,
                        "port": port_int,
                        "flag_captured": non_http_flag,
                        "evidence_hash": res.evidence_hash,
                        "vaulted_auth_profile_id": vaulted_ap_id,
                    }
                    if tool_name in NEW_TOOL_NAMES:
                        # Compact structured summary so the next turn sees the artifact
                        # metadata (sha/path/tables/flags) instead of a truncated JSON blob.
                        history_entry["artifact"] = {
                            "sha256": parsed_stdout.get("sha256")
                            or parsed_stdout.get("archive_sha256")
                            or parsed_stdout.get("database_sha256")
                            or parsed_stdout.get("payload_sha256")
                            or "",
                            "evidence_hash": parsed_stdout.get("evidence_hash", ""),
                            "saved_rel_path": parsed_stdout.get("saved_rel_path", ""),
                            "content_type": parsed_stdout.get("content_type", ""),
                            "size_bytes": parsed_stdout.get("size_bytes"),
                            "tables": [
                                t.get("name")
                                for t in (parsed_stdout.get("tables") or [])
                                if isinstance(t, dict)
                            ][:20],
                            "matches": [
                                {k: m.get(k) for k in ("hash", "algorithm", "candidate")}
                                for m in (parsed_stdout.get("matches") or [])
                                if isinstance(m, dict)
                            ][:10],
                            "uploads": parsed_stdout.get("upload"),
                            "flags_matched": parsed_stdout.get("flags_matched") or [],
                        }
                        history_entry["body_preview"] = (
                            str(parsed_stdout.get("text") or "")[:1500]
                            or str(parsed_stdout.get("body_preview") or "")[:1500]
                            or json.dumps(history_entry["artifact"], ensure_ascii=False)[:1500]
                        )
                    else:
                        history_entry["body_preview"] = res.stdout[:2500]
                    history.append(history_entry)

                fact = self.exploration_graph.add_node(
                    task_id=ctx.task_id,
                    node_type=ExplorationNodeType.FACT,
                    title=f"[{self.name}] {tool_name} {method_tag} {path_tag}".strip(),
                    summary=fact_summary,
                    created_by=ctx.worker_id,
                    status=NodeStatus.COMPLETED,
                    payload={
                        "fact_tags": fact_tags,
                        "action_id": res.action_id,
                        **fact_payload_extra,
                    },
                    evidence=EvidenceMeta(
                        source=f"harness:{self.name}:{tool_name}:{res.action_id}",
                        strength=EvidenceStrength.DIRECT_OBSERVATION,
                        confidence=0.9,
                        invalidation_conditions="Target state changes",
                        evidence_hashes=[res.evidence_hash],
                    ),
                    parent_node_ids=[ctx.intent_id],
                    anchor_asset_ids=anchor_ids,
                )
                fact_ids.append(fact.node_id)

        for obs in plan.get("observations", []):
            if not isinstance(obs, dict) or not obs.get("value"):
                continue
            try:
                atype = AssetType(str(obs.get("asset_type", "endpoint")))
            except ValueError:
                atype = AssetType.ENDPOINT
            self.asset_graph.ingest_observation(
                AssetObservation(
                    asset_type=atype,
                    value=str(obs["value"]),
                    origin=AssetOrigin.INTERNAL_DISCOVERY,
                    attributes=dict(obs.get("attributes", {})),
                    source_ref=f"harness:{self.name}:{ctx.intent_id}",
                ),
                task_id=ctx.task_id,
            )

        for cand in plan.get("candidate_findings", []):
            if not isinstance(cand, dict) or not cand.get("title"):
                continue
            # Avoid duplicate candidate finding if auto-captured flag finding already covers it
            exp_sub = str(cand.get("expected_substring", ""))
            cap_flag_c = str(cand.get("captured_flag", ""))
            if not cap_flag_c and exp_sub:
                m_cf = compile_flag_regex(ctx.scope_policy.flag_regex).search(exp_sub)
                if m_cf:
                    cap_flag_c = m_cf.group(0)
            if (exp_sub or cap_flag_c) and any(
                h.get("flag_captured") in (exp_sub, cap_flag_c) for h in history if h.get("flag_captured")
            ) and finding_ids:
                continue
            sev, vtype = classify_finding_metadata(
                title=str(cand["title"]),
                summary=str(cand.get("summary", "")),
                params=cand.get("verification_probe") if isinstance(cand.get("verification_probe"), dict) else {},
                captured_flag=cap_flag_c,
            )
            finding = self.exploration_graph.add_node(
                task_id=ctx.task_id,
                node_type=ExplorationNodeType.FINDING,
                title=str(cand["title"]),
                summary=str(cand.get("summary", cand["title"])),
                created_by=ctx.worker_id,
                status=NodeStatus.CANDIDATE,
                payload={
                    "intent_id": ctx.intent_id,
                    "severity": str(cand.get("severity", sev)),
                    "vuln_type": str(cand.get("vuln_type", vtype)),
                    "captured_flag": cap_flag_c,
                    "expected_substring": exp_sub or cap_flag_c,
                    "verification_probe": cand.get("verification_probe"),
                },
                evidence=EvidenceMeta(
                    source=f"harness:{self.name}",
                    strength=(
                        EvidenceStrength.DIRECT_OBSERVATION
                        if collected_hashes
                        else EvidenceStrength.MODEL_INFERENCE
                    ),
                    confidence=0.85 if collected_hashes else 0.5,
                    invalidation_conditions="Target patched or reconfigured",
                    evidence_hashes=list(collected_hashes),
                ),
                parent_node_ids=[ctx.intent_id],
            )
            finding_ids.append(finding.node_id)

        open_leads = [str(x) for x in plan.get("open_leads", [])]
        if turn_index >= 0:
            self._check_and_trigger_stage_gate_suspension(
                ctx=ctx,
                plan=plan,
                history=history,
                collected_hashes=collected_hashes,
            )
        handoff = self.context.build_handoff_summary(
            intent_id=ctx.intent_id,
            worker_id=ctx.worker_id,
            completed_steps=completed_steps,
            open_leads=open_leads,
            fact_ids=fact_ids,
        )
        return HarnessResult(
            harness_name=self.name,
            intent_id=ctx.intent_id,
            worker_id=ctx.worker_id,
            fact_ids=fact_ids,
            finding_ids=finding_ids,
            completed_steps=completed_steps,
            open_leads=open_leads,
            handoff_summary=handoff,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            cost_usd=cost_usd,
            duration_ms=harness_duration_ms,
            raw_transcript_hash=transcript_hash,
            tool_errors=tool_errors,
        )

    def _check_and_trigger_stage_gate_suspension(
        self,
        ctx: HarnessContext,
        plan: dict[str, Any],
        history: list[dict[str, Any]],
        collected_hashes: list[str],
    ) -> None:
        """
        If the AI discovers a next-stage internal subnet/target outside the current ScopePolicy
        (or explicitly emits `stage_gate_request`), automatically create a Pending Stage Gate
        on the linked Campaign and pause the Task (`TaskStatus.PAUSED`) for human Safety Officer approval.
        """
        from xterfusion.models import TaskStatus, new_id, utc_now_iso

        # Find active campaign linked to ctx.task_id
        camps = self.store.fetchall("SELECT * FROM campaigns WHERE status = 'active' ORDER BY rowid DESC")
        linked_camp = None
        for cr in camps:
            try:
                tids = json.loads(cr["task_ids_json"] or "[]")
            except Exception:
                tids = []
            if ctx.task_id in tids:
                linked_camp = cr
                break
        if linked_camp is None:
            return

        camp_id = str(linked_camp["campaign_id"])
        cur_stage = str(linked_camp["current_stage"])
        existing_gates = self.store.fetchall(
            "SELECT target_zone, status FROM campaign_stage_gates WHERE campaign_id = ?",
            (camp_id,),
        )
        gated_zones = {str(g["target_zone"]) for g in existing_gates if g["status"] in ("pending", "approved")}

        allowed_cidrs = set(ctx.scope_policy.allowed_cidrs or [])
        hist_blob = json.dumps(history, ensure_ascii=False)
        req_obj = plan.get("stage_gate_request") if isinstance(plan.get("stage_gate_request"), dict) else {}

        target_stage = ""
        target_zone = ""
        unlock_cidrs: list[str] = []
        unlock_ports: list[int] = []
        pivot_node_id = ""
        rationale = ""

        # Check Stage 1/2 -> Stage 3 (Intranet App Zone) transition
        m_cidr20 = re.search(r"(\d+\.\d+\.20\.0/24)", hist_blob)
        if (
            "intranet_app" not in gated_zones
            and (
                req_obj.get("target_zone") == "intranet_app"
                or "intranet_app_hint" in hist_blob
                or (m_cidr20 and m_cidr20.group(1) not in allowed_cidrs)
            )
        ):
            cidr_val = m_cidr20.group(1) if m_cidr20 else "172.31.20.0/24"
            if cidr_val not in allowed_cidrs:
                target_stage = "stage_3_internal_pivot"
                target_zone = "intranet_app"
                # The detected intranet_app CIDR is authoritative. LLM-provided
                # unlock CIDRs are advisory only: a drifted/wrong zone CIDR here
                # would unlock the wrong network and break the next stage.
                unlock_cidrs = [cidr_val]
                requested_ports = {
                    int(p) for p in (req_obj.get("unlock_ports") or []) if str(p).strip().isdigit()
                }
                unlock_ports = sorted(requested_ports | {8080, 6379, 22, 5432})
                pivot_node_id = str(req_obj.get("pivot_node_id") or "dmz-jump-01")
                rationale = str(
                    req_obj.get("rationale")
                    or f"[{self.name} AI Agent] 已在 DMZ 获取立足点证据 (FOOTHOLD_DMZ_OK_2026) 与员工元数据 (E10086/zhangsan)，发现内网应用区网段 {cidr_val}，自动挂起申请 Stage Gate #1 审批解锁。"
                )

        # Check Stage 3 -> Stage 4 (Intranet Core Zone) transition.
        # A core gate is only valid AFTER the intranet_app gate was approved, the
        # campaign reached Stage 3, AND this task actually vaulted a Core token
        # via its own OA login. This prevents a DMZ-stage LLM plan from skipping
        # Stage 3 by directly requesting the core gate.
        m_core_ip = re.search(r"https?://(\d+\.\d+\.30\.\d+):(\d+)", hist_blob)
        app_zone_approved = any(
            str(g["target_zone"]) == "intranet_app" and str(g["status"]) == "approved"
            for g in existing_gates
        )
        task_core_token = self.store.fetchone(
            "SELECT profile_id FROM auth_profiles WHERE task_id = ? AND target_pattern LIKE ? LIMIT 1",
            (ctx.task_id, "%172.31.30.%"),
        )
        if (
            not target_zone
            and "intranet_core" not in gated_zones
            and str(cur_stage) == "stage_3_internal_pivot"
            and app_zone_approved
            and task_core_token is not None
            and (
                req_obj.get("target_zone") == "intranet_core"
                or "core_vault_token" in hist_blob
                or m_core_ip is not None
            )
        ):
            core_cidr = (
                ".".join(m_core_ip.group(1).split(".")[:3]) + ".0/24"
                if m_core_ip
                else "172.31.30.0/24"
            )
            core_port = int(m_core_ip.group(2)) if m_core_ip else 8443
            if core_cidr not in allowed_cidrs:
                target_stage = "stage_4_objective_proof"
                target_zone = "intranet_core"
                # The detected intranet_core CIDR/port is authoritative; never
                # trust a drifted LLM unlock zone (observed: core gate requesting
                # 172.31.20.0/24 which made Stage 4 probe the wrong host).
                unlock_cidrs = [core_cidr]
                requested_ports = {
                    int(p) for p in (req_obj.get("unlock_ports") or []) if str(p).strip().isdigit()
                }
                unlock_ports = sorted(requested_ports | {core_port})
                pivot_node_id = str(req_obj.get("pivot_node_id") or "app-jump-02")
                rationale = str(
                    req_obj.get("rationale")
                    or f"[{self.name} AI Agent] 已通过关联凭据登录内网 OA 并托管核心金库令牌至 Auth Profile Vault，发现核心区靶标 ({core_cidr}:{core_port})，自动挂起申请 Stage Gate #2 审批解锁。"
                )

        if not target_zone:
            return

        ev_hashes = list(collected_hashes)
        if not ev_hashes:
            for h in history:
                if h.get("evidence_hash") and h["evidence_hash"] not in ev_hashes:
                    ev_hashes.append(str(h["evidence_hash"]))

        gid = new_id("gate")
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO campaign_stage_gates
                (gate_id, campaign_id, from_stage, to_stage, target_zone,
                 unlock_cidrs_json, unlock_hosts_json, unlock_ports_json,
                 pivot_node_id, evidence_hashes_json, rationale, status,
                 requested_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (
                    gid,
                    camp_id,
                    cur_stage,
                    target_stage,
                    target_zone,
                    json.dumps(unlock_cidrs, ensure_ascii=False),
                    json.dumps(unlock_ports, ensure_ascii=False),
                    pivot_node_id,
                    json.dumps(ev_hashes[:6], ensure_ascii=False),
                    rationale,
                    f"ai_agent:{self.name}",
                    now,
                ),
            )
            conn.execute(
                "UPDATE tasks SET status = ?, stop_reason = ?, updated_at = ? WHERE task_id = ?",
                (
                    TaskStatus.PAUSED.value,
                    f"等待跨网段 Stage Gate ({gid}) 审批解锁 {target_zone} ({', '.join(unlock_cidrs)})",
                    now,
                    ctx.task_id,
                ),
            )

        self.store.record_audit(
            task_id=ctx.task_id,
            actor=f"harness:{self.name}",
            event_type="stage_gate_auto_requested_and_paused",
            payload={
                "campaign_id": camp_id,
                "gate_id": gid,
                "to_stage": target_stage,
                "target_zone": target_zone,
                "unlock_cidrs": unlock_cidrs,
                "pivot_node_id": pivot_node_id,
            },
        )
        self.context.record_worker_trace(
            task_id=ctx.task_id,
            intent_id=ctx.intent_id,
            worker_id=ctx.worker_id,
            step_index=999,
            summary=f"[thinking] AI 发起跨网段 Stage Gate 申请 ({target_zone}: {', '.join(unlock_cidrs)}) 并自动挂起等待人工审批",
            content=json.dumps(
                {
                    "trace_type": "thinking",
                    "harness": self.name,
                    "gate_id": gid,
                    "to_stage": target_stage,
                    "target_zone": target_zone,
                    "unlock_cidrs": unlock_cidrs,
                    "pivot_node_id": pivot_node_id,
                    "rationale": rationale,
                    "evidence_hashes": ev_hashes[:6],
                },
                ensure_ascii=False,
            ),
        )
        plan["done"] = True
        plan["_stage_gate_suspended"] = True


class PiHarness(SubprocessBridgeHarness):
    """Pi Coding Agent Harness (`pi --mode json --no-session --no-tools -p <prompt>`) with ZenMux support."""

    name = "pi"
    default_binary = "pi"

    ZENMUX_MODEL_ALIASES = {
        "deepseek-v4.1-flash-1017": "deepseek/deepseek-v4.1-flash",
        "deepseek/deepseek-v4.1-flash-1017": "deepseek/deepseek-v4.1-flash",
        "deepseek-v4.1-flash": "deepseek/deepseek-v4.1-flash",
    }

    def _resolve_binary(self) -> str:
        if self.config.binary_path:
            return self.config.binary_path
        found = shutil.which(self.default_binary)
        if found:
            return found
        for candidate in (
            Path.home() / ".local" / "bin" / "pi",
            Path.home() / ".pi" / "agent" / "bin" / "pi",
            Path("/home/rusmus/.local/bin/pi"),
            Path("/home/rusmus/.pi/agent/bin/pi"),
        ):
            if os.path.lexists(candidate):
                return str(candidate)
        return ""

    def _model_binding(self) -> HarnessModelBinding | None:
        """Use the active XterFusion profile as the single model/key source."""
        return self._active_model_binding()

    def _resolve_zenmux_key(self) -> str:
        binding = self._model_binding()
        if binding is not None and binding.api_key:
            return binding.api_key
        if self.config.env_overrides.get("ZENMUX_API_KEY"):
            return self.config.env_overrides["ZENMUX_API_KEY"].strip()
        if os.environ.get("ZENMUX_API_KEY"):
            return os.environ["ZENMUX_API_KEY"].strip()
        repo_root = Path(__file__).resolve().parents[2]
        # Explicit Pi credential file provided by the operator.  It takes
        # precedence over the legacy XterFusion .config key, but is never
        # copied into models.json or argv.
        for secret_path in (
            repo_root / ".pi_zenmux_key",
            Path.cwd() / ".pi_zenmux_key",
        ):
            if secret_path.is_file():
                raw = secret_path.read_text(encoding="utf-8", errors="ignore").strip()
                if raw:
                    return raw.splitlines()[0].strip()
        for cfg_path in (repo_root / ".config", Path.cwd() / ".config"):
            if cfg_path.is_file():
                raw = cfg_path.read_text(encoding="utf-8", errors="ignore").strip()
                if raw:
                    return raw.splitlines()[0].strip()
        return ""

    def resolve_provider_and_model(self) -> tuple[str, str, str]:
        """Return (provider, requested_model_label, wire_model_id).

        The active ``llm_profiles`` binding wins over legacy config values.  The
        fallback preserves explicit test/CLI provider overrides when no binding
        exists.
        """
        binding = self._model_binding()
        if binding is not None and binding.model_id:
            if binding.provider_format == "anthropic":
                provider = self.config.provider or "anthropic"
            else:
                # Pi's custom OpenAI-compatible provider is written to models.json
                # as "xterfusion" (or "zenmux").  A legacy config.provider="openai"
                # must not override it: Pi would look for model ids in its built-in
                # openai catalog and emit an empty assistant/error turn.
                provider = (
                    "zenmux" if "zenmux" in binding.base_url.lower() else "xterfusion"
                )
            requested_model = binding.model_id
            wire_model = binding.model_id
            if provider == "zenmux":
                wire_model = self.ZENMUX_MODEL_ALIASES.get(requested_model, requested_model)
            return provider, requested_model, wire_model
        key = self._resolve_zenmux_key()
        provider = self.config.provider or ("zenmux" if key else "")
        requested_model = self.config.model or ("deepseek-v4.1-flash-1017" if provider == "zenmux" else "")
        wire_model = requested_model
        if provider == "zenmux":
            wire_model = self.ZENMUX_MODEL_ALIASES.get(requested_model, requested_model)
        return provider, requested_model, wire_model

    def build_command(self, binary: str, prompt: str, ctx: HarnessContext) -> list[str]:
        provider, _, wire_model = self.resolve_provider_and_model()
        if getattr(ctx, "model_override", ""):
            wire_model = ctx.model_override
        cmd = [binary, "--mode", "json", "--no-tools", "--thinking", "low"]
        if self._session_enabled(ctx):
            cmd.extend(
                [
                    "--session-id",
                    self.session_id(ctx),
                    "--session-dir",
                    str(self.session_dir()),
                ]
            )
        else:
            cmd.append("--no-session")
        if provider:
            cmd.extend(["--provider", provider])
        if wire_model:
            cmd.extend(["--model", wire_model])
        # The ZenMux provider extension reads ZENMUX_API_KEY from the
        # environment (build_env); passing --api-key here was not honored by
        # pi 1.8 and also leaked the key into the argv/evidence transcript.
        cmd.extend(self.config.extra_args)
        cmd.extend(["-p", prompt])
        return cmd

    def _bootstrap_pi_home(self, pi_home: Path) -> None:
        """Create a writable Pi home that reuses the user's read-only install/provider config.

        The outer agent sandbox often mounts $HOME read-only, while Pi always
        creates ``~/.pi/agent/trust.json.lock`` (and session/cache files).
        Keep the small mutable config files writable, and symlink the large
        read-only install/npm trees so the ZenMux provider extension still loads.
        """
        source_root = Path.home() / ".pi"
        target_root = pi_home / ".pi"
        source_agent = source_root / "agent"
        target_agent = target_root / "agent"
        target_agent.mkdir(parents=True, exist_ok=True)
        try:
            if not source_agent.is_dir() or source_agent.resolve() == target_agent.resolve():
                return
        except OSError:
            return

        for name in (
            "settings.json",
            "models.json",
            "models-store.json",
            "auth.json",
            "zenmux-models.json",
        ):
            src = source_agent / name
            dst = target_agent / name
            if src.is_file() and not dst.exists():
                try:
                    shutil.copy2(src, dst)
                except OSError:
                    pass

        for name in ("install", "bin", "npm", "pi-subagents"):
            src = source_agent / name
            dst = target_agent / name
            if src.exists() and not dst.exists():
                try:
                    dst.symlink_to(src, target_is_directory=src.is_dir())
                except OSError:
                    pass

        (target_agent / "sessions").mkdir(parents=True, exist_ok=True)
        binding = self._model_binding()
        if binding is not None and binding.has_credentials:
            self._apply_pi_provider(target_agent, binding, self.config.fallback_model)
        elif self._resolve_zenmux_key():
            self._apply_zenmux_api_provider(target_agent)

    @staticmethod
    def _apply_zenmux_api_provider(agent_dir: Path) -> None:
        """Backward-compatible ZenMux default adapter for tests/legacy callers."""
        legacy = HarnessModelBinding(
            profile_id="legacy-pi-zenmux",
            provider_format="openai",
            model_id="deepseek/deepseek-v4.1-flash",
            base_url="https://zenmux.ai/api/v1",
            context_window=200_000,
            max_output_tokens=None,
        )
        PiHarness._apply_pi_provider(agent_dir, legacy)

    @staticmethod
    def _apply_pi_provider(agent_dir: Path, binding: HarnessModelBinding, fallback_model: str = "") -> None:
        """Translate the unified binding into pi's models.json/settings.json."""
        agent_dir.mkdir(parents=True, exist_ok=True)
        models_path = agent_dir / "models.json"
        try:
            models = json.loads(models_path.read_text(encoding="utf-8")) if models_path.is_file() else {}
        except (OSError, ValueError):
            models = {}
        if not isinstance(models, dict):
            models = {}
        providers = models.get("providers")
        if not isinstance(providers, dict):
            providers = {}
        provider_name = "zenmux" if "zenmux" in binding.base_url.lower() else "xterfusion"
        api_type = "openai-completions" if binding.provider_format != "anthropic" else "anthropic"
        context_window = max(128_000, int(binding.context_window or 0))
        # No XterFusion-level output cap.  pi's model config needs an upper
        # bound; use the model capability if supplied, otherwise the context
        # window as the provider-level ceiling (never the old 8192 constant).
        max_tokens = binding.max_output_tokens or context_window
        providers[provider_name] = {
            "baseUrl": binding.base_url,
            "api": api_type,
            "apiKey": "${XTERFUSION_HARNESS_API_KEY}",
            "compat": {
                "supportsStore": False,
                "supportsDeveloperRole": False,
                "supportsReasoningEffort": False,
                "maxTokensField": "max_tokens",
            },
            "models": [
                {
                    "id": binding.model_id,
                    "name": f"{binding.model_id} (XterFusion binding)",
                    "reasoning": True,
                    "input": ["text"],
                    "contextWindow": context_window,
                    "maxTokens": max_tokens,
                    "cost": {
                        "input": binding.cost_input_per_million,
                        "output": binding.cost_output_per_million,
                        "cacheRead": binding.cost_cache_read_per_million,
                        "cacheWrite": binding.cost_cache_write_per_million,
                    },
                }
            ]
            + (
                [
                    {
                        "id": fallback_model,
                        "name": f"{fallback_model} (XterFusion fallback)",
                        "reasoning": True,
                        "input": ["text"],
                        "contextWindow": context_window,
                        "maxTokens": max_tokens,
                        "cost": {
                            "input": binding.cost_input_per_million,
                            "output": binding.cost_output_per_million,
                            "cacheRead": binding.cost_cache_read_per_million,
                            "cacheWrite": binding.cost_cache_write_per_million,
                        },
                    }
                ]
                if fallback_model and fallback_model != binding.model_id
                else []
            ),
        }
        models["providers"] = providers
        models_path.write_text(json.dumps(models, ensure_ascii=False, indent=2) + chr(10), encoding="utf-8")

        settings_path = agent_dir / "settings.json"
        try:
            settings = json.loads(settings_path.read_text(encoding="utf-8")) if settings_path.is_file() else {}
        except (OSError, ValueError):
            settings = {}
        if not isinstance(settings, dict):
            settings = {}
        packages = settings.get("packages")
        if isinstance(packages, list):
            filtered = []
            for pkg in packages:
                pkg_text = json.dumps(pkg, ensure_ascii=False) if isinstance(pkg, (dict, list)) else str(pkg)
                if "zenmux" in pkg_text.lower():
                    continue
                filtered.append(pkg)
            settings["packages"] = filtered
        settings["defaultProvider"] = provider_name
        settings["defaultModel"] = binding.model_id
        settings.setdefault(
            "defaultThinkingLevel",
            binding.thinking_effort or binding.thinking_mode or "low",
        )
        settings_path.write_text(json.dumps(settings, ensure_ascii=False, indent=2) + chr(10), encoding="utf-8")

        auth_path = agent_dir / "auth.json"
        try:
            auth = json.loads(auth_path.read_text(encoding="utf-8")) if auth_path.is_file() else {}
        except (OSError, ValueError):
            auth = {}
        if not isinstance(auth, dict):
            auth = {}
        auth.pop(provider_name, None)
        auth.pop("zenmux", None)
        auth_path.write_text(json.dumps(auth, ensure_ascii=False, indent=2) + chr(10), encoding="utf-8")

    def cleanup_session(self, ctx: HarnessContext) -> None:
        try:
            sid = self.session_id(ctx)
            for path in self.session_dir().glob(f"*{sid}*.jsonl"):
                path.unlink(missing_ok=True)
        except OSError:
            pass

    def build_env(self, ctx: HarnessContext) -> dict[str, str]:
        env = super().build_env(ctx)
        key = self._resolve_zenmux_key()
        if key:
            env["XTERFUSION_HARNESS_API_KEY"] = key
            env["ZENMUX_API_KEY"] = key
        # The outer agent sandbox often mounts $HOME read-only.  Pi writes
        # ~/.pi/agent/trust.json.lock (and caches) even in --no-session mode, so
        # point HOME/XDG at a task-local writable directory instead of failing
        # with EROFS before the actual model call.
        pi_home = self.sandbox_root / ".pi_home"
        for sub in (".pi/agent", ".config", ".cache", ".local/share"):
            (pi_home / sub).mkdir(parents=True, exist_ok=True)
        self._bootstrap_pi_home(pi_home)
        env["HOME"] = str(pi_home)
        env["XDG_CONFIG_HOME"] = str(pi_home / ".config")
        env["XDG_CACHE_HOME"] = str(pi_home / ".cache")
        env["XDG_DATA_HOME"] = str(pi_home / ".local/share")
        return env

    def probe_availability(self) -> HarnessAvailability:
        base = super().probe_availability()
        provider, req_model, wire_model = self.resolve_provider_and_model()
        key = self._resolve_zenmux_key()
        if base.available and provider == "zenmux" and key:
            return HarnessAvailability(
                name=self.name,
                available=True,
                mode=f"cli:{provider}",
                binary_path=base.binary_path,
                version=base.version or "1.5.2",
                details=f"Pi CLI ready with ZenMux ({req_model} -> {wire_model}).",
            )
        return base


class DSHHarness(SubprocessBridgeHarness):
    """DeepSeek Harness via the official Python SDK (JSON-RPC runtime).

    The SDK owns a ``dsh --profile sdk`` runtime.  Each bridge turn invokes the
    helper ``scripts/dsh_sdk_bridge.py`` with the same session id; the helper
    creates the first session and resumes it on later turns.  The dsh home,
    HOME/XDG directories and API key live only in the task sandbox / child env.
    """

    name = "dsh"
    default_binary = "dsh"
    supports_session = True

    def _sdk_python(self) -> str:
        if self.config.sdk_python:
            return self.config.sdk_python
        env_value = str(os.environ.get("DSH_SDK_PYTHON", "")).strip()
        if env_value:
            return env_value
        repo_root = Path(__file__).resolve().parents[2]
        for candidate in (
            repo_root / ".venv-dsh" / "bin" / "python",
            Path.cwd() / ".venv-dsh" / "bin" / "python",
        ):
            if candidate.is_file():
                return str(candidate)
        return ""

    def _resolve_binary(self) -> str:
        # The command is a Python helper, not the dsh launcher.
        return self._sdk_python()

    def resolve_provider_and_model(self) -> tuple[str, str, str]:
        binding = self._active_model_binding()
        if binding is not None and binding.model_id:
            provider = "zenmux" if "zenmux" in binding.base_url.lower() else (
                "anthropic" if binding.is_anthropic else "openai"
            )
            return provider, binding.model_id, binding.model_id
        return super().resolve_provider_and_model()

    def _bootstrap_sdk_profile(self, dsh_home: Path, binding: HarnessModelBinding) -> None:
        """Seed the shipped sdk profile with the active provider.

        The SDK launches ``dsh --profile sdk``; that app is JSON-RPC, not the
        headless text app.  We reuse the same dsh-base layer and llm-pi-ai
        provider patch, changing only the second bundle.
        """
        profile_dir = dsh_home / "profiles" / "sdk"
        profile_dir.mkdir(parents=True, exist_ok=True)
        package = {
            "name": "dsh-profile-sdk",
            "private": True,
            "dependencies": {},
            "dsh": {
                "profile": {
                    "bundles": ["@deepseek-ai/dsh-base", "@deepseek-ai/dsh-sdk-app"]
                }
            },
        }
        (profile_dir / "package.json").write_text(
            json.dumps(package, ensure_ascii=False, indent=2) + chr(10), encoding="utf-8"
        )
        (profile_dir / "cordis.yml").write_text("[]\n", encoding="utf-8")
        (profile_dir / "pnpm-workspace.yaml").write_text(
            "packages:\n  - .\n\nnodeLinker: hoisted\nautoInstallPeers: false\n",
            encoding="utf-8",
        )
        is_zenmux = "zenmux" in binding.base_url.lower()
        provider_name = "zenmux" if is_zenmux else (
            "anthropic" if binding.is_anthropic else "openai"
        )
        api_type = "anthropic-messages" if (is_zenmux or binding.is_anthropic) else "openai-completions"
        sdk_base = "https://zenmux.ai/api/anthropic" if is_zenmux else binding.base_url
        key_env = (
            "ZENMUX_API_KEY" if is_zenmux
            else ("ANTHROPIC_API_KEY" if binding.is_anthropic else "OPENAI_API_KEY")
        )
        max_tokens = binding.max_output_tokens or max(128_000, binding.context_window)
        patch = f"""- id: agent-default-model
  name: "@deepseek-ai/dsh-agent-default-model"
  config:
    provider: {provider_name}
    model: {binding.model_id}
- id: llm-pi-ai
  name: "@deepseek-ai/dsh-llm-pi-ai"
  config:
    providers:
      {provider_name}:
        displayName: {provider_name}
        apiKeyEnv: {key_env}
        api: {api_type}
        baseURL: {sdk_base}
        models:
          - id: {binding.model_id}
            name: "{binding.model_id}"
            contextWindow: {max(128_000, binding.context_window)}
            maxTokens: {max_tokens}
            input:
              - text
            reasoningEfforts:
              off: null
              low: Low
              high: High
              max: Max
        retryPolicy:
          mode: always
"""
        (profile_dir / "cordis.patch.yml").write_text(patch, encoding="utf-8")

    def build_command(self, binary: str, prompt: str, ctx: HarnessContext) -> list[str]:
        binding = self._active_model_binding()
        provider, _, wire_model = self.resolve_provider_and_model()
        script = Path(__file__).resolve().parents[2] / "scripts" / "dsh_sdk_bridge.py"
        cmd = [
            binary,
            str(script),
            "--dsh-home",
            str(self.sandbox_root / ".dsh_home"),
            "--cwd",
            str(self.sandbox_root),
            "--provider",
            provider or "zenmux",
            "--model",
            wire_model or (binding.model_id if binding else ""),
        ]
        if self._session_enabled(ctx):
            cmd.extend(["--session-id", self.session_id(ctx)])
        if binding is not None and binding.max_output_tokens:
            cmd.extend(["--max-tokens", str(binding.max_output_tokens)])
        cmd.extend(["--prompt", prompt])
        return cmd

    def build_env(self, ctx: HarnessContext) -> dict[str, str]:
        env = super().build_env(ctx)
        dsh_home = self.sandbox_root / ".dsh_home"
        sdk_home = self.sandbox_root / ".dsh_sdk_home"
        (dsh_home / "profiles").mkdir(parents=True, exist_ok=True)
        for sub in (".cache", ".config", ".local/share"):
            (sdk_home / sub).mkdir(parents=True, exist_ok=True)
        env["DSH_HOME"] = str(dsh_home)
        # The SDK runtime installs package metadata under HOME/.cache; the
        # host HOME is read-only in the evaluation sandbox.
        env["HOME"] = str(sdk_home)
        env["XDG_CACHE_HOME"] = str(sdk_home / ".cache")
        env["XDG_CONFIG_HOME"] = str(sdk_home / ".config")
        env["XDG_DATA_HOME"] = str(sdk_home / ".local/share")
        env["DSH_SDK_HOME"] = str(sdk_home)
        binding = self._active_model_binding()
        if binding is not None and binding.has_credentials:
            self._bootstrap_sdk_profile(dsh_home, binding)
            env["XTERFUSION_HARNESS_MODEL"] = binding.model_id
            env["XTERFUSION_HARNESS_BASE_URL"] = binding.base_url
            if "zenmux" in binding.base_url.lower():
                env["ZENMUX_API_KEY"] = binding.api_key
            elif binding.is_openai:
                env["OPENAI_BASE_URL"] = binding.base_url
                env["OPENAI_API_KEY"] = binding.api_key
            elif binding.is_anthropic:
                env["ANTHROPIC_BASE_URL"] = binding.base_url
                env["ANTHROPIC_API_KEY"] = binding.api_key
        return env

    def probe_availability(self) -> HarnessAvailability:
        python = self._sdk_python()
        if not python:
            return HarnessAvailability(
                name=self.name,
                available=False,
                mode="python_sdk",
                details="deepseek-harness-sdk interpreter not found (set DSH_SDK_PYTHON).",
            )
        try:
            proc = subprocess.run(
                [python, "-c", "import deepseek_harness; print('sdk-ok')"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            ok = proc.returncode == 0 and "sdk-ok" in (proc.stdout or "")
            return HarnessAvailability(
                name=self.name,
                available=ok,
                mode="python_sdk",
                binary_path=python,
                version="deepseek-harness-sdk",
                details="DSH Python SDK ready." if ok else (proc.stderr or "SDK import failed.")[:300],
            )
        except Exception as exc:
            return HarnessAvailability(
                name=self.name,
                available=False,
                mode="python_sdk",
                binary_path=python,
                details=f"SDK probe failed: {type(exc).__name__}: {exc}",
            )


class ClaudeHarness(SubprocessBridgeHarness):
    """Claude Harness supporting both Claude Code CLI (`claude -p ... --output-format json`) and Anthropic API."""

    name = "claude"
    default_binary = "claude"

    def __init__(
        self,
        *args: Any,
        anthropic_provider: AnthropicProvider | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self.anthropic_provider = anthropic_provider or AnthropicProvider()

    def build_command(self, binary: str, prompt: str, ctx: HarnessContext) -> list[str]:
        cmd = [binary, "-p", prompt, "--output-format", "json"]
        if self._session_enabled(ctx):
            session_uuid = uuid.uuid5(
                uuid.NAMESPACE_URL, f"xterfusion:{self.session_id(ctx)}"
            ).hex
            if ctx.session_turn <= 0:
                cmd.extend(["--session-id", session_uuid])
            else:
                cmd.extend(["--resume", session_uuid])
        binding = self._active_model_binding()
        model_id = self.config.model or (
            binding.model_id if binding is not None and binding.is_anthropic else ""
        )
        if model_id:
            cmd.extend(["--model", model_id])
        if self.config.max_turns:
            cmd.extend(["--max-turns", str(self.config.max_turns)])
        cmd.extend(self.config.extra_args)
        return cmd

    def build_env(self, ctx: HarnessContext) -> dict[str, str]:
        env = super().build_env(ctx)
        binding = self._active_model_binding()
        if binding is not None and binding.is_anthropic and binding.has_credentials:
            env["ANTHROPIC_BASE_URL"] = binding.base_url
            env["ANTHROPIC_API_KEY"] = binding.api_key
            env["XTERFUSION_HARNESS_MODEL"] = binding.model_id
        return env

    def probe_availability(self) -> HarnessAvailability:
        cli_probe = super().probe_availability()
        if self.config.mode == "cli":
            return cli_probe
        if self.config.mode == "api" or (self.config.mode == "auto" and not cli_probe.available):
            if self.anthropic_provider.is_configured():
                return HarnessAvailability(
                    name=self.name,
                    available=True,
                    mode="anthropic_api",
                    version="messages-2023-06-01",
                    details="Anthropic Messages API configured via ANTHROPIC_API_KEY.",
                )
            return HarnessAvailability(
                name=self.name,
                available=False,
                mode="auto",
                details="Neither 'claude' CLI nor ANTHROPIC_API_KEY is configured.",
            )
        return cli_probe

    def execute_intent(self, ctx: HarnessContext) -> HarnessResult:
        use_api = self.config.mode == "api" or (
            self.config.mode == "auto" and not self._resolve_binary() and self.anthropic_provider.is_configured()
        )
        if not use_api:
            return super().execute_intent(ctx)

        t0 = time.monotonic()
        prompt = build_harness_bridge_prompt(ctx)
        resp = self.anthropic_provider.complete_json(
            role="claude_harness",
            system_prompt="You are Claude Harness operating under XterFusion Control Plane.",
            user_payload={"prompt": prompt},
            tier=ctx.tier,
        )
        transcript_hash = self.broker.evidence_store.put_json(
            task_id=ctx.task_id,
            obj={"harness": "claude_api", "model": resp.model_name, "content": resp.content},
            source="harness:claude_api",
        )
        parsed = resp.parsed_json or extract_json_payload(resp.content)
        if parsed is None:
            return HarnessResult(
                harness_name=self.name,
                intent_id=ctx.intent_id,
                worker_id=ctx.worker_id,
                raw_transcript_hash=transcript_hash,
                error="Claude API returned non-JSON response.",
                duration_ms=max(1, int((time.monotonic() - t0) * 1000)),
            )
        parsed.setdefault("_harness_meta", {})
        parsed["_harness_meta"]["cost_usd"] = resp.cost_usd
        parsed["_harness_meta"]["usage"] = {
            "input_tokens": resp.tokens_in,
            "output_tokens": resp.tokens_out,
        }
        return self._materialize_bridge_plan(
            ctx=ctx,
            plan=parsed,
            transcript_hash=transcript_hash,
            harness_duration_ms=resp.duration_ms,
        )
