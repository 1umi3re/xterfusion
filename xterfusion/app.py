"""Application container wiring all XterFusion subsystems, Execution Channels, and Agent Harnesses."""

from __future__ import annotations

import os
from pathlib import Path
import threading
from typing import Any

from xterfusion.collab import (
    BinaryMindAdapter,
    CollaborationOrchestrator,
    ExploitAgentAdapter,
    IEASMAdapter,
    SOKAdapter,
    VulnHunterAdapter,
)
from xterfusion.ctf import (
    CtfChallengeImporter,
    CtfPlatformClient,
    CtfWorkspaceManager,
    CtfWriteupBuilder,
    TSecBenchSettingsService,
)
from xterfusion.control import (
    ApprovalEngine,
    AuthManager,
    BudgetConfig,
    BudgetManager,
    CampaignManager,
    ControlPlane,
    ResourceGovernor,
)
from xterfusion.execution import (
    AdapterExecutor,
    ChannelRouter,
    DockerSandboxChannel,
    ExecutionChannel,
    LocalSandboxChannel,
    LocalTLSCAManager,
    ManagedNodeChannel,
    PentestChannel,
    ScriptVersionStore,
    ToolBroker,
    ToolRegistry,
    TrafficRecordingProxy,
    default_pentest_proxy_url,
)
from xterfusion.graphs import AssetGraph, CoverageCalculator, ExplorationGraph
from xterfusion.harnesses.native import NativeHarness
from xterfusion.mcp import MCPChannel, MCPManager
from xterfusion.harnesses import (
    ClaudeHarness,
    DSHHarness,
    HarnessConfig,
    HarnessRegistry,
    NativeHarness,
    PiHarness,
)
from xterfusion.runtime import (
    AnthropicProvider,
    ContextGovernor,
    DeterministicRuleProvider,
    GoalAgent,
    LLMProvider,
    OpenAICompatibleProvider,
    Orchestrator,
    PlannerAgent,
    WorkerAgent,
)
from xterfusion.runtime.agent_config import AgentConfigService
from xterfusion.runtime.agents import (
    GOAL_AGENT_SYSTEM_PROMPT,
    PLANNER_AGENT_SYSTEM_PROMPT,
)
from xterfusion.runtime.chat import ChatService
from xterfusion.runtime.llm_runtime import LLMRuntimeManager
from xterfusion.storage import EvidenceStore, StateStore
from xterfusion.toolpacks import AdapterCatalog, sync_adapters
from xterfusion.verifier import IndependentVerifier


class XterFusionApp:
    """Complete wired instance of XterFusion supporting pluggable Harnesses (native/pi/dsh/claude) and Channels."""

    def __init__(
        self,
        data_dir: str | Path,
        budget_config: BudgetConfig | None = None,
        approval_timeout_sec: float = 300.0,
        llm_provider: LLMProvider | None = None,
        harness_name: str = "native",
        harness_configs: dict[str, HarnessConfig] | None = None,
        channel_name: str = "local",
        channel: ExecutionChannel | None = None,
        auth_mode: str = "off",
        proxy_host: str = "127.0.0.1",
        proxy_port: int = 8788,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.active_harness_name = harness_name.strip().lower()
        self.active_channel_name = channel_name.strip().lower()

        self.store = StateStore(self.data_dir / "state.sqlite")
        self.evidence = EvidenceStore(self.store, self.data_dir / "evidence")
        self.assets = AssetGraph(self.store)
        self.exploration = ExplorationGraph(self.store)
        self.coverage = CoverageCalculator(self.store, self.assets, self.exploration, self.evidence)
        self.llm_runtime = LLMRuntimeManager(self.store)
        self.agent_config = AgentConfigService(self.store)
        try:
            # Upgrade legacy catalog-only builtin Agent rows so the canonical
            # runtime prompts/allow-lists take effect instead of stale short ones.
            self.agent_config.reset_legacy_rows()
        except Exception:
            pass
        self._llm_lock = threading.RLock()

        self.approval = ApprovalEngine(self.store, default_timeout_sec=approval_timeout_sec)
        self.budget = BudgetManager(self.store, config=budget_config or BudgetConfig())
        self.resource_governor = ResourceGovernor(self.store)
        self.tool_registry = ToolRegistry(self.store)
        # Declarative external-tool adapters (bundled catalog + optional data-dir overrides).
        self.adapter_catalog = AdapterCatalog.load(user_dir=self.data_dir / "toolpacks")
        self.adapter_sync = sync_adapters(
            self.adapter_catalog, self.tool_registry, self.store
        )
        self.auth = AuthManager(self.store, mode=auth_mode)
        self.control = ControlPlane(
            self.store,
            self.assets,
            self.exploration,
            self.coverage,
            self.approval,
            self.budget,
        )
        self.campaigns = CampaignManager(self.store, self.control)

        self.sandbox_root = self.data_dir / "sandbox"
        self.script_vcs = ScriptVersionStore(self.store, self.evidence, self.sandbox_root)
        self.ca_manager = LocalTLSCAManager(self.data_dir / "certs")
        pol = self.resource_governor.get_policy()
        self.proxy = TrafficRecordingProxy(
            store=self.store,
            evidence=self.evidence,
            approval=self.approval,
            host=os.environ.get("XF_PROXY_BIND_HOST", "").strip() or proxy_host,
            port=proxy_port,
            max_rps_per_host=float(pol.get("max_http_rps", 20.0)),
            ca_manager=self.ca_manager,
            mitm_https=True,
            auth_token=os.environ.get("XF_PROXY_AUTH_TOKEN", "").strip(),
        )
        if channel is not None:
            self.base_channel: ExecutionChannel = channel
        elif self.active_channel_name == "docker":
            self.base_channel = DockerSandboxChannel(
                self.sandbox_root,
                ca_cert_path=self.ca_manager.ca_cert_path if self.ca_manager.available else None,
            )
        elif self.active_channel_name == "managed_node":
            self.base_channel = ManagedNodeChannel()
        else:
            self.base_channel = LocalSandboxChannel(
                self.sandbox_root,
                script_vcs=self.script_vcs,
                proxy=self.proxy,
                store=self.store,
                resource_governor=self.resource_governor,
            )

        # Hardened Docker channel + executor for declarative external CLI adapters.
        pentest_proxy_url = os.environ.get("XF_PENTEST_PROXY_URL", "").strip()
        if not pentest_proxy_url:
            pentest_proxy_url = default_pentest_proxy_url(
                os.environ.get("XF_PROXY_BIND_HOST", "").strip() or proxy_host, proxy_port
            )
            if self.proxy.auth_token:
                pentest_proxy_url = pentest_proxy_url.replace(
                    "://", f"://xf:{self.proxy.auth_token}@", 1
                )
        self.pentest_channel = PentestChannel(
            self.sandbox_root,
            image=os.environ.get("XF_PENTEST_IMAGE", "xf-pentest:latest").strip(),
            network=os.environ.get("XF_PENTEST_NETWORK", "bridge").strip(),
            proxy_url=pentest_proxy_url,
            ca_cert_path=self.ca_manager.ca_cert_path if self.ca_manager.available else None,
            allow_raw_sockets=os.environ.get("XF_ALLOW_RAW_SOCKETS", "0").strip() == "1",
            extra_hosts=(
                {"host.docker.internal": "host-gateway"}
                if "host.docker.internal" in pentest_proxy_url
                else {}
            ),
        )
        self.adapter_executor = AdapterExecutor(
            self.store,
            self.adapter_catalog,
            self.pentest_channel,
            sandbox_root=self.sandbox_root,
        )
        self.mcp = MCPManager(
            self.store, self.tool_registry, sandbox_root=self.sandbox_root
        )
        self.mcp_channel = MCPChannel(self.mcp)
        self.channel_router = ChannelRouter(
            self.store,
            self.base_channel,
            proxy=self.proxy,
            resource_governor=self.resource_governor,
            script_vcs=self.script_vcs,
            default_worker_node_id=os.environ.get("XF_DEFAULT_WORKER_NODE_ID", "").strip(),
            adapter_executor=self.adapter_executor,
            mcp_channel=self.mcp_channel,
        )
        # Auto-register isolated CTF worker container if configured via environment (docker-compose.ctf.yml)
        ctf_worker_url = os.environ.get("XF_CTF_WORKER_URL", "").strip()
        if ctf_worker_url:
            worker_id = os.environ.get("XF_DEFAULT_WORKER_NODE_ID", "ctf-worker").strip() or "ctf-worker"
            worker_secret = os.environ.get("XF_CTF_WORKER_SECRET", "xterfusion-ctf-worker-secret").strip()
            self.channel_router.register_node(
                node_id=worker_id,
                name="CTF Isolated Execution Worker Container",
                network_zone="ctf_worker",
                endpoint_url=ctf_worker_url,
                shared_secret=worker_secret,
                allowed_cidrs=[],
            )
            self.channel_router.default_worker_node_id = worker_id

        # Preserve `app.channel` attribute for backward compatibility (points to base_channel for unit tests)
        self.channel: ExecutionChannel = self.base_channel

        # CTF workspace, platform connector, and writeup generator
        self.ctf_workspace = CtfWorkspaceManager(self.data_dir, self.evidence, self.assets)
        self.ctf_platform = CtfPlatformClient(self.store)
        self.ctf_importer = CtfChallengeImporter()
        self.ctf_writeup = CtfWriteupBuilder(self.store, self.evidence, self.script_vcs)
        # TSecBench live connector settings (local only; no network until a run starts)
        self.tsecbench_settings = TSecBenchSettingsService(self.store)

        self.broker = ToolBroker(
            self.store,
            self.evidence,
            self.control,
            self.approval,
            self.budget,
            self.channel_router,
            tool_registry=self.tool_registry,
            resource_governor=self.resource_governor,
        )
        self.verifier = IndependentVerifier(
            self.store, self.exploration, self.evidence, self.broker
        )
        self.context = ContextGovernor(self.store, self.exploration, debounce_sec=0.0)

        if llm_provider is not None:
            self.llm = llm_provider
            self._llm_binding: dict[str, Any] = {
                "source": "override",
                "provider_class": type(llm_provider).__name__,
                "is_deterministic": isinstance(llm_provider, DeterministicRuleProvider),
                "applied_at": "",
                "error": "",
            }
        else:
            # The Web Console LLM page writes llm_profiles; the active row is the
            # single source of truth for the runtime provider. Env vars and the
            # deterministic engine are explicit, reported fallbacks only.
            self.llm, self._llm_binding = self.llm_runtime.load_active()

        # Register all 4 Agent Harnesses: native (自研), pi, dsh, claude
        cfgs = harness_configs or {}
        self.harnesses = HarnessRegistry()
        self.harnesses.register(
            NativeHarness(
                store=self.store,
                asset_graph=self.assets,
                exploration_graph=self.exploration,
                broker=self.broker,
                budget_manager=self.budget,
                context=self.context,
                llm=self.llm,
                config=cfgs.get("native", HarnessConfig(name="native")),
                agent_config=self.agent_config,
            )
        )
        self.harnesses.register(
            PiHarness(
                store=self.store,
                asset_graph=self.assets,
                exploration_graph=self.exploration,
                broker=self.broker,
                budget_manager=self.budget,
                context=self.context,
                sandbox_root=self.sandbox_root,
                config=cfgs.get("pi", HarnessConfig(name="pi")),
            )
        )
        self.harnesses.register(
            DSHHarness(
                store=self.store,
                asset_graph=self.assets,
                exploration_graph=self.exploration,
                broker=self.broker,
                budget_manager=self.budget,
                context=self.context,
                sandbox_root=self.sandbox_root,
                config=cfgs.get("dsh", HarnessConfig(name="dsh", profile="headless")),
            )
        )
        self.harnesses.register(
            ClaudeHarness(
                store=self.store,
                asset_graph=self.assets,
                exploration_graph=self.exploration,
                broker=self.broker,
                budget_manager=self.budget,
                context=self.context,
                sandbox_root=self.sandbox_root,
                config=cfgs.get("claude", HarnessConfig(name="claude", mode="auto")),
            )
        )

        self.active_harness = self.harnesses.get(self.active_harness_name)

        self.goal_agent = GoalAgent(
            self.store,
            self.exploration,
            self.control,
            self.budget,
            self.llm,
            self.context,
            agent_config=self.agent_config,
        )
        self.planner_agent = PlannerAgent(
            self.store,
            self.exploration,
            self.coverage,
            self.control,
            self.budget,
            self.llm,
            self.context,
            agent_config=self.agent_config,
        )
        self.worker_agent = WorkerAgent(
            self.store,
            self.assets,
            self.exploration,
            self.broker,
            self.budget,
            self.context,
            self.planner_agent,
            harness=self.active_harness,
            fallback_harness=(
                self.harnesses.get("native")
                if self.active_harness_name != "native"
                else None
            ),
        )
        self.orchestrator = Orchestrator(
            self.store,
            self.assets,
            self.exploration,
            self.coverage,
            self.control,
            self.budget,
            self.context,
            self.goal_agent,
            self.planner_agent,
            self.worker_agent,
            self.verifier,
        )

        self.collab = CollaborationOrchestrator(self.store, self.budget)
        self.ieasm = IEASMAdapter()
        self.sok = SOKAdapter()
        self.vulnhunter = VulnHunterAdapter()
        self.binarymind = BinaryMindAdapter()
        self.exploit_agent = ExploitAgentAdapter()
        for adapter in (
            self.ieasm,
            self.sok,
            self.vulnhunter,
            self.binarymind,
            self.exploit_agent,
        ):
            self.collab.register_adapter(adapter)

        self.default_agent_prompts: dict[str, str] = {
            "goals": GOAL_AGENT_SYSTEM_PROMPT,
            "planner": PLANNER_AGENT_SYSTEM_PROMPT,
            "worker": NativeHarness.AGENT_SYSTEM_PROMPT,
            "mainagent": (
                "You are the XterFusion Main Agent talking to the human operator. "
                "Ground every answer in the provided live runtime context."
            ),
            "verifier": (
                "You are the XterFusion Independent Verifier. Explain verification "
                "verdicts and evidence integrity strictly from provided context."
            ),
        }
        self.chat = ChatService(
            self.store,
            self.llm_runtime,
            self.agent_config,
            overview_provider=self.control.global_overview,
            tasks_provider=self.control.list_tasks,
            tool_names_provider=lambda: [
                str(spec.get("tool_name"))
                for spec in self.tool_registry.list_specs()
                if spec.get("enabled")
            ],
            default_prompts=self.default_agent_prompts,
        )

        # Hot-bind the resolved LLM into every runtime component and (when the
        # active profile is runnable) into external harness subprocess env.
        self._bind_llm_to_components(self.llm)
        self._bind_external_harness_env(self._llm_binding.get("_profile"), self.llm)
        if self._llm_binding.get("source") == "profile":
            self.llm_runtime.mark_applied(self._llm_binding)

    # ------------------------------------------------------------------ LLM
    def _bind_llm_to_components(self, provider: LLMProvider) -> None:
        """Rebind the live provider everywhere it is captured by reference."""
        self.llm = provider
        if getattr(self, "goal_agent", None) is not None:
            self.goal_agent.llm = provider
        if getattr(self, "planner_agent", None) is not None:
            self.planner_agent.llm = provider
        registry = getattr(self, "harnesses", None)
        if registry is not None:
            for name in registry.list_names():
                harness = registry.get(name)
                if getattr(harness, "name", "") == "native" and hasattr(harness, "llm"):
                    harness.llm = provider

    def _bind_external_harness_env(
        self, profile: dict[str, Any] | None, provider: LLMProvider
    ) -> None:
        """Project the active LLM profile onto pi/dsh/claude subprocess harnesses."""
        from xterfusion.runtime.llm import (
            PROVIDER_FORMAT_ANTHROPIC,
            ProfileLLMProvider,
            normalize_provider_format,
        )

        if not profile or not isinstance(provider, ProfileLLMProvider):
            return
        registry = getattr(self, "harnesses", None)
        if registry is None:
            return
        fmt = normalize_provider_format(profile.get("provider_format"))
        model = str(profile.get("model_id") or "").strip()
        base = str(provider.api_base or "").strip()
        key = str(provider.api_key or "").strip()
        env: dict[str, str] = {}
        if base:
            env["XTERFUSION_API_BASE"] = base
            env["OPENAI_BASE_URL"] = base
        if key:
            env["XTERFUSION_API_KEY"] = key
            env["OPENAI_API_KEY"] = key
        for tier_key in (
            "XTERFUSION_MODEL_FAST",
            "XTERFUSION_MODEL_STANDARD",
            "XTERFUSION_MODEL_STRONG",
        ):
            if model:
                env[tier_key] = model
        if fmt == PROVIDER_FORMAT_ANTHROPIC:
            if key:
                env["ANTHROPIC_API_KEY"] = key
            if base:
                env["ANTHROPIC_API_BASE"] = base
        if "zenmux" in base.lower() and key:
            env["ZENMUX_API_KEY"] = key
        for name in ("pi", "dsh", "claude"):
            try:
                harness = registry.get(name)
            except KeyError:
                continue
            cfg = getattr(harness, "config", None)
            if cfg is None:
                continue
            for env_key, env_value in env.items():
                if env_value:
                    cfg.env_overrides[env_key] = env_value
            if model:
                cfg.model = model
            if name == "pi":
                lower_base = base.lower()
                if "zenmux" in lower_base:
                    cfg.provider = "zenmux"
                elif fmt == PROVIDER_FORMAT_ANTHROPIC:
                    cfg.provider = "anthropic"
                else:
                    cfg.provider = "openai"
            if name == "claude" and fmt == PROVIDER_FORMAT_ANTHROPIC:
                if hasattr(harness, "anthropic_provider"):
                    harness.anthropic_provider = provider

    def llm_status(self) -> dict[str, Any]:
        status = self.llm_runtime.status()
        status["provider_class"] = type(self.llm).__name__
        status["is_deterministic"] = isinstance(self.llm, DeterministicRuleProvider)
        status["runtime_bound"] = status.get("source") == "profile" and not status["is_deterministic"]
        return status

    def reload_llm_runtime(self, actor: str = "web_console") -> dict[str, Any]:
        """Atomically rebuild the runtime provider from the active DB profile."""
        with self._llm_lock:
            provider, binding = self.llm_runtime.load_active()
            self._bind_llm_to_components(provider)
            self._bind_external_harness_env(binding.get("_profile"), provider)
            status = self.llm_runtime.mark_applied(binding)
            try:
                self.store.record_audit(
                    task_id="global_system",
                    actor=actor,
                    event_type="llm_runtime_applied",
                    payload={
                        "source": status.get("source"),
                        "profile_id": status.get("profile_id", ""),
                        "profile_name": status.get("profile_name", ""),
                        "provider_class": status.get("provider_class"),
                        "provider_format": status.get("provider_format", ""),
                        "model_id": status.get("model_id", ""),
                        "api_base": status.get("api_base", ""),
                        "key_source": status.get("key_source", ""),
                        "thinking_mode": status.get("thinking_mode", ""),
                        "thinking_effort": status.get("thinking_effort", ""),
                        "rate_limit_rps": status.get("rate_limit_rps", 0),
                        "rate_limit_rpm": status.get("rate_limit_rpm", 0),
                        "error": status.get("error", ""),
                    },
                )
            except Exception:
                pass
            return status

    def test_llm_profile(self, profile_id: str, actor: str = "web_console") -> dict[str, Any]:
        result = self.llm_runtime.test_profile(profile_id)
        try:
            self.store.record_audit(
                task_id="global_system",
                actor=actor,
                event_type="llm_profile_connection_tested",
                payload={
                    "profile_id": profile_id,
                    "ok": bool(result.get("ok")),
                    "latency_ms": result.get("latency_ms", 0),
                    "model_id": result.get("model_id", ""),
                    "error": str(result.get("error", ""))[:400],
                },
            )
        except Exception:
            pass
        return result

    def system_info(self) -> dict[str, Any]:
        return {
            "active_harness": self.active_harness_name,
            "active_channel": self.active_channel_name,
            "llm_provider": type(self.llm).__name__,
            "llm_runtime": self.llm_status(),
            "harnesses": self.harnesses.list_availability(),
        }

    def close(self) -> None:
        self.proxy.stop()
        self.store.close()
