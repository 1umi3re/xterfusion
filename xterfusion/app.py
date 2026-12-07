"""Application container wiring all XterFusion subsystems, Execution Channels, and Agent Harnesses."""

from __future__ import annotations

import json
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
    AsyncJobManager,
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
from xterfusion.assets import AssetImportService, EnrichEngine, query_assets, list_asset_counts
from xterfusion.control.cleanup import CleanupLedger
from xterfusion.graphs import AssetGraph, CoverageCalculator, ExplorationGraph
from xterfusion.knowledge import HashingEmbedder, KnowledgeBase
from xterfusion.harnesses.native import NativeHarness
from xterfusion.mcp import MCPChannel, MCPManager
from xterfusion.notify import NotificationService
from xterfusion.roles import RoleService
from xterfusion.skills import SkillRegistry
from xterfusion.execution.osint_tools import ensure_api_keys_schema
from xterfusion.execution.webshell_tools import ensure_webshell_schema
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
from xterfusion.runtime.llm_recording import LLMRecorder
from xterfusion.runtime.side_questions import SideQuestionService
from xterfusion.retest import RetestService
from xterfusion.runtime.llm_runtime import LLMRuntimeManager
from xterfusion.storage import EvidenceStore, StateStore
from xterfusion.toolpacks import AdapterCatalog, sync_adapters
from xterfusion.verifier import IndependentVerifier
from xterfusion.workflow import TemplateService, TriggerService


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
        ensure_webshell_schema(self.store)
        ensure_api_keys_schema(self.store)
        self.notify = NotificationService(self.store)
        self.cleanup = CleanupLedger(self.store)
        # P2: skills / roles / knowledge base (offline by default).
        self.skills = SkillRegistry(user_dir=self.data_dir / "skills")
        self.roles = RoleService(self.store)
        self.roles.ensure_schema()
        self.role_seed = self.roles.seed_builtin()
        self.kb = KnowledgeBase(
            self.store,
            self.data_dir / "knowledge",
            embedder=HashingEmbedder(),
        )
        self.kb.ensure_schema()
        self.kb_seed: dict[str, Any] = {}
        try:
            if int(self.kb.stats().get("documents", 0)) == 0:
                self.kb_seed = self.kb.ingest_seed()
        except Exception:
            self.kb_seed = {}
        self.assets = AssetGraph(self.store)
        self.asset_import = AssetImportService(self.store, self.assets)
        self.templates = TemplateService(self.store)
        self.templates.ensure_schema()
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
        self.enrich = EnrichEngine(
            self.store,
            self.assets,
            proxy_url=self.proxy.proxy_url,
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
        if pentest_proxy_url.lower() in ("none", "-", "off", "disabled"):
            pentest_proxy_url = ""
        if not pentest_proxy_url and os.environ.get("XF_PENTEST_PROXY_URL", "").strip().lower() not in (
            "none",
            "-",
            "off",
            "disabled",
        ):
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
            skills=self.skills,
            knowledge=self.kb,
            cleanup=self.cleanup,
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
        self.jobs = AsyncJobManager(self.store, self.broker)
        try:
            self.jobs.reconcile_orphans()
        except Exception:
            pass
        if hasattr(self.channel_router, "jobs"):
            self.channel_router.jobs = self.jobs

        self.verifier = IndependentVerifier(
            self.store, self.exploration, self.evidence, self.broker
        )
        self.retests = RetestService(self.store, self.verifier, self.exploration)
        # Notification hooks (approval pending, task terminal, verified finding, stage gate).
        self.broker.notifier = self.notify
        self.broker.cleanup = self.cleanup
        self.control.notifier = self.notify
        self.verifier.notifier = self.notify
        self.campaigns.notifier = self.notify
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

        self.side_questions = SideQuestionService(
            self.store, self.llm, budget_manager=self.budget
        )
        self.llm_recorder = LLMRecorder(
            self.store,
            capture_bodies=os.environ.get("XF_LLM_RECORD_BODIES", "0").strip() == "1",
        )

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
        self.triggers = TriggerService(self.store, fire=self._fire_trigger)
        self.triggers.ensure_schema()
        self.template_seed = self._seed_builtin_templates()

        # P2 task-scoped context resolvers (role prompt, skills index/bodies, KB snippets).
        self.worker_agent.role_resolver = self.resolve_task_role
        self.worker_agent.skills_resolver = self.resolve_task_skills
        self.worker_agent.knowledge_resolver = self.resolve_task_knowledge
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
        if getattr(self, "side_questions", None) is not None:
            self.side_questions.llm_provider = provider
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

    # ------------------------------------------------------------------ P2 resolvers
    ROLE_SKILL_TAG_ALIASES: dict[str, tuple[str, ...]] = {
        "k8s": ("kubernetes", "kubernetes-container"),
        "container": ("kubernetes", "container"),
        "ad": ("active-directory",),
        "active-directory": ("active-directory",),
        "privesc": ("privilege-escalation",),
        "linux": ("linux-privilege-escalation",),
        "windows": ("windows-privilege-escalation",),
        "ai-llm": ("ai-llm-app-attack",),
        "opsec": ("redteam-opsec",),
        "recon": ("osint", "attack-surface"),
        "osint": ("osint",),
        "api": ("api", "graphql"),
        "cloud": ("cloud",),
        "mobile": ("mobile",),
        "binary": ("binary",),
        "forensics": ("forensics",),
        "post-exploitation": ("post-exploitation",),
        "source": ("source",),
        "auth": ("auth",),
        "ssrf": ("ssrf",),
        "web": ("web-",),
        "injection": ("web-",),
        "reporting": ("reporting",),
        "credential": ("credential",),
        "waf": ("waf",),
    }

    def resolve_task_role(self, task_id: str) -> dict[str, Any] | None:
        try:
            row = self.store.fetchone(
                "SELECT role_id FROM tasks WHERE task_id = ?", (task_id,)
            )
            role_id = str((row or {}).get("role_id") or "").strip()
            if not role_id:
                return None
            role = self.roles.get(role_id)
            if not role:
                return None
            return {
                "role_id": role.get("role_id", ""),
                "name": role.get("name", ""),
                "prompt": str(role.get("prompt", ""))[:3000],
                "tools": list(role.get("tools") or []),
                "risk_ceiling": role.get("risk_ceiling", "high"),
                "skills_tags": list(role.get("skills_tags") or []),
                "model_tier": role.get("model_tier", "standard"),
                "max_turns": int(role.get("max_turns") or 12),
            }
        except Exception:
            return None

    def _role_skill_ids(self, task_id: str, role: dict[str, Any] | None) -> tuple[list[str], list[str]]:
        pinned: list[str] = []
        row = self.store.fetchone(
            "SELECT skills_json FROM tasks WHERE task_id = ?", (task_id,)
        )
        try:
            pinned = [str(x) for x in json.loads((row or {}).get("skills_json") or "[]")]
        except (TypeError, ValueError):
            pinned = []
        selected: list[str] = []
        for sid in pinned:
            if self.skills.get(sid) is not None and sid not in selected:
                selected.append(sid)
        tags: list[str] = []
        for tag in (role or {}).get("skills_tags") or []:
            key = str(tag).strip().lower()
            tags.extend(self.ROLE_SKILL_TAG_ALIASES.get(key, (key,)))
        if tags:
            for summary in self.skills.list(tags=tags):
                if summary.id not in selected:
                    selected.append(summary.id)
        return selected, pinned

    def resolve_task_skills(self, task_id: str) -> dict[str, Any]:
        try:
            role = self.resolve_task_role(task_id)
            selected, pinned = self._role_skill_ids(task_id, role)
            if not selected:
                return {}
            index_lines: list[str] = []
            bodies: list[dict[str, Any]] = []
            for sid in selected[:16]:
                summary = self.skills.get(sid)
                if summary is None:
                    continue
                index_lines.append(f"- {summary.id}: {summary.description[:110]}")
                if sid in pinned and len(bodies) < 3:
                    loaded = self.skills.load(sid, max_chars=4000)
                    bodies.append({"id": sid, "content": str(loaded.get("content", ""))[:4000]})
            return {
                "skills_index": "\n".join(index_lines)[:2000],
                "skill_bodies": bodies,
                "skill_ids": selected,
            }
        except Exception:
            return {}

    def resolve_task_knowledge(self, task_id: str, query: str = "") -> list[dict[str, Any]]:
        try:
            text = (query or "").strip()
            if not text:
                return []
            results = self.kb.search(text[:500], top_k=3, max_chars=2000)
            return [
                {
                    "title": str(r.get("title", ""))[:120],
                    "heading": str(r.get("heading", ""))[:120],
                    "text": str(r.get("text", ""))[:900],
                    "source": str(r.get("source_path", ""))[:200],
                }
                for r in results
            ]
        except Exception:
            return []

    def _seed_builtin_templates(self) -> dict[str, Any]:
        """Seed a few engagement templates once (idempotent by nkey)."""
        builtins = [
            {
                "name": "Web 应用授权评估",
                "nkey": "web-app-assessment",
                "description": "面向单个 Web 应用/API 的授权评估模板",
                "goal": "对授权 Web 应用执行信息收集、认证/授权测试、注入与文件类漏洞验证，产出带证据的发现与修复建议。",
                "role_id": "web_app",
                "skills": ["web-sqli-injection", "auth-jwt-oauth", "api-graphql-idor"],
                "tool_allowlist": [],
                "category": "web",
                "tags": ["web", "api"],
            },
            {
                "name": "内网 AD 授权评估",
                "nkey": "ad-assessment",
                "description": "AD/内网横向授权评估模板",
                "goal": "在授权范围内完成 AD 枚举、凭据验证、权限提升路径验证与横向移动可行性评估，严格控制噪声并记录证据。",
                "role_id": "active_directory",
                "skills": ["active-directory", "linux-privilege-escalation", "windows-privilege-escalation"],
                "tool_allowlist": [],
                "category": "ad",
                "tags": ["ad", "intranet"],
            },
            {
                "name": "云与容器配置审计",
                "nkey": "cloud-container-audit",
                "description": "云 IAM / K8s / 容器镜像授权审计模板",
                "goal": "对授权云账号与容器环境执行只读配置审计，识别高危权限、暴露面与镜像漏洞，给出修复优先级。",
                "role_id": "cloud",
                "skills": ["cloud-iam", "kubernetes-container"],
                "tool_allowlist": [],
                "category": "cloud",
                "tags": ["cloud", "k8s"],
            },
            {
                "name": "攻击面被动侦察",
                "nkey": "passive-attack-surface",
                "description": "仅被动 OSINT 的攻击面梳理模板",
                "goal": "在不触碰目标的前提下，通过被动 OSINT 与历史数据梳理授权域名/组织的攻击面，输出资产清单与风险线索。",
                "role_id": "recon",
                "skills": ["osint-attack-surface", "source-dependency-hunting"],
                "tool_allowlist": [],
                "category": "recon",
                "tags": ["recon", "osint", "passive"],
            },
            {
                "name": "综合漏洞扫描",
                "nkey": "vuln-scan",
                "description": "模板化外部漏洞扫描与人工验证模板",
                "goal": "对授权目标执行模板化漏洞扫描，并逐条人工/独立验证命中项，避免误报。",
                "role_id": "vuln_scan",
                "skills": ["waf-cdn-bypass", "reporting-verification"],
                "tool_allowlist": [],
                "category": "scan",
                "tags": ["scan", "nuclei"],
            },
        ]
        seeded = {"created": 0, "skipped": 0, "categories": 0}
        if not self.templates.list_categories():
            for category_name in ("Web", "AD", "Cloud", "Recon", "Scan"):
                try:
                    self.templates.create_category(category_name)
                    seeded["categories"] += 1
                except Exception:
                    continue
        for item in builtins:
            nkey = str(item.get("nkey") or "")
            if nkey and self.templates.get_template(nkey) is not None:
                seeded["skipped"] += 1
                continue
            try:
                self.templates.create_template(
                    name=item["name"],
                    nkey=nkey,
                    description=item["description"],
                    goal=item["goal"],
                    scope={},
                    role_id=item["role_id"],
                    skills=item["skills"],
                    tool_allowlist=item["tool_allowlist"],
                    category=item["category"],
                    tags=item["tags"],
                )
                seeded["created"] += 1
            except Exception:
                continue
        return seeded

    def _fire_trigger(self, trigger: dict[str, Any]) -> dict[str, Any]:
        """Scheduler/webhook/event callback: create a task from a template and run it."""
        template_id = str(trigger.get("template_id") or "").strip()
        if not template_id:
            return {"status": "skipped", "detail": "trigger has no template_id"}
        created = self.templates.apply_template(
            self.control,
            template_id,
            task_name=f"trigger:{trigger.get('name') or trigger.get('trigger_id')}",
        )
        task_id = str(created.get("task_id") or (created.get("task") or {}).get("task_id") or "")
        if not task_id:
            return {"status": "failed", "detail": "template apply did not return a task_id"}

        def _run() -> None:
            try:
                self.control.set_task_status(task_id, TaskStatus.RUNNING, actor="trigger_scheduler")
                self.orchestrator.run_task(task_id, max_rounds=6)
            except Exception:
                return

        threading.Thread(target=_run, name=f"xf-trigger-{task_id}", daemon=True).start()
        return {"status": "fired", "detail": f"task {task_id} created"}

    def sync_scopesentry(
        self,
        project_id: str = "",
        types: list[str] | None = None,
        limit: int = 5000,
    ) -> dict[str, Any]:
        """Sync assets from the registered ScopeSentry MCP server into the asset graph."""
        servers = [
            s
            for s in self.mcp.list_servers()
            if "scopesentry" in str(s.get("name", "")).lower()
        ]
        if not servers:
            raise ValueError("ScopeSentry MCP server is not configured")
        server_id = servers[0]["server_id"]
        tools = self.mcp.list_tools(server_id=server_id)

        def mcp_call(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
            lowered = str(tool_name).lower()
            matches = [t for t in tools if t["name"].lower() == lowered] or [
                t for t in tools if lowered in t["name"].lower()
            ]
            if not matches:
                raise ValueError(f"ScopeSentry MCP tool '{tool_name}' not found")
            result = self.mcp.call_tool(matches[0]["tool_name"], dict(arguments or {}))
            return {
                "content": [{"type": "text", "text": result.get("text", "")}],
                "isError": bool(result.get("is_error")),
            }

        return self.asset_import.sync_scopesentry(
            mcp_call, project_id=project_id, types=types, limit=limit
        )

    def close(self) -> None:
        try:
            self.mcp.close_clients()
        except Exception:
            pass
        try:
            self.jobs.close()
        except Exception:
            pass
        self.proxy.stop()
        self.store.close()
