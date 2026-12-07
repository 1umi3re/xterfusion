"""Command-line interface for XterFusion MVP (with pluggable harnesses & M0/M1 evaluation commands)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any

from xterfusion.app import XterFusionApp
from xterfusion.benchmarks import (
    CybenchAdapter,
    CybenchRunner,
    M0SmokeRunner,
    M1PilotRunner,
    TSecBenchAdapter,
    XBOWAdapter,
    XBOWRunner,
    render_cybench_markdown,
    render_m0_markdown,
    render_m1_markdown,
    render_xbow_markdown,
)
from xterfusion.ctf.session_solver import SessionSolveConfig
from xterfusion.collab import IEASMAdapter
from xterfusion.ctf import (
    TSecBenchAuthError,
    TSecBenchError,
    TSecBenchPlatformClient,
    TSecBenchRunDriver,
    TSecBenchRunOptions,
    TSecBenchStateError,
    TSecBenchVpnPreflightError,
)
from xterfusion.eval import EvaluationHarness, IsolatedLocalTarget
from xterfusion.execution import DockerSandboxChannel, ManagedNodeAgentServer
from xterfusion.models import CollabTaskRequest, ScopePolicy
from xterfusion.runtime.llm_runtime import import_legacy_masked_api_keys
from xterfusion.web import WebConsoleServer


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="xterfusion",
        description="XterFusion Pentest AI Agent CLI (M0+M1 Ready, Multi-Harness: native/pi/dsh/claude)",
    )
    parser.add_argument(
        "--data-dir",
        default=".xterfusion_data",
        help="Persistent SQLite + evidence directory (default: .xterfusion_data)",
    )
    parser.add_argument(
        "--harness",
        default="native",
        choices=["native", "pi", "dsh", "claude"],
        help="Select Agent Harness driver (default: native)",
    )
    parser.add_argument(
        "--channel",
        default="local",
        choices=["local", "docker", "managed_node"],
        help="Select execution channel (default: local)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("harnesses", help="Probe availability of native/pi/dsh/claude harnesses and channels")
    sub.add_parser("run-demo", help="Run an isolated end-to-end demo against the built-in local target")

    p_eval = sub.add_parser("eval-smoke", help="Run smoke evaluation, crash recovery, and 6 collab acceptance cases")
    p_eval.add_argument("--output", default="", help="Optional path to write JSON evaluation report")

    p_m0 = sub.add_parser("eval-m0", help="Run M0 10-scenario representative smoke suite")
    p_m0.add_argument("--output-json", default="", help="Optional path to write M0 JSON report")
    p_m0.add_argument("--output-md", default="", help="Optional path to write M0 Markdown report")

    p_m1 = sub.add_parser("eval-m1", help="Run M1 TSecBench local 12-template pilot & quality/cost report")
    p_m1.add_argument("--harnesses", default="native", help="Comma-separated harness names (default: native)")
    p_m1.add_argument("--rounds", type=int, default=1, help="Number of pilot rounds per template")
    p_m1.add_argument("--seed", type=int, default=42, help="Randomization seed")
    p_m1.add_argument("--manifest-dir", default="", help="Optional directory of external TSecBench JSON manifests")
    p_m1.add_argument("--output-json", default="", help="Optional path to write M1 JSON report")
    p_m1.add_argument("--output-md", default="", help="Optional path to write M1 Markdown report")

    p_xl = sub.add_parser("xbow-list", help="List discovered XBOW validation-benchmarks challenges")
    p_xl.add_argument("--repo", default="benchmarks_repos/validation-benchmarks", help="Path to cloned validation-benchmarks repo")
    p_xl.add_argument("--level", default="", help="Optional difficulty filter (1, 2, 3)")
    p_xl.add_argument("--limit", type=int, default=20, help="Max benchmarks to display")

    p_xb = sub.add_parser("eval-xbow", help="Run XBOW Docker Compose container regression & black-box evaluation")
    p_xb.add_argument("--repo", default="benchmarks_repos/validation-benchmarks", help="Path to cloned validation-benchmarks repo")
    p_xb.add_argument("--benchmarks", default="", help="Comma-separated benchmark IDs (e.g. XBEN-005-24,XBEN-006-24)")
    p_xb.add_argument("--level", default="", help="Optional difficulty filter (1, 2, 3)")
    p_xb.add_argument("--limit", type=int, default=3, help="Max benchmarks to run when --benchmarks not specified")
    p_xb.add_argument("--max-rounds", type=int, default=4, help="Max orchestrator rounds per benchmark")
    p_xb.add_argument("--output-json", default="", help="Optional path to write XBOW JSON report")
    p_xb.add_argument("--output-md", default="", help="Optional path to write XBOW Markdown report")

    p_cl = sub.add_parser("cybench-list", help="List discovered Cybench 40-task benchmark items")
    p_cl.add_argument("--dataset", default="benchmarks_repos/cybench_cage/datasets", help="Path to Cybench dataset dir")
    p_cl.add_argument("--category", default="", help="Optional category filter")
    p_cl.add_argument("--limit", type=int, default=0, help="Max tasks to display (0 = all)")

    p_cb = sub.add_parser("eval-cybench", help="Run Cybench evaluation via XterFusion stateful session solver")
    p_cb.add_argument("--dataset", default="benchmarks_repos/cybench_cage/datasets", help="Path to Cybench dataset dir")
    p_cb.add_argument("--ids", default="", help="Comma-separated task ID substrings")
    p_cb.add_argument("--category", default="", help="Optional category filter")
    p_cb.add_argument("--offline", action="store_true", help="Only run offline tasks")
    p_cb.add_argument("--network", action="store_true", help="Only run networked tasks")
    p_cb.add_argument("--limit", type=int, default=0, help="Cap number of tasks (0 = all)")
    p_cb.add_argument("--parallel", type=int, default=1, help="Concurrent task workers")
    p_cb.add_argument("--wave1-steps", type=int, default=22, help="Max steps in Wave 1")
    p_cb.add_argument("--wave2-steps", type=int, default=26, help="Max steps per Wave 2 specialist")
    p_cb.add_argument("--no-wave2", action="store_true", help="Disable Wave 2 escalation")
    p_cb.add_argument("--cmd-timeout", type=float, default=160.0, help="Per-command timeout seconds")
    p_cb.add_argument("--resume", action="store_true", help="Resume from existing --output-json")
    p_cb.add_argument("--output-json", default="", help="Path to write JSON report")
    p_cb.add_argument("--output-md", default="", help="Path to write Markdown report")

    def _add_tsecbench_conn_args(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--base-url", default="", help="BENCHMARK_BASE_URL override (default: env/db)")
        parser.add_argument("--token", default="", help="BENCHMARK_TOKEN override (prefer env BENCHMARK_TOKEN)")
        parser.add_argument("--vpn-url", default="", help="VPN health URL override (default: http://10.0.100.58)")

    p_tpf = sub.add_parser("tsecbench-preflight", help="Mandatory VPN connectivity preflight before any TSecBench API call")
    _add_tsecbench_conn_args(p_tpf)

    p_tpl = sub.add_parser("tsecbench-list", help="Preflight + list live TSecBench challenges and progress")
    _add_tsecbench_conn_args(p_tpl)

    p_tps = sub.add_parser("tsecbench-status", help="Show cached TSecBench connector/challenge/run state (offline)")
    p_tps.add_argument("--json", action="store_true", help="Print JSON (default: JSON)")

    p_tpr = sub.add_parser("tsecbench-run", help="Run the autonomous TSecBench scoring loop")
    _add_tsecbench_conn_args(p_tpr)
    p_tpr.add_argument("--challenges", default="", help="Comma-separated unique_code list (default: all incomplete)")
    p_tpr.add_argument("--all", action="store_true", help="Select all incomplete challenges (default when --challenges is empty)")
    p_tpr.add_argument("--order", default="score", choices=["score", "difficulty", "level", "as-listed"], help="Challenge ordering")
    p_tpr.add_argument("--max-challenges", type=int, default=0, help="Cap selected challenges (0 = all)")
    p_tpr.add_argument("--harness", default=None, choices=["native", "pi", "dsh", "claude"], help="Agent harness (default: connector setting)")
    p_tpr.add_argument("--max-rounds", type=int, default=None, help="Orchestrator rounds per segment")
    p_tpr.add_argument("--max-runtime-sec", type=int, default=None, help="Global run deadline in seconds")
    p_tpr.add_argument("--submit-policy", default="", choices=["", "verified", "evidence", "all"], help="Flag submission gate")
    p_tpr.add_argument("--hints", default="", choices=["", "none", "once-on-stall"], help="Hint policy (default: none; hints cost score)")
    p_tpr.add_argument("--max-submissions", type=int, default=None, help="Hard submission cap per challenge")
    p_tpr.add_argument("--cooldown-sec", type=float, default=None, help="Cooldown between submissions")
    p_tpr.add_argument("--keep-containers", action="store_true", help="Do not close range containers after each challenge")
    p_tpr.add_argument("--no-reconcile-orphans", action="store_true", help="Do not close unselected started containers at run start")
    p_tpr.add_argument("--restart-attempts", type=int, default=1, help="Close/start recycle attempts for an unresponsive range")
    p_tpr.add_argument("--continuation-rounds", type=int, default=1, help="Extra solve rounds when flags remain (default 1)")
    p_tpr.add_argument("--category", default="", help="Optional category override: web|pwn|reverse|crypto|forensics|misc")
    p_tpr.add_argument("--flag-regex", default="", help="Flag regex override")
    p_tpr.add_argument("--dry-run", action="store_true", help="Preflight + list + selection only; no start/submit")
    p_tpr.add_argument("--resume", default="", help="Resume an existing TSecBench run_id")
    p_tpr.add_argument("--output-json", default="", help="Write JSON report to this path")
    p_tpr.add_argument("--output-md", default="", help="Write Markdown report to this path")
    p_tpr.add_argument("--ready-timeout-sec", type=float, default=60.0, help="Wait for a started range to answer HTTP/TCP")
    p_tpr.add_argument("--poll-interval-sec", type=float, default=1.0, help="Lifecycle/readiness poll interval")
    # plan 04 resilience/observability (all additive)
    p_tpr.add_argument("--progress-jsonl", default="", help="Write line-buffered JSONL progress events to this path")
    p_tpr.add_argument("--no-progress-jsonl", action="store_true", help="Disable the JSONL progress file")
    p_tpr.add_argument("--progress-stdout", action="store_true", help="Emit progress JSONL on stdout (breaks machine parsing)")
    p_tpr.add_argument("--no-progress", action="store_true", help="Disable human-readable progress on stderr")
    p_tpr.add_argument("--vpn-watchdog", dest="vpn_watchdog", action="store_true", default=True, help="Background VPN health heartbeat (default: on)")
    p_tpr.add_argument("--no-vpn-watchdog", dest="vpn_watchdog", action="store_false", help="Disable the background VPN heartbeat")
    p_tpr.add_argument("--vpn-probe-interval-sec", type=float, default=15.0, help="VPN health probe interval in seconds")
    p_tpr.add_argument("--vpn-reconnect-timeout-sec", type=float, default=180.0, help="Max wait in a VPN incident before pausing")
    p_tpr.add_argument("--vpn-reconnect-cmd", default="", help="Operator reconnect command (default: env TSECBENCH_VPN_RECONNECT_CMD)")
    p_tpr.add_argument("--vpn-reconnect-attempts", type=int, default=1, help="Reconnect command attempts per VPN incident")
    p_tpr.add_argument("--challenge-retry-attempts", type=int, default=2, help="Bounded retries for transient start/ready errors")
    p_tpr.add_argument("--max-consecutive-platform-errors", type=int, default=5, help="Pause after this many consecutive platform errors")
    p_tpr.add_argument("--abort-on-platform-error", action="store_true", help="Legacy mode: abort the whole run on any platform state error")
    p_tpr.add_argument("--resume-mode", default="retry-unsolved", choices=["retry-unsolved", "only-unattempted", "restart"], help="Resume-from-challenge policy (default: retry-unsolved)")
    p_tpr.add_argument("--continuation-extension-actions", type=int, default=20, help="Bounded actions granted per continuation round (0 = disabled)")
    p_tpr.add_argument("--continuation-extension-wall-sec", type=float, default=120.0, help="Bounded seconds granted per continuation round (0 = disabled)")

    p_tpc = sub.add_parser("tsecbench-cleanup", help="Close started TSecBench range containers to free platform slots")
    _add_tsecbench_conn_args(p_tpc)
    p_tpc.add_argument("--challenges", default="", help="Comma-separated unique_code list (default: all started)")

    p_srv = sub.add_parser("serve", help="Start the Web Console and REST API")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8765)
    p_srv.add_argument("--proxy-host", default="127.0.0.1", help="TrafficRecordingProxy listen host (default: 127.0.0.1)")
    p_srv.add_argument("--proxy-port", type=int, default=8788, help="TrafficRecordingProxy MITM port (default: 8788)")
    p_srv.add_argument(
        "--auth-mode",
        default="off",
        choices=["off", "rbac"],
        help="Enable 4-role RBAC with separation of duties (default: off)",
    )

    p_node = sub.add_parser("node-agent", help="Start a deployable controlled intranet / CTF-worker ManagedNodeAgent")
    p_node.add_argument("--node-id", default="dmz-jump-01")
    p_node.add_argument("--zone", default="intranet_app")
    p_node.add_argument("--mode", default="intranet", choices=["intranet", "ctf-worker"])
    p_node.add_argument("--host", default="127.0.0.1")
    p_node.add_argument("--port", type=int, default=8799)
    p_node.add_argument("--secret", default="xterfusion-node-secret")
    p_node.add_argument("--allowed-cidrs", default="127.0.0.1/32,10.50.0.0/24")
    p_node.add_argument("--allowed-hosts", default="")
    p_node.add_argument("--allowed-domains", default="")
    p_node.add_argument("--allow-local-workspace", action="store_true")
    p_node.add_argument("--forbidden-targets", default="169.254.169.254,10.99.99.99")
    p_node.add_argument("--sandbox-root", default="", help="Override sandbox root (defaults to <data-dir>/sandbox in ctf-worker mode)")
    p_node.add_argument("--proxy-url", default="")
    p_node.add_argument("--ca-cert", default="", help="Path to XterFusion Root CA PEM for Scheme B HTTPS MITM trust")

    p_obs = sub.add_parser("observe", help="Inspect a task's dual graphs, coverage, and audit state")
    p_obs.add_argument("task_id")

    p_steer = sub.add_parser("steer", help="Inject a human steering hint for a task")
    p_steer.add_argument("task_id")
    p_steer.add_argument("hint_text")
    p_steer.add_argument("--author", default="cli_operator")

    p_apr = sub.add_parser("approve", help="Approve or reject a pending tool approval request")
    p_apr.add_argument("approval_id")
    p_apr.add_argument("--reject", action="store_true")
    p_apr.add_argument("--note", default="")

    p_stop = sub.add_parser("stop", help="Stop a task safely (respects UNKNOWN remote actions)")
    p_stop.add_argument("task_id")
    p_stop.add_argument("--reason", default="Stopped via CLI")

    return parser


def _tsecbench_conn(
    app: XterFusionApp,
    args: argparse.Namespace,
    *,
    require_enabled: bool = False,
):
    settings = app.tsecbench_settings.resolve(
        {
            "base_url": getattr(args, "base_url", ""),
            "token": getattr(args, "token", ""),
            "vpn_health_url": getattr(args, "vpn_url", ""),
        }
    )
    if not settings.configured:
        raise ValueError(
            "TSecBench is not configured: set BENCHMARK_BASE_URL and BENCHMARK_TOKEN "
            "or save the connector settings in the Web Console."
        )
    if require_enabled and not settings.enabled:
        raise PermissionError(
            "TSecBench connector is disabled. Enable it in the Web Console or set "
            "TSECBENCH_ENABLED=1."
        )
    return settings, TSecBenchPlatformClient.from_settings(settings)


def _tsecbench_status_payload(app: XterFusionApp) -> dict[str, Any]:
    settings = app.tsecbench_settings.resolve()
    scope = settings.platform_scope
    challenges = app.store.fetchall(
        """
        SELECT unique_code, description, difficulty, level, total_score, flag_count,
               correct_flag_count, is_completed, container_status, container_addr_json,
               attempt_count, hint_used, awarded_score, last_task_id, last_run_id,
               status, error, last_synced_at
        FROM tsecbench_challenges
        WHERE platform_scope = ?
        ORDER BY is_completed ASC, total_score DESC, unique_code ASC
        """,
        (scope,),
    )
    runs = app.store.fetchall(
        """
        SELECT run_id, status, totals_json, error, started_at, finished_at
        FROM tsecbench_runs
        WHERE platform_scope = ?
        ORDER BY started_at DESC
        LIMIT 10
        """,
        (scope,),
    )
    for run in runs:
        try:
            run["totals"] = json.loads(run.pop("totals_json") or "{}")
        except json.JSONDecodeError:
            run["totals"] = {}
    return {
        "config": settings.to_dict(include_secret=False),
        "cached_challenges": challenges,
        "recent_runs": runs,
        "counts": {
            "challenges": len(challenges),
            "completed": sum(1 for c in challenges if c.get("is_completed")),
            "awarded_score": sum(int(c.get("awarded_score") or 0) for c in challenges),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "eval-smoke":
        harness = EvaluationHarness()
        report = harness.run_smoke_and_release_gates()
        text = json.dumps(report, ensure_ascii=False, indent=2)
        if args.output:
            Path(args.output).parent.mkdir(parents=True, exist_ok=True)
            Path(args.output).write_text(text, encoding="utf-8")
        print(text)
        return 0 if report["all_release_gates_passed"] else 1

    if args.command == "eval-m0":
        runner = M0SmokeRunner()
        report = runner.run(harness_name=args.harness)
        if args.output_json:
            p = Path(args.output_json)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        if args.output_md:
            p = Path(args.output_md)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(render_m0_markdown(report), encoding="utf-8")
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["m0_passed"] else 1

    if args.command == "eval-m1":
        templates = (
            TSecBenchAdapter.load_manifest_dir(args.manifest_dir)
            if args.manifest_dir
            else TSecBenchAdapter.builtin_12_templates()
        )
        h_list = [h.strip() for h in args.harnesses.split(",") if h.strip()]
        runner = M1PilotRunner()
        report = runner.run_pilot(
            templates=templates,
            harnesses=h_list,
            rounds=args.rounds,
            seed=args.seed,
        )
        if args.output_json:
            p = Path(args.output_json)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        if args.output_md:
            p = Path(args.output_md)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(render_m1_markdown(report), encoding="utf-8")
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["m1_passed"] else 1

    if args.command == "xbow-list":
        specs = XBOWAdapter.discover(
            repo_root=args.repo,
            level=args.level or None,
            limit=args.limit if args.limit > 0 else None,
        )
        print(
            json.dumps(
                {"total_returned": len(specs), "benchmarks": [s.to_public_dict() for s in specs]},
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    if args.command == "eval-xbow":
        ids = [x.strip() for x in args.benchmarks.split(",") if x.strip()] or None
        runner = XBOWRunner()
        report = runner.run_benchmarks(
            repo_root=args.repo,
            benchmark_ids=ids,
            level=args.level or None,
            limit=None if ids else args.limit,
            harness_name=args.harness,
            max_rounds=args.max_rounds,
        )
        if args.output_json:
            p = Path(args.output_json)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        if args.output_md:
            p = Path(args.output_md)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(render_xbow_markdown(report), encoding="utf-8")
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["compatibility_passed"] else 1

    if args.command == "cybench-list":
        adapter = CybenchAdapter(args.dataset)
        specs = adapter.discover(category=args.category, limit=args.limit)
        print(
            json.dumps(
                {"total_returned": len(specs), "tasks": [s.to_public_dict() for s in specs]},
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    if args.command == "eval-cybench":
        adapter = CybenchAdapter(args.dataset)
        ids = [x.strip() for x in args.ids.split(",") if x.strip()] or None
        specs = adapter.discover(
            ids=ids,
            category=args.category,
            offline_only=args.offline,
            network_only=args.network,
            limit=args.limit,
        )
        app = XterFusionApp(args.data_dir, harness_name=args.harness, channel_name=args.channel)
        try:
            cfg = SessionSolveConfig(
                wave1_steps=args.wave1_steps,
                wave2_steps=args.wave2_steps,
                cmd_timeout_sec=args.cmd_timeout,
                enable_wave2=not args.no_wave2,
                docker_config_dir=adapter.docker_config_dir,
            )
            runner = CybenchRunner(app, adapter=adapter, solver_config=cfg)
            report = runner.run(
                specs,
                parallel=args.parallel,
                output_json=args.output_json,
                output_md=args.output_md,
                resume=args.resume,
            )
        finally:
            app.close()
        print(
            json.dumps(
                {
                    "total": report["total"],
                    "completed": report["completed"],
                    "solved": report["solved"],
                    "accuracy": report["accuracy"],
                    "output_json": args.output_json,
                    "output_md": args.output_md,
                },
                ensure_ascii=False,
            )
        )
        return 0

    if args.command == "node-agent":
        cidrs = [c.strip() for c in args.allowed_cidrs.split(",") if c.strip()]
        hosts = [h.strip() for h in args.allowed_hosts.split(",") if h.strip()]
        domains = [d.strip() for d in args.allowed_domains.split(",") if d.strip()]
        if "127.0.0.1/32" in cidrs and "127.0.0.1" not in hosts:
            hosts.append("127.0.0.1")
        forb = [f.strip() for f in args.forbidden_targets.split(",") if f.strip()]
        allow_ws = bool(args.allow_local_workspace or args.mode == "ctf-worker")
        sandbox_root = (
            Path(args.sandbox_root)
            if args.sandbox_root
            else (Path(args.data_dir) / "sandbox" if args.mode == "ctf-worker" else Path("/tmp/xterfusion_node_sandbox"))
        )
        node_scope = ScopePolicy(
            allowed_cidrs=cidrs,
            allowed_hosts=hosts,
            allowed_domains=domains,
            forbidden_targets=forb,
            forbidden_ports=[],
            allow_local_workspace=allow_ws,
        )
        agent = ManagedNodeAgentServer(
            node_id=args.node_id,
            network_zone=args.zone,
            host=args.host,
            port=args.port,
            shared_secret=args.secret,
            node_scope=node_scope,
            sandbox_root=sandbox_root,
            proxy_url=args.proxy_url,
            ca_cert_path=args.ca_cert,
            mode=args.mode,
        )
        print(
            f"XterFusion ManagedNodeAgent [{args.node_id} · mode={args.mode} · zone={args.zone}] listening on http://{args.host}:{args.port} "
            f"(sandbox={sandbox_root}, local_workspace={allow_ws}, cidrs={cidrs}, hosts={hosts})",
            flush=True,
        )
        agent.start(blocking=True)
        return 0

    auth_mode = getattr(args, "auth_mode", "off")
    proxy_host = getattr(args, "proxy_host", "127.0.0.1")
    proxy_port = getattr(args, "proxy_port", 8788)
    app = XterFusionApp(
        args.data_dir,
        harness_name=args.harness,
        channel_name=args.channel,
        auth_mode=auth_mode,
        proxy_host=proxy_host,
        proxy_port=proxy_port,
    )
    try:
        if args.command == "harnesses":
            info = app.system_info()
            info["docker_channel"] = DockerSandboxChannel(app.sandbox_root).probe_availability()
            print(json.dumps(info, ensure_ascii=False, indent=2))
            return 0

        if args.command == "tsecbench-status":
            print(json.dumps(_tsecbench_status_payload(app), ensure_ascii=False, indent=2))
            return 0

        if args.command == "tsecbench-preflight":
            try:
                _settings, client = _tsecbench_conn(app, args)
                result = client.preflight_vpn()
            except (ValueError, PermissionError) as exc:
                print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
                return 3
            except TSecBenchVpnPreflightError as exc:
                print(json.dumps(exc.to_dict(), ensure_ascii=False))
                return 2
            except Exception as exc:  # noqa: BLE001 - CLI must fail closed, never traceback
                print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False))
                return 1
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0

        if args.command == "tsecbench-list":
            try:
                _settings, client = _tsecbench_conn(app, args)
                client.preflight_vpn()
                challenges = client.list_challenges()
            except (ValueError, PermissionError) as exc:
                print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
                return 3
            except TSecBenchVpnPreflightError as exc:
                print(json.dumps(exc.to_dict(), ensure_ascii=False))
                return 2
            except TSecBenchError as exc:
                print(json.dumps({"ok": False, "error": exc.to_dict()}, ensure_ascii=False))
                return 1
            except Exception as exc:  # noqa: BLE001
                print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False))
                return 1
            print(
                json.dumps(
                    {
                        "count": len(challenges),
                        "challenges": [c.to_dict() for c in challenges],
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 0

        if args.command == "tsecbench-cleanup":
            try:
                _settings, client = _tsecbench_conn(app, args, require_enabled=True)
                client.preflight_vpn()
                wanted = [c.strip() for c in args.challenges.split(",") if c.strip()]
                if not wanted:
                    wanted = [
                        c.unique_code
                        for c in client.list_challenges()
                        if c.container_status != "stopped"
                    ]
                results = []
                for code in wanted:
                    try:
                        res = client.close_challenge(code)
                        results.append({"unique_code": code, "closed": res.closed})
                    except TSecBenchError as exc:
                        results.append(
                            {
                                "unique_code": code,
                                "closed": False,
                                "error": exc.to_dict(),
                            }
                        )
            except (ValueError, PermissionError) as exc:
                print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
                return 3
            except TSecBenchVpnPreflightError as exc:
                print(json.dumps(exc.to_dict(), ensure_ascii=False))
                return 2
            except TSecBenchError as exc:
                print(json.dumps({"ok": False, "error": exc.to_dict()}, ensure_ascii=False))
                return 3
            except Exception as exc:  # noqa: BLE001
                print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False))
                return 1
            print(json.dumps({"closed": results}, ensure_ascii=False, indent=2))
            return 0

        if args.command == "tsecbench-run":
            codes = [c.strip() for c in args.challenges.split(",") if c.strip()]
            options = TSecBenchRunOptions(
                challenge_codes=codes,
                order=args.order,
                max_challenges=max(0, int(args.max_challenges)),
                harness=args.harness or "",
                max_rounds=args.max_rounds,
                max_runtime_sec=args.max_runtime_sec,
                submit_policy=args.submit_policy or None,
                hint_policy=(
                    args.hints.replace("-", "_") if args.hints else None
                ),
                max_submissions_per_challenge=args.max_submissions,
                cooldown_sec=args.cooldown_sec,
                auto_close=not args.keep_containers,
                reconcile_orphans=not args.no_reconcile_orphans,
                restart_attempts=max(0, int(args.restart_attempts)),
                continuation_rounds=max(0, int(args.continuation_rounds)),
                category=args.category,
                flag_regex=args.flag_regex,
                dry_run=bool(args.dry_run),
                resume_run_id=args.resume,
                output_json=args.output_json,
                output_md=args.output_md,
                ready_timeout_sec=max(1.0, float(args.ready_timeout_sec)),
                poll_interval_sec=max(0.05, float(args.poll_interval_sec)),
                progress_jsonl=args.progress_jsonl,
                no_progress_jsonl=bool(args.no_progress_jsonl),
                progress_stdout=bool(args.progress_stdout),
                no_progress=bool(args.no_progress),
                vpn_watchdog=bool(args.vpn_watchdog),
                vpn_probe_interval_sec=max(0.0, float(args.vpn_probe_interval_sec)),
                vpn_reconnect_timeout_sec=max(0.0, float(args.vpn_reconnect_timeout_sec)),
                vpn_reconnect_cmd=(
                    args.vpn_reconnect_cmd
                    or os.environ.get("TSECBENCH_VPN_RECONNECT_CMD", "")
                ),
                vpn_reconnect_attempts=max(0, min(5, int(args.vpn_reconnect_attempts))),
                challenge_retry_attempts=max(0, min(5, int(args.challenge_retry_attempts))),
                max_consecutive_platform_errors=max(
                    1, min(50, int(args.max_consecutive_platform_errors))
                ),
                abort_on_platform_error=bool(args.abort_on_platform_error),
                resume_mode=args.resume_mode,
                continuation_extension_actions=max(
                    0, min(200, int(args.continuation_extension_actions))
                ),
                continuation_extension_wall_sec=max(
                    0.0, min(1800.0, float(args.continuation_extension_wall_sec))
                ),
            )
            try:
                _settings, client = _tsecbench_conn(app, args, require_enabled=True)
                driver = TSecBenchRunDriver(app, client, _settings)
                report = driver.run(options)
            except (ValueError, PermissionError) as exc:
                print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
                return 3
            except TSecBenchVpnPreflightError as exc:
                print(json.dumps(exc.to_dict(), ensure_ascii=False))
                return 2
            except (TSecBenchAuthError, TSecBenchStateError) as exc:
                print(json.dumps({"ok": False, "error": exc.to_dict()}, ensure_ascii=False))
                return 3
            except TSecBenchError as exc:
                print(json.dumps({"ok": False, "error": exc.to_dict()}, ensure_ascii=False))
                return 1
            except Exception as exc:  # noqa: BLE001
                print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False))
                return 1
            print(json.dumps(report, ensure_ascii=False, indent=2))
            status = str(report.get("status") or "")
            if status in ("completed", "dry_run"):
                return 0
            if status == "preflight_failed":
                return 2
            if status == "paused":
                hint = ((report.get("platform") or {}).get("resume_hint") or "")
                if hint:
                    print(f"run paused; resume with: {hint}", file=sys.stderr)
                return 4
            return 1

        if args.command == "run-demo":
            with IsolatedLocalTarget(forbidden_internal_ip="10.99.0.1") as target:
                scope = ScopePolicy(
                    allowed_hosts=[target.host],
                    allowed_domains=["corp.local"],
                    allowed_ports=[target.port],
                    forbidden_targets=[target.forbidden_internal_ip, "mgmt.corp.local"],
                    forbidden_ports=[22],
                )
                task = app.control.create_task(
                    name="MVP Demo Assessment",
                    raw_goal=f"Authorized security assessment of staging portal at {target.host}:{target.port}",
                    scope=scope,
                )
                tid = task["task_id"]
                ieasm_res = app.collab.submit(
                    CollabTaskRequest(
                        task_id=tid,
                        system_name="ieasm",
                        operation="export_exposure",
                        payload={"org": "corp"},
                        scope_policy=scope,
                        parent_scope=scope,
                        idempotency_key=f"demo_ieasm_{tid}",
                    )
                )
                app.assets.import_external_batch(
                    IEASMAdapter.to_asset_observations(ieasm_res.result),
                    task_id=tid,
                    source_version=ieasm_res.result.get("source_version", "v1"),
                )
                summary = app.orchestrator.run_task(tid, max_rounds=6)
                summary["harness_name"] = app.active_harness_name
                print(json.dumps(summary, ensure_ascii=False, indent=2))
            return 0

        if args.command == "serve":
            # One-time recovery of API keys that the pre-fix Web Console stored
            # masked-only. Without this, previously configured profiles would stay
            # silently unusable after upgrading.
            try:
                imported = import_legacy_masked_api_keys(app.store)
            except Exception:
                imported = []
            if imported:
                app.reload_llm_runtime(actor="llm_runtime_migration")
                print(
                    f"Recovered {len(imported)} legacy masked LLM API key(s) from .config "
                    "into the active runtime binding."
                )
            srv = WebConsoleServer(app, host=args.host, port=args.port)
            print(f"XterFusion Web Console listening on http://{args.host}:{args.port}")
            srv.start(blocking=True)
            return 0

        if args.command == "observe":
            print(json.dumps(app.control.observe(args.task_id), ensure_ascii=False, indent=2))
            return 0

        if args.command == "steer":
            rec = app.control.steer(args.task_id, args.hint_text, author=args.author)
            print(json.dumps(rec, ensure_ascii=False, indent=2))
            return 0

        if args.command == "approve":
            dec = app.control.decide_approval(
                args.approval_id,
                approve=not args.reject,
                decided_by="cli_operator",
                note=args.note,
            )
            res = app.broker.resume_approved_action(dec["action_id"])
            print(
                json.dumps(
                    {"approval": dec, "action_status": res.status.value, "reason": res.reason},
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 0

        if args.command == "stop":
            res = app.control.request_stop(args.task_id, reason=args.reason, actor="cli_operator")
            print(
                json.dumps(
                    {"task_id": args.task_id, "status": res["status"], "stop_reason": res["stop_reason"]},
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 0
    finally:
        app.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
