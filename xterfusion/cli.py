"""Command-line interface for XterFusion MVP (with pluggable harnesses & M0/M1 evaluation commands)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from xterfusion.app import XterFusionApp
from xterfusion.benchmarks import (
    M0SmokeRunner,
    M1PilotRunner,
    TSecBenchAdapter,
    XBOWAdapter,
    XBOWRunner,
    render_m0_markdown,
    render_m1_markdown,
    render_xbow_markdown,
)
from xterfusion.collab import IEASMAdapter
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
