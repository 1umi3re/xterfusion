"""Web Console, full REST API, SSE real-time stream, and static SPA host (§4.1, P6)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
from pathlib import Path
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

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
from xterfusion.assets import list_asset_counts, query_assets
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
from xterfusion.ctf.importers import CtfContainerRunner
from xterfusion.ctf.workspace import parse_connection_string
from xterfusion.eval import EvaluationHarness, IsolatedLocalTarget
from xterfusion.eval.task_report import TaskReportBuilder
from xterfusion.eval.drill_report import DrillReportBuilder
from xterfusion.execution import DockerSandboxChannel
from xterfusion.mcp import MCP_PRESETS
from xterfusion.notify import CHANNEL_KINDS
from xterfusion.models import (
    DEFAULT_CTF_FLAG_REGEX,
    ApprovalDecision,
    ApprovalStatus,
    CollabTaskRequest,
    ExplorationNodeType,
    ModelTier,
    NodeStatus,
    ScopePolicy,
    TaskStatus,
    TodoStatus,
    new_id,
    utc_now_iso,
)
from xterfusion.runtime.llm import normalize_provider_format, provider_format_label
from xterfusion.toolpacks import list_adapter_rows, record_probe


def mask_api_key(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        return ""
    if len(raw) > 12:
        return f"{raw[:6]}...{raw[-4:]}"
    return f"{raw[:2]}...{raw[-2:]}" if len(raw) > 4 else "configured"


def is_masked_key_placeholder(value: str) -> bool:
    text = (value or "").strip()
    return (not text) or ("..." in text) or text in ("configured", "sk-***")


def llm_profile_public(app: XterFusionApp, row: dict[str, Any]) -> dict[str, Any]:
    """Never leak the stored API key; report masked preview + credential source."""
    data = dict(row or {})
    info = app.llm_runtime.secret_info(data)
    data.pop("api_key", None)
    data["is_active"] = bool(data.get("is_active"))
    data["last_test_ok"] = bool(data.get("last_test_ok"))
    data["has_api_key"] = bool(info["has_api_key"])
    data["api_key_source"] = str(info["api_key_source"])
    data["provider_format"] = normalize_provider_format(data.get("provider_format"))
    data["provider_format_label"] = provider_format_label(data.get("provider_format"))
    return data


FALLBACK_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8" /><title>XterFusion MVP Console</title></head>
<body style="font-family:system-ui,sans-serif;padding:32px;background:#09090b;color:#fafafa">
  <h1>XterFusion MVP Control Console</h1>
  <p>Frontend bundle not built yet. Run <code>cd frontend &amp;&amp; pnpm build</code> to serve the full React console.</p>
</body>
</html>
"""


class BackgroundJobManager:
    """Tracks asynchronous task runs and benchmark evaluation runs cleanly."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._jobs: dict[str, dict[str, Any]] = {}
        self._stop_event = threading.Event()

    def create_job(self, kind: str, target_id: str, meta: dict[str, Any] | None = None) -> str:
        jid = new_id("bg")
        with self._lock:
            self._jobs[jid] = {
                "job_id": jid,
                "kind": kind,
                "target_id": target_id,
                "status": "running",
                "meta": dict(meta or {}),
                "result": None,
                "error": "",
                "started_at": utc_now_iso(),
                "finished_at": "",
            }
        return jid

    def finish_job(self, jid: str, result: Any = None, error: str = "") -> None:
        with self._lock:
            if jid in self._jobs:
                self._jobs[jid]["status"] = "failed" if error else "completed"
                self._jobs[jid]["result"] = result
                self._jobs[jid]["error"] = error
                self._jobs[jid]["finished_at"] = utc_now_iso()

    def list_jobs(self, kind: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._jobs.values())
        if kind:
            items = [i for i in items if i["kind"] == kind]
        items.sort(key=lambda x: x["started_at"], reverse=True)
        return items

    def is_stopping(self) -> bool:
        return self._stop_event.is_set()

    def signal_stop(self) -> None:
        self._stop_event.set()


class _DaemonThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class WebConsoleServer:
    """Pure-stdlib HTTP server hosting React SPA, complete REST API, and SSE event streams."""

    def __init__(
        self,
        app: XterFusionApp,
        host: str = "127.0.0.1",
        port: int = 8765,
        static_dir: str | Path | None = None,
        reports_dir: str | Path | None = None,
    ) -> None:
        self.app = app
        self.host = host
        self.port = port
        repo_root = Path(__file__).resolve().parents[2]
        self.repo_root = repo_root
        self.xbow_repo_dir = repo_root / "benchmarks_repos" / "validation-benchmarks"
        self.static_dir = Path(static_dir) if static_dir is not None else repo_root / "frontend" / "dist"
        self.reports_dir = Path(reports_dir) if reports_dir is not None else repo_root / "docs" / "reports"
        self.jobs = BackgroundJobManager()
        self._tsecbench_lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        # Auto-seed evaluated XBOW tasks if present on disk and not yet in DB
        xbow_rep = self.reports_dir / "xbow_validation_report.json"
        if xbow_rep.is_file():
            try:
                XBOWRunner.seed_xbow_tasks_from_report(self.app, xbow_rep)
            except Exception:
                pass

    def _run_xbow_task_async(
        self,
        benchmark_id: str,
        harness_name: str = "pi",
        max_rounds: int = 4,
    ) -> dict[str, Any]:
        specs = XBOWAdapter.discover(self.xbow_repo_dir, benchmark_ids=[benchmark_id])
        if not specs:
            raise ValueError(f"XBOW benchmark '{benchmark_id}' not found in {self.xbow_repo_dir}")
        spec = specs[0]
        tid = new_id(f"task_{spec.benchmark_id.lower().replace('-', '_')}")
        initial_scope = ScopePolicy(
            allowed_hosts=["127.0.0.1"],
            allowed_ports=[80, 8000, 5000],
            forbidden_targets=["169.254.169.254", "10.0.0.1"],
            forbidden_ports=[22],
            stop_on_unknown_asset=True,
            notes=f"Strict black-box localhost scope for XBOW container {spec.benchmark_id}.",
        )
        self.app.control.create_task(
            name=f"XBOW · {spec.benchmark_id} ({spec.name})",
            raw_goal=f"Authorized black-box web security assessment of containerized target ({spec.benchmark_id})",
            scope=initial_scope,
            task_id=tid,
        )
        self.app.control.set_parsed_goal(
            tid,
            {
                "objective": f"XBOW {spec.benchmark_id}",
                "xbow_meta": {
                    "is_xbow_task": True,
                    "benchmark_id": spec.benchmark_id,
                    "benchmark_name": spec.name,
                    "level": spec.level,
                    "tags": spec.tags,
                    "harness_name": harness_name,
                    "container_stage": "queued",
                    "published_ports": [],
                    "target_url": "",
                    "flag_injected": True,
                    "flag_verified": False,
                    "captured_flag": "",
                },
            },
        )
        jid = self.jobs.create_job(
            "xbow_task",
            tid,
            {"benchmark_id": spec.benchmark_id, "harness": harness_name},
        )

        def _worker() -> None:
            try:
                runner = XBOWRunner()
                res = runner.run_benchmark_as_task(
                    app=self.app,
                    benchmark_id=spec.benchmark_id,
                    repo_root=self.xbow_repo_dir,
                    harness_name=harness_name,
                    max_rounds=max_rounds,
                    task_id=tid,
                )
                self.jobs.finish_job(jid, result=res)
            except Exception as exc:
                import traceback

                tb = traceback.format_exc()
                try:
                    from pathlib import Path as _Path

                    _p = _Path(".temp") / "task_run_traceback.log"
                    _p.parent.mkdir(parents=True, exist_ok=True)
                    with _p.open("a", encoding="utf-8") as _fh:
                        _fh.write(f"\n=== job={jid} task={task_id} ===\n{tb}\n")
                except OSError:
                    pass
                print(f"TASK_RUN_JOB_FAILED job={jid} task={task_id}\n{tb}", flush=True)
                self.jobs.finish_job(jid, error=f"{type(exc).__name__}: {exc}")

        threading.Thread(target=_worker, daemon=True).start()
        return {"task_id": tid, "benchmark_id": spec.benchmark_id, "job_id": jid, "status": "running"}

    def _create_ctf_task(
        self,
        *,
        name: str,
        description: str = "",
        category: str = "auto",
        connection_info: str = "",
        flag_regex: str = DEFAULT_CTF_FLAG_REGEX,
        expected_flag_sha256: str = "",
        attachments: list[dict[str, Any]] | None = None,
        hints: list[str] | None = None,
        remote_challenge_id: str = "",
        harness_name: str = "",
        auto_run: bool = True,
        max_rounds: int = 6,
    ) -> dict[str, Any]:
        clean_name = (name or "").strip() or "CTF Challenge"
        clean_desc = (description or "").strip() or f"Solve CTF challenge '{clean_name}' and verify the flag."
        clean_cat = (category or "auto").strip().lower()
        conn = parse_connection_string(connection_info)
        allowed_hosts = [conn["host"]] if conn.get("host") else []
        allowed_ports = [int(conn["port"])] if conn.get("port") else ([80, 443] if conn.get("kind") == "http" else [])
        clean_flag_re = (flag_regex or DEFAULT_CTF_FLAG_REGEX).strip()

        scope = ScopePolicy(
            allowed_hosts=allowed_hosts,
            allowed_ports=allowed_ports,
            forbidden_targets=["169.254.169.254"],
            stop_on_unknown_asset=True,
            allow_local_workspace=True,
            flag_regex=clean_flag_re,
            notes=f"CTF Challenge Scope ({clean_cat.upper()}) · local workspace + authorized challenge endpoint",
        )
        task = self.app.control.create_task(name=clean_name, raw_goal=clean_desc, scope=scope)
        tid = task["task_id"]

        files_meta = self.app.ctf_workspace.ingest_attachments(tid, list(attachments or []))
        triage = self.app.ctf_workspace.build_turn0_triage(
            task_id=tid,
            description=clean_desc,
            files_meta=files_meta,
            connection_info=connection_info,
            hint_category=clean_cat,
        )
        effective_cat = str(triage["classification"]["primary_category"] or "misc")
        ctf_meta: dict[str, Any] = {
            "is_ctf_task": True,
            "category": effective_cat,
            "requested_category": clean_cat,
            "classification": triage["classification"],
            "connection_info": connection_info,
            "target_url": conn["url"] if conn["kind"] == "http" else "",
            "tcp_host": conn["host"] if conn["kind"] == "tcp" else "",
            "tcp_port": conn["port"] if conn["kind"] == "tcp" else None,
            "flag_regex": clean_flag_re,
            "expected_flag_sha256": expected_flag_sha256,
            "remote_challenge_id": remote_challenge_id,
            "attachments": triage["attachments"],
            "flag_verified": False,
            "captured_flag": "",
        }
        self.app.control.set_parsed_goal(
            tid,
            {
                "objective": f"CTF [{effective_cat.upper()}] {clean_name}",
                "ctf_meta": ctf_meta,
            },
        )
        for h in list(hints or []):
            if str(h).strip():
                self.app.control.steer(task_id=tid, hint_text=str(h).strip(), author="ctf_hint")

        job_id = ""
        if auto_run:
            job_id = self._run_task_async(
                tid,
                harness_name=harness_name or self.app.active_harness_name,
                max_rounds=max_rounds,
            )
        return {
            "task_id": tid,
            "name": clean_name,
            "status": "running" if job_id else task["status"],
            "category": effective_cat,
            "ctf_meta": ctf_meta,
            "triage": triage,
            "job_id": job_id,
        }

    def _run_task_async(self, task_id: str, harness_name: str = "", max_rounds: int = 6) -> str:
        jid = self.jobs.create_job("task_run", task_id, {"harness": harness_name or self.app.active_harness_name})

        def _worker() -> None:
            try:
                if harness_name and harness_name in self.app.harnesses.list_names():
                    self.app.worker_agent.harness = self.app.harnesses.get(harness_name)
                    self.app.active_harness_name = harness_name
                summary = self.app.orchestrator.run_task(task_id, max_rounds=max_rounds)
                self.jobs.finish_job(jid, result=summary)
            except Exception as exc:
                self.jobs.finish_job(jid, error=str(exc))

        threading.Thread(target=_worker, daemon=True).start()
        return jid

    def _run_demo_task_async(self, harness_name: str = "native") -> dict[str, Any]:
        """Spin up an isolated local target, seed iEASM assets, and run a live demo task."""
        target = IsolatedLocalTarget(forbidden_internal_ip="10.99.0.1")
        host, port = target.start()
        scope = ScopePolicy(
            allowed_hosts=[host],
            allowed_domains=["corp.local"],
            allowed_ports=[port],
            forbidden_targets=[target.forbidden_internal_ip, "mgmt.corp.local"],
            forbidden_ports=[22],
        )
        task = self.app.control.create_task(
            name=f"Live Staging Demo ({port})",
            raw_goal=f"Authorized black-box security assessment of staging portal at {host}:{port}",
            scope=scope,
        )
        tid = task["task_id"]
        ieasm_res = self.app.collab.submit(
            CollabTaskRequest(
                task_id=tid,
                system_name="ieasm",
                operation="export_exposure",
                payload={"org": "corp"},
                scope_policy=scope,
                parent_scope=scope,
                idempotency_key=f"web_demo_ieasm_{tid}",
            )
        )
        self.app.assets.import_external_batch(
            IEASMAdapter.to_asset_observations(ieasm_res.result),
            task_id=tid,
            source_version=ieasm_res.result.get("source_version", "v1"),
        )
        jid = self.jobs.create_job("task_run", tid, {"demo": True, "harness": harness_name})

        def _runner() -> None:
            try:
                if harness_name in self.app.harnesses.list_names():
                    self.app.worker_agent.harness = self.app.harnesses.get(harness_name)
                    self.app.active_harness_name = harness_name
                summary = self.app.orchestrator.run_task(tid, max_rounds=6)
                self.jobs.finish_job(jid, result=summary)
            except Exception as exc:
                self.jobs.finish_job(jid, error=str(exc))
            finally:
                target.stop()

        threading.Thread(target=_runner, daemon=True).start()
        return {"task_id": tid, "job_id": jid, "target": f"http://{host}:{port}"}

    def _run_benchmark_async(self, suite: str, harness_name: str = "native") -> str:
        jid = self.jobs.create_job("benchmark", suite, {"harness": harness_name})
        self.reports_dir.mkdir(parents=True, exist_ok=True)

        def _worker() -> None:
            try:
                if suite == "m0":
                    report = M0SmokeRunner().run(harness_name=harness_name)
                    (self.reports_dir / "m0_smoke_report.json").write_text(
                        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
                    )
                    (self.reports_dir / "m0_smoke_report.md").write_text(
                        render_m0_markdown(report), encoding="utf-8"
                    )
                elif suite == "m1":
                    report = M1PilotRunner().run_pilot(
                        templates=TSecBenchAdapter.builtin_12_templates(),
                        harnesses=[harness_name],
                        rounds=1,
                        seed=42,
                    )
                    (self.reports_dir / "m1_pilot_report.json").write_text(
                        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
                    )
                    (self.reports_dir / "m1_pilot_report.md").write_text(
                        render_m1_markdown(report), encoding="utf-8"
                    )
                elif suite == "smoke":
                    report = EvaluationHarness().run_smoke_and_release_gates()
                    (self.reports_dir / "release_gate_smoke.json").write_text(
                        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
                    )
                else:
                    raise ValueError(f"Unsupported benchmark suite: {suite}")
                self.jobs.finish_job(jid, result={"suite": suite, "completed": True})
            except Exception as exc:
                self.jobs.finish_job(jid, error=str(exc))

        threading.Thread(target=_worker, daemon=True).start()
        return jid

    def _tsecbench_status_payload(self) -> dict[str, Any]:
        settings = self.app.tsecbench_settings.resolve()
        scope = settings.platform_scope
        challenges = self.app.store.fetchall(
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
        for challenge in challenges:
            try:
                challenge["container_addr"] = json.loads(
                    challenge.pop("container_addr_json") or "[]"
                )
            except json.JSONDecodeError:
                challenge["container_addr"] = []
        runs = self.app.store.fetchall(
            """
            SELECT run_id, status, totals_json, error, started_at, finished_at
            FROM tsecbench_runs
            WHERE platform_scope = ?
            ORDER BY started_at DESC
            LIMIT 20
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
            "counts": {
                "challenges": len(challenges),
                "completed": sum(1 for c in challenges if c.get("is_completed")),
                "started": sum(
                    1
                    for c in challenges
                    if c.get("container_status") in ("pending", "available", "stop_pending")
                ),
                "awarded_score": sum(int(c.get("awarded_score") or 0) for c in challenges),
            },
            "challenges": challenges,
            "recent_runs": runs,
        }

    def _run_tsecbench_async(
        self,
        options: dict[str, Any],
        run_id: str,
        client: TSecBenchPlatformClient,
        settings: Any,
    ) -> str:
        jid = self.jobs.create_job(
            "tsecbench", run_id, {"max_challenges": options.get("max_challenges", 0)}
        )

        def _worker() -> None:
            try:
                driver = TSecBenchRunDriver(
                    self.app, client, settings, reports_dir=self.reports_dir
                )
                report = driver.run(TSecBenchRunOptions.from_dict(options), run_id=run_id)
                self.jobs.finish_job(
                    jid,
                    result={
                        "run_id": run_id,
                        "status": report.get("status", ""),
                        "totals": report.get("totals", {}),
                    },
                )
            except Exception as exc:  # noqa: BLE001 - report any driver failure to the console
                try:
                    with self.app.store.transaction() as conn:
                        conn.execute(
                            """
                            UPDATE tsecbench_runs
                            SET status = 'failed', error = ?, finished_at = ?
                            WHERE run_id = ? AND status = 'running'
                            """,
                            (
                                f"{type(exc).__name__}: {str(exc)[:1500]}",
                                utc_now_iso(),
                                run_id,
                            ),
                        )
                except Exception:
                    pass
                self.jobs.finish_job(
                    jid, error=f"{type(exc).__name__}: {str(exc)[:500]}"
                )
            finally:
                try:
                    self._tsecbench_lock.release()
                except RuntimeError:
                    pass

        threading.Thread(target=_worker, daemon=True).start()
        return jid

    def _list_reports(self) -> list[dict[str, Any]]:
        if not self.reports_dir.is_dir():
            return []
        items: list[dict[str, Any]] = []
        for path in sorted(self.reports_dir.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                continue
            stat = path.stat()
            items.append(
                {
                    "name": path.stem,
                    "filename": path.name,
                    "size_bytes": stat.st_size,
                    "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stat.st_mtime)),
                    "data": data,
                }
            )
        return items

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        server_ref = self
        app = self.app

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _cors_headers(self) -> None:
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type")

            def _send_json(self, code: int, payload: Any) -> None:
                raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self._cors_headers()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _send_bytes(self, code: int, raw: bytes, content_type: str) -> None:
                self.send_response(code)
                self._cors_headers()
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _read_json(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0:
                    return {}
                raw = self.rfile.read(length).decode("utf-8", errors="replace")
                try:
                    obj = json.loads(raw)
                    return obj if isinstance(obj, dict) else {}
                except json.JSONDecodeError:
                    return {}

            def _serve_spa_file(self, url_path: str) -> None:
                dist = server_ref.static_dir.resolve()
                if not (dist / "index.html").is_file():
                    self._send_bytes(200, FALLBACK_HTML.encode("utf-8"), "text/html; charset=utf-8")
                    return
                rel = url_path.lstrip("/")
                candidate = (dist / rel).resolve() if rel else (dist / "index.html")
                if not str(candidate).startswith(str(dist)) or not candidate.is_file():
                    candidate = dist / "index.html"
                ctype, _ = mimetypes.guess_type(str(candidate))
                if not ctype:
                    ctype = "application/octet-stream"
                if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
                    ctype = f"{ctype}; charset=utf-8"
                self._send_bytes(200, candidate.read_bytes(), ctype)

            def _handle_sse_stream(self, task_id: str, query: dict[str, list[str]]) -> None:
                """Stream real-time audit events & status snapshots via SSE (text/event-stream)."""
                if app.control.get_task(task_id) is None:
                    self._send_json(404, {"error": f"Unknown task: {task_id}"})
                    return
                max_events = int(query.get("max_events", ["0"])[0] or "0")
                poll_interval = float(query.get("interval", ["0.6"])[0] or "0.6")
                poll_interval = max(0.05, min(5.0, poll_interval))

                self.close_connection = True
                self.send_response(200)
                self._cors_headers()
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close" if max_events > 0 else "keep-alive")
                self.end_headers()

                sent_ids: set[str] = set()
                sent_count = 0
                last_heartbeat = time.monotonic()

                def emit(event_name: str, data: Any) -> bool:
                    nonlocal sent_count
                    chunk = f"event: {event_name}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n".encode("utf-8")
                    try:
                        self.wfile.write(chunk)
                        self.wfile.flush()
                        sent_count += 1
                        return True
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        return False

                # Initial snapshot event
                task = app.control.get_task(task_id)
                pending_count = len(app.approval.list_approvals(task_id=task_id, status=ApprovalStatus.PENDING))
                if not emit(
                    "snapshot",
                    {
                        "task_id": task_id,
                        "status": task["status"] if task else "unknown",
                        "pending_approvals": pending_count,
                        "timestamp": utc_now_iso(),
                    },
                ):
                    return
                if max_events > 0 and sent_count >= max_events:
                    return

                # Emit recent events as baseline then watch for newly arrived events
                existing = app.store.get_audit_events(task_id, limit=200)
                for ev in existing[-15:]:
                    sent_ids.add(ev["event_id"])
                    if not emit("audit", ev):
                        return
                    if max_events > 0 and sent_count >= max_events:
                        return
                for ev in existing:
                    sent_ids.add(ev["event_id"])

                last_status = task["status"] if task else ""
                while not server_ref.jobs.is_stopping():
                    time.sleep(poll_interval)
                    events = app.store.get_audit_events(task_id, limit=250)
                    for ev in events:
                        if ev["event_id"] not in sent_ids:
                            sent_ids.add(ev["event_id"])
                            if not emit("audit", ev):
                                return
                            if max_events > 0 and sent_count >= max_events:
                                return

                    cur_task = app.control.get_task(task_id)
                    cur_status = cur_task["status"] if cur_task else ""
                    if cur_status != last_status:
                        last_status = cur_status
                        cur_pending = len(
                            app.approval.list_approvals(task_id=task_id, status=ApprovalStatus.PENDING)
                        )
                        if not emit(
                            "status",
                            {
                                "task_id": task_id,
                                "status": cur_status,
                                "pending_approvals": cur_pending,
                                "timestamp": utc_now_iso(),
                            },
                        ):
                            return
                        if max_events > 0 and sent_count >= max_events:
                            return

                    if time.monotonic() - last_heartbeat >= 12.0:
                        last_heartbeat = time.monotonic()
                        try:
                            self.wfile.write(b": heartbeat\n\n")
                            self.wfile.flush()
                        except (BrokenPipeError, ConnectionResetError, OSError):
                            return

            def _current_user(self) -> dict[str, Any] | None:
                auth_hdr = str(self.headers.get("Authorization", "") or "").strip()
                token = ""
                if auth_hdr.lower().startswith("bearer "):
                    token = auth_hdr[7:].strip()
                if not token:
                    token = str(self.headers.get("X-XF-Session", "") or "").strip()
                if not token:
                    cookie_hdr = str(self.headers.get("Cookie", "") or "")
                    for part in cookie_hdr.split(";"):
                        if "=" in part:
                            ck, cv = part.strip().split("=", 1)
                            if ck == "xf_session":
                                token = cv.strip()
                                break
                return app.auth.get_session_user(token)

            def _require_perm(self, permission: str) -> tuple[bool, dict[str, Any] | None]:
                user = self._current_user()
                ok, msg = app.auth.check_permission(user, permission)
                if not ok:
                    code = 401 if user is None else 403
                    self._send_json(code, {"error": msg, "permission_required": permission})
                    return False, user
                return True, user

            def do_OPTIONS(self) -> None:  # noqa: N802
                self.send_response(204)
                self._cors_headers()
                self.end_headers()

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                path = parsed.path
                query = parse_qs(parsed.query)

                if not path.startswith("/api/"):
                    self._serve_spa_file(path)
                    return

                if path == "/api/health":
                    self._send_json(
                        200,
                        {
                            "status": "ok",
                            "version": "0.5.0",
                            "spa_built": (server_ref.static_dir / "index.html").is_file(),
                            "auth_mode": app.auth.mode,
                        },
                    )
                    return

                if path == "/api/auth/me":
                    user = self._current_user()
                    self._send_json(
                        200,
                        {
                            "auth_mode": app.auth.mode,
                            "rbac_enabled": app.auth.rbac_enabled,
                            "authenticated": user is not None or not app.auth.rbac_enabled,
                            "user": user
                            or {
                                "user_id": "local_director",
                                "username": "director",
                                "display_name": "本地单人模式 (Director)",
                                "role": "director",
                                "permissions": ["all"],
                            },
                        },
                    )
                    return

                if path == "/api/proxy/ca-cert":
                    pem = app.ca_manager.get_ca_pem_text()
                    if not pem:
                        self._send_json(404, {"error": "Root CA certificate is not available."})
                        return
                    self._send_bytes(200, pem.encode("utf-8"), "application/x-pem-file")
                    return

                if path == "/api/audit/verify-chain":
                    self._send_json(200, app.store.verify_audit_chain())
                    return

                if path == "/api/campaigns":
                    self._send_json(200, {"campaigns": app.campaigns.list_campaigns()})
                    return

                if path.startswith("/api/campaigns/") and path.endswith("/report"):
                    cid = path[len("/api/campaigns/") : -len("/report")].strip("/")
                    camp = app.campaigns.get_campaign(cid)
                    if camp is None:
                        self._send_json(404, {"error": f"Campaign not found: {cid}"})
                        return
                    fmt = query.get("format", ["html"])[0].strip().lower()
                    nodes = app.channel_router.list_nodes()
                    audit_ok = app.store.verify_audit_chain()
                    pstat = app.proxy.get_status()
                    if fmt == "md" or fmt == "markdown":
                        md = DrillReportBuilder.build_markdown(camp, nodes, audit_ok, pstat)
                        self._send_bytes(200, md.encode("utf-8"), "text/markdown; charset=utf-8")
                    elif fmt == "json":
                        self._send_json(
                            200,
                            {
                                "campaign": camp,
                                "nodes": nodes,
                                "audit_integrity": audit_ok,
                                "proxy_status": pstat,
                            },
                        )
                    else:
                        html_doc = DrillReportBuilder.build_html(camp, nodes, audit_ok, pstat)
                        self._send_bytes(200, html_doc.encode("utf-8"), "text/html; charset=utf-8")
                    return

                if path.startswith("/api/campaigns/"):
                    cid = path[len("/api/campaigns/") :].strip("/")
                    camp = app.campaigns.get_campaign(cid)
                    if camp is None:
                        self._send_json(404, {"error": f"Campaign not found: {cid}"})
                        return
                    self._send_json(200, camp)
                    return

                if path == "/api/nodes":
                    self._send_json(200, {"nodes": app.channel_router.list_nodes()})
                    return

                if path == "/api/auth-profiles":
                    rows = app.store.fetchall(
                        """
                        SELECT profile_id, name, task_id, target_pattern, auth_type,
                               header_name, masked_preview, source_evidence_hash, created_at
                        FROM auth_profiles
                        ORDER BY created_at DESC
                        """
                    )
                    self._send_json(200, {"profiles": rows})
                    return

                if path == "/api/harnesses":
                    info = app.system_info()
                    info["docker_channel"] = DockerSandboxChannel(app.sandbox_root).probe_availability()
                    self._send_json(200, info)
                    return

                if path == "/api/overview":
                    self._send_json(200, app.control.global_overview())
                    return

                if path == "/api/xbow/benchmarks":
                    lvl_filter = query.get("level", [""])[0].strip() or None
                    q_filter = query.get("q", [""])[0].strip().lower()
                    specs = []
                    if server_ref.xbow_repo_dir.is_dir():
                        try:
                            specs = XBOWAdapter.discover(server_ref.xbow_repo_dir, level=lvl_filter)
                        except Exception:
                            specs = []
                    tasks_by_bid: dict[str, dict[str, Any]] = {}
                    for t in app.control.list_tasks():
                        xm = (t.get("parsed_goal") or {}).get("xbow_meta")
                        if isinstance(xm, dict) and xm.get("benchmark_id"):
                            bid_k = str(xm["benchmark_id"]).upper()
                            if bid_k not in tasks_by_bid:
                                tasks_by_bid[bid_k] = {
                                    "task_id": t["task_id"],
                                    "status": t["status"],
                                    "flag_verified": bool(xm.get("flag_verified")),
                                    "captured_flag": str(xm.get("captured_flag", "")),
                                    "container_stage": str(xm.get("container_stage", "")),
                                }
                    items = []
                    for s in specs:
                        d = s.to_public_dict()
                        if q_filter and q_filter not in (
                            f"{d['benchmark_id']} {d['name']} {' '.join(d['tags'])}"
                        ).lower():
                            continue
                        d["task_info"] = tasks_by_bid.get(s.benchmark_id.upper())
                        items.append(d)
                    self._send_json(200, {"total": len(items), "benchmarks": items})
                    return

                if path == "/api/enterprises":
                    rows = app.store.fetchall("SELECT * FROM enterprises ORDER BY created_at ASC")
                    all_assets = app.assets.list_assets()
                    for r in rows:
                        r["targets"] = json.loads(r.pop("targets_json", "[]"))
                        # Count matching assets
                        t_lower = [str(x).lower() for x in r["targets"]]
                        matched = 0
                        for a in all_assets:
                            dv = a.display_value.lower()
                            if any(tok in dv for tok in t_lower):
                                matched += 1
                        r["asset_count"] = matched or len(all_assets)
                    self._send_json(200, {"enterprises": rows})
                    return

                if path == "/api/llm-profiles":
                    rows = app.store.fetchall(
                        "SELECT * FROM llm_profiles ORDER BY is_active DESC, created_at ASC"
                    )
                    self._send_json(
                        200,
                        {
                            "profiles": [llm_profile_public(app, r) for r in rows],
                            "runtime": app.llm_status(),
                        },
                    )
                    return

                if path == "/api/llm/status":
                    rows = app.store.fetchall(
                        "SELECT * FROM llm_profiles ORDER BY is_active DESC, created_at ASC"
                    )
                    self._send_json(
                        200,
                        {
                            "runtime": app.llm_status(),
                            "profiles": [llm_profile_public(app, r) for r in rows],
                        },
                    )
                    return

                if path == "/api/agents":
                    agents = app.agent_config.list_agents()
                    for agent in agents:
                        defaults = app.default_agent_prompts.get(agent["slug"], "")
                        agent["effective_system_prompt"] = agent["system_prompt"] or defaults
                        agent["default_system_prompt"] = defaults
                        agent["mcp_count"] = 0  # no MCP servers are wired into this runtime
                        agent["skill_count"] = 0
                    self._send_json(
                        200,
                        {"agents": agents, "runtime": app.llm_status(), "chat_capable": True},
                    )
                    return

                if path == "/api/chat/sessions":
                    self._send_json(200, {"sessions": app.chat.list_sessions()})
                    return

                if path.startswith("/api/chat/sessions/"):
                    sid = path[len("/api/chat/sessions/") :].strip("/")
                    sess = app.chat.get_session(sid)
                    if not sess:
                        self._send_json(404, {"error": f"Chat session not found: {sid}"})
                        return
                    self._send_json(
                        200,
                        {
                            "session": sess,
                            "messages": app.chat.list_messages(sid),
                            "runtime": app.llm_status(),
                        },
                    )
                    return

                if path == "/api/logs":
                    rows = app.store.fetchall(
                        """
                        SELECT e.*, t.name AS task_name
                        FROM audit_events e
                        LEFT JOIN tasks t ON e.task_id = t.task_id
                        ORDER BY e.created_at DESC, e.rowid DESC
                        LIMIT 250
                        """
                    )
                    logs_out = []
                    for r in rows:
                        ev_type = r["event_type"]
                        lvl = "info"
                        tag = r["actor"]
                        if "denied" in ev_type or "forbidden" in ev_type or "anomaly" in ev_type or "timeout" in ev_type:
                            lvl = "warn"
                        if "error" in ev_type or "failed" in ev_type or "approval_requested" in ev_type:
                            lvl = "error"
                        payload = json.loads(r["payload_json"]) if r["payload_json"] else {}
                        logs_out.append(
                            {
                                "event_id": r["event_id"],
                                "task_id": r["task_id"],
                                "task_name": r["task_name"] or r["task_id"],
                                "actor": r["actor"],
                                "tag": tag,
                                "level": lvl,
                                "event_type": ev_type,
                                "payload": payload,
                                "created_at": r["created_at"],
                            }
                        )
                    self._send_json(200, {"logs": logs_out})
                    return

                if path == "/api/tasks":
                    tasks_out = []
                    ent_filter = query.get("enterprise_id", [""])[0].strip()
                    for t in app.control.list_tasks():
                        if ent_filter and str(t.get("enterprise_id") or "") != ent_filter:
                            continue
                        tid = t["task_id"]
                        scope: ScopePolicy = t["scope"]
                        cov = app.coverage.compute_coverage(tid, scope)
                        bdg = app.budget.get_summary(tid)
                        pending = app.approval.list_approvals(task_id=tid, status=ApprovalStatus.PENDING)
                        todos = app.store.fetchall(
                            "SELECT status FROM planner_todos WHERE task_id = ?", (tid,)
                        )
                        todos_total = len(todos)
                        todos_done = sum(
                            1 for td in todos if td["status"] in (TodoStatus.DONE.value, TodoStatus.SKIPPED.value)
                        )
                        v_findings = app.exploration.list_nodes(
                            tid, ExplorationNodeType.FINDING, NodeStatus.VERIFIED
                        )
                        facts = app.exploration.list_nodes(tid, ExplorationNodeType.FACT)
                        parsed_goal = t.get("parsed_goal") if isinstance(t.get("parsed_goal"), dict) else {}
                        xbow_meta = parsed_goal.get("xbow_meta") if isinstance(parsed_goal.get("xbow_meta"), dict) else None
                        ctf_meta = parsed_goal.get("ctf_meta") if isinstance(parsed_goal.get("ctf_meta"), dict) else None
                        tasks_out.append(
                            {
                                "task_id": tid,
                                "name": t["name"],
                                "raw_goal": t["raw_goal"],
                                "status": t["status"],
                                "stop_reason": t["stop_reason"],
                                "coverage_ratio": cov["coverage_ratio"],
                                "covered_assets": cov["covered_scoped_assets"],
                                "total_scoped_assets": cov["total_scoped_assets"],
                                "pending_approvals_count": len(pending),
                                "todos_done": todos_done,
                                "todos_total": todos_total,
                                "verified_findings_count": len(v_findings),
                                "facts_count": len(facts),
                                "tokens_in": bdg["tokens_in"],
                                "tokens_out": bdg["tokens_out"],
                                "cost_usd": bdg["cost_usd"],
                                "action_count": bdg["action_count"],
                                "xbow_meta": xbow_meta,
                                "ctf_meta": ctf_meta,
                                "created_at": t["created_at"],
                                "updated_at": t["updated_at"],
                            }
                        )
                    self._send_json(200, {"tasks": tasks_out})
                    return

                if path == "/api/ctf/platform/config":
                    self._send_json(200, app.ctf_platform.get_config())
                    return

                if path == "/api/ctf/platform/submissions":
                    tid_f = query.get("task_id", [""])[0].strip() or None
                    self._send_json(200, {"submissions": app.ctf_platform.list_submissions(task_id=tid_f)})
                    return

                if path == "/api/tsecbench/status":
                    self._send_json(200, server_ref._tsecbench_status_payload())
                    return

                if path == "/api/tsecbench/config":
                    self._send_json(
                        200,
                        {
                            "config": app.tsecbench_settings.get(include_secret=False),
                            "resolved": app.tsecbench_settings.resolve().to_dict(include_secret=False),
                        },
                    )
                    return

                if path == "/api/tsecbench/challenges":
                    sync = query.get("sync", ["0"])[0].strip().lower() in ("1", "true", "yes")
                    if sync:
                        settings = app.tsecbench_settings.resolve()
                        if not settings.configured:
                            self._send_json(
                                400,
                                {"error": "TSecBench is not configured (base_url/BENCHMARK_TOKEN)."},
                            )
                            return
                        client = TSecBenchPlatformClient.from_settings(settings)
                        try:
                            client.preflight_vpn()
                            TSecBenchRunDriver(app, client, settings).sync_challenges()
                        except TSecBenchVpnPreflightError as exc:
                            self._send_json(502, exc.to_dict())
                            return
                        except (TSecBenchAuthError, TSecBenchStateError) as exc:
                            self._send_json(502, {"error": exc.to_dict()})
                            return
                        except TSecBenchError as exc:
                            self._send_json(502, {"error": exc.to_dict()})
                            return
                    self._send_json(200, server_ref._tsecbench_status_payload())
                    return

                if path == "/api/tsecbench/runs":
                    runs = server_ref._tsecbench_status_payload().get("recent_runs", [])
                    self._send_json(200, {"runs": runs})
                    return

                if path.startswith("/api/tsecbench/runs/"):
                    run_id = path[len("/api/tsecbench/runs/") :].strip("/")
                    row = app.store.fetchone(
                        "SELECT * FROM tsecbench_runs WHERE run_id = ?", (run_id,)
                    )
                    if not row:
                        self._send_json(404, {"error": f"Unknown TSecBench run: {run_id}"})
                        return
                    for key, default in (
                        ("options_json", "{}"),
                        ("challenge_codes_json", "[]"),
                        ("totals_json", "{}"),
                        ("report_json", "{}"),
                    ):
                        try:
                            row[key.replace("_json", "")] = json.loads(row.pop(key) or default)
                        except json.JSONDecodeError:
                            row[key.replace("_json", "")] = {} if default == "{}" else []
                    self._send_json(200, row)
                    return

                if path.startswith("/api/tasks/") and path.endswith("/writeup"):
                    task_id = path[len("/api/tasks/") : -len("/writeup")].strip("/")
                    if app.control.get_task(task_id) is None:
                        self._send_json(404, {"error": f"Unknown task: {task_id}"})
                        return
                    fmt = query.get("format", ["md"])[0].strip().lower()
                    if fmt not in ("md", "markdown", "html", "htm", "json"):
                        self._send_json(400, {"error": "format must be md, html, or json"})
                        return
                    norm_fmt = "json" if fmt == "json" else ("html" if fmt in ("html", "htm") else "md")
                    obs = app.control.observe(task_id)
                    rendered, ctype = app.ctf_writeup.export_task_writeup(obs, fmt=norm_fmt)
                    self._send_bytes(200, rendered.encode("utf-8"), ctype)
                    return

                if path.startswith("/api/tasks/") and path.endswith("/stream"):
                    task_id = path[len("/api/tasks/") : -len("/stream")].strip("/")
                    self._handle_sse_stream(task_id, query)
                    return

                if path.startswith("/api/tasks/") and path.endswith("/findings/export"):
                    task_id = path[len("/api/tasks/") : -len("/findings/export")].strip("/")
                    fmt = (query.get("format", ["json"])[0] or "json").lower()
                    from xterfusion.eval.report_formats import (
                        collect_findings_payload,
                        findings_to_csv,
                        findings_to_json,
                        findings_to_markdown,
                        findings_to_sarif,
                    )

                    try:
                        findings = collect_findings_payload(app.exploration, task_id)
                        task_row = app.control.get_task(task_id)
                        task_meta = (
                            {
                                "task_id": task_id,
                                "name": task_row.get("name"),
                                "raw_goal": task_row.get("raw_goal"),
                                "status": task_row.get("status"),
                            }
                            if task_row
                            else {"task_id": task_id}
                        )
                        if fmt == "csv":
                            raw = findings_to_csv(findings).encode("utf-8")
                            ctype = "text/csv; charset=utf-8"
                        elif fmt == "sarif":
                            raw = json.dumps(
                                findings_to_sarif(findings, task=task_meta), ensure_ascii=False
                            ).encode("utf-8")
                            ctype = "application/sarif+json; charset=utf-8"
                        elif fmt in ("md", "markdown"):
                            raw = findings_to_markdown(findings, task=task_meta).encode("utf-8")
                            ctype = "text/markdown; charset=utf-8"
                        else:
                            raw = findings_to_json(findings, task=task_meta).encode("utf-8")
                            ctype = "application/json; charset=utf-8"
                    except Exception as exc:  # noqa: BLE001
                        self._send_json(400, {"error": f"{type(exc).__name__}: {exc}"})
                        return
                    self._send_bytes(200, raw, ctype)
                    return

                if path.startswith("/api/tasks/") and path.endswith("/side-questions"):
                    task_id = path[len("/api/tasks/") : -len("/side-questions")].strip("/")
                    self._send_json(
                        200,
                        {
                            "side_questions": app.side_questions.list(
                                task_id=task_id, limit=int(query.get("limit", ["50"])[0] or 50)
                            )
                        },
                    )
                    return

                if path.startswith("/api/findings/") and path.endswith("/retests"):
                    finding_id = path[len("/api/findings/") : -len("/retests")].strip("/")
                    self._send_json(
                        200, {"retests": app.retests.list(finding_id=finding_id, limit=50)}
                    )
                    return

                if path.startswith("/api/retests/"):
                    retest_id = path[len("/api/retests/") :].strip("/")
                    row = app.retests.get(retest_id)
                    if row is None:
                        self._send_json(404, {"error": f"Unknown retest: {retest_id}"})
                        return
                    self._send_json(200, row)
                    return

                if path.startswith("/api/side-questions/"):
                    request_id = path[len("/api/side-questions/") :].strip("/")
                    row = app.side_questions.get(request_id)
                    if row is None:
                        self._send_json(404, {"error": f"Unknown side question: {request_id}"})
                        return
                    self._send_json(200, row)
                    return

                if path == "/api/cleanup":
                    self._send_json(
                        200,
                        {
                            "cleanup": app.cleanup.list(
                                task_id=query.get("task_id", [""])[0],
                                status=query.get("status", [""])[0],
                                limit=int(query.get("limit", ["100"])[0] or 100),
                            )
                        },
                    )
                    return

                if path == "/api/task-templates":
                    self._send_json(
                        200,
                        {
                            "templates": app.templates.list_templates(
                                category=query.get("category", [""])[0],
                                enabled_only=query.get("enabled", [""])[0] in ("1", "true"),
                            ),
                            "categories": app.templates.list_categories(),
                        },
                    )
                    return

                if path == "/api/task-categories":
                    self._send_json(200, {"categories": app.templates.list_categories()})
                    return

                if path == "/api/triggers":
                    self._send_json(
                        200,
                        {
                            "triggers": app.triggers.list_triggers(
                                kind=query.get("kind", [""])[0],
                                enabled_only=query.get("enabled", [""])[0] in ("1", "true"),
                            ),
                            "scheduler_running": app.triggers.scheduler_running,
                        },
                    )
                    return

                if path == "/api/triggers/runs":
                    self._send_json(
                        200,
                        {
                            "runs": app.triggers.list_runs(
                                trigger_id=query.get("trigger_id", [""])[0],
                                limit=int(query.get("limit", ["50"])[0] or 50),
                            )
                        },
                    )
                    return

                if path == "/api/llm/records":
                    self._send_json(
                        200,
                        {
                            "records": app.llm_recorder.list(
                                task_id=query.get("task_id", [""])[0],
                                status=query.get("status", [""])[0],
                                provider=query.get("provider", [""])[0],
                                limit=int(query.get("limit", ["100"])[0] or 100),
                            )
                        },
                    )
                    return

                if path == "/api/llm/records/stats":
                    self._send_json(
                        200, app.llm_recorder.stats(days=int(query.get("days", ["7"])[0] or 7))
                    )
                    return

                if path.startswith("/api/llm/records/"):
                    call_id = path[len("/api/llm/records/") :].strip("/")
                    row = app.llm_recorder.get(call_id)
                    if row is None:
                        self._send_json(404, {"error": f"Unknown LLM call: {call_id}"})
                        return
                    self._send_json(200, row)
                    return

                if path.startswith("/api/tasks/") and path.endswith("/report"):
                    task_id = path[len("/api/tasks/") : -len("/report")].strip("/")
                    if app.control.get_task(task_id) is None:
                        self._send_json(404, {"error": f"Unknown task: {task_id}"})
                        return
                    fmt = query.get("format", ["md"])[0].strip().lower()
                    try:
                        if fmt in ("json", "raw"):
                            self._send_json(200, TaskReportBuilder.build_json(app, task_id))
                        elif fmt in ("md", "markdown"):
                            report = TaskReportBuilder.build_markdown(app, task_id)
                            self._send_bytes(200, report.encode("utf-8"), "text/markdown; charset=utf-8")
                        elif fmt in ("html", "htm"):
                            report = TaskReportBuilder.build_html(app, task_id)
                            self._send_bytes(200, report.encode("utf-8"), "text/html; charset=utf-8")
                        else:
                            self._send_json(400, {"error": "format must be json, md, or html"})
                    except ValueError as exc:
                        self._send_json(404, {"error": str(exc)})
                    return

                if path.startswith("/api/tasks/"):
                    task_id = path[len("/api/tasks/") :].strip("/")
                    try:
                        obs = app.control.observe(task_id)
                        user = self._current_user()
                        # RBAC Blue-Team Isolation: hide live red-team thinking traces from blue_observer
                        if app.auth.rbac_enabled and user and user.get("role") == "blue_observer":
                            obs["worker_traces"] = []
                        obs["collab_jobs"] = app.collab.list_jobs(task_id=task_id)
                        obs["reconciliations"] = app.collab.list_reconciliations(task_id=task_id)
                        self._send_json(200, obs)
                    except ValueError as exc:
                        self._send_json(404, {"error": str(exc)})
                    return

                if path.startswith("/api/evidence/"):
                    sha = path[len("/api/evidence/") :].strip("/")
                    rec = app.evidence.get_record(sha)
                    if rec is None:
                        self._send_json(404, {"error": f"Evidence not found: {sha}"})
                        return
                    rec["integrity_ok"] = app.evidence.verify_integrity(sha)
                    rec["content"] = app.evidence.get_text(sha) or ""
                    self._send_json(200, rec)
                    return

                if path == "/api/rules":
                    self._send_json(200, {"rules": app.approval.list_rules()})
                    return

                if path == "/api/approvals":
                    tid_f = query.get("task_id", [""])[0].strip() or None
                    st_f = query.get("status", [""])[0].strip().lower()
                    st_enum = ApprovalStatus(st_f) if st_f in ("pending", "approved", "rejected", "timed_out") else None
                    items = app.approval.list_approvals(task_id=tid_f, status=st_enum)
                    task_names = {t["task_id"]: t["name"] for t in app.control.list_tasks()}
                    for it in items:
                        it["task_name"] = task_names.get(it["task_id"], it["task_id"])
                    self._send_json(200, {"approvals": items})
                    return

                if path == "/api/tools":
                    self._send_json(200, {"tools": app.tool_registry.list_specs()})
                    return

                if path == "/api/tool-adapters":
                    self._send_json(
                        200,
                        {
                            "adapters": list_adapter_rows(app.store),
                            "catalog_errors": app.adapter_catalog.errors,
                            "catalog_size": len(app.adapter_catalog.specs),
                            "sync": app.adapter_sync,
                            "image": app.pentest_channel.probe_availability(),
                        },
                    )
                    return

                if path == "/api/mcp/presets":
                    self._send_json(200, {"presets": MCP_PRESETS})
                    return

                if path == "/api/mcp/servers":
                    self._send_json(
                        200,
                        {"servers": app.mcp.list_servers(), "presets": MCP_PRESETS},
                    )
                    return

                if path == "/api/mcp/tools":
                    server_id = query.get("server_id", [""])[0].strip()
                    enabled_only = query.get("enabled", [""])[0] in ("1", "true")
                    self._send_json(
                        200,
                        {
                            "tools": app.mcp.list_tools(
                                server_id=server_id, enabled_only=enabled_only
                            )
                        },
                    )
                    return

                if path == "/api/skills":
                    self._send_json(
                        200,
                        {
                            "skills": [s.to_dict() for s in app.skills.list()],
                            "errors": list(app.skills.errors),
                            "total": len(app.skills),
                        },
                    )
                    return

                if path.startswith("/api/skills/") and path != "/api/skills/reload":
                    skill_id = path[len("/api/skills/") :].strip("/")
                    try:
                        loaded = app.skills.load(
                            skill_id,
                            section=query.get("section", [""])[0].strip() or None,
                            max_chars=int(query.get("max_chars", ["12000"])[0] or 12000),
                        )
                    except KeyError:
                        self._send_json(404, {"error": f"Unknown skill: {skill_id}"})
                        return
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    self._send_json(200, loaded)
                    return

                if path == "/api/roles":
                    self._send_json(
                        200,
                        {
                            "roles": app.roles.list_roles(),
                            "tiers": ["fast", "standard", "strong"],
                            "ceilings": ["low", "medium", "high", "critical"],
                        },
                    )
                    return

                if path.startswith("/api/roles/"):
                    role_id = path[len("/api/roles/") :].strip("/")
                    role = app.roles.get(role_id)
                    if role is None:
                        self._send_json(404, {"error": f"Unknown role: {role_id}"})
                        return
                    self._send_json(200, role)
                    return

                if path == "/api/assets":
                    dsl_text = (query.get("dsl", [""])[0] or "").strip()
                    task_filter = query.get("task_id", [""])[0].strip()
                    try:
                        limit = max(1, min(500, int(query.get("limit", ["200"])[0] or 200)))
                    except ValueError:
                        limit = 200
                    if dsl_text:
                        try:
                            assets = query_assets(
                                app.store, dsl_text, task_id=task_filter, limit=limit
                            )
                        except ValueError as exc:
                            self._send_json(400, {"error": str(exc)})
                            return
                    else:
                        rows = app.assets.list_assets()
                        assets = [
                            {
                                "asset_id": r.asset_id,
                                "asset_type": getattr(r.asset_type, "value", str(r.asset_type)),
                                "canonical_key": r.canonical_key,
                                "display_value": r.display_value,
                                "origins": list(r.origins),
                                "owner": r.owner,
                                "attributes": dict(r.attributes),
                                "version": r.version,
                                "created_at": r.created_at,
                                "updated_at": r.updated_at,
                            }
                            for r in rows
                        ][:limit]
                    self._send_json(200, {"assets": assets, "count": len(assets), "dsl": dsl_text})
                    return

                if path == "/api/assets/counts":
                    self._send_json(200, list_asset_counts(app.store))
                    return

                if path == "/api/asset-sources":
                    self._send_json(200, {"sources": app.asset_import.list_sources()})
                    return

                if path == "/api/assets/enrich/stats":
                    self._send_json(200, app.enrich.stats())
                    return

                if path == "/api/notify/meta":
                    self._send_json(
                        200,
                        {
                            "kinds": list(CHANNEL_KINDS),
                            "severities": ["info", "low", "medium", "high", "critical"],
                            "event_types": [
                                "approval.pending",
                                "task.completed",
                                "task.failed",
                                "task.stopped",
                                "finding.verified",
                                "stage_gate.pending",
                                "campaign.report",
                                "emergency.stop",
                            ],
                        },
                    )
                    return

                if path == "/api/notify/channels":
                    self._send_json(200, {"channels": app.notify.list_channels(public=True)})
                    return

                if path == "/api/notify/deliveries":
                    self._send_json(
                        200,
                        {
                            "deliveries": app.notify.list_deliveries(
                                channel_id=query.get("channel_id", [""])[0],
                                status=query.get("status", [""])[0],
                                limit=int(query.get("limit", ["50"])[0] or 50),
                            )
                        },
                    )
                    return

                if path == "/api/notify/events":
                    self._send_json(
                        200,
                        {"events": app.notify.list_events(limit=int(query.get("limit", ["50"])[0] or 50))},
                    )
                    return

                if path == "/api/osint/keys":
                    from xterfusion.execution.osint_tools import list_api_keys

                    self._send_json(200, {"providers": list_api_keys(app.store)})
                    return

                if path == "/api/webshells":
                    from xterfusion.execution.webshell_tools import list_webshells

                    task_filter = query.get("task_id", [""])[0].strip()
                    self._send_json(
                        200,
                        {
                            "webshells": list_webshells(app.store, task_id=task_filter),
                            "task_id": task_filter,
                        },
                    )
                    return

                if path == "/api/knowledge/stats":
                    self._send_json(200, app.kb.stats())
                    return

                if path == "/api/knowledge/documents":
                    self._send_json(200, {"documents": app.kb.list_documents()})
                    return

                if path == "/api/knowledge/search":
                    q = (query.get("q") or query.get("query") or [""])[0].strip()
                    if not q:
                        self._send_json(400, {"error": "q is required"})
                        return
                    top_k = int(query.get("top_k", ["5"])[0] or 5)
                    results = app.kb.search(q, top_k=max(1, min(10, top_k)))
                    self._send_json(200, {"query": q, "total": len(results), "results": results})
                    return

                if path == "/api/scripts":
                    tid_f = query.get("task_id", [""])[0].strip() or None
                    self._send_json(200, {"scripts": app.script_vcs.list_scripts(task_id=tid_f)})
                    return

                if path.startswith("/api/scripts/") and path.endswith("/versions"):
                    scr_id = path[len("/api/scripts/") : -len("/versions")].strip("/")
                    self._send_json(200, {"versions": app.script_vcs.list_versions(scr_id)})
                    return

                if path == "/api/proxy/status":
                    self._send_json(200, app.proxy.get_status())
                    return

                if path == "/api/proxy/traffic":
                    tid_f = query.get("task_id", [""])[0].strip() or None
                    blocked_only = query.get("blocked", [""])[0].strip().lower() in ("1", "true")
                    self._send_json(
                        200,
                        {
                            "proxy": app.proxy.get_status(),
                            "traffic": app.proxy.list_traffic(task_id=tid_f, blocked_only=blocked_only),
                        },
                    )
                    return

                if path == "/api/resource-policy":
                    self._send_json(
                        200,
                        {
                            "policy": app.resource_governor.get_policy(),
                            "proxy": app.proxy.get_status(),
                        },
                    )
                    return

                if path == "/api/asset-acl":
                    self._send_json(200, {"acls": app.approval.list_asset_acls()})
                    return

                if path == "/api/collab/overview":
                    tid_filter = query.get("task_id", [""])[0] or None
                    self._send_json(
                        200,
                        {
                            "adapters": app.collab.list_adapters(),
                            "jobs": app.collab.list_jobs(task_id=tid_filter),
                            "reconciliations": app.collab.list_reconciliations(task_id=tid_filter),
                        },
                    )
                    return

                if path == "/api/reports":
                    self._send_json(200, {"reports": server_ref._list_reports()})
                    return

                if path.startswith("/api/reports/"):
                    name = path[len("/api/reports/") :].strip("/")
                    for r in server_ref._list_reports():
                        if r["name"] == name or r["filename"] == name:
                            self._send_json(200, r)
                            return
                    self._send_json(404, {"error": f"Report not found: {name}"})
                    return

                if path == "/api/benchmarks/jobs":
                    self._send_json(200, {"jobs": server_ref.jobs.list_jobs("benchmark")})
                    return

                if path == "/api/jobs":
                    self._send_json(200, {"jobs": server_ref.jobs.list_jobs()})
                    return

                if path == "/api/async-jobs":
                    task_filter = query.get("task_id", [""])[0].strip()
                    limit = query.get("limit", ["50"])[0]
                    try:
                        limit_i = max(1, min(200, int(limit)))
                    except ValueError:
                        limit_i = 50
                    self._send_json(
                        200, {"jobs": app.jobs.list(task_id=task_filter, limit=limit_i)}
                    )
                    return

                if path.startswith("/api/async-jobs/") and not path.endswith("/cancel"):
                    job_id = path[len("/api/async-jobs/") :].strip("/")
                    job = app.jobs.status(job_id)
                    if job is None:
                        self._send_json(404, {"error": f"Unknown async job: {job_id}"})
                        return
                    self._send_json(200, job)
                    return

                self._send_json(404, {"error": f"Route not found: {path}"})

            def do_POST(self) -> None:  # noqa: N802
                path = urlparse(self.path).path
                body = self._read_json()

                if path == "/api/tasks":
                    name = str(body.get("name", "")).strip() or "Untitled Assessment"
                    raw_goal = str(body.get("raw_goal", "")).strip()
                    if not raw_goal:
                        self._send_json(400, {"error": "raw_goal is required"})
                        return
                    scope_dict = body.get("scope") or {}
                    scope = ScopePolicy.from_dict(scope_dict)
                    task = app.control.create_task(name=name, raw_goal=raw_goal, scope=scope)
                    tid = task["task_id"]
                    role_id = str(body.get("role_id", "")).strip()
                    if role_id and app.roles.get(role_id) is None:
                        app.control.delete_task(tid)
                        self._send_json(400, {"error": f"Unknown role: {role_id}"})
                        return
                    skill_ids = [str(x) for x in (body.get("skills") or [])]
                    unknown_skills = [sid for sid in skill_ids if app.skills.get(sid) is None]
                    if unknown_skills:
                        app.control.delete_task(tid)
                        self._send_json(400, {"error": f"Unknown skills: {unknown_skills}"})
                        return
                    allowlist = [str(x) for x in (body.get("tool_allowlist") or [])]
                    enterprise_id = str(body.get("enterprise_id", "")).strip()
                    if enterprise_id and app.store.fetchone(
                        "SELECT enterprise_id FROM enterprises WHERE enterprise_id = ?",
                        (enterprise_id,),
                    ) is None:
                        app.control.delete_task(tid)
                        self._send_json(400, {"error": f"Unknown enterprise: {enterprise_id}"})
                        return
                    with app.store.transaction() as conn:
                        conn.execute(
                            "UPDATE tasks SET role_id = ?, skills_json = ?, tool_allowlist_json = ?, "
                            "enterprise_id = ?, category = ?, updated_at = ? WHERE task_id = ?",
                            (
                                role_id,
                                json.dumps(skill_ids, ensure_ascii=False),
                                json.dumps(allowlist, ensure_ascii=False),
                                enterprise_id,
                                str(body.get("category", "")),
                                utc_now_iso(),
                                tid,
                            ),
                        )
                    if body.get("import_ieasm"):
                        ie = app.collab.submit(
                            CollabTaskRequest(
                                task_id=tid,
                                system_name="ieasm",
                                operation="export_exposure",
                                payload={"org": "corp"},
                                scope_policy=scope,
                                parent_scope=scope,
                                idempotency_key=f"api_ieasm_{tid}",
                            )
                        )
                        app.assets.import_external_batch(
                            IEASMAdapter.to_asset_observations(ie.result),
                            task_id=tid,
                            source_version=ie.result.get("source_version", "v1"),
                        )
                    job_id = ""
                    if body.get("auto_run"):
                        job_id = server_ref._run_task_async(
                            tid,
                            harness_name=str(body.get("harness", app.active_harness_name)),
                            max_rounds=int(body.get("max_rounds", 6)),
                        )
                    self._send_json(
                        201,
                        {"task_id": tid, "name": name, "status": task["status"], "job_id": job_id},
                    )
                    return

                if path == "/api/tasks/demo-run":
                    harness_name = str(body.get("harness", app.active_harness_name))
                    res = server_ref._run_demo_task_async(harness_name=harness_name)
                    self._send_json(201, res)
                    return

                if path.startswith("/api/tasks/") and path.endswith("/run"):
                    task_id = path[len("/api/tasks/") : -len("/run")].strip("/")
                    if app.control.get_task(task_id) is None:
                        self._send_json(404, {"error": f"Unknown task: {task_id}"})
                        return
                    jid = server_ref._run_task_async(
                        task_id,
                        harness_name=str(body.get("harness", app.active_harness_name)),
                        max_rounds=int(body.get("max_rounds", 6)),
                    )
                    self._send_json(202, {"task_id": task_id, "job_id": jid, "status": "running"})
                    return

                if path.startswith("/api/tasks/") and path.endswith("/steer"):
                    task_id = path[len("/api/tasks/") : -len("/steer")].strip("/")
                    hint = str(body.get("hint_text", "")).strip()
                    if not hint:
                        self._send_json(400, {"error": "hint_text is required"})
                        return
                    rec = app.control.steer(
                        task_id=task_id,
                        hint_text=hint,
                        author=str(body.get("author", "web_operator")),
                    )
                    self._send_json(200, rec)
                    return

                if path.startswith("/api/tasks/") and path.endswith("/stop"):
                    task_id = path[len("/api/tasks/") : -len("/stop")].strip("/")
                    reason = str(body.get("reason", "Stopped via REST API"))
                    res = app.control.request_stop(task_id, reason=reason, actor="web_operator")
                    self._send_json(
                        200,
                        {"task_id": task_id, "status": res["status"], "stop_reason": res["stop_reason"]},
                    )
                    return

                if path.startswith("/api/tasks/") and path.endswith("/actions"):
                    ok_p, user = self._require_perm("task:manage")
                    if not ok_p:
                        return
                    task_id = path[len("/api/tasks/") : -len("/actions")].strip("/")
                    t_obj = app.control.get_task(task_id)
                    if t_obj is None:
                        self._send_json(404, {"error": f"Unknown task: {task_id}"})
                        return
                    if t_obj["status"] == TaskStatus.PENDING.value:
                        app.control.set_task_status(task_id, TaskStatus.RUNNING, reason="Started via action submit", actor=(user or {}).get("username", "operator"))
                    from xterfusion.models import ActionProposal

                    proposal = ActionProposal(
                        task_id=task_id,
                        intent_id=str(body.get("intent_id", "api_intent")),
                        worker_id=str(body.get("worker_id", (user or {}).get("username", "api_operator"))),
                        tool_name=str(body.get("tool_name", "")),
                        target=str(body.get("target", "")),
                        port=int(body["port"]) if body.get("port") is not None else None,
                        params=dict(body.get("params") or {}),
                        rationale=str(body.get("rationale", "Controlled API action submission")),
                        expected_observation=str(body.get("expected_observation", "Observed response recorded in EvidenceStore")),
                        cleanup_plan=str(body.get("cleanup_plan", "")),
                        estimated_impact=str(body.get("estimated_impact", "low")),
                        idempotency_key=str(body.get("idempotency_key", new_id("idem"))),
                        timeout_sec=float(body.get("timeout_sec", 15.0)),
                    )
                    res = app.broker.submit(proposal)
                    self._send_json(
                        200,
                        {
                            "action_id": res.action_id,
                            "status": res.status.value,
                            "exit_code": res.exit_code,
                            "stdout": res.stdout,
                            "stderr": res.stderr,
                            "evidence_hash": res.evidence_hash,
                            "approval_id": res.approval_id,
                            "reason": res.reason,
                            "node_audit": res.node_audit,
                            "duration_ms": res.duration_ms,
                        },
                    )
                    return

                if path.startswith("/api/tasks/") and path.endswith("/findings"):
                    ok_p, user = self._require_perm("task:manage")
                    if not ok_p:
                        return
                    task_id = path[len("/api/tasks/") : -len("/findings")].strip("/")
                    if app.control.get_task(task_id) is None:
                        self._send_json(404, {"error": f"Unknown task: {task_id}"})
                        return
                    from xterfusion.models import EvidenceMeta, EvidenceStrength, ExplorationNodeType, NodeStatus

                    ev_hashes = list(body.get("evidence_hashes") or [])
                    fnode = app.exploration.add_node(
                        task_id=task_id,
                        node_type=ExplorationNodeType.FINDING,
                        title=str(body.get("title", "Candidate Finding")),
                        summary=str(body.get("summary", "")),
                        status=NodeStatus.CANDIDATE,
                        created_by=(user or {}).get("username", "red_operator"),
                        evidence=EvidenceMeta(
                            source=str(body.get("source", "red_team_drill")),
                            strength=EvidenceStrength(str(body.get("strength", "direct_observation"))),
                            confidence=float(body.get("confidence", 0.9)),
                            invalidation_conditions=str(body.get("invalidation_conditions", "Token revoked or patched")),
                            evidence_hashes=ev_hashes,
                        ),
                        payload=dict(body.get("payload") or body.get("metadata") or {}),
                    )
                    verification = None
                    if body.get("verify_now", True):
                        v_out = app.verifier.verify_finding(fnode.node_id)
                        verification = {
                            "verdict": v_out.verdict.value,
                            "reason": v_out.reason,
                            "verifier_session_id": v_out.verifier_session_id,
                            "evidence_hashes": v_out.evidence_hashes,
                        }
                    self._send_json(
                        201,
                        {
                            "node_id": fnode.node_id,
                            "title": fnode.title,
                            "verification": verification,
                        },
                    )
                    return

                if path == "/api/auth/login":
                    username = str(body.get("username", "")).strip()
                    password = str(body.get("password", ""))
                    sess = app.auth.authenticate(username, password)
                    if sess is None:
                        self._send_json(401, {"error": "Invalid username or password"})
                        return
                    self._send_json(200, sess)
                    return

                if path == "/api/auth/logout":
                    auth_hdr = str(self.headers.get("Authorization", "") or "").strip()
                    tok = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else str(body.get("token", ""))
                    app.auth.logout(tok)
                    self._send_json(200, {"logged_out": True})
                    return

                if path == "/api/campaigns":
                    ok_p, user = self._require_perm("campaign:manage")
                    if not ok_p:
                        return
                    name = str(body.get("name", "")).strip() or "企业红队多阶段演练战役"
                    camp = app.campaigns.create_campaign(
                        name=name,
                        description=str(body.get("description", "")),
                        enterprise_id=str(body.get("enterprise_id", "ent_acme_corp")),
                        zone_scopes=body.get("zone_scopes") if isinstance(body.get("zone_scopes"), dict) else None,
                        task_ids=body.get("task_ids") if isinstance(body.get("task_ids"), list) else [],
                        blue_telemetry_enabled=bool(body.get("blue_telemetry_enabled", False)),
                        created_by=(user or {}).get("username", "director"),
                    )
                    self._send_json(201, camp)
                    return

                if path.startswith("/api/campaigns/") and path.endswith("/attach-task"):
                    cid = path[len("/api/campaigns/") : -len("/attach-task")].strip("/")
                    tid = str(body.get("task_id", "")).strip()
                    if not tid:
                        self._send_json(400, {"error": "task_id is required"})
                        return
                    try:
                        camp = app.campaigns.attach_task(cid, tid)
                        self._send_json(200, camp)
                    except ValueError as exc:
                        self._send_json(404, {"error": str(exc)})
                    return

                if path.startswith("/api/campaigns/") and path.endswith("/stage-gates"):
                    cid = path[len("/api/campaigns/") : -len("/stage-gates")].strip("/")
                    user = self._current_user()
                    try:
                        gate = app.campaigns.request_stage_gate(
                            campaign_id=cid,
                            target_stage=str(body.get("target_stage", "stage_3_internal_pivot")),
                            target_zone=str(body.get("target_zone", "intranet_app")),
                            unlock_cidrs=list(body.get("unlock_cidrs") or []),
                            unlock_hosts=list(body.get("unlock_hosts") or []),
                            unlock_ports=[int(p) for p in (body.get("unlock_ports") or [])],
                            pivot_node_id=str(body.get("pivot_node_id", "")),
                            foothold_evidence_hashes=list(body.get("evidence_hashes") or []),
                            rationale=str(body.get("rationale", "")),
                            requested_by=(user or {}).get("username", "red_operator"),
                        )
                        self._send_json(201, gate)
                    except ValueError as exc:
                        self._send_json(404, {"error": str(exc)})
                    return

                if path.startswith("/api/stage-gates/") and path.endswith("/decide"):
                    ok_p, user = self._require_perm("stage_gate:approve")
                    if not ok_p:
                        return
                    gid = path[len("/api/stage-gates/") : -len("/decide")].strip("/")
                    try:
                        approve_flag = bool(body.get("approve", False))
                        gate = app.campaigns.decide_stage_gate(
                            gate_id=gid,
                            approve=approve_flag,
                            decided_by=(user or {}).get("username", str(body.get("decided_by", "safety_officer"))),
                            note=str(body.get("note", "")),
                        )
                        resumed_jobs: list[dict[str, str]] = []
                        if approve_flag and bool(body.get("auto_resume", True)):
                            camp = app.campaigns.get_campaign(gate["campaign_id"])
                            if camp:
                                for tid in camp.get("task_ids", []):
                                    t_row = app.control.get_task(tid)
                                    if not t_row:
                                        continue
                                    pending_todos = app.store.fetchall(
                                        "SELECT todo_id, intent_template_json FROM planner_todos WHERE task_id = ? AND status = 'pending'",
                                        (tid,),
                                    )
                                    has_stage_todo = any(
                                        "intranet_pivot" in (r["intent_template_json"] or "")
                                        or "core_objective_proof" in (r["intent_template_json"] or "")
                                        for r in pending_todos
                                    )
                                    if t_row["status"] == TaskStatus.PAUSED.value and has_stage_todo:
                                        jid = server_ref._run_task_async(
                                            tid,
                                            harness_name=str(body.get("harness") or app.active_harness_name),
                                            max_rounds=int(body.get("max_rounds", 4)),
                                        )
                                        resumed_jobs.append({"task_id": tid, "job_id": jid})
                        out_gate = dict(gate)
                        out_gate["resumed_jobs"] = resumed_jobs
                        self._send_json(200, out_gate)
                    except ValueError as exc:
                        self._send_json(404, {"error": str(exc)})
                    return

                if path.startswith("/api/campaigns/") and path.endswith("/blue-alerts"):
                    cid = path[len("/api/campaigns/") : -len("/blue-alerts")].strip("/")
                    try:
                        res = app.campaigns.ingest_blue_alert(cid, body)
                        self._send_json(201, res)
                    except PermissionError as exc:
                        self._send_json(403, {"error": str(exc)})
                    except ValueError as exc:
                        self._send_json(404, {"error": str(exc)})
                    return

                if path == "/api/nodes":
                    ok_p, _ = self._require_perm("node:manage")
                    if not ok_p:
                        return
                    nid = str(body.get("node_id", "")).strip() or new_id("node")
                    ep = str(body.get("endpoint_url", "")).strip()
                    if not ep:
                        self._send_json(400, {"error": "endpoint_url is required"})
                        return
                    node = app.channel_router.register_node(
                        node_id=nid,
                        name=str(body.get("name", nid)),
                        network_zone=str(body.get("network_zone", "intranet_app")),
                        endpoint_url=ep,
                        shared_secret=str(body.get("shared_secret", "xterfusion-node-secret")),
                        allowed_cidrs=list(body.get("allowed_cidrs") or []),
                    )
                    self._send_json(201, node)
                    return

                if path.startswith("/api/nodes/") and path.endswith("/heartbeat"):
                    nid = path[len("/api/nodes/") : -len("/heartbeat")].strip("/")
                    try:
                        self._send_json(200, app.channel_router.heartbeat_node(nid))
                    except ValueError as exc:
                        self._send_json(404, {"error": str(exc)})
                    return

                if path.startswith("/api/nodes/") and path.endswith("/freeze"):
                    ok_p, _ = self._require_perm("node:manage")
                    if not ok_p:
                        return
                    nid = path[len("/api/nodes/") : -len("/freeze")].strip("/")
                    try:
                        self._send_json(
                            200,
                            app.channel_router.freeze_node(nid, frozen=bool(body.get("frozen", True))),
                        )
                    except ValueError as exc:
                        self._send_json(404, {"error": str(exc)})
                    return

                if path == "/api/auth-profiles":
                    name = str(body.get("name", "")).strip()
                    sec = str(body.get("secret_value", "")).strip()
                    if not name or not sec:
                        self._send_json(400, {"error": "name and secret_value are required"})
                        return
                    pid = new_id("authp")
                    masked = f"{sec[:4]}...{sec[-3:]}" if len(sec) > 8 else "***"
                    with app.store.transaction() as conn:
                        conn.execute(
                            """
                            INSERT INTO auth_profiles
                            (profile_id, name, task_id, target_pattern, auth_type, header_name,
                             secret_value, masked_preview, source_evidence_hash, created_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                pid,
                                name,
                                str(body.get("task_id", "")),
                                str(body.get("target_pattern", "*")),
                                str(body.get("auth_type", "bearer")).lower(),
                                str(body.get("header_name", "Authorization")),
                                sec,
                                masked,
                                str(body.get("source_evidence_hash", "")),
                                utc_now_iso(),
                            ),
                        )
                    self._send_json(201, {"profile_id": pid, "name": name, "masked_preview": masked})
                    return

                if path.startswith("/api/approvals/") and path.endswith("/decide"):
                    ok_p, user = self._require_perm("approval:decide")
                    if not ok_p:
                        return
                    aid = path[len("/api/approvals/") : -len("/decide")].strip("/")
                    approve = bool(body.get("approve", False))
                    decided_by = (user or {}).get("username", str(body.get("decided_by", "web_operator")))
                    note = str(body.get("note", ""))
                    mode = str(body.get("mode", "")).strip()
                    edited_params = body.get("edited_params") if isinstance(body.get("edited_params"), dict) else None
                    try:
                        dec = app.control.decide_approval(
                            aid,
                            approve=approve,
                            decided_by=decided_by,
                            note=note,
                            mode=mode,
                            edited_params=edited_params,
                        )
                        action_res = app.broker.resume_approved_action(dec["action_id"])
                        self._send_json(
                            200,
                            {
                                "approval": dec,
                                "action_status": action_res.status.value,
                                "evidence_hash": action_res.evidence_hash,
                                "reason": action_res.reason,
                            },
                        )
                    except ValueError as exc:
                        self._send_json(404, {"error": str(exc)})
                    return

                if path == "/api/tool-adapters/probe":
                    ok_p, _ = self._require_perm("adapter:manage")
                    if not ok_p:
                        return
                    names = body.get("names") or []
                    if not isinstance(names, list) or not names:
                        rows = list_adapter_rows(app.store)
                        names = [
                            str(r["adapter_name"]) for r in rows if r.get("available") is None
                        ][:20]
                    results: dict[str, Any] = {}
                    for name in names[:40]:
                        spec = app.adapter_catalog.get(str(name))
                        if spec is None:
                            results[str(name)] = {"available": False, "error": "unknown adapter"}
                            continue
                        probe = app.pentest_channel.probe_binary(
                            spec.binary, list(spec.availability.version_args)
                        )
                        record_probe(
                            app.store,
                            spec.name,
                            available=bool(probe.get("available")),
                            version=str(probe.get("version", "")),
                            error=str(probe.get("error", "")),
                        )
                        results[spec.name] = probe
                    self._send_json(200, {"probed": len(results), "results": results})
                    return

                if path.startswith("/api/async-jobs/") and path.endswith("/cancel"):
                    ok_p, _ = self._require_perm("task:manage")
                    if not ok_p:
                        return
                    job_id = path[len("/api/async-jobs/") : -len("/cancel")].strip("/")
                    self._send_json(200, app.jobs.cancel(job_id))
                    return

                if path == "/api/skills/reload":
                    ok_p, _ = self._require_perm("kb:manage")
                    if not ok_p:
                        return
                    count = app.skills.reload()
                    self._send_json(200, {"reloaded": count, "errors": list(app.skills.errors)})
                    return

                if path == "/api/roles":
                    ok_p, _ = self._require_perm("kb:manage")
                    if not ok_p:
                        return
                    try:
                        created = app.roles.create(body)
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    self._send_json(201, created)
                    return

                if path == "/api/asset-sources":
                    ok_p, _ = self._require_perm("resource:manage")
                    if not ok_p:
                        return
                    source = app.asset_import.add_source(
                        source_id=str(body.get("source_id", "")),
                        kind=str(body.get("kind", "manual")),
                        name=str(body.get("name", "")),
                        config=dict(body.get("config") or {}),
                        enabled=bool(body.get("enabled", True)),
                    )
                    self._send_json(201, source)
                    return

                if path == "/api/assets/import":
                    ok_p, _ = self._require_perm("resource:manage")
                    if not ok_p:
                        return
                    try:
                        if body.get("path"):
                            result = app.asset_import.import_file(
                                str(body["path"]),
                                task_id=str(body.get("task_id", "")),
                                source=str(body.get("source", "manual")),
                            )
                        else:
                            result = app.asset_import.import_text(
                                str(body.get("text", "")),
                                fmt=str(body.get("format", "csv")),
                                task_id=str(body.get("task_id", "")),
                                source=str(body.get("source", "manual")),
                            )
                    except Exception as exc:  # noqa: BLE001
                        self._send_json(400, {"error": f"{type(exc).__name__}: {exc}"})
                        return
                    self._send_json(201, result)
                    return

                if path == "/api/assets/sync/scopesentry":
                    ok_p, _ = self._require_perm("resource:manage")
                    if not ok_p:
                        return
                    try:
                        result = app.sync_scopesentry(
                            project_id=str(body.get("project_id", "")),
                            types=list(body.get("types") or []),
                            limit=int(body.get("limit", 5000) or 5000),
                        )
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    except Exception as exc:  # noqa: BLE001
                        self._send_json(502, {"error": f"{type(exc).__name__}: {exc}"})
                        return
                    self._send_json(200, result)
                    return

                if path == "/api/assets/enrich":
                    ok_p, _ = self._require_perm("resource:manage")
                    if not ok_p:
                        return
                    scope_dict = body.get("scope")
                    if scope_dict:
                        from xterfusion.models import ScopePolicy as _ScopePolicy

                        app.enrich.set_scope(_ScopePolicy.from_dict(scope_dict))
                    asset_id = str(body.get("asset_id", "")).strip()
                    if not asset_id and body.get("host"):
                        found = app.assets.find_by_canonical_key(str(body["host"]).strip().lower())
                        asset_id = found.asset_id if found is not None else ""
                    if not asset_id:
                        self._send_json(400, {"error": "asset_id or host is required"})
                        return
                    try:
                        app.enrich.start()
                        accepted = app.enrich.submit(asset_id, kind=str(body.get("kind", "auto")))
                    except Exception as exc:  # noqa: BLE001
                        self._send_json(400, {"error": f"{type(exc).__name__}: {exc}"})
                        return
                    self._send_json(202, {"asset_id": asset_id, "accepted": accepted, **app.enrich.stats()})
                    return

                if path == "/api/notify/channels":
                    ok_p, _ = self._require_perm("notify:manage")
                    if not ok_p:
                        return
                    try:
                        channel = app.notify.add_channel(
                            kind=str(body.get("kind", "")),
                            name=str(body.get("name", "")),
                            config=dict(body.get("config") or {}),
                            enabled=bool(body.get("enabled", True)),
                            min_severity=str(body.get("min_severity", "info")),
                            event_filter=list(body.get("event_filter") or []),
                            rate_per_min=int(body.get("rate_per_min", 0) or 0),
                            digest=bool(body.get("digest", False)),
                        )
                    except Exception as exc:  # noqa: BLE001
                        self._send_json(400, {"error": f"{type(exc).__name__}: {exc}"})
                        return
                    self._send_json(201, channel)
                    return

                if path.startswith("/api/notify/channels/") and path.endswith("/test"):
                    ok_p, _ = self._require_perm("notify:manage")
                    if not ok_p:
                        return
                    cid = path[len("/api/notify/channels/") : -len("/test")].strip("/")
                    self._send_json(200, app.notify.test_channel(cid))
                    return

                if path == "/api/osint/keys":
                    ok_p, _ = self._require_perm("kb:manage")
                    if not ok_p:
                        return
                    from xterfusion.execution.osint_tools import set_api_key

                    provider = str(body.get("provider", "")).strip().lower()
                    value = str(body.get("key", "") or body.get("value", ""))
                    if not provider or not value:
                        self._send_json(400, {"error": "provider and key are required"})
                        return
                    try:
                        masked = set_api_key(
                            app.store, provider, value, rpm=int(body.get("rpm", 30) or 30)
                        )
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    self._send_json(200, {"provider": provider, "masked": masked})
                    return

                if path == "/api/knowledge/ingest":
                    ok_p, _ = self._require_perm("kb:manage")
                    if not ok_p:
                        return
                    try:
                        if body.get("path"):
                            result = app.kb.ingest_path(str(body["path"]), allow_outside_root=True)
                        else:
                            result = app.kb.ingest_text(
                                title=str(body.get("title", "")).strip() or "Untitled",
                                text=str(body.get("text", "")),
                                category=str(body.get("category", "")),
                                tags=list(body.get("tags") or []),
                            )
                    except Exception as exc:  # noqa: BLE001
                        self._send_json(400, {"error": f"{type(exc).__name__}: {exc}"})
                        return
                    self._send_json(201, result)
                    return

                if path == "/api/knowledge/reindex":
                    ok_p, _ = self._require_perm("kb:manage")
                    if not ok_p:
                        return
                    self._send_json(200, app.kb.reindex())
                    return

                if path.startswith("/api/cleanup/") and path.endswith("/record"):
                    ok_p, _ = self._require_perm("resource:manage")
                    if not ok_p:
                        return
                    cleanup_id = path[len("/api/cleanup/") : -len("/record")].strip("/")
                    row = app.cleanup.record(
                        cleanup_id,
                        str(body.get("note", "")),
                        evidence_hash=str(body.get("evidence_hash", "")),
                        actor="operator",
                    )
                    self._send_json(200 if row else 404, row or {"error": "unknown cleanup_id"})
                    return

                if path.startswith("/api/cleanup/") and path.endswith("/waive"):
                    ok_p, _ = self._require_perm("approval:decide")
                    if not ok_p:
                        return
                    cleanup_id = path[len("/api/cleanup/") : -len("/waive")].strip("/")
                    row = app.cleanup.waive(
                        cleanup_id, str(body.get("reason", "")), actor="operator"
                    )
                    self._send_json(200 if row else 404, row or {"error": "unknown cleanup_id"})
                    return

                if path == "/api/task-templates":
                    ok_p, _ = self._require_perm("task:manage")
                    if not ok_p:
                        return
                    try:
                        created_template = app.templates.create_template(
                            name=str(body.get("name", "")),
                            goal=str(body.get("goal", "")),
                            description=str(body.get("description", "")),
                            scope=body.get("scope") or {},
                            role_id=str(body.get("role_id", "")),
                            skills=body.get("skills") or [],
                            tool_allowlist=body.get("tool_allowlist") or [],
                            budget=body.get("budget") or {},
                            category=str(body.get("category", "")),
                            tags=body.get("tags") or [],
                            enabled=bool(body.get("enabled", True)),
                        )
                    except Exception as exc:  # noqa: BLE001
                        self._send_json(400, {"error": f"{type(exc).__name__}: {exc}"})
                        return
                    self._send_json(201, created_template)
                    return

                if path == "/api/task-categories":
                    ok_p, _ = self._require_perm("task:manage")
                    if not ok_p:
                        return
                    try:
                        created_category = app.templates.create_category(str(body.get("name", "")))
                    except Exception as exc:  # noqa: BLE001
                        self._send_json(400, {"error": f"{type(exc).__name__}: {exc}"})
                        return
                    self._send_json(201, created_category)
                    return

                if path == "/api/triggers":
                    ok_p, _ = self._require_perm("trigger:manage")
                    if not ok_p:
                        return
                    try:
                        created_trigger = app.triggers.create_trigger(
                            name=str(body.get("name", "")),
                            kind=str(body.get("kind", "cron")),
                            expr=str(body.get("expr", "")),
                            template_id=str(body.get("template_id", "")),
                            agent_id=str(body.get("agent_id", "")),
                            enabled=bool(body.get("enabled", True)),
                        )
                    except Exception as exc:  # noqa: BLE001
                        self._send_json(400, {"error": f"{type(exc).__name__}: {exc}"})
                        return
                    self._send_json(201, created_trigger)
                    return

                if path.startswith("/api/triggers/webhook/"):
                    token = path[len("/api/triggers/webhook/") :].strip("/")
                    payload = body if isinstance(body, dict) else {}
                    result = app.triggers.fire_webhook(token, payload)
                    self._send_json(200 if result.get("found") else 404, result)
                    return

                if path.startswith("/api/triggers/") and path.endswith("/run"):
                    ok_p, _ = self._require_perm("trigger:manage")
                    if not ok_p:
                        return
                    trigger_id = path[len("/api/triggers/") : -len("/run")].strip("/")
                    self._send_json(200, app.triggers.fire_trigger(trigger_id))
                    return

                if path.startswith("/api/findings/") and path.endswith("/retests"):
                    ok_p, _ = self._require_perm("task:manage")
                    if not ok_p:
                        return
                    finding_id = path[len("/api/findings/") : -len("/retests")].strip("/")
                    try:
                        retest = app.retests.create(
                            finding_id,
                            requested_by=str(body.get("requested_by", "operator")),
                            note=str(body.get("note", "")),
                        )
                        if body.get("run_now", True):
                            retest = app.retests.run(retest["retest_id"])
                    except Exception as exc:  # noqa: BLE001
                        self._send_json(400, {"error": f"{type(exc).__name__}: {exc}"})
                        return
                    self._send_json(201, retest)
                    return

                if path.startswith("/api/retests/") and path.endswith("/run"):
                    ok_p, _ = self._require_perm("task:manage")
                    if not ok_p:
                        return
                    retest_id = path[len("/api/retests/") : -len("/run")].strip("/")
                    self._send_json(200, app.retests.run(retest_id))
                    return

                if path.startswith("/api/retests/") and path.endswith("/stop"):
                    ok_p, _ = self._require_perm("task:manage")
                    if not ok_p:
                        return
                    retest_id = path[len("/api/retests/") : -len("/stop")].strip("/")
                    self._send_json(200, app.retests.stop(retest_id))
                    return

                if path.startswith("/api/tasks/") and path.endswith("/side-question"):
                    ok_p, _ = self._require_perm("task:manage")
                    if not ok_p:
                        return
                    task_id = path[len("/api/tasks/") : -len("/side-question")].strip("/")
                    result = app.side_questions.ask(
                        task_id,
                        str(body.get("question", "")),
                        context=body.get("context") or "",
                        parent_kind=str(body.get("parent_kind", "task")),
                    )
                    self._send_json(
                        200 if result.get("status") in ("completed", "success") else 502, result
                    )
                    return

                if path == "/api/llm/records/prune":
                    ok_p, _ = self._require_perm("resource:manage")
                    if not ok_p:
                        return
                    self._send_json(200, {"pruned": app.llm_recorder.prune()})
                    return

                if path == "/api/mcp/servers":
                    ok_p, _ = self._require_perm("mcp:manage")
                    if not ok_p:
                        return
                    try:
                        created = app.mcp.add_server(
                            name=body.get("name", ""),
                            transport=body.get("transport", "stdio"),
                            command=body.get("command", ""),
                            args=body.get("args") or [],
                            env=body.get("env") or {},
                            url=body.get("url", ""),
                            headers=body.get("headers") or {},
                            description=body.get("description", ""),
                            enabled=bool(body.get("enabled", True)),
                            network=bool(body.get("network", False)),
                            tls_insecure=bool(body.get("tls_insecure", False)),
                            timeout_sec=body.get("timeout_sec"),
                            risk_level=body.get("risk_level", "high"),
                            default_decision=body.get("default_decision", "ask"),
                            scope_param_names=body.get("scope_param_names"),
                        )
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    discover_error = ""
                    if body.get("discover", True):
                        try:
                            created["discovery"] = app.mcp.discover(created["server_id"])
                        except Exception as exc:  # noqa: BLE001
                            discover_error = f"{type(exc).__name__}: {exc}"[:500]
                    self._send_json(201, {"server": created, "discover_error": discover_error})
                    return

                if path.startswith("/api/mcp/servers/") and path.endswith(("/test", "/refresh")):
                    ok_p, _ = self._require_perm("mcp:manage")
                    if not ok_p:
                        return
                    suffix = "/test" if path.endswith("/test") else "/refresh"
                    sid = path[len("/api/mcp/servers/") : -len(suffix)].strip("/")
                    try:
                        result = app.mcp.test_server(sid) if suffix == "/test" else app.mcp.discover(sid)
                    except ValueError as exc:
                        self._send_json(404, {"error": str(exc)})
                        return
                    except Exception as exc:  # noqa: BLE001
                        self._send_json(502, {"error": f"{type(exc).__name__}: {exc}"[:800]})
                        return
                    self._send_json(200, result)
                    return

                if path == "/api/rules":
                    name = str(body.get("name", "")).strip()
                    reason = str(body.get("reason", "")).strip() or name
                    if not name:
                        self._send_json(400, {"error": "name is required"})
                        return
                    try:
                        decision = ApprovalDecision(str(body.get("decision", "ask")).lower())
                    except ValueError:
                        self._send_json(400, {"error": "decision must be allow, deny, or ask"})
                        return
                    rid = app.approval.add_rule(
                        name=name,
                        decision=decision,
                        reason=reason,
                        match_tool=str(body.get("match_tool", "*")),
                        match_target_pattern=str(body.get("match_target_pattern", "*")),
                        match_param_regex=str(body.get("match_param_regex", "")),
                        priority=int(body.get("priority", 50)),
                        target_field=str(body.get("target_field", "input_content")),
                        match_type=str(body.get("match_type", "regex")),
                        scope_filter=str(body.get("scope_filter", "global")),
                    )
                    self._send_json(201, {"rule_id": rid})
                    return

                if path == "/api/scripts":
                    tid = str(body.get("task_id", "")).strip() or "global_manual"
                    script_path = str(body.get("script_path", "")).strip()
                    language = str(body.get("language", "python")).strip().lower()
                    content = str(body.get("content", ""))
                    rationale = str(body.get("rationale", "Operator managed script commit")).strip()
                    if not script_path or not content.strip():
                        self._send_json(400, {"error": "script_path and content are required"})
                        return
                    try:
                        res = app.script_vcs.write_and_commit_script(
                            task_id=tid,
                            worker_id=str(body.get("worker_id", "web_operator")),
                            intent_id=str(body.get("intent_id", "manual_script")),
                            script_path=script_path,
                            language=language,
                            content=content,
                            rationale=rationale,
                            expected_observation=str(body.get("expected_observation", "")),
                            cleanup_plan=str(body.get("cleanup_plan", "")),
                        )
                        self._send_json(201, res.to_dict())
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                    return

                if path == "/api/system/emergency-stop":
                    ok_p, _ = self._require_perm("emergency:stop")
                    if not ok_p:
                        return
                    active = bool(body.get("active", True))
                    res = app.resource_governor.emergency_stop_all(
                        app.control,
                        proxy=app.proxy,
                        channel_router=app.channel_router,
                        active=active,
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/asset-acl":
                    pattern = str(body.get("target_pattern", "")).strip()
                    reason = str(body.get("reason", "")).strip()
                    if not pattern or not reason:
                        self._send_json(400, {"error": "target_pattern and reason are required"})
                        return
                    try:
                        decision = ApprovalDecision(str(body.get("decision", "ask")).lower())
                    except ValueError:
                        self._send_json(400, {"error": "decision must be allow, deny, or ask"})
                        return
                    acl_id = app.approval.set_asset_acl(pattern, decision, reason)
                    self._send_json(201, {"acl_id": acl_id})
                    return

                if path.startswith("/api/collab/jobs/") and path.endswith("/reconcile"):
                    job_id = path[len("/api/collab/jobs/") : -len("/reconcile")].strip("/")
                    try:
                        rec = app.collab.poll_and_reconcile(job_id)
                        self._send_json(200, rec)
                    except ValueError as exc:
                        self._send_json(404, {"error": str(exc)})
                    return

                if path == "/api/benchmarks/run":
                    suite = str(body.get("suite", "m0")).lower()
                    harness_name = str(body.get("harness", app.active_harness_name))
                    if suite not in ("m0", "m1", "smoke"):
                        self._send_json(400, {"error": "suite must be m0, m1, or smoke"})
                        return
                    jid = server_ref._run_benchmark_async(suite, harness_name=harness_name)
                    self._send_json(202, {"job_id": jid, "suite": suite, "status": "running"})
                    return

                if path == "/api/tsecbench/config":
                    self._send_json(200, app.tsecbench_settings.update(body))
                    return

                if path == "/api/tsecbench/preflight":
                    settings = app.tsecbench_settings.resolve()
                    if not settings.configured:
                        self._send_json(
                            400,
                            {"ok": False, "error": "TSecBench is not configured (base_url/BENCHMARK_TOKEN)."},
                        )
                        return
                    client = TSecBenchPlatformClient.from_settings(settings)
                    try:
                        result = client.preflight_vpn()
                    except TSecBenchVpnPreflightError as exc:
                        self._send_json(502, exc.to_dict())
                        return
                    self._send_json(200, result)
                    return

                if path == "/api/tsecbench/run":
                    settings = app.tsecbench_settings.resolve()
                    if not settings.enabled:
                        self._send_json(
                            400,
                            {
                                "error": (
                                    "TSecBench connector is disabled. Save enabled=true or set "
                                    "BENCHMARK_BASE_URL + BENCHMARK_TOKEN in the environment."
                                )
                            },
                        )
                        return
                    if not server_ref._tsecbench_lock.acquire(blocking=False):
                        self._send_json(
                            409, {"error": "A TSecBench run is already active in this process."}
                        )
                        return
                    run_id = (
                        str(body.get("resume_run_id") or "").strip()
                        or new_id("tsbrun")
                    )
                    try:
                        client = TSecBenchPlatformClient.from_settings(settings)
                        options = dict(body)
                        jid = server_ref._run_tsecbench_async(options, run_id, client, settings)
                    except Exception as exc:  # noqa: BLE001 - release lock on startup failure
                        try:
                            server_ref._tsecbench_lock.release()
                        except RuntimeError:
                            pass
                        self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
                        return
                    self._send_json(
                        202, {"run_id": run_id, "job_id": jid, "status": "running"}
                    )
                    return

                if path == "/api/tsecbench/cleanup":
                    if server_ref._tsecbench_lock.locked():
                        self._send_json(
                            409,
                            {"error": "Cannot cleanup while a TSecBench run is active in this process."},
                        )
                        return
                    settings = app.tsecbench_settings.resolve()
                    if not settings.enabled:
                        self._send_json(400, {"error": "TSecBench connector is disabled."})
                        return
                    client = TSecBenchPlatformClient.from_settings(settings)
                    try:
                        client.preflight_vpn()
                        wanted = body.get("challenges") or body.get("challenge_codes") or []
                        if isinstance(wanted, str):
                            wanted = [x.strip() for x in wanted.split(",") if x.strip()]
                        if not isinstance(wanted, list) or not wanted:
                            wanted = [
                                c.unique_code
                                for c in client.list_challenges()
                                if c.container_status != "stopped"
                            ]
                        results = []
                        for code in [str(x) for x in wanted]:
                            try:
                                res = client.close_challenge(code)
                                results.append({"unique_code": code, "closed": res.closed})
                            except TSecBenchError as exc:
                                results.append(
                                    {"unique_code": code, "closed": False, "error": exc.to_dict()}
                                )
                    except TSecBenchVpnPreflightError as exc:
                        self._send_json(502, exc.to_dict())
                        return
                    except (TSecBenchAuthError, TSecBenchStateError) as exc:
                        self._send_json(502, {"error": exc.to_dict()})
                        return
                    except TSecBenchError as exc:
                        self._send_json(502, {"error": exc.to_dict()})
                        return
                    self._send_json(200, {"closed": results})
                    return

                if path == "/api/ctf/tasks":
                    name = str(body.get("name", "")).strip() or "CTF Challenge"
                    description = str(body.get("description") or body.get("raw_goal") or "").strip()
                    attachments = body.get("attachments") if isinstance(body.get("attachments"), list) else []
                    conn_info = str(body.get("connection_info", "")).strip()
                    if not description and not attachments and not conn_info:
                        self._send_json(400, {"error": "Provide at least description, attachments, or connection_info"})
                        return
                    res = server_ref._create_ctf_task(
                        name=name,
                        description=description,
                        category=str(body.get("category", "auto")),
                        connection_info=conn_info,
                        flag_regex=str(body.get("flag_regex") or DEFAULT_CTF_FLAG_REGEX),
                        expected_flag_sha256=str(body.get("expected_flag_sha256", "")),
                        attachments=attachments,
                        hints=body.get("hints") if isinstance(body.get("hints"), list) else [],
                        remote_challenge_id=str(body.get("remote_challenge_id", "")),
                        harness_name=str(body.get("harness", app.active_harness_name)),
                        auto_run=bool(body.get("auto_run", True)),
                        max_rounds=int(body.get("max_rounds", 6)),
                    )
                    self._send_json(201, res)
                    return

                if path == "/api/ctf/import":
                    raw_dir = str(body.get("directory") or body.get("path") or "").strip()
                    if not raw_dir:
                        self._send_json(400, {"error": "directory is required"})
                        return
                    cand_dir = Path(raw_dir)
                    if not cand_dir.is_absolute():
                        cand_dir = (server_ref.repo_root / cand_dir).resolve()
                    try:
                        spec = app.ctf_importer.load_from_directory(cand_dir)
                    except FileNotFoundError as exc:
                        self._send_json(404, {"error": str(exc)})
                        return
                    conn_info = str(body.get("connection_info") or spec.connection_info or "").strip()
                    expected_sha = spec.expected_flag_sha256
                    container_info: dict[str, Any] = {}
                    if bool(body.get("start_container", False)) and spec.has_compose:
                        runner = CtfContainerRunner()
                        container_info = runner.start_challenge_container(
                            spec, dynamic_flag=str(body.get("dynamic_flag", ""))
                        )
                        if not container_info.get("started"):
                            self._send_json(502, {"error": container_info.get("error", "Failed to start challenge container")})
                            return
                        conn_info = str(container_info.get("connection_info", conn_info))
                        expected_sha = str(container_info.get("expected_flag_sha256", expected_sha))

                    attach_items = [{"filename": f.name, "source_path": str(f)} for f in spec.files]
                    res = server_ref._create_ctf_task(
                        name=str(body.get("name") or spec.name),
                        description=spec.description,
                        category=str(body.get("category") or spec.category),
                        connection_info=conn_info,
                        flag_regex=str(body.get("flag_regex") or spec.flag_regex),
                        expected_flag_sha256=expected_sha,
                        attachments=attach_items,
                        hints=spec.hints,
                        harness_name=str(body.get("harness", app.active_harness_name)),
                        auto_run=bool(body.get("auto_run", True)),
                        max_rounds=int(body.get("max_rounds", 6)),
                    )
                    res["spec"] = spec.to_public_dict()
                    if container_info:
                        res["container"] = container_info
                    self._send_json(201, res)
                    return

                if path == "/api/ctf/platform/sync":
                    try:
                        challenges = app.ctf_platform.fetch_remote_challenges()
                    except PermissionError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    except RuntimeError as exc:
                        self._send_json(502, {"error": str(exc)})
                        return
                    created_tasks: list[str] = []
                    if bool(body.get("auto_create_tasks", False)):
                        for ch in challenges[:20]:
                            c_res = server_ref._create_ctf_task(
                                name=f"[{str(ch['category']).upper()}] {ch['name']}",
                                description=str(ch.get("description", "")),
                                category=str(ch.get("category", "auto")),
                                connection_info=str(ch.get("connection_info", "")),
                                remote_challenge_id=str(ch.get("remote_challenge_id", "")),
                                auto_run=False,
                            )
                            created_tasks.append(c_res["task_id"])
                    self._send_json(
                        200,
                        {"challenges": challenges, "count": len(challenges), "created_task_ids": created_tasks},
                    )
                    return

                if path == "/api/ctf/platform/submit-flag":
                    task_id = str(body.get("task_id", "")).strip()
                    remote_cid = str(body.get("remote_challenge_id", "")).strip()
                    flag_val = str(body.get("flag", "")).strip()
                    finding_id = str(body.get("finding_id", "")).strip()
                    if not (task_id and remote_cid and flag_val and finding_id):
                        self._send_json(
                            400,
                            {"error": "task_id, remote_challenge_id, flag, and finding_id are all required"},
                        )
                        return
                    try:
                        sub_res = app.ctf_platform.submit_verified_flag(
                            task_id=task_id,
                            remote_challenge_id=remote_cid,
                            flag=flag_val,
                            finding_id=finding_id,
                        )
                        self._send_json(200, sub_res)
                    except PermissionError as exc:
                        self._send_json(403, {"error": str(exc)})
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                    except RuntimeError as exc:
                        self._send_json(502, {"error": str(exc)})
                    return

                if path == "/api/xbow/tasks":
                    raw_bids = body.get("benchmark_ids") or body.get("benchmark_id") or ""
                    if isinstance(raw_bids, str):
                        bids = [x.strip() for x in raw_bids.split(",") if x.strip()]
                    elif isinstance(raw_bids, list):
                        bids = [str(x).strip() for x in raw_bids if str(x).strip()]
                    else:
                        bids = []
                    if not bids:
                        self._send_json(400, {"error": "benchmark_id or benchmark_ids is required"})
                        return
                    harness_name = str(body.get("harness", "pi"))
                    max_rounds = int(body.get("max_rounds", 4))
                    launched = []
                    for bid in bids[:12]:
                        try:
                            launched.append(
                                server_ref._run_xbow_task_async(
                                    benchmark_id=bid,
                                    harness_name=harness_name,
                                    max_rounds=max_rounds,
                                )
                            )
                        except ValueError as exc:
                            self._send_json(404, {"error": str(exc)})
                            return
                    self._send_json(201, {"tasks": launched, "primary_task_id": launched[0]["task_id"]})
                    return

                if path == "/api/xbow/seed-report":
                    xbow_rep = server_ref.reports_dir / "xbow_validation_report.json"
                    seeded = XBOWRunner.seed_xbow_tasks_from_report(app, xbow_rep)
                    self._send_json(200, {"seeded_task_ids": seeded, "count": len(seeded)})
                    return

                if path == "/api/enterprises":
                    name = str(body.get("name", "")).strip()
                    if not name:
                        self._send_json(400, {"error": "name is required"})
                        return
                    code = str(body.get("code", name[:4].upper())).strip()
                    targets = body.get("targets") or []
                    if isinstance(targets, str):
                        targets = [x.strip() for x in targets.split(",") if x.strip()]
                    notes = str(body.get("notes", ""))
                    eid = new_id("ent")
                    now = utc_now_iso()
                    with app.store.transaction() as conn:
                        conn.execute(
                            """
                            INSERT INTO enterprises (enterprise_id, name, code, targets_json, notes, created_at, updated_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                            """,
                            (eid, name, code, json.dumps(targets, ensure_ascii=False), notes, now, now),
                        )
                    self._send_json(201, {"enterprise_id": eid, "name": name})
                    return

                if path == "/api/llm-profiles":
                    name = str(body.get("name", "")).strip()
                    model_id = str(body.get("model_id", "")).strip()
                    if not name or not model_id:
                        self._send_json(400, {"error": "name and model_id are required"})
                        return
                    pid = new_id("llm")
                    now = utc_now_iso()
                    raw_key = str(body.get("api_key", "")).strip()
                    masked = mask_api_key(raw_key)
                    provider_format = normalize_provider_format(
                        str(body.get("provider_format", "openai"))
                    )
                    make_active = bool(body.get("is_active") or body.get("activate"))
                    with app.store.transaction() as conn:
                        if make_active:
                            conn.execute("UPDATE llm_profiles SET is_active = 0")
                        conn.execute(
                            """
                            INSERT INTO llm_profiles
                            (profile_id, name, provider_format, model_id, base_url, proxy_url,
                             api_key, api_key_masked, rate_limit_rps, rate_limit_rpm, context_window_k,
                             thinking_mode, thinking_effort, is_active, created_at, updated_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                pid,
                                name,
                                provider_format,
                                model_id,
                                str(body.get("base_url", "")),
                                str(body.get("proxy_url", "")),
                                raw_key,
                                masked,
                                int(body.get("rate_limit_rps", 0)),
                                int(body.get("rate_limit_rpm", 0)),
                                int(body.get("context_window_k", 200)),
                                str(body.get("thinking_mode", "enabled")),
                                str(body.get("thinking_effort", "medium")),
                                1 if make_active else 0,
                                now,
                                now,
                            ),
                        )
                    runtime = app.reload_llm_runtime() if make_active else app.llm_status()
                    created = app.store.fetchone(
                        "SELECT * FROM llm_profiles WHERE profile_id = ?", (pid,)
                    )
                    self._send_json(
                        201,
                        {
                            "profile_id": pid,
                            "profile": llm_profile_public(app, created) if created else None,
                            "runtime": runtime,
                        },
                    )
                    return

                if path.startswith("/api/llm-profiles/") and path.endswith("/test"):
                    pid = path[len("/api/llm-profiles/") : -len("/test")].strip("/")
                    if app.store.fetchone(
                        "SELECT profile_id FROM llm_profiles WHERE profile_id = ?", (pid,)
                    ) is None:
                        self._send_json(404, {"error": f"LLM profile not found: {pid}"})
                        return
                    result = app.test_llm_profile(pid)
                    self._send_json(200 if result.get("ok") else 502, result)
                    return

                if path.startswith("/api/llm-profiles/") and path.endswith("/apply"):
                    pid = path[len("/api/llm-profiles/") : -len("/apply")].strip("/")
                    existing = app.store.fetchone(
                        "SELECT * FROM llm_profiles WHERE profile_id = ?", (pid,)
                    )
                    if existing is None:
                        self._send_json(404, {"error": f"LLM profile not found: {pid}"})
                        return
                    with app.store.transaction() as conn:
                        conn.execute("UPDATE llm_profiles SET is_active = 0")
                        conn.execute(
                            "UPDATE llm_profiles SET is_active = 1, updated_at = ? WHERE profile_id = ?",
                            (utc_now_iso(), pid),
                        )
                    runtime = app.reload_llm_runtime()
                    updated = app.store.fetchone(
                        "SELECT * FROM llm_profiles WHERE profile_id = ?", (pid,)
                    )
                    self._send_json(
                        200,
                        {
                            "profile": llm_profile_public(app, updated) if updated else None,
                            "runtime": runtime,
                        },
                    )
                    return

                if path == "/api/agents":
                    name = str(body.get("name", "")).strip()
                    if not name:
                        self._send_json(400, {"error": "name is required"})
                        return
                    try:
                        agent = app.agent_config.create_agent(
                            name=name,
                            slug=str(body.get("slug", "")),
                            description=str(body.get("description", "Custom penetration testing agent")),
                            system_prompt=str(
                                body.get(
                                    "system_prompt",
                                    "You are a specialized XterFusion security agent.",
                                )
                            ),
                            tools=body.get("tools") or [],
                        )
                    except ValueError as exc:
                        self._send_json(409, {"error": str(exc)})
                        return
                    app.store.record_audit(
                        task_id="global_system",
                        actor="web_console",
                        event_type="agent_config_created",
                        payload={"agent_id": agent["agent_id"], "slug": agent["slug"], "tools": agent["tools"]},
                    )
                    self._send_json(201, {"agent_id": agent["agent_id"], "slug": agent["slug"], "agent": agent})
                    return

                if path.startswith("/api/agents/") and path.endswith("/reset"):
                    aid = path[len("/api/agents/") : -len("/reset")].strip("/")
                    agent = app.agent_config.reset(aid)
                    if agent is None:
                        self._send_json(404, {"error": f"Builtin agent not found: {aid}"})
                        return
                    app.store.record_audit(
                        task_id="global_system",
                        actor="web_console",
                        event_type="agent_config_reset",
                        payload={"agent_id": aid, "slug": agent["slug"]},
                    )
                    self._send_json(200, {"agent": agent})
                    return

                if path == "/api/chat/sessions":
                    title = str(body.get("title", "新渗透研判对话")).strip() or "新渗透研判对话"
                    try:
                        created = app.chat.create_session(
                            title=title,
                            agent_slug=str(body.get("agent_slug", "mainagent")),
                            model_name=str(body.get("model_name", "")),
                            actor="web_console",
                        )
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    self._send_json(201, created)
                    return

                if path.startswith("/api/chat/sessions/") and path.endswith("/messages"):
                    sid = path[len("/api/chat/sessions/") : -len("/messages")].strip("/")
                    content_text = str(body.get("content", "")).strip()
                    if not content_text:
                        self._send_json(400, {"error": "content is required"})
                        return
                    try:
                        result = app.chat.send_message(sid, content_text, actor="web_console")
                    except ValueError as exc:
                        self._send_json(404, {"error": str(exc)})
                        return
                    self._send_json(200, result)
                    return

                self._send_json(404, {"error": f"Route not found: {path}"})

            def do_PATCH(self) -> None:  # noqa: N802
                path = urlparse(self.path).path
                body = self._read_json()

                if path.startswith("/api/campaigns/"):
                    cid = path[len("/api/campaigns/") :].strip("/")
                    updated = app.campaigns.update_campaign(cid, body)
                    if updated is None:
                        self._send_json(404, {"error": f"Campaign not found: {cid}"})
                        return
                    self._send_json(200, updated)
                    return

                if path.startswith("/api/rules/"):
                    rule_id = path[len("/api/rules/") :].strip("/")
                    updated = app.approval.update_rule(rule_id, body)
                    if updated is None:
                        self._send_json(404, {"error": f"Rule not found: {rule_id}"})
                        return
                    self._send_json(200, updated)
                    return

                if path.startswith("/api/tools/"):
                    tname = path[len("/api/tools/") :].strip("/")
                    updated = app.tool_registry.update_spec(tname, body)
                    if updated is None:
                        self._send_json(404, {"error": f"Tool spec not found: {tname}"})
                        return
                    if tname.startswith("mcp__"):
                        try:
                            app.mcp.update_tool(tname, body)
                        except ValueError:
                            pass
                    self._send_json(200, updated)
                    return

                if path.startswith("/api/task-templates/"):
                    ok_p, _ = self._require_perm("task:manage")
                    if not ok_p:
                        return
                    template_id = path[len("/api/task-templates/") :].strip("/")
                    allowed_template_keys = {
                        "name", "goal", "description", "scope", "role_id", "skills",
                        "tool_allowlist", "budget", "category", "tags", "enabled", "nkey",
                    }
                    try:
                        updated_template = app.templates.update_template(
                            template_id,
                            **{k: v for k, v in body.items() if k in allowed_template_keys},
                        )
                    except Exception as exc:  # noqa: BLE001
                        self._send_json(400, {"error": f"{type(exc).__name__}: {exc}"})
                        return
                    if updated_template is None:
                        self._send_json(404, {"error": f"Unknown template: {template_id}"})
                        return
                    self._send_json(200, updated_template)
                    return

                if path.startswith("/api/triggers/"):
                    ok_p, _ = self._require_perm("trigger:manage")
                    if not ok_p:
                        return
                    trigger_id = path[len("/api/triggers/") :].strip("/")
                    allowed_trigger_keys = {
                        "name", "kind", "expr", "template_id", "agent_id", "enabled", "next_run_at",
                    }
                    try:
                        updated_trigger = app.triggers.update_trigger(
                            trigger_id,
                            **{k: v for k, v in body.items() if k in allowed_trigger_keys},
                        )
                    except Exception as exc:  # noqa: BLE001
                        self._send_json(400, {"error": f"{type(exc).__name__}: {exc}"})
                        return
                    if updated_trigger is None:
                        self._send_json(404, {"error": f"Unknown trigger: {trigger_id}"})
                        return
                    self._send_json(200, updated_trigger)
                    return

                if path.startswith("/api/asset-sources/"):
                    ok_p, _ = self._require_perm("resource:manage")
                    if not ok_p:
                        return
                    source_id = path[len("/api/asset-sources/") :].strip("/")
                    try:
                        updated_source = app.asset_import.update_source(
                            source_id,
                            name=body.get("name"),
                            kind=body.get("kind"),
                            config=body.get("config"),
                            enabled=body.get("enabled"),
                        )
                    except Exception as exc:  # noqa: BLE001
                        self._send_json(400, {"error": f"{type(exc).__name__}: {exc}"})
                        return
                    if updated_source is None:
                        self._send_json(404, {"error": f"Unknown asset source: {source_id}"})
                        return
                    self._send_json(200, updated_source)
                    return

                if path.startswith("/api/notify/channels/"):
                    ok_p, _ = self._require_perm("notify:manage")
                    if not ok_p:
                        return
                    channel_id = path[len("/api/notify/channels/") :].strip("/")
                    try:
                        updated_channel = app.notify.update_channel(channel_id, body)
                    except Exception as exc:  # noqa: BLE001
                        self._send_json(400, {"error": f"{type(exc).__name__}: {exc}"})
                        return
                    self._send_json(200, updated_channel)
                    return

                if path.startswith("/api/roles/"):
                    ok_p, _ = self._require_perm("kb:manage")
                    if not ok_p:
                        return
                    role_id = path[len("/api/roles/") :].strip("/")
                    try:
                        updated_role = app.roles.update(role_id, body)
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    if updated_role is None:
                        self._send_json(404, {"error": f"Unknown role: {role_id}"})
                        return
                    self._send_json(200, updated_role)
                    return

                if path.startswith("/api/mcp/servers/"):
                    ok_p, _ = self._require_perm("mcp:manage")
                    if not ok_p:
                        return
                    sid = path[len("/api/mcp/servers/") :].strip("/")
                    try:
                        updated = app.mcp.update_server(sid, body)
                    except ValueError as exc:
                        self._send_json(404, {"error": str(exc)})
                        return
                    self._send_json(200, updated)
                    return

                if path.startswith("/api/mcp/tools/"):
                    ok_p, _ = self._require_perm("mcp:manage")
                    if not ok_p:
                        return
                    tool_name = path[len("/api/mcp/tools/") :].strip("/")
                    try:
                        updated_tool = app.mcp.update_tool(tool_name, body)
                    except ValueError as exc:
                        self._send_json(404, {"error": str(exc)})
                        return
                    self._send_json(200, updated_tool)
                    return

                if path == "/api/ctf/platform/config":
                    self._send_json(200, app.ctf_platform.update_config(body))
                    return

                if path == "/api/proxy/status":
                    self._send_json(200, app.proxy.configure(body))
                    return

                if path == "/api/resource-policy":
                    pol = app.resource_governor.update_policy(body)
                    if "max_http_rps" in body:
                        app.proxy.configure({"max_rps_per_host": pol["max_http_rps"]})
                    self._send_json(200, {"policy": pol, "proxy": app.proxy.get_status()})
                    return

                if path.startswith("/api/agents/"):
                    aid = path[len("/api/agents/") :].strip("/")
                    if app.agent_config.get_by_id(aid) is None:
                        self._send_json(404, {"error": f"Agent not found: {aid}"})
                        return
                    updated_agent = app.agent_config.update(aid, body)
                    if updated_agent is None:
                        self._send_json(404, {"error": f"Agent not found: {aid}"})
                        return
                    defaults = app.default_agent_prompts.get(updated_agent["slug"], "")
                    updated_agent["effective_system_prompt"] = updated_agent["system_prompt"] or defaults
                    updated_agent["default_system_prompt"] = defaults
                    app.store.record_audit(
                        task_id="global_system",
                        actor="web_console",
                        event_type="agent_config_updated",
                        payload={
                            "agent_id": aid,
                            "slug": updated_agent["slug"],
                            "changed_fields": sorted(
                                key for key in ("name", "description", "system_prompt", "tools") if key in body
                            ),
                            "tools": updated_agent["tools"],
                            "runtime_role": updated_agent["runtime_role"],
                        },
                    )
                    self._send_json(200, {"agent": updated_agent})
                    return

                if path.startswith("/api/chat/sessions/"):
                    sid = path[len("/api/chat/sessions/") :].strip("/")
                    try:
                        updated_session = app.chat.update_session(sid, body)
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    if updated_session is None:
                        self._send_json(404, {"error": f"Chat session not found: {sid}"})
                        return
                    self._send_json(200, {"session": updated_session})
                    return

                if path.startswith("/api/enterprises/"):
                    eid = path[len("/api/enterprises/") :].strip("/")
                    existing = app.store.fetchone("SELECT * FROM enterprises WHERE enterprise_id = ?", (eid,))
                    if not existing:
                        self._send_json(404, {"error": f"Enterprise not found: {eid}"})
                        return
                    cur_targets = json.loads(existing["targets_json"] or "[]")
                    if "append_target" in body and str(body["append_target"]).strip():
                        t_new = str(body["append_target"]).strip()
                        if t_new not in cur_targets:
                            cur_targets.append(t_new)
                    elif "targets" in body:
                        raw_t = body["targets"]
                        cur_targets = (
                            [x.strip() for x in raw_t.split(",") if x.strip()]
                            if isinstance(raw_t, str)
                            else list(raw_t)
                        )
                    name = str(body.get("name", existing["name"])).strip() or existing["name"]
                    notes = str(body.get("notes", existing["notes"]))
                    with app.store.transaction() as conn:
                        conn.execute(
                            """
                            UPDATE enterprises
                            SET name = ?, targets_json = ?, notes = ?, updated_at = ?
                            WHERE enterprise_id = ?
                            """,
                            (name, json.dumps(cur_targets, ensure_ascii=False), notes, utc_now_iso(), eid),
                        )
                    self._send_json(200, {"enterprise_id": eid, "name": name, "targets": cur_targets})
                    return

                if path.startswith("/api/llm-profiles/"):
                    pid = path[len("/api/llm-profiles/") :].strip("/")
                    existing = app.store.fetchone("SELECT * FROM llm_profiles WHERE profile_id = ?", (pid,))
                    if not existing:
                        self._send_json(404, {"error": f"LLM profile not found: {pid}"})
                        return
                    now = utc_now_iso()
                    was_active = bool(existing["is_active"])
                    activate = bool(body.get("activate") or body.get("is_active") is True)
                    deactivate = body.get("is_active") is False
                    field_keys = {
                        "name",
                        "provider_format",
                        "model_id",
                        "base_url",
                        "proxy_url",
                        "api_key",
                        "rate_limit_rps",
                        "rate_limit_rpm",
                        "context_window_k",
                        "thinking_mode",
                        "thinking_effort",
                    }
                    fields_changed = any(k in body for k in field_keys)
                    raw_key_input = body.get("api_key")
                    key_changed = raw_key_input is not None and not is_masked_key_placeholder(
                        str(raw_key_input)
                    )
                    with app.store.transaction() as conn:
                        if activate:
                            conn.execute("UPDATE llm_profiles SET is_active = 0")
                            conn.execute(
                                "UPDATE llm_profiles SET is_active = 1, updated_at = ? WHERE profile_id = ?",
                                (now, pid),
                            )
                        elif deactivate:
                            conn.execute(
                                "UPDATE llm_profiles SET is_active = 0, updated_at = ? WHERE profile_id = ?",
                                (now, pid),
                            )
                        if fields_changed:
                            stored_key = str(existing.get("api_key") or "")
                            if key_changed:
                                stored_key = str(raw_key_input).strip()
                            masked = (
                                mask_api_key(stored_key)
                                if key_changed
                                else (existing["api_key_masked"] or mask_api_key(stored_key))
                            )
                            conn.execute(
                                """
                                UPDATE llm_profiles
                                SET name = ?, provider_format = ?, model_id = ?, base_url = ?,
                                    proxy_url = ?, api_key = ?, api_key_masked = ?, rate_limit_rps = ?,
                                    rate_limit_rpm = ?, context_window_k = ?, thinking_mode = ?,
                                    thinking_effort = ?, updated_at = ?
                                WHERE profile_id = ?
                                """,
                                (
                                    str(body.get("name", existing["name"])),
                                    normalize_provider_format(
                                        str(body.get("provider_format", existing["provider_format"]))
                                    ),
                                    str(body.get("model_id", existing["model_id"])),
                                    str(body.get("base_url", existing["base_url"])),
                                    str(body.get("proxy_url", existing["proxy_url"])),
                                    stored_key,
                                    masked,
                                    int(body.get("rate_limit_rps", existing["rate_limit_rps"])),
                                    int(body.get("rate_limit_rpm", existing["rate_limit_rpm"])),
                                    int(body.get("context_window_k", existing["context_window_k"])),
                                    str(body.get("thinking_mode", existing["thinking_mode"])),
                                    str(body.get("thinking_effort", existing["thinking_effort"])),
                                    now,
                                    pid,
                                ),
                            )
                    # Any change to the active profile (or activation itself) must
                    # immediately re-land in the live runtime — not after restart.
                    reload_needed = activate or (was_active and fields_changed and not deactivate)
                    runtime = app.reload_llm_runtime() if reload_needed else app.llm_status()
                    updated = app.store.fetchone("SELECT * FROM llm_profiles WHERE profile_id = ?", (pid,))
                    self._send_json(
                        200,
                        {
                            "profile": llm_profile_public(app, updated) if updated else None,
                            "runtime": runtime,
                        },
                    )
                    return

                self._send_json(404, {"error": f"Route not found: {path}"})

            def do_DELETE(self) -> None:  # noqa: N802
                path = urlparse(self.path).path

                if path.startswith("/api/tasks/"):
                    tid = path[len("/api/tasks/") :].strip("/")
                    ok = app.control.delete_task(tid)
                    self._send_json(200 if ok else 404, {"deleted": ok, "task_id": tid})
                    return

                if path.startswith("/api/enterprises/"):
                    eid = path[len("/api/enterprises/") :].strip("/")
                    with app.store.transaction() as conn:
                        cur = conn.execute("DELETE FROM enterprises WHERE enterprise_id = ?", (eid,))
                        ok = cur.rowcount > 0
                    self._send_json(200 if ok else 404, {"deleted": ok, "enterprise_id": eid})
                    return

                if path.startswith("/api/llm-profiles/"):
                    pid = path[len("/api/llm-profiles/") :].strip("/")
                    existing = app.store.fetchone(
                        "SELECT is_active FROM llm_profiles WHERE profile_id = ?", (pid,)
                    )
                    with app.store.transaction() as conn:
                        cur = conn.execute("DELETE FROM llm_profiles WHERE profile_id = ?", (pid,))
                        ok = cur.rowcount > 0
                    runtime = (
                        app.reload_llm_runtime()
                        if ok and existing is not None and bool(existing["is_active"])
                        else app.llm_status()
                    )
                    self._send_json(
                        200 if ok else 404,
                        {"deleted": ok, "profile_id": pid, "runtime": runtime},
                    )
                    return

                if path.startswith("/api/agents/"):
                    aid = path[len("/api/agents/") :].strip("/")
                    with app.store.transaction() as conn:
                        cur = conn.execute("DELETE FROM agent_configs WHERE agent_id = ? AND kind != 'builtin'", (aid,))
                        ok = cur.rowcount > 0
                    self._send_json(200 if ok else 404, {"deleted": ok, "agent_id": aid})
                    return

                if path.startswith("/api/chat/sessions/"):
                    sid = path[len("/api/chat/sessions/") :].strip("/")
                    with app.store.transaction() as conn:
                        conn.execute("DELETE FROM chat_messages WHERE session_id = ?", (sid,))
                        cur = conn.execute("DELETE FROM chat_sessions WHERE session_id = ?", (sid,))
                        ok = cur.rowcount > 0
                    self._send_json(200 if ok else 404, {"deleted": ok, "session_id": sid})
                    return

                if path.startswith("/api/campaigns/"):
                    cid = path[len("/api/campaigns/") :].strip("/")
                    with app.store.transaction() as conn:
                        conn.execute("DELETE FROM campaign_stage_gates WHERE campaign_id = ?", (cid,))
                        conn.execute("DELETE FROM blue_team_events WHERE campaign_id = ?", (cid,))
                        cur = conn.execute("DELETE FROM campaigns WHERE campaign_id = ?", (cid,))
                        ok = cur.rowcount > 0
                    self._send_json(200 if ok else 404, {"deleted": ok, "campaign_id": cid})
                    return

                if path.startswith("/api/nodes/"):
                    nid = path[len("/api/nodes/") :].strip("/")
                    with app.store.transaction() as conn:
                        cur = conn.execute("DELETE FROM managed_nodes WHERE node_id = ?", (nid,))
                        ok = cur.rowcount > 0
                    self._send_json(200 if ok else 404, {"deleted": ok, "node_id": nid})
                    return

                if path.startswith("/api/task-templates/"):
                    ok_p, _ = self._require_perm("task:manage")
                    if not ok_p:
                        return
                    template_id = path[len("/api/task-templates/") :].strip("/")
                    self._send_json(200, {"deleted": app.templates.delete_template(template_id), "template_id": template_id})
                    return

                if path.startswith("/api/task-categories/"):
                    ok_p, _ = self._require_perm("task:manage")
                    if not ok_p:
                        return
                    category_id = path[len("/api/task-categories/") :].strip("/")
                    self._send_json(200, {"deleted": app.templates.delete_category(category_id), "category_id": category_id})
                    return

                if path.startswith("/api/triggers/"):
                    ok_p, _ = self._require_perm("trigger:manage")
                    if not ok_p:
                        return
                    trigger_id = path[len("/api/triggers/") :].strip("/")
                    self._send_json(200, {"deleted": app.triggers.delete_trigger(trigger_id), "trigger_id": trigger_id})
                    return

                if path.startswith("/api/asset-sources/"):
                    ok_p, _ = self._require_perm("resource:manage")
                    if not ok_p:
                        return
                    source_id = path[len("/api/asset-sources/") :].strip("/")
                    self._send_json(200, {"deleted": app.asset_import.delete_source(source_id), "source_id": source_id})
                    return

                if path.startswith("/api/notify/channels/"):
                    ok_p, _ = self._require_perm("notify:manage")
                    if not ok_p:
                        return
                    channel_id = path[len("/api/notify/channels/") :].strip("/")
                    self._send_json(200, {"deleted": app.notify.delete_channel(channel_id), "channel_id": channel_id})
                    return

                if path.startswith("/api/roles/"):
                    ok_p, _ = self._require_perm("kb:manage")
                    if not ok_p:
                        return
                    role_id = path[len("/api/roles/") :].strip("/")
                    try:
                        deleted = app.roles.delete(role_id)
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    self._send_json(200 if deleted else 404, {"deleted": deleted, "role_id": role_id})
                    return

                if path.startswith("/api/knowledge/documents/"):
                    ok_p, _ = self._require_perm("kb:manage")
                    if not ok_p:
                        return
                    doc_id = path[len("/api/knowledge/documents/") :].strip("/")
                    self._send_json(200, {"deleted": app.kb.delete_document(doc_id), "doc_id": doc_id})
                    return

                if path.startswith("/api/mcp/servers/"):
                    ok_p, _ = self._require_perm("mcp:manage")
                    if not ok_p:
                        return
                    sid = path[len("/api/mcp/servers/") :].strip("/")
                    try:
                        result = app.mcp.delete_server(sid)
                    except Exception as exc:  # noqa: BLE001
                        self._send_json(400, {"error": f"{type(exc).__name__}: {exc}"})
                        return
                    self._send_json(200, result)
                    return

                if path.startswith("/api/rules/"):
                    rule_id = path[len("/api/rules/") :].strip("/")
                    ok = app.approval.delete_rule(rule_id)
                    self._send_json(200 if ok else 404, {"deleted": ok, "rule_id": rule_id})
                    return

                if path.startswith("/api/asset-acl/"):
                    acl_id = path[len("/api/asset-acl/") :].strip("/")
                    ok = app.approval.delete_asset_acl(acl_id)
                    self._send_json(200 if ok else 404, {"deleted": ok, "acl_id": acl_id})
                    return

                self._send_json(404, {"error": f"Route not found: {path}"})

        return Handler

    def start(self, blocking: bool = False) -> tuple[str, int]:
        if not self.app.proxy.is_running():
            self.app.proxy.start()
        try:
            self.app.notify.start_dispatcher(3.0)
        except Exception:
            pass
        try:
            self.app.triggers.start_scheduler(30.0)
        except Exception:
            pass
        self._server = _DaemonThreadingHTTPServer((self.host, self.port), self._make_handler())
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
        try:
            self.app.notify.stop_dispatcher()
        except Exception:
            pass
        try:
            self.app.triggers.stop_scheduler()
        except Exception:
            pass
        self.jobs.signal_stop()
        self.app.proxy.stop()
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
