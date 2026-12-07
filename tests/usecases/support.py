"""Shared harness for real-scenario use-case tests.

These tests deliberately exercise the product against real local servers, real
subprocesses, real MCP processes, real Docker containers (opt-in) and real Playwright
browsers (opt-in) instead of mocking the tool layer. External SaaS (Shodan/FOFA/...)
is replaced by protocol-accurate local endpoints because the suite must stay offline
and key-free; the product code path (HTTP client, parser, scope gate) is unchanged.
"""

from __future__ import annotations

import contextlib
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from typing import Any, Callable, Iterator

from xterfusion.app import XterFusionApp
from xterfusion.models import ActionProposal, ActionResult, ScopePolicy, TaskStatus


ROOT = Path(__file__).resolve().parents[2]


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_until(predicate: Callable[[], bool], timeout: float = 5.0, interval: float = 0.05) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def http_get(url: str, headers: dict[str, str] | None = None, timeout: float = 5.0) -> tuple[int, bytes]:
    req = urllib.request.Request(url, headers=dict(headers or {}))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:  # type: ignore[attr-defined]
        return exc.code, exc.read()


def docker_available() -> bool:
    import shutil
    import subprocess

    if not shutil.which("docker"):
        return False
    try:
        proc = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return proc.returncode == 0
    except Exception:  # noqa: BLE001
        return False


class UseCaseBase(unittest.TestCase):
    """Base class managing temporary data dir, app, servers and cleanup."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="xf_usecase_")
        self.data_dir = Path(self.tmp.name) / "data"
        self._apps: list[XterFusionApp] = []
        self._servers: list[Any] = []
        self._threads: list[threading.Thread] = []

    def tearDown(self) -> None:
        for server in reversed(self._servers):
            try:
                server.shutdown()
                server.server_close()
            except Exception:  # noqa: BLE001
                pass
        for thread in self._threads:
            try:
                thread.join(timeout=2)
            except Exception:  # noqa: BLE001
                pass
        for app in self._apps:
            try:
                app.close()
            except Exception:  # noqa: BLE001
                pass
        self.tmp.cleanup()

    # ------------------------------------------------------------------ app
    def make_app(self, **kwargs: Any) -> XterFusionApp:
        app = XterFusionApp(self.data_dir, proxy_port=0, **kwargs)
        self._apps.append(app)
        return app

    def start_server(self, handler_cls: Any) -> Any:
        from http.server import ThreadingHTTPServer

        server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self._servers.append(server)
        self._threads.append(thread)
        return server

    # ------------------------------------------------------------------ task
    def make_task(
        self,
        app: XterFusionApp,
        scope: ScopePolicy,
        *,
        name: str = "UseCase",
        goal: str = "real scenario use case",
        role_id: str = "",
        skills: list[str] | None = None,
        allowlist: list[str] | None = None,
    ) -> str:
        task = app.control.create_task(name, goal, scope)
        tid = task["task_id"]
        app.control.set_task_status(tid, TaskStatus.RUNNING)
        if role_id or skills or allowlist:
            import json

            with app.store.transaction() as conn:
                conn.execute(
                    "UPDATE tasks SET role_id = ?, skills_json = ?, tool_allowlist_json = ? WHERE task_id = ?",
                    (
                        role_id,
                        json.dumps(skills or []),
                        json.dumps(allowlist or []),
                        tid,
                    ),
                )
        return tid

    def submit(
        self,
        app: XterFusionApp,
        tid: str,
        tool: str,
        target: str,
        params: dict[str, Any] | None = None,
        *,
        port: int | None = None,
        impact: str = "low",
        key: str = "",
        timeout_sec: float = 60.0,
        scope_policy: ScopePolicy | None = None,
    ) -> ActionResult:
        return app.broker.submit(
            ActionProposal(
                task_id=tid,
                intent_id="int_usecase",
                worker_id="worker_usecase",
                tool_name=tool,
                target=target,
                port=port,
                params=dict(params or {}),
                rationale=f"use-case: {tool} on {target}",
                estimated_impact=impact,
                idempotency_key=key or f"uc:{tool}:{target}:{time.monotonic_ns()}",
                timeout_sec=timeout_sec,
                scope_policy=scope_policy,
            )
        )

    def assert_success(self, result: ActionResult, message: str = "") -> str:
        self.assertEqual(result.status.value, "succeeded", f"{message} {result.reason} {result.stderr}")
        self.assertTrue(result.evidence_hash, "successful action must carry SHA-256 evidence")
        return result.stdout

    @staticmethod
    def scope_for(target: str, port: int | None = None, **extra: Any) -> ScopePolicy:
        scope = ScopePolicy(
            allowed_hosts=[target],
            allowed_ports=[port] if port else [],
            **extra,
        )
        return scope

    @contextlib.contextmanager
    def env(self, **values: str) -> Iterator[None]:
        old: dict[str, str | None] = {k: os.environ.get(k) for k in values}
        try:
            os.environ.update({k: str(v) for k, v in values.items()})
            yield
        finally:
            for key, previous in old.items():
                if previous is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = previous


def require_docker(test: unittest.TestCase) -> bool:
    if not docker_available():
        test.skipTest("docker daemon not available")
    return True


def require_env(test: unittest.TestCase, name: str) -> bool:
    if os.environ.get(name, "").strip() not in ("1", "true", "yes"):
        test.skipTest(f"set {name}=1 to run this real-environment use case")
    return True
