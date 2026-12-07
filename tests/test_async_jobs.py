"""Async job manager tests: background execution, status reconciliation, cancel, orphans."""

from __future__ import annotations

from pathlib import Path
import json
import tempfile
import threading
import time
import unittest

from xterfusion.app import XterFusionApp
from xterfusion.eval import IsolatedLocalTarget
from xterfusion.execution.jobs import AsyncJobManager, TERMINAL_JOB_STATES
from xterfusion.models import (
    ActionProposal,
    ActionResult,
    ActionStatus,
    ScopePolicy,
    TaskStatus,
    utc_now_iso,
)
from xterfusion.storage import StateStore


class _StubRegistry:
    def __init__(self, specs: dict | None = None):
        self.specs = specs or {}

    def get_spec(self, name: str):
        return self.specs.get(name, {"enabled": True})


class _StubBroker:
    def __init__(self, result: ActionResult | None = None, delay: float = 0.05):
        self.tool_registry = _StubRegistry()
        self.result = result or ActionResult(
            action_id="act_stub",
            status=ActionStatus.SUCCEEDED,
            exit_code=0,
            stdout="stub-ok",
            evidence_hash="sha_stub",
        )
        self.delay = delay
        self.calls: list[ActionProposal] = []

    def submit(self, proposal: ActionProposal) -> ActionResult:
        self.calls.append(proposal)
        time.sleep(self.delay)
        return self.result


def _proposal(tool: str = "http_probe", target: str = "127.0.0.1") -> ActionProposal:
    return ActionProposal(
        task_id="task_job",
        intent_id="int_job",
        worker_id="w_job",
        tool_name=tool,
        target=target,
        params={},
        rationale="job test",
        estimated_impact="low",
        idempotency_key="job_idem",
    )


class TestAsyncJobManager(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.store = StateStore(Path(self.tmp.name) / "state.sqlite")

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def test_start_and_wait_completes(self) -> None:
        broker = _StubBroker()
        manager = AsyncJobManager(self.store, broker)
        try:
            job = manager.start(
                task_id="task_job",
                intent_id="int_job",
                worker_id="w_job",
                tool_name="http_probe",
                target="127.0.0.1",
                params={"path": "/"},
            )
            self.assertTrue(job["job_id"].startswith("job_"))
            final = manager.wait(job["job_id"], timeout_sec=10)
            self.assertIsNotNone(final)
            self.assertEqual(final["status"], "completed")
            self.assertEqual(final["result"]["stdout"], "stub-ok")
            self.assertEqual(final["result"]["evidence_hash"], "sha_stub")
            self.assertEqual(len(broker.calls), 1)
            self.assertEqual(broker.calls[0].target, "127.0.0.1")
            self.assertEqual(broker.calls[0].worker_id, "w_job:job")
        finally:
            manager.close()

    def test_rejects_job_and_meta_tools(self) -> None:
        manager = AsyncJobManager(self.store, _StubBroker())
        try:
            with self.assertRaises(ValueError):
                manager.start(
                    task_id="t", intent_id="i", worker_id="w", tool_name="job_start", target="x"
                )
            with self.assertRaises(ValueError):
                manager.start(
                    task_id="t", intent_id="i", worker_id="w", tool_name="tool_search", target="x"
                )
        finally:
            manager.close()

    def test_per_task_active_cap(self) -> None:
        gate = threading.Event()

        class SlowBroker(_StubBroker):
            def submit(self, proposal):
                gate.wait(5)
                return super().submit(proposal)

        manager = AsyncJobManager(self.store, SlowBroker(), max_per_task=1)
        try:
            manager.start(task_id="t1", intent_id="i", worker_id="w", tool_name="http_probe", target="a")
            with self.assertRaises(ValueError):
                manager.start(task_id="t1", intent_id="i", worker_id="w", tool_name="http_probe", target="b")
            gate.set()
        finally:
            gate.set()
            manager.close()

    def test_cancel_pending_and_running_and_terminal(self) -> None:
        gate = threading.Event()

        class BlockingBroker(_StubBroker):
            def submit(self, proposal):
                gate.wait(5)
                return super().submit(proposal)

        manager = AsyncJobManager(self.store, BlockingBroker())
        try:
            # Directly insert a pending row to test the pre-start cancel path.
            now = utc_now_iso()
            with self.store.transaction() as conn:
                conn.execute(
                    "INSERT INTO async_jobs (job_id, task_id, action_id, tool_name, target, params_json, "
                    "status, exit_code, result_json, error, created_at, started_at, finished_at, updated_at) "
                    "VALUES ('job_pending', 't', '', 'http_probe', 'x', '{}', 'pending', NULL, '{}', '', ?, '', '', ?)",
                    (now, now),
                )
            result = manager.cancel("job_pending")
            self.assertTrue(result["cancelled"])
            self.assertEqual(manager.get("job_pending")["status"], "cancelled")  # type: ignore[index]

            job = manager.start(task_id="t", intent_id="i", worker_id="w", tool_name="http_probe", target="x")
            deadline = time.monotonic() + 3
            while manager.get(job["job_id"])["status"] != "running" and time.monotonic() < deadline:  # type: ignore[index]
                time.sleep(0.01)
            running = manager.cancel(job["job_id"])
            self.assertFalse(running["cancelled"])
            gate.set()
            manager.wait(job["job_id"], timeout_sec=10)
            terminal = manager.cancel(job["job_id"])
            self.assertFalse(terminal["cancelled"])
        finally:
            gate.set()
            manager.close()

    def test_reconcile_orphans(self) -> None:
        manager = AsyncJobManager(self.store, _StubBroker())
        try:
            now = utc_now_iso()
            with self.store.transaction() as conn:
                for job_id, status in (("job_o1", "pending"), ("job_o2", "running"), ("job_o3", "completed")):
                    conn.execute(
                        "INSERT INTO async_jobs (job_id, task_id, action_id, tool_name, target, params_json, "
                        "status, exit_code, result_json, error, created_at, started_at, finished_at, updated_at) "
                        "VALUES (?, 't', '', 'http_probe', 'x', '{}', ?, NULL, '{}', '', ?, '', '', ?)",
                        (job_id, status, now, now),
                    )
            self.assertEqual(manager.reconcile_orphans(), 2)
            self.assertEqual(manager.get("job_o1")["status"], "orphaned")  # type: ignore[index]
            self.assertEqual(manager.get("job_o2")["status"], "orphaned")  # type: ignore[index]
            self.assertEqual(manager.get("job_o3")["status"], "completed")  # type: ignore[index]
        finally:
            manager.close()

    def test_list_filters_by_task(self) -> None:
        manager = AsyncJobManager(self.store, _StubBroker())
        try:
            manager.start(task_id="a", intent_id="i", worker_id="w", tool_name="http_probe", target="x")
            manager.start(task_id="b", intent_id="i", worker_id="w", tool_name="http_probe", target="y")
            time.sleep(0.3)
            self.assertEqual(len(manager.list(task_id="a")), 1)
            self.assertEqual(len(manager.list()), 2)
        finally:
            manager.close()

    def test_terminal_states_constant(self) -> None:
        self.assertIn("completed", TERMINAL_JOB_STATES)
        self.assertIn("orphaned", TERMINAL_JOB_STATES)


class TestAsyncJobsAppIntegration(unittest.TestCase):
    def test_job_start_runs_child_action_through_broker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data", proxy_port=0)
            try:
                with IsolatedLocalTarget() as target:
                    scope = ScopePolicy(
                        allowed_hosts=[target.host], allowed_ports=[target.port]
                    )
                    task = app.control.create_task("Async", "job integration", scope)
                    tid = task["task_id"]
                    app.control.set_task_status(tid, TaskStatus.RUNNING)
                    started = app.broker.submit(
                        ActionProposal(
                            task_id=tid,
                            intent_id="int_job",
                            worker_id="w_job",
                            tool_name="job_start",
                            target=target.host,
                            port=target.port,
                            params={
                                "tool_name": "http_probe",
                                "params": {"method": "GET", "path": "/"},
                                "timeout_sec": 30,
                            },
                            rationale="start an async http probe",
                            estimated_impact="low",
                            idempotency_key="jobstart_integration_1",
                        )
                    )
                    self.assertEqual(started.status, ActionStatus.SUCCEEDED, started.reason)
                    payload = json.loads(started.stdout)
                    job_id = payload["job_id"]
                    final = app.jobs.wait(job_id, timeout_sec=20)
                    self.assertIsNotNone(final)
                    self.assertEqual(final["status"], "completed", final)
                    self.assertIn("status_code", final["result"]["stdout"])
                    action = app.store.fetchone(
                        "SELECT * FROM actions WHERE action_id = ?", (final["action_id"],)
                    )
                    self.assertIsNotNone(action)
                    self.assertEqual(action["status"], ActionStatus.SUCCEEDED.value)
                    self.assertTrue(action["evidence_hash"])
            finally:
                app.close()

    def test_job_start_scope_denied(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data", proxy_port=0)
            try:
                scope = ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[80])
                task = app.control.create_task("AsyncDeny", "out of scope", scope)
                tid = task["task_id"]
                app.control.set_task_status(tid, TaskStatus.RUNNING)
                denied = app.broker.submit(
                    ActionProposal(
                        task_id=tid,
                        intent_id="int_job",
                        worker_id="w_job",
                        tool_name="job_start",
                        target="203.0.113.9",
                        params={"tool_name": "http_probe"},
                        rationale="out of scope async job",
                        estimated_impact="low",
                        idempotency_key="jobstart_deny_1",
                    )
                )
                self.assertEqual(denied.status, ActionStatus.DENIED)
                self.assertEqual(app.jobs.list(task_id=tid), [])
            finally:
                app.close()


if __name__ == "__main__":
    unittest.main()
