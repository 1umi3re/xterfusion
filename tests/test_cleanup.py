"""Cleanup ledger tests: write-action tracking, record/waive, completion gate."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from xterfusion.app import XterFusionApp
from xterfusion.control.cleanup import CleanupLedger, needs_cleanup
from xterfusion.eval import IsolatedLocalTarget
from xterfusion.models import ActionProposal, ActionStatus, ScopePolicy, TaskStatus


def _proposal(tid: str, tool: str, target: str, params: dict, key: str) -> ActionProposal:
    return ActionProposal(
        task_id=tid,
        intent_id="int_clean",
        worker_id="w_clean",
        tool_name=tool,
        target=target,
        params=params,
        rationale="cleanup ledger test",
        estimated_impact="low",
        idempotency_key=key,
    )


class TestCleanupLedgerUnit(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        from xterfusion.storage import StateStore

        self.store = StateStore(Path(self.tmp.name) / "state.sqlite")
        self.ledger = CleanupLedger(self.store)

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def test_open_idempotent_list_record_waive(self) -> None:
        first = self.ledger.open_for_action("act_1", "task_1", "upload_exec", "10.0.0.5")
        again = self.ledger.open_for_action("act_1", "task_1", "upload_exec", "10.0.0.5")
        self.assertEqual(first["cleanup_id"], again["cleanup_id"])
        self.assertEqual(self.ledger.open_count("task_1"), 1)
        self.assertEqual(len(self.ledger.list(task_id="task_1", status="open")), 1)

        recorded = self.ledger.record(first["cleanup_id"], "deleted uploaded file")
        self.assertEqual(recorded["status"], "cleaned")
        self.assertEqual(self.ledger.open_count("task_1"), 0)

        second = self.ledger.open_for_action("act_2", "task_1", "webshell_add", "10.0.0.5")
        waived = self.ledger.waive(second["cleanup_id"], "accepted risk", actor="safety")
        self.assertEqual(waived["status"], "waived")
        self.assertEqual(waived["waived_by"], "safety")
        self.assertEqual(self.ledger.open_count("task_1"), 0)

    def test_unknown_ids(self) -> None:
        self.assertIsNone(self.ledger.record("missing", "x"))
        self.assertIsNone(self.ledger.waive("missing", "x"))

    def test_needs_cleanup_rules(self) -> None:
        from xterfusion.execution.tools_spec import ToolRegistry

        builtin = {"require_cleanup_on_write": True, "source": "builtin"}
        adapter = {"require_cleanup_on_write": True, "source": "adapter"}
        get_probe = _proposal("t", "http_probe", "127.0.0.1", {"method": "GET"}, "k")
        post_probe = _proposal("t", "http_probe", "127.0.0.1", {"method": "POST"}, "k")
        self.assertFalse(needs_cleanup(get_probe, builtin))
        self.assertTrue(needs_cleanup(post_probe, builtin))
        self.assertTrue(needs_cleanup(_proposal("t", "msfvenom", "workspace://local", {}, "k"), adapter))
        self.assertFalse(needs_cleanup(_proposal("t", "port_check", "127.0.0.1", {}, "k"), builtin))
        del builtin, adapter, ToolRegistry


class TestCleanupIntegration(unittest.TestCase):
    def test_broker_records_cleanup_and_gate_blocks_completion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data", proxy_port=0)
            try:
                scope = ScopePolicy(allow_local_workspace=True)
                task = app.control.create_task("Cleanup", "write script", scope)
                tid = task["task_id"]
                app.control.set_task_status(tid, TaskStatus.RUNNING)

                result = app.broker.submit(
                    _proposal(
                        tid,
                        "sandbox_write_script",
                        "workspace://local",
                        {
                            "script_path": "probes/cleanup_test.py",
                            "language": "python",
                            "content": "print('cleanup-ledger')\n",
                            "rationale": "write a versioned probe script",
                        },
                        "clean_write_1",
                    )
                )
                self.assertEqual(result.status, ActionStatus.SUCCEEDED, result.reason)
                rows = app.cleanup.list(task_id=tid, status="open")
                self.assertEqual(len(rows), 1)
                cleanup_id = rows[0]["cleanup_id"]
                self.assertEqual(rows[0]["tool_name"], "sandbox_write_script")

                # Hard gate disabled by default: task can complete with open items.
                app.control.set_task_status(tid, TaskStatus.COMPLETED)
                self.assertEqual(app.control.get_task(tid)["status"], TaskStatus.COMPLETED.value)

                # Enable enforcement and re-run on a fresh task.
                task2 = app.control.create_task("CleanupGate", "write script", scope)
                tid2 = task2["task_id"]
                app.control.set_task_status(tid2, TaskStatus.RUNNING)
                with app.store.transaction() as conn:
                    conn.execute("UPDATE resource_policies SET cleanup_enforced = 1")
                reg = app.broker.submit(
                    _proposal(
                        tid2,
                        "sandbox_write_script",
                        "workspace://local",
                        {
                            "script_path": "probes/cleanup_gate.py",
                            "language": "python",
                            "content": "print('gate')\n",
                            "rationale": "write a versioned probe script",
                        },
                        "clean_write_2",
                    )
                )
                self.assertEqual(reg.status, ActionStatus.SUCCEEDED, reg.reason)
                app.control.set_task_status(tid2, TaskStatus.COMPLETED)
                row = app.control.get_task(tid2)
                self.assertEqual(row["status"], TaskStatus.STOPPED.value)
                self.assertIn("cleanup_required", row["stop_reason"])

                open_rows = app.cleanup.list(task_id=tid2, status="open")
                self.assertTrue(open_rows)
                for item in open_rows:
                    app.cleanup.record(item["cleanup_id"], "removed generated script")
                app.control.set_task_status(tid2, TaskStatus.COMPLETED)
                self.assertEqual(app.control.get_task(tid2)["status"], TaskStatus.COMPLETED.value)
            finally:
                app.close()

    def test_cleanup_tools_through_broker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data", proxy_port=0)
            try:
                scope = ScopePolicy(allow_local_workspace=True)
                task = app.control.create_task("CleanupTools", "cleanup tool test", scope)
                tid = task["task_id"]
                app.control.set_task_status(tid, TaskStatus.RUNNING)
                app.cleanup.open_for_action("act_manual", tid, "upload_exec", "10.0.0.5")
                cleanup_id = app.cleanup.get_by_action("act_manual")["cleanup_id"]

                listed = app.broker.submit(
                    _proposal(
                        tid,
                        "cleanup_list",
                        "workspace://local",
                        {"status": "open"},
                        "clean_list_1",
                    )
                )
                self.assertEqual(listed.status, ActionStatus.SUCCEEDED, listed.reason)
                payload = json.loads(listed.stdout)
                self.assertEqual(payload["open_count"], 1)
                self.assertTrue(payload["cleanup"])

                recorded = app.broker.submit(
                    _proposal(
                        tid,
                        "cleanup_record",
                        "workspace://local",
                        {"cleanup_id": cleanup_id, "note": "manually cleaned"},
                        "clean_record_1",
                    )
                )
                self.assertEqual(recorded.status, ActionStatus.SUCCEEDED, recorded.reason)
                self.assertEqual(app.cleanup.get(cleanup_id)["status"], "cleaned")

                app.cleanup.open_for_action("act_manual2", tid, "webshell_add", "10.0.0.5")
                cleanup2 = app.cleanup.get_by_action("act_manual2")["cleanup_id"]
                app.tool_registry.update_spec("cleanup_waive", {"default_decision": "allow"})
                waived = app.broker.submit(
                    _proposal(
                        tid,
                        "cleanup_waive",
                        "workspace://local",
                        {"cleanup_id": cleanup2, "reason": "accepted residual artifact"},
                        "clean_waive_1",
                    )
                )
                self.assertEqual(waived.status, ActionStatus.SUCCEEDED, waived.reason)
                self.assertEqual(app.cleanup.get(cleanup2)["status"], "waived")
            finally:
                app.close()

    def test_get_probe_does_not_create_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data", proxy_port=0)
            try:
                with IsolatedLocalTarget() as target:
                    scope = ScopePolicy(
                        allowed_hosts=[target.host], allowed_ports=[target.port]
                    )
                    task = app.control.create_task("Probe", "read-only probe", scope)
                    tid = task["task_id"]
                    app.control.set_task_status(tid, TaskStatus.RUNNING)
                    result = app.broker.submit(
                        ActionProposal(
                            task_id=tid,
                            intent_id="i",
                            worker_id="w",
                            tool_name="http_probe",
                            target=target.host,
                            port=target.port,
                            params={"method": "GET", "path": "/"},
                            rationale="read-only GET should not need cleanup",
                            estimated_impact="low",
                            idempotency_key="probe_get_1",
                        )
                    )
                    self.assertEqual(result.status, ActionStatus.SUCCEEDED, result.reason)
                    self.assertEqual(app.cleanup.list(task_id=tid), [])
            finally:
                app.close()


if __name__ == "__main__":
    unittest.main()
