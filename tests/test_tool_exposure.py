"""Prompt / tool-spec / evidence exposure tests for the P1 artifact tooling.

Verifies that native (via the base.py default catalog) and pi/external harnesses can
discover the six new tools, that the persisted tool specs are seeded additively, that
parameter validation produces actionable denials, and that tool-layer output caps /
artifact evidence registration work without touching broker.py.
"""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from xterfusion.control import ApprovalEngine, BudgetManager, ControlPlane
from xterfusion.execution import LocalSandboxChannel, ToolBroker
from xterfusion.execution.artifact_tools import _cap_output, tool_output_cap
from xterfusion.execution.tools_spec import (
    DEFAULT_TOOL_SPECS,
    ToolRegistry,
    default_tool_catalog,
    normalize_tool_name,
    render_tool_catalog,
)
from xterfusion.graphs import AssetGraph, CoverageCalculator, ExplorationGraph
from xterfusion.harnesses.base import HarnessContext, build_harness_bridge_prompt
from xterfusion.models import ActionProposal, ActionStatus, ScopePolicy, TaskStatus
from xterfusion.runtime.agent_config import AgentConfigService
from xterfusion.storage import EvidenceStore, StateStore

NEW_TOOLS = {
    "artifact_fetch",
    "archive_extract",
    "sqlite_query",
    "hash_crack",
    "credential_reuse",
    "upload_exec",
}


def _make_ctx(scope: ScopePolicy) -> HarnessContext:
    return HarnessContext(
        task_id="task_test",
        intent_id="int_test",
        worker_id="worker_test",
        title="artifact exposure",
        summary="test",
        action_kind="web_recon",
        params={},
        scope_policy=scope,
    )


class TestToolSpecExposure(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = StateStore(self.root / "state.sqlite")
        self.registry = ToolRegistry(self.store)

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def test_new_specs_seeded_additively_on_existing_db(self) -> None:
        old_rows = {
            r["tool_name"]: dict(r)
            for r in self.store.fetchall(
                "SELECT tool_name, created_at, updated_at FROM tool_specs"
            )
        }
        # Re-initialisation must not rewrite existing rows and must add the six new specs.
        ToolRegistry(self.store)
        names = {r["tool_name"] for r in self.store.fetchall("SELECT tool_name FROM tool_specs")}
        self.assertTrue(NEW_TOOLS.issubset(names))
        for name, row in old_rows.items():
            if name in NEW_TOOLS:
                continue
            again = self.store.fetchone(
                "SELECT created_at, updated_at FROM tool_specs WHERE tool_name = ?", (name,)
            )
            self.assertEqual(again["created_at"], row["created_at"])
            self.assertEqual(again["updated_at"], row["updated_at"])
        # All DEFAULT_TOOL_SPECS are seeded.
        self.assertTrue({s["tool_name"] for s in DEFAULT_TOOL_SPECS}.issubset(names))

    def test_bridge_prompt_default_catalog_has_all_six_tools(self) -> None:
        scope = ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[80])
        prompt = build_harness_bridge_prompt(_make_ctx(scope), history=[], turn_index=0)
        payload = json.loads(prompt.split("\n", 1)[1])
        catalog = payload["tool_catalog"]
        self.assertTrue(NEW_TOOLS.issubset(set(catalog)))
        for tool in NEW_TOOLS:
            entry = catalog[tool]
            self.assertIn("required", entry)
            self.assertIn("category", entry)
            self.assertTrue(entry.get("example"), tool)
        union = payload["required_json_response_schema"]["actions"][0]["tool_name"]
        for tool in NEW_TOOLS:
            self.assertIn(tool, union)
        rules_blob = "\n".join(payload["rules"])
        self.assertIn("artifact_fetch", rules_blob)
        self.assertIn("sqlite_query", rules_blob)
        self.assertIn("credential_reuse", rules_blob)
        self.assertIn("upload_exec", rules_blob)

    def test_registry_catalog_respects_operator_disable(self) -> None:
        full = render_tool_catalog(self.registry.list_specs())
        self.assertTrue(NEW_TOOLS.issubset(set(full)))
        self.registry.update_spec("artifact_fetch", {"enabled": False})
        filtered = render_tool_catalog(self.registry.list_specs())
        self.assertNotIn("artifact_fetch", filtered)
        self.assertIn("sqlite_query", filtered)

    def test_default_catalog_is_bounded(self) -> None:
        catalog = default_tool_catalog()
        encoded = json.dumps(catalog, ensure_ascii=False)
        self.assertLessEqual(len(encoded), 16384)

    def test_public_catalog_exposes_bash_not_sandbox_cmd(self) -> None:
        catalog = default_tool_catalog()
        self.assertIn("bash", catalog)
        self.assertNotIn("sandbox_cmd", catalog)

    def test_tool_name_alias_normalization(self) -> None:
        cases = {
            "Artifact-Fetch": "artifact_fetch",
            " SQLITE ": "sqlite_query",
            "hashcrack": "hash_crack",
            "upload-exec": "upload_exec",
            "bash": "sandbox_cmd",
            "Bash": "sandbox_cmd",
            "shell": "sandbox_cmd",
            "unknown_tool": "unknown_tool",
        }
        for raw, expected in cases.items():
            self.assertEqual(normalize_tool_name(raw), expected)


class _FlagHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        return

    def do_GET(self) -> None:  # noqa: N802
        body = b"download FLAG{native_exposure_ok}"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestBrokerExposure(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _FlagHandler)
        cls.port = int(cls.server.server_address[1])
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = StateStore(self.root / "state.sqlite")
        self.evidence = EvidenceStore(self.store, self.root / "evidence")
        self.assets = AssetGraph(self.store)
        self.exp = ExplorationGraph(self.store)
        self.cov = CoverageCalculator(self.store, self.assets, self.exp, self.evidence)
        self.approval = ApprovalEngine(self.store)
        self.budget = BudgetManager(self.store)
        self.control = ControlPlane(
            self.store, self.assets, self.exp, self.cov, self.approval, self.budget
        )
        self.channel = LocalSandboxChannel(self.root / "sandbox", store=self.store)
        self.broker = ToolBroker(
            self.store, self.evidence, self.control, self.approval, self.budget, self.channel
        )
        self.scope = ScopePolicy(
            allowed_hosts=["127.0.0.1"],
            allowed_ports=[self.port],
            allow_local_workspace=True,
        )
        task = self.control.create_task("Exposure", "exposure tests", self.scope)
        self.task_id = str(task["task_id"])
        self.control.set_task_status(self.task_id, TaskStatus.RUNNING)
        self._seq = 0

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def _proposal(self, tool: str, params: dict[str, Any], target: str = "127.0.0.1") -> ActionProposal:
        self._seq += 1
        return ActionProposal(
            task_id=self.task_id,
            intent_id="int_exposure",
            worker_id="worker_exposure",
            tool_name=tool,
            target=target,
            port=self.port if target != "workspace://local" else None,
            params=params,
            rationale="exposure test action",
            estimated_impact="low",
            idempotency_key=f"exposure_{self._seq}",
            scope_policy=self.scope,
        )

    # -- parameter validation / aliasing ----------------------------------
    def test_artifact_fetch_missing_source_denied(self) -> None:
        res = self.broker.submit(self._proposal("artifact_fetch", {}))
        self.assertEqual(res.status, ActionStatus.DENIED)
        self.assertIn("url", res.reason)

    def test_artifact_fetch_bad_numeric_denied(self) -> None:
        res = self.broker.submit(
            self._proposal("artifact_fetch", {"path": "/x", "max_bytes": "abc"})
        )
        self.assertEqual(res.status, ActionStatus.DENIED)
        self.assertIn("max_bytes", res.reason)

    def test_sqlite_query_bad_operation_denied(self) -> None:
        res = self.broker.submit(
            self._proposal(
                "sqlite_query",
                {"source": {"rel_path": "work/x.db"}, "operation": "delete_everything"},
            )
        )
        self.assertEqual(res.status, ActionStatus.DENIED)
        self.assertIn("operation", res.reason)

    def test_credential_reuse_missing_provenance_denied(self) -> None:
        res = self.broker.submit(
            self._proposal(
                "credential_reuse",
                {
                    "credential": {"kind": "header", "name": "X", "value": "y"},
                    "probes": [{"method": "GET", "path": "/"}],
                },
            )
        )
        self.assertEqual(res.status, ActionStatus.DENIED)
        self.assertIn("source_evidence_hashes", res.reason)

    def test_upload_exec_invalid_payload_kind_denied(self) -> None:
        res = self.broker.submit(
            self._proposal(
                "upload_exec",
                {
                    "payload": {"kind": "shellcode"},
                    "upload": {"path": "/upload.php"},
                },
            )
        )
        self.assertEqual(res.status, ActionStatus.DENIED)
        self.assertIn("payload.kind", res.reason)

    def test_alias_normalized_and_persisted(self) -> None:
        proposal = self._proposal("Artifact-Fetch", {"path": "/config"})
        # No such path-specific server route needed; any HTTP response works.
        res = self.broker.submit(proposal)
        row = self.store.fetchone(
            "SELECT tool_name FROM actions WHERE action_id = ?", (res.action_id,)
        )
        self.assertEqual(row["tool_name"], "artifact_fetch")

    def test_worker_allowlist_default_allows_new_tools(self) -> None:
        svc = AgentConfigService(self.store)
        self.assertTrue(svc.is_tool_allowed("worker", "sqlite_query")[0])
        self.assertTrue(svc.is_tool_allowed("worker", "artifact_fetch")[0])
        # A concrete allow-list does enforce.
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE agent_configs SET tools_json = ? WHERE slug = 'worker'",
                (json.dumps(["http_probe"]),),
            )
        self.assertFalse(svc.is_tool_allowed("worker", "sqlite_query")[0])

    # -- tool-layer output cap / evidence registration --------------------
    def test_tool_output_cap_helpers(self) -> None:
        cap = tool_output_cap(self.store, "artifact_fetch")
        self.assertGreaterEqual(cap, 4096)
        capped = _cap_output("z" * (cap * 2), cap)
        self.assertLessEqual(len(capped.encode("utf-8")), cap)

    def test_artifact_evidence_registered_via_tool_layer(self) -> None:
        res = self.broker.submit(
            self._proposal("artifact_fetch", {"path": "/config", "auto_triage": False})
        )
        self.assertEqual(res.status, ActionStatus.SUCCEEDED, res.stderr or res.reason)
        data = json.loads(res.stdout)
        self.assertEqual(data["sha256"], data["evidence_hash"])
        self.assertTrue(self.evidence.verify_integrity(data["sha256"]))
        artifacts = res.node_audit.get("artifacts") or []
        self.assertEqual(artifacts[0]["sha256"], data["sha256"])
        self.assertEqual(artifacts[0]["rel_path"], data["saved_rel_path"])
        # actions.node_audit_json is persisted by the unchanged broker.
        row = self.store.fetchone(
            "SELECT node_audit_json FROM actions WHERE action_id = ?", (res.action_id,)
        )
        persisted = json.loads(row["node_audit_json"])
        self.assertTrue(persisted.get("artifacts"))

    def test_http_probe_binary_artifact_hint(self) -> None:
        # Serve a real SQLite header through the existing http_probe path.
        from xterfusion.execution import LocalSandboxChannel as _Ch

        class _DbHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
                return

            def do_GET(self) -> None:  # noqa: N802
                body = b"SQLite format 3\x00" + b"\x00" * 512
                self.send_response(200)
                self.send_header("Content-Type", "application/x-sqlite3")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _DbHandler)
        port = int(srv.server_address[1])
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            scope = ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[port])
            task = self.control.create_task("Probe", "binary hint", scope)
            tid = str(task["task_id"])
            self.control.set_task_status(tid, TaskStatus.RUNNING)
            res = self.broker.submit(
                ActionProposal(
                    task_id=tid,
                    intent_id="i_probe",
                    worker_id="w_probe",
                    tool_name="http_probe",
                    target="127.0.0.1",
                    port=port,
                    params={"method": "GET", "path": "/db"},
                    rationale="binary content-type probe",
                    estimated_impact="low",
                    idempotency_key="probe_binary_hint",
                    scope_policy=scope,
                )
            )
            self.assertEqual(res.status, ActionStatus.SUCCEEDED, res.reason)
            data = json.loads(res.stdout)
            self.assertIn("artifact_hint", data)
            self.assertEqual(data["artifact_hint"]["content_type"], "application/x-sqlite3")
            self.assertEqual(data["body"], "")
            self.assertTrue(data.get("body_omitted"))
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
