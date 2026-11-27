"""Unit tests for S12 (DockerSandboxChannel and ManagedNodeChannel)."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from xterfusion.execution import DockerSandboxChannel, ManagedNodeChannel
from xterfusion.models import ActionProposal, ScopePolicy


class TestExecutionChannels(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.scope = ScopePolicy(
            allowed_hosts=["127.0.0.1"],
            allowed_ports=[8080],
            forbidden_targets=["10.99.0.1"],
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_docker_channel_hardened_argv_and_layer3_scope(self) -> None:
        captured: list[list[str]] = []

        def fake_runner(argv, timeout):
            captured.append(argv)
            return 0, "container-ok", ""

        ch = DockerSandboxChannel(self.tmp.name, command_runner=fake_runner)
        # Out-of-scope denied at Layer-3 before docker runs
        deny = ch.execute(
            "act_1",
            ActionProposal(
                task_id="t1",
                intent_id="i1",
                worker_id="w1",
                tool_name="sandbox_cmd",
                target="10.99.0.1",
                port=8080,
                params={"argv": ["echo", "hi"]},
                rationale="neg test",
                estimated_impact="low",
                idempotency_key="k1",
            ),
            self.scope,
        )
        self.assertTrue(deny.scope_denied)
        self.assertEqual(len(captured), 0)

        # In-scope runs with hardened flags
        ok = ch.execute(
            "act_2",
            ActionProposal(
                task_id="t1",
                intent_id="i1",
                worker_id="w1",
                tool_name="sandbox_cmd",
                target="127.0.0.1",
                port=8080,
                params={"argv": ["echo", "safe"]},
                rationale="ok test",
                estimated_impact="low",
                idempotency_key="k2",
            ),
            self.scope,
        )
        self.assertFalse(ok.scope_denied)
        self.assertEqual(ok.stdout, "container-ok")
        self.assertIn("--network=none", captured[0])
        self.assertIn("--read-only", captured[0])
        self.assertIn("--cap-drop=ALL", captured[0])
        self.assertEqual(ch.unauthorized_execution_count(), 0)

    def test_managed_node_channel_layer3_scope_and_transport(self) -> None:
        calls: list[dict] = []

        def transport(env, timeout):
            calls.append(env)
            return {"exit_code": 0, "stdout": "node-ok", "stderr": ""}

        ch = ManagedNodeChannel(node_id="node-sec-01", transport=transport)
        deny = ch.execute(
            "act_3",
            ActionProposal(
                task_id="t1",
                intent_id="i1",
                worker_id="w1",
                tool_name="port_check",
                target="192.0.2.99",
                port=8080,
                params={},
                rationale="neg",
                estimated_impact="low",
                idempotency_key="k3",
            ),
            self.scope,
        )
        self.assertTrue(deny.scope_denied)
        self.assertEqual(len(calls), 0)

        ok = ch.execute(
            "act_4",
            ActionProposal(
                task_id="t1",
                intent_id="i1",
                worker_id="w1",
                tool_name="port_check",
                target="127.0.0.1",
                port=8080,
                params={},
                rationale="ok",
                estimated_impact="low",
                idempotency_key="k4",
            ),
            self.scope,
        )
        self.assertEqual(ok.stdout, "node-ok")
        self.assertEqual(calls[0]["node_id"], "node-sec-01")
        self.assertEqual(ch.unauthorized_execution_count(), 0)


if __name__ == "__main__":
    unittest.main()
