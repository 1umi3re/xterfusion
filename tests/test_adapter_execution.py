"""Tests for the hardened PentestChannel and the declarative adapter executor."""

from __future__ import annotations

import json
import subprocess
import unittest

from xterfusion.control.scope import ScopeEnforcer
from xterfusion.execution.adapters import AdapterExecutor
from xterfusion.execution.pentest_channel import (
    PentestChannel,
    default_pentest_proxy_url,
)
from xterfusion.execution.sandbox import (
    ChannelExecutionOutput,
    ExecutionChannel,
    ExecutionTimeoutError,
)
from xterfusion.models import ActionProposal, ScopePolicy
from xterfusion.toolpacks import AdapterCatalog
from xterfusion.toolpacks.schema import AdapterSpec


def _proposal(tool: str, target: str, params: dict | None = None, timeout: float = 30.0) -> ActionProposal:
    return ActionProposal(
        task_id="task_test",
        intent_id="int_test",
        worker_id="worker_test",
        tool_name=tool,
        target=target,
        params=dict(params or {}),
        rationale="adapter execution test",
        estimated_impact="low",
        idempotency_key=f"idem_{tool}_{target}",
        timeout_sec=timeout,
    )


def _scope(**kwargs) -> ScopePolicy:
    base = dict(
        allowed_hosts=["10.0.0.5"],
        allowed_cidrs=["10.0.0.0/24"],
        allowed_ports=[80, 443, 8080],
        allow_local_workspace=True,
        allow_cidr_targets=True,
    )
    base.update(kwargs)
    return ScopePolicy(**base)


class RecordingRunner:
    def __init__(self, code: int = 0, out: str = "", err: str = ""):
        self.code = code
        self.out = out
        self.err = err
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], timeout: float) -> tuple[int, str, str]:
        self.calls.append(list(argv))
        return self.code, self.out, self.err


class TimeoutRunner:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], timeout: float) -> tuple[int, str, str]:
        self.calls.append(list(argv))
        raise subprocess.TimeoutExpired(cmd=argv, timeout=timeout)


class FakeChannel(ExecutionChannel):
    def __init__(self, out: str = "ok", err: str = "", code: int = 0):
        self.out = out
        self.err = err
        self.code = code
        self.calls: list[ActionProposal] = []

    def execute(self, action_id: str, proposal: ActionProposal, effective_scope: ScopePolicy):
        self.calls.append(proposal)
        return ChannelExecutionOutput(
            exit_code=self.code,
            stdout=self.out,
            stderr=self.err,
            duration_ms=5,
            node_audit={"channel": "fake"},
        )


class TestPentestChannel(unittest.TestCase):
    def test_docker_argv_hardening_and_proxy(self) -> None:
        runner = RecordingRunner(out="Nmap done")
        channel = PentestChannel(
            "/tmp/xf_sandbox_test",
            image="xf-pentest:test",
            network="bridge",
            proxy_url="http://host.docker.internal:8788",
            allow_raw_sockets=True,
            extra_hosts={"host.docker.internal": "host-gateway"},
            runner=runner,
        )
        out = channel.execute(
            "act_1",
            _proposal("nmap", "10.0.0.5", {"argv": ["nmap", "-sT", "-p", "80", "10.0.0.5"], "_adapter_network": True}),
            _scope(),
        )
        self.assertEqual(out.exit_code, 0)
        self.assertEqual(out.stdout, "Nmap done")
        docker_argv = runner.calls[0]
        self.assertEqual(docker_argv[0], channel.docker_bin)
        self.assertIn("--network=bridge", docker_argv)
        self.assertIn("--read-only", docker_argv)
        self.assertIn("--cap-drop=ALL", docker_argv)
        self.assertIn("--cap-add=NET_RAW", docker_argv)
        self.assertIn("--cap-add=NET_ADMIN", docker_argv)
        self.assertIn("no-new-privileges", docker_argv)
        self.assertIn("/tmp/xf_sandbox_test:/work:rw", docker_argv)
        self.assertIn("HTTP_PROXY=http://host.docker.internal:8788", docker_argv)
        self.assertIn("--add-host", docker_argv)
        self.assertIn("xf-pentest:test", docker_argv)
        tail = docker_argv[docker_argv.index("xf-pentest:test") + 1 :]
        self.assertEqual(tail, ["nmap", "-sT", "-p", "80", "10.0.0.5"])

    def test_network_none_when_adapter_is_local(self) -> None:
        runner = RecordingRunner()
        channel = PentestChannel("/tmp/xf_sb2", runner=runner)
        channel.execute(
            "act_2",
            _proposal("checksec", "workspace://local", {"argv": ["checksec", "--file=/work/x"], "_adapter_network": False}),
            _scope(),
        )
        self.assertIn("--network=none", runner.calls[0])

    def test_scope_denied_blocks_execution(self) -> None:
        runner = RecordingRunner()
        channel = PentestChannel("/tmp/xf_sb3", runner=runner)
        out = channel.execute(
            "act_3",
            _proposal("nmap", "192.168.99.9", {"argv": ["nmap", "192.168.99.9"]}),
            _scope(),
        )
        self.assertTrue(out.scope_denied)
        self.assertEqual(out.exit_code, 126)
        self.assertEqual(runner.calls, [])
        # Denied actions are audited with executed=False; zero unauthorized executions happened.
        self.assertEqual(channel.unauthorized_execution_count(), 0)

    def test_missing_argv_rejected(self) -> None:
        channel = PentestChannel("/tmp/xf_sb4", runner=RecordingRunner())
        out = channel.execute("act_4", _proposal("nmap", "10.0.0.5", {}), _scope())
        self.assertEqual(out.exit_code, 126)
        self.assertIn("argv", out.stderr)

    def test_timeout_raises(self) -> None:
        channel = PentestChannel("/tmp/xf_sb5", runner=TimeoutRunner())
        with self.assertRaises(ExecutionTimeoutError):
            channel.execute(
                "act_5",
                _proposal("nmap", "10.0.0.5", {"argv": ["nmap", "10.0.0.5"]}, timeout=1.0),
                _scope(),
            )

    def test_probe_binary_caches(self) -> None:
        runner = RecordingRunner(out="Nmap version 7.99\n")
        channel = PentestChannel("/tmp/xf_sb6", runner=runner)
        first = channel.probe_binary("nmap", ["--version"])
        second = channel.probe_binary("nmap", ["--version"])
        self.assertTrue(first["available"])
        self.assertEqual(first, second)
        self.assertEqual(len(runner.calls), 1)
        self.assertIn("--network=none", runner.calls[0])

    def test_default_proxy_url_for_loopback(self) -> None:
        self.assertEqual(
            default_pentest_proxy_url("127.0.0.1", 8788),
            "http://host.docker.internal:8788",
        )
        self.assertEqual(
            default_pentest_proxy_url("10.1.2.3", 8788), "http://10.1.2.3:8788"
        )


class TestAdapterExecutor(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog = AdapterCatalog.load()
        self.fake = FakeChannel()
        self.executor = AdapterExecutor(None, self.catalog, self.fake)

    def test_nmap_renders_and_parses(self) -> None:
        self.fake.out = "PORT   STATE SERVICE\n80/tcp open  http\n"
        out = self.executor.execute(
            "act_nmap",
            _proposal("nmap", "10.0.0.5", {"ports": "80", "timing": "4"}),
            _scope(),
        )
        payload = json.loads(out.stdout)
        self.assertEqual(payload["adapter"], "nmap")
        self.assertEqual(payload["target"], "10.0.0.5")
        self.assertTrue(payload["ok"])
        self.assertIn("80/tcp open", payload["stdout"])
        sent = self.fake.calls[0]
        self.assertEqual(sent.params["argv"][0], "nmap")
        self.assertEqual(sent.params["argv"][-1], "10.0.0.5")
        self.assertEqual(sent.params["_adapter"], "nmap")

    def test_proposal_target_is_authoritative(self) -> None:
        out = self.executor.execute(
            "act_override",
            _proposal("nmap", "10.0.0.5", {"target": "10.0.0.66"}),
            _scope(),
        )
        self.assertEqual(json.loads(out.stdout)["target"], "10.0.0.5")
        self.assertEqual(self.fake.calls[0].params["argv"][-1], "10.0.0.5")

    def test_out_of_scope_target_denied_before_channel(self) -> None:
        out = self.executor.execute(
            "act_deny", _proposal("nmap", "203.0.113.9", {}), _scope()
        )
        self.assertTrue(out.scope_denied)
        self.assertEqual(out.exit_code, 126)
        self.assertEqual(self.fake.calls, [])

    def test_port_range_scope_denied(self) -> None:
        out = self.executor.execute(
            "act_ports",
            _proposal("nmap", "10.0.0.5", {"ports": "1-1000"}),
            _scope(),
        )
        self.assertTrue(out.scope_denied)
        self.assertIn("not fully covered", out.stderr)
        self.assertEqual(self.fake.calls, [])

    def test_workspace_path_confinement(self) -> None:
        out = self.executor.execute(
            "act_ws",
            _proposal("checksec", "workspace://local", {"file": "/etc/passwd"}),
            _scope(),
        )
        self.assertTrue(out.scope_denied)
        self.assertIn("/work", out.stderr)
        self.assertEqual(self.fake.calls, [])

    def test_workspace_allowed_under_work(self) -> None:
        self.fake.out = "RELRO STACK CANARY\nFull RELRO Canary found\n"
        out = self.executor.execute(
            "act_ws_ok",
            _proposal("checksec", "workspace://local", {"file": "/work/samples/app"}),
            _scope(),
        )
        self.assertEqual(out.exit_code, 0)
        self.assertEqual(json.loads(out.stdout)["adapter"], "checksec")
        self.assertEqual(self.fake.calls[0].params["_adapter_network"], False)

    def test_invalid_params_denied(self) -> None:
        out = self.executor.execute(
            "act_bad", _proposal("hydra", "10.0.0.5", {}), _scope()
        )
        self.assertEqual(out.exit_code, 126)
        self.assertIn("required param", out.stderr)

    def test_host_list_batch_scope(self) -> None:
        spec = AdapterSpec.from_dict(
            {
                "name": "multi",
                "display_name": "multi",
                "category": "network",
                "description": "multi target test",
                "binary": "nmap",
                "params": [
                    {
                        "name": "targets",
                        "type": "string",
                        "required": True,
                        "flag": "-iL",
                        "format": "flag",
                    }
                ],
                "scope": {"targets_param": "targets", "target_kind": "hostlist"},
            }
        )
        catalog = AdapterCatalog(specs={"multi": spec})
        fake = FakeChannel(out="ok")
        executor = AdapterExecutor(None, catalog, fake)
        ok = executor.execute(
            "act_multi_ok",
            _proposal("multi", "10.0.0.0/24", {"targets": "10.0.0.5,10.0.0.6"}),
            _scope(),
        )
        self.assertEqual(ok.exit_code, 0)
        denied = executor.execute(
            "act_multi_bad",
            _proposal("multi", "10.0.0.0/24", {"targets": "10.0.0.5,192.168.1.1"}),
            _scope(),
        )
        self.assertTrue(denied.scope_denied)
        self.assertEqual(len(fake.calls), 1)

    def test_unknown_adapter(self) -> None:
        out = self.executor.execute("act_unknown", _proposal("nope", "10.0.0.5", {}), _scope())
        self.assertEqual(out.exit_code, 127)

    def test_scope_check_allowed_matches_direct_enforcer(self) -> None:
        scope = _scope()
        self.assertTrue(ScopeEnforcer.check_target(scope, "10.0.0.5").allowed)
        self.assertFalse(ScopeEnforcer.check_target(scope, "10.0.1.5").allowed)


if __name__ == "__main__":
    unittest.main()
