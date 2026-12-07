"""Real Docker adapter use cases (opt-in: XF_USECASE_DOCKER=1).

Verifies the full path Broker -> declarative adapter -> hardened PentestChannel
(Docker container) -> real network target -> parsed result, for the adapters that
ship in the Kali image. Requires a local Docker daemon and the base image
xf-kali-ctf:latest; the runner builds a cached derived image with stripped nmap
file-caps so no extra privileges are needed.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import unittest

from xterfusion.models import ActionStatus
from tests.usecases.docker_support import bridge_gateway, ensure_usecase_image
from tests.usecases.support import UseCaseBase, docker_available
from tests.usecases.web_targets import VulnerableWebApp


DOCKER_ENABLED = os.environ.get("XF_USECASE_DOCKER", "").strip() in ("1", "true", "yes")


@unittest.skipUnless(DOCKER_ENABLED, "set XF_USECASE_DOCKER=1 to run real Docker adapter use cases")
@unittest.skipUnless(docker_available(), "docker daemon not available")
class TestDockerAdaptersReal(UseCaseBase):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.image = ensure_usecase_image()
        cls.gateway = bridge_gateway()

    def setUp(self) -> None:
        super().setUp()
        self.target = VulnerableWebApp(bind="0.0.0.0").start()
        self._stack = contextlib.ExitStack()
        self._stack.enter_context(
            self.env(
                XF_PENTEST_IMAGE=self.image,
                XF_PENTEST_PROXY_URL="none",
                XF_ALLOW_RAW_SOCKETS="0",
            )
        )
        self.app = self.make_app()
        self.scope = self.scope_for(self.gateway, self.target.port)
        self.tid = self.make_task(self.app, self.scope, goal="real docker adapter use case")
        for tool in ("ffuf", "gobuster", "nikto", "nmap", "exiftool", "strings"):
            try:
                self.app.tool_registry.update_spec(tool, {"default_decision": "allow"})
            except KeyError:
                self.skipTest(f"adapter {tool!r} not registered in this build")

    def tearDown(self) -> None:
        self._stack.close()
        self.target.stop()
        super().tearDown()

    def _adapter(self, tool: str, target: str, params: dict, *, port: int | None = None):
        return self.submit(
            self.app,
            self.tid,
            tool,
            target,
            params,
            port=port,
            timeout_sec=180,
            key=f"uc-adapter-{tool}",
        )

    def test_ffuf_directory_discovery_against_real_target(self) -> None:
        result = self._adapter(
            "ffuf",
            self.gateway,
            {
                "target": f"http://{self.gateway}:{self.target.port}/FUZZ",
                "wordlist": "/opt/xf/wordlists/common.txt",
                "match_codes": "200,301,302,401,403",
                "rate": "40",
            },
            port=self.target.port,
        )
        self.assertEqual(result.status, ActionStatus.SUCCEEDED, f"{result.reason}\n{result.stderr[-1200:]}")
        self.assertRegex(result.stdout, r"admin|\.env|\.git")
        parsed = self.app.tool_registry.get_spec("ffuf")
        self.assertTrue(parsed)

    def test_gobuster_directory_enumeration(self) -> None:
        result = self._adapter(
            "gobuster",
            self.gateway,
            {
                "target": f"http://{self.gateway}:{self.target.port}/",
                "wordlist": "/opt/xf/wordlists/common.txt",
                "threads": "20",
            },
            port=self.target.port,
        )
        self.assertEqual(result.status, ActionStatus.SUCCEEDED, f"{result.reason}\n{result.stderr[-1200:]}")
        self.assertRegex(result.stdout, r"admin|\.env|\.git")

    def test_nikto_web_server_scan(self) -> None:
        result = self._adapter(
            "nikto",
            self.gateway,
            {
                "target": self.gateway,
                "port": str(self.target.port),
                "tuning": "123b",
                "additional_args": "-maxtime 60s -nointeractive -ask no",
            },
            port=self.target.port,
        )
        self.assertEqual(result.status, ActionStatus.SUCCEEDED, f"{result.reason}\n{result.stderr[-1200:]}")
        self.assertTrue(result.stdout.strip(), result.stdout[:500])
        self.assertRegex(result.stdout, r"(?i)target|server|nikto|host")

    def test_nmap_tcp_scan(self) -> None:
        result = self._adapter(
            "nmap", self.gateway, {"ports": str(self.target.port), "timing": "4"}, port=self.target.port
        )
        self.assertEqual(result.status, ActionStatus.SUCCEEDED, f"{result.reason}\n{result.stderr[-1200:]}")
        self.assertRegex(result.stdout, rf"{self.target.port}/tcp\s+open")

    def test_exiftool_and_strings_on_workspace_artifact(self) -> None:
        artifact = self.app.sandbox_root / "usecase-evidence.bin"
        artifact.write_bytes(
            b"\x89PNG\r\n\x1a\n" + b"XTERFUSION_USECASE_SECRET_MARKER" + b"\x00" * 32
        )
        workspace_scope = self.scope_for("workspace://local", None, allow_local_workspace=True)
        task = self.make_task(self.app, workspace_scope, goal="workspace artifact analysis")
        exif = self.submit(
            self.app,
            task,
            "exiftool",
            "workspace://local",
            {"file": "/work/usecase-evidence.bin"},
            timeout_sec=120,
        )
        self.assertEqual(exif.status, ActionStatus.SUCCEEDED, f"{exif.reason}\n{exif.stderr[-800:]}")
        self.assertIn("usecase-evidence.bin", exif.stdout)
        strings = self.submit(
            self.app,
            task,
            "strings",
            "workspace://local",
            {"file": "/work/usecase-evidence.bin", "min_len": "10"},
            timeout_sec=120,
        )
        self.assertEqual(strings.status, ActionStatus.SUCCEEDED, f"{strings.reason}\n{strings.stderr[-800:]}")
        self.assertIn("XTERFUSION_USECASE_SECRET_MARKER", strings.stdout)

    def test_container_isolation_blocks_out_of_scope_target(self) -> None:
        denied = self._adapter(
            "nmap", "198.51.100.7", {"ports": "80"}, port=80
        )
        self.assertEqual(denied.status, ActionStatus.DENIED, denied.reason)
        self.assertRegex((denied.reason or "").lower(), r"scope|allowed_ports")

    def test_adapter_output_is_recorded_as_evidence(self) -> None:
        result = self._adapter(
            "nmap", self.gateway, {"ports": str(self.target.port)}, port=self.target.port
        )
        self.assertEqual(result.status, ActionStatus.SUCCEEDED, result.reason)
        self.assertTrue(result.evidence_hash)
        self.assertTrue(self.app.evidence.verify_integrity(result.evidence_hash))


if __name__ == "__main__":
    unittest.main()
