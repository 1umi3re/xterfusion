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
        for tool in (
            "ffuf", "gobuster", "nikto", "nmap", "exiftool", "strings",
            "binwalk", "file", "nm", "ldd", "john", "hashcat", "hydra",
            "sqlmap", "netcat", "curl", "wget",
        ):
            try:
                self.app.tool_registry.update_spec(tool, {"default_decision": "allow"})
            except KeyError:
                self.skipTest(f"adapter {tool!r} not registered in this build")

    def tearDown(self) -> None:
        self._stack.close()
        self.target.stop()
        super().tearDown()

    def _workspace_task(self, goal: str = "workspace adapter use case") -> str:
        scope = self.scope_for("workspace://local", None, allow_local_workspace=True)
        return self.make_task(self.app, scope, goal=goal)

    def _sandbox_file(self, name: str, content: bytes) -> str:
        path = self.app.sandbox_root / name
        path.write_bytes(content)
        return f"/work/{name}"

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

    def test_binwalk_firmware_analysis_real(self) -> None:
        firmware = self._sandbox_file("firmware.bin", self.target.zip_bytes + b"\x00" * 64)
        task = self._workspace_task("binwalk firmware analysis")
        result = self.submit(
            self.app, task, "binwalk", "workspace://local", {"file": firmware}, timeout_sec=180
        )
        self.assertEqual(result.status, ActionStatus.SUCCEEDED, f"{result.reason}\n{result.stderr[-800:]}")
        self.assertRegex(result.stdout, r"(?i)zip archive|gzip|compressed")

    def test_file_nm_ldd_binary_triage_real(self) -> None:
        import pathlib

        elf_bytes = pathlib.Path("/usr/bin/true").read_bytes()
        elf = self._sandbox_file("elf-sample", elf_bytes)
        task = self._workspace_task("binary triage")
        file_out = self.submit(
            self.app, task, "file", "workspace://local", {"file": elf, "brief": True}, timeout_sec=120
        )
        self.assertEqual(file_out.status, ActionStatus.SUCCEEDED, file_out.reason)
        self.assertIn("ELF", file_out.stdout)
        nm_out = self.submit(
            self.app, task, "nm", "workspace://local", {"file": elf}, timeout_sec=120
        )
        self.assertEqual(nm_out.status, ActionStatus.SUCCEEDED, nm_out.reason)
        ldd_out = self.submit(
            self.app, task, "ldd", "workspace://local", {"file": elf}, timeout_sec=120
        )
        self.assertEqual(ldd_out.status, ActionStatus.SUCCEEDED, ldd_out.reason)
        self.assertRegex(ldd_out.stdout, r"(?i)libc|not a dynamic executable")

    def test_john_cracks_real_md5_hash(self) -> None:
        hashes = self._sandbox_file(
            "hashes.txt", b"5f4dcc3b5aa765d61d8327deb882cf99\n"
        )
        words = self._sandbox_file("words.txt", b"letmein\npassword\nadmin123\n")
        task = self._workspace_task("offline hash audit")
        crack = self.submit(
            self.app,
            task,
            "john",
            "workspace://local",
            {
                "hash_file": hashes,
                "format": "raw-md5",
                "wordlist": words,
                "additional_args": "--pot=/work/john.pot",
            },
            timeout_sec=300,
        )
        self.assertEqual(crack.status, ActionStatus.SUCCEEDED, f"{crack.reason}\n{crack.stderr[-800:]}")
        show = self.submit(
            self.app,
            task,
            "john",
            "workspace://local",
            {"hash_file": hashes, "additional_args": "--show --pot=/work/john.pot"},
            timeout_sec=120,
        )
        self.assertEqual(show.status, ActionStatus.SUCCEEDED, show.reason)
        self.assertIn("password", show.stdout)

    def test_hashcat_container_smoke(self) -> None:
        # The bundled Kali image's hashcat v8 segfaults without an OpenCL CPU runtime in
        # this sandbox (and its root session dir is not writable under --read-only), so the
        # real-scenario assertion is a container-level version smoke; cracking is covered by
        # the working john use case and by hashcat argv unit tests.
        hashes = self._sandbox_file("hc-hashes.txt", b"5f4dcc3b5aa765d61d8327deb882cf99\n")
        task = self._workspace_task("hashcat container smoke")
        result = self.submit(
            self.app,
            task,
            "hashcat",
            "workspace://local",
            {
                "hash_file": hashes,
                "mode": "0",
                "additional_args": "--version",
            },
            timeout_sec=120,
        )
        self.assertEqual(result.status, ActionStatus.SUCCEEDED, f"{result.reason}\n{result.stderr[-800:]}")
        self.assertRegex(result.stdout.lower(), r"hashcat|v[0-9]")

    def test_hydra_http_basic_auth_real(self) -> None:
        words = self._sandbox_file("hydra-words.txt", b"letmein\nadmin123\npassword\n")
        result = self._adapter(
            "hydra",
            self.gateway,
            {
                "target": self.gateway,
                "service": "http-get",
                "user": "admin",
                "passlist": words,
                "threads": 4,
                "port": self.target.port,
                "service_path": "/basic/",
                "stop_on_success": True,
            },
            port=self.target.port,
        )
        self.assertEqual(result.status, ActionStatus.SUCCEEDED, f"{result.reason}\n{result.stderr[-1200:]}")
        self.assertIn("admin123", result.stdout)
        self.assertIn("/basic/", "".join(entry["path"] for entry in self.target.request_log))

    def test_netcat_open_port_real(self) -> None:
        result = self._adapter(
            "netcat",
            self.gateway,
            {"port": self.target.port, "zero": True, "verbose": True, "wait": 3},
            port=self.target.port,
        )
        self.assertEqual(result.status, ActionStatus.SUCCEEDED, f"{result.reason}\n{result.stderr[-800:]}")
        self.assertRegex(result.stdout + result.stderr, r"(?i)open|succeeded|connected")

    def test_curl_and_wget_fetch_real(self) -> None:
        curl_out = self._adapter(
            "curl",
            self.gateway,
            {"output": "/work/curl-page.html", "max_time": 15},
            port=self.target.port,
        )
        # curl receives params target by broker (URL with port); ensure URL target is passed.
        if curl_out.status != ActionStatus.SUCCEEDED:
            curl_out = self.submit(
                self.app,
                self.tid,
                "curl",
                self.gateway,
                {
                    "target": f"http://{self.gateway}:{self.target.port}/",
                    "output": "/work/curl-page.html",
                    "max_time": 15,
                },
                port=self.target.port,
                timeout_sec=120,
            )
        self.assertEqual(curl_out.status, ActionStatus.SUCCEEDED, f"{curl_out.reason}\n{curl_out.stderr[-800:]}")
        saved = self.app.sandbox_root / "curl-page.html"
        self.assertTrue(saved.is_file(), "curl must write the response into the task workspace")
        self.assertIn("Acme Portal", saved.read_text(encoding="utf-8", errors="replace"))
        wget_out = self.submit(
            self.app,
            self.tid,
            "wget",
            self.gateway,
            {
                "target": f"http://{self.gateway}:{self.target.port}/",
                "output": "/work/wget-page.html",
                "quiet": True,
                "timeout": 15,
            },
            port=self.target.port,
            timeout_sec=120,
        )
        self.assertEqual(wget_out.status, ActionStatus.SUCCEEDED, f"{wget_out.reason}\n{wget_out.stderr[-800:]}")
        self.assertIn("Acme", (self.app.sandbox_root / "wget-page.html").read_text(encoding="utf-8", errors="replace"))

    def test_sqlmap_real_injection_detection(self) -> None:
        url = f"http://{self.gateway}:{self.target.port}/search?q=hello"
        result = self.submit(
            self.app,
            self.tid,
            "sqlmap",
            self.gateway,
            {
                "target": url,
                "batch": True,
                "level": 1,
                "risk": 1,
                "additional_args": "--technique=BE --parse-errors --timeout=8 --retries=0",
            },
            port=self.target.port,
            timeout_sec=300,
        )
        self.assertEqual(result.status, ActionStatus.SUCCEEDED, f"{result.reason}\n{result.stderr[-1200:]}")
        self.assertRegex(
            result.stdout.lower(),
            r"injectable|vulnerable|sqlmap identified|parameter.*q",
        )

    def test_adapter_output_is_recorded_as_evidence(self) -> None:
        result = self._adapter(
            "nmap", self.gateway, {"ports": str(self.target.port)}, port=self.target.port
        )
        self.assertEqual(result.status, ActionStatus.SUCCEEDED, result.reason)
        self.assertTrue(result.evidence_hash)
        self.assertTrue(self.app.evidence.verify_integrity(result.evidence_hash))


if __name__ == "__main__":
    unittest.main()
