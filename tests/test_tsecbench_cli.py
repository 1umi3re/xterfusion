"""CLI wiring tests for the TSecBench adapter (offline; no VPN/credentials)."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from xterfusion.cli import main


class TestTSecBenchCli(unittest.TestCase):
    def test_status_is_local_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main(["--data-dir", tmp, "tsecbench-status"])
            self.assertEqual(code, 0)
            payload = json.loads(out.getvalue())
            self.assertIn("config", payload)
            self.assertIn("cached_challenges", payload)
            self.assertFalse(payload["config"]["configured"])

    def test_missing_config_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for command in ("tsecbench-preflight", "tsecbench-list"):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = main(["--data-dir", tmp, command])
                self.assertEqual(code, 3, command)
                payload = json.loads(out.getvalue())
                self.assertFalse(payload["ok"])
                self.assertIn("not configured", payload["error"])


if __name__ == "__main__":
    unittest.main()
