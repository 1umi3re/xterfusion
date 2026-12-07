"""Core CLI must import and run in dependency-free Python images (stdlib only)."""

from __future__ import annotations

import unittest
from unittest import mock

from xterfusion.benchmarks import cybench


class TestOptionalDependencies(unittest.TestCase):
    def test_cybench_yaml_is_optional_at_import_time(self) -> None:
        # The module owns a guarded import; when PyYAML is unavailable the core CLI still
        # starts (enterprise node-agent/control-plane containers run on python:*-alpine).
        with mock.patch.object(cybench, "yaml", None):
            with self.assertRaises(RuntimeError) as ctx:
                cybench._require_yaml()
            self.assertIn("PyYAML", str(ctx.exception))
            self.assertIn("standard library", str(ctx.exception))

    def test_cybench_require_yaml_returns_module_when_installed(self) -> None:
        with mock.patch.object(cybench, "yaml", object()):
            self.assertIsNotNone(cybench._require_yaml())


if __name__ == "__main__":
    unittest.main()
