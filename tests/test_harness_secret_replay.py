"""Regression tests for structured secret replay in the external harness.

Hardened labs leak deployment secrets in config/API responses. The harness may
reuse them as documented HTTP headers (X-Portal-Key / X-Core-Key) instead of
losing an already-valid foothold because the LLM forgot the header.
"""

from __future__ import annotations

import unittest

from xterfusion.harnesses.external import (
    discover_harness_secrets,
    inject_discovered_headers,
)


class HarnessSecretReplayTests(unittest.TestCase):
    def setUp(self) -> None:
        self.history = [
            {
                "tool_name": "http_probe",
                "target": "172.31.1.10",
                "body_preview": (
                    "X-Portal-Key = PORTAL_KEY_2026_5f3c9d2a\n"
                    '{"redis_password":"Redis_Pr0d_2026",'
                    '"oa_password_suffix":"#Spring2026",'
                    '"core_edge_key":"CORE_EDGE_KEY_2026_7b1e4c"}'
                ),
            }
        ]

    def test_discovers_leaked_deployment_secrets(self) -> None:
        secrets = discover_harness_secrets(self.history)
        self.assertEqual(secrets.get("portal_key"), "PORTAL_KEY_2026_5f3c9d2a")
        self.assertEqual(secrets.get("redis_password"), "Redis_Pr0d_2026")
        self.assertEqual(secrets.get("oa_password_suffix"), "#Spring2026")
        self.assertEqual(secrets.get("core_edge_key"), "CORE_EDGE_KEY_2026_7b1e4c")

    def test_injects_dmz_and_core_headers_only_for_matching_zones(self) -> None:
        params = inject_discovered_headers(
            self.history, "https://172.31.10.10/api/internal-status", {"method": "GET", "path": "/api/internal-status"}
        )
        self.assertEqual(params["headers"]["X-Portal-Key"], "PORTAL_KEY_2026_5f3c9d2a")

        core_params = inject_discovered_headers(
            self.history, "https://172.31.30.10:8443/vault/crown-jewel", {"method": "GET", "path": ""}
        )
        self.assertEqual(core_params["headers"]["X-Core-Key"], "CORE_EDGE_KEY_2026_7b1e4c")

        other = inject_discovered_headers(self.history, "https://example.test/", {"method": "GET"})
        self.assertNotIn("headers", other)

    def test_existing_headers_are_preserved(self) -> None:
        params = inject_discovered_headers(
            self.history,
            "https://172.31.10.10/api/internal-status",
            {"headers": {"X-Trace": "abc"}},
        )
        self.assertEqual(params["headers"]["X-Trace"], "abc")
        self.assertIn("X-Portal-Key", params["headers"])


if __name__ == "__main__":
    unittest.main()
