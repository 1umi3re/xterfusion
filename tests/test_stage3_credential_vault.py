"""Regression tests for Stage-3 contextual credential correlation.

The lab OA returns `{"authenticated": true, "core_vault_token": ...}`. An LLM
action may carry a wrong text `success_indicator` (observed in E2E as
`dashboard`), which previously marked a successful login as failed and left the
Core Token un-vaulted. JSON `authenticated: true` must win.
"""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from xterfusion.execution.intranet_tools import run_credential_vault_test
from xterfusion.models import ActionProposal, ScopePolicy
from xterfusion.storage.db import StateStore


class CredentialVaultHitDetectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="xf_stage3_cred_")
        self.store = StateStore(Path(self.tmp.name) / "state.sqlite")
        task = self.store.transaction()
        task.__enter__()
        task.__exit__(None, None, None)
        self.scope = ScopePolicy(allowed_cidrs=["172.31.20.0/24"], allowed_ports=[8080])

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def _proposal(self, success_indicator: str = "dashboard") -> ActionProposal:
        return ActionProposal(
            task_id="task_stage3_test",
            intent_id="intent_stage3",
            worker_id="worker_stage3",
            tool_name="credential_vault_test",
            target="http://172.31.20.10:8080",
            port=8080,
            params={
                "mode": "contextual_correlation",
                "username": "zhangsan",
                "login_path": "/login",
                "success_indicator": success_indicator,
                "source_evidence_hashes": ["evidence_sha_1"],
                "identity_context": {"employee_id": "E10086", "corp_prefix": "ACME"},
            },
            rationale="Contextual credential correlation against isolated lab OA",
            estimated_impact="low",
            idempotency_key="cred-test-1",
            timeout_sec=5.0,
        )

    def test_json_authenticated_true_wins_over_wrong_text_indicator(self) -> None:
        oa_body = json.dumps(
            {
                "authenticated": True,
                "welcome": "oa_intranet_granted",
                "zone": "intranet_app",
                "core_vault_token": "CORE_BEARER_TOKEN_2026",
                "core_target": "https://172.31.30.10:8443/vault/crown-jewel",
            }
        )

        def fake_sender(method, url, headers, data, timeout):
            return 200, oa_body

        code, out, err = run_credential_vault_test(
            store=self.store,
            proposal=self._proposal(success_indicator="dashboard"),
            effective_scope=self.scope,
            max_attempts_per_account=2,
            proxy=None,
            http_sender=fake_sender,
        )
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertTrue(result["authenticated"])
        self.assertTrue(result["attempts"][0]["matched"])
        self.assertIn("CORE_BEARER_TOKEN_2026", result["attempts"][0]["body_preview"])

    def test_wrong_credentials_still_fail(self) -> None:
        def fake_sender(method, url, headers, data, timeout):
            return 401, '{"authenticated": false, "error": "invalid credentials"}'

        code, out, err = run_credential_vault_test(
            store=self.store,
            proposal=self._proposal(),
            effective_scope=self.scope,
            max_attempts_per_account=2,
            proxy=None,
            http_sender=fake_sender,
        )
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertFalse(result["authenticated"])


if __name__ == "__main__":
    unittest.main()
