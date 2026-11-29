"""Regression: GoalAgent may invent required_facts tags the harness never emits.

Only runtime-producible fact tags (with known synonyms) may block a todo;
otherwise the plan deadlocks and the task completes early.
"""

from __future__ import annotations

import unittest

from xterfusion.models import ScopePolicy
from xterfusion.runtime.agents import _normalize_fact_requirements, _normalize_goal_plan


class GoalPlanFactNormalizationTests(unittest.TestCase):
    def test_synonyms_are_mapped_and_unknown_tags_dropped(self) -> None:
        parsed = {
            "initial_todos": [
                {
                    "key": "dmz",
                    "title": "Map DMZ",
                    "depends_on": [],
                    "required_facts": [
                        "public_portal_flag_verified",
                        "dmz_intranet_disclosed",
                        "totally_made_up_fact",
                        "http_surface_mapped",
                    ],
                    "intent_template": {
                        "action_kind": "web_recon",
                        "target": "172.31.10.10",
                        "port": 443,
                    },
                }
            ]
        }
        out = _normalize_goal_plan(
            parsed,
            raw_goal="goal",
            scope=ScopePolicy(allowed_hosts=["172.31.10.10"], allowed_ports=[443]),
            store=None,  # unused: todos exist
            task_id="task_test",
        )
        self.assertEqual(
            out["initial_todos"][0]["required_facts"],
            ["flag_captured", "http_surface_mapped", "internal_hosts_referenced"],
        )

    def test_harness_executed_tags_are_allowed(self) -> None:
        self.assertIn(
            "harness_pi_executed", _normalize_fact_requirements(["harness_pi_executed"])
        )
        self.assertEqual(_normalize_fact_requirements(["harness_pi_executed"]), ["harness_pi_executed"])


if __name__ == "__main__":
    unittest.main()
