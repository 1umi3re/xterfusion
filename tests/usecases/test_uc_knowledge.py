"""Real use cases for Skills / Roles / Knowledge products (seeded data + live injection)."""

from __future__ import annotations

import json
from types import SimpleNamespace
import unittest

from xterfusion.models import ActionStatus
from tests.usecases.support import UseCaseBase


class TestKnowledgeUseCases(UseCaseBase):
    def setUp(self) -> None:
        super().setUp()
        self.app = self.make_app()
        self.scope = self.scope_for("127.0.0.1")
        self.tid = self.make_task(self.app, self.scope, goal="knowledge product use case")

    def test_seeded_skills_and_roles_are_browsable(self) -> None:
        skills = self.app.skills.list()
        self.assertGreaterEqual(len(skills), 24)
        roles = self.app.roles.list_roles()
        self.assertGreaterEqual(len(roles), 13)
        stats = self.app.kb.stats()
        self.assertGreaterEqual(stats["documents"], 15)
        body = self.app.skills.load("web-sqli-injection")
        self.assertIn("sqli", (body["id"] + body["content"]).lower())
        index = self.app.skills.render_index(tags=["web"])
        self.assertIn("web-sqli-injection", index)
        search = self.app.skills.search("sql injection", limit=5)
        self.assertTrue(search)

    def test_role_binding_injects_prompt_skills_and_risk_ceiling(self) -> None:
        role = self.app.roles.create(
            {
                "name": "UseCase Web 评估员",
                "description": "real-scenario web assessment role",
                "prompt": "ROLE_MARKER: verify every finding against real responses.",
                "skills_tags": ["web"],
                "risk_ceiling": "medium",
            }
        )
        task = self.app.control.create_task(
            "Role Bound", "role injection", self.scope
        )
        tid = task["task_id"]
        with self.app.store.transaction() as conn:
            conn.execute(
                "UPDATE tasks SET role_id = ?, skills_json = ? WHERE task_id = ?",
                (role["role_id"], json.dumps(["web-sqli-injection"]), tid),
            )
        resolved = self.app.resolve_task_role(tid)
        self.assertIsNotNone(resolved)
        self.assertIn("ROLE_MARKER", str(resolved.get("prompt", "")))

        skills = self.app.resolve_task_skills(tid)
        self.assertIn("web-sqli-injection", json.dumps(skills))
        self.assertTrue(skills.get("skill_bodies"))

        ctx = SimpleNamespace(
            task_id=tid,
            title="Login bypass",
            summary="test role/skills injection",
            params={"target": "127.0.0.1"},
        )
        self.app.worker_agent._inject_task_context(ctx)
        self.assertIn("ROLE_MARKER", str(ctx.params.get("role", {}).get("prompt", "")))
        self.assertIn("web-sqli-injection", str(ctx.params.get("skills_index", "")))

    def test_skill_tools_through_broker(self) -> None:
        listed = self.submit(
            self.app, self.tid, "skill_list", "127.0.0.1", {"tags": ["web"]}, impact="low"
        )
        self.assertEqual(listed.status, ActionStatus.SUCCEEDED, listed.reason)
        self.assertIn("web-sqli-injection", listed.stdout)
        loaded = self.submit(
            self.app,
            self.tid,
            "skill_load",
            "127.0.0.1",
            {"skill_id": "web-sqli-injection", "max_chars": 4000},
            impact="low",
        )
        self.assertEqual(loaded.status, ActionStatus.SUCCEEDED, loaded.reason)
        payload = json.loads(loaded.stdout)
        self.assertIn("sqli", json.dumps(payload).lower())

    def test_kb_ingest_search_and_injection(self) -> None:
        ingest = self.app.kb.ingest_text(
            title="UseCase Internal C2 Fingerprint Notes",
            text=(
                "Acme uses a custom beacon on TCP 8443 with header X-Acme-Beacon. "
                "Detection query: tcp.port==8443 && http.header contains 'X-Acme-Beacon'."
            ),
            category="usecase",
            tags=["detection"],
        )
        self.assertTrue(ingest["doc_id"])
        results = self.app.kb.search("X-Acme-Beacon", top_k=3)
        self.assertTrue(results)
        self.assertIn("X-Acme-Beacon", json.dumps(results))

        searched = self.submit(
            self.app,
            self.tid,
            "kb_search",
            "127.0.0.1",
            {"query": "X-Acme-Beacon", "top_k": 3},
            impact="low",
        )
        self.assertEqual(searched.status, ActionStatus.SUCCEEDED, searched.reason)
        self.assertIn("X-Acme-Beacon", searched.stdout)

        snippets = self.app.resolve_task_knowledge(self.tid, "X-Acme-Beacon beacon header")
        self.assertTrue(snippets)
        self.assertIn("X-Acme-Beacon", json.dumps(snippets))

    def test_kb_document_lifecycle(self) -> None:
        ingest = self.app.kb.ingest_text(
            title="UseCase Temporary Document", text="temporary use-case document body", category="usecase"
        )
        doc_id = ingest["doc_id"]
        self.assertIn(doc_id, [doc["doc_id"] for doc in self.app.kb.list_documents()])
        self.assertTrue(self.app.kb.delete_document(doc_id))
        self.assertNotIn(doc_id, [doc["doc_id"] for doc in self.app.kb.list_documents()])


if __name__ == "__main__":
    unittest.main()
