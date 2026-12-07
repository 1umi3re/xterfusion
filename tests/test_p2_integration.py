"""P2 integration tests: skills/roles/KB wiring, role gating and prompt injection."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from xterfusion.app import XterFusionApp
from xterfusion.eval import IsolatedLocalTarget
from xterfusion.harnesses.base import HarnessContext, build_harness_bridge_prompt
from xterfusion.models import ActionProposal, ActionStatus, ScopePolicy, TaskStatus


def _proposal(tool: str, target: str, params: dict | None = None, impact: str = "low") -> ActionProposal:
    return ActionProposal(
        task_id="unused",
        intent_id="int",
        worker_id="w",
        tool_name=tool,
        target=target,
        params=dict(params or {}),
        rationale="p2 integration test",
        estimated_impact=impact,
        idempotency_key=f"p2:{tool}:{target}",
    )


class TestP2Bootstrap(unittest.TestCase):
    def test_app_seeds_skills_roles_and_knowledge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data", proxy_port=0)
            try:
                self.assertGreaterEqual(len(app.skills), 18)
                self.assertEqual(list(app.skills.errors), [])
                roles = app.roles.list_roles()
                self.assertGreaterEqual(len(roles), 13)
                self.assertTrue(any(r["role_id"] == "web_app" for r in roles))
                stats = app.kb.stats()
                self.assertGreaterEqual(stats["documents"], 15)
                self.assertGreaterEqual(stats["chunks"], 15)
                self.assertTrue(app.kb_seed)
            finally:
                app.close()

    def test_role_skill_tag_aliases_resolve(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data", proxy_port=0)
            try:
                role = app.roles.get("container_k8s")
                self.assertIsNotNone(role)
                ids, _ = app._role_skill_ids("missing-task", role)
                self.assertTrue(any("kubernetes" in sid for sid in ids), ids)
            finally:
                app.close()


class TestTaskContextResolvers(unittest.TestCase):
    def test_role_skills_and_knowledge_resolvers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data", proxy_port=0)
            try:
                scope = ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[80])
                task = app.control.create_task("P2", "test role context", scope)
                tid = task["task_id"]
                skill_ids = [s.id for s in app.skills.list()[:3]]
                with app.store.transaction() as conn:
                    conn.execute(
                        "UPDATE tasks SET role_id = ?, skills_json = ? WHERE task_id = ?",
                        ("web_app", json.dumps(skill_ids), tid),
                    )
                role = app.resolve_task_role(tid)
                self.assertIsNotNone(role)
                self.assertEqual(role["role_id"], "web_app")
                self.assertTrue(role["prompt"])
                self.assertLessEqual(len(role["prompt"]), 3000)

                ctx = app.resolve_task_skills(tid)
                self.assertTrue(ctx.get("skills_index"))
                self.assertLessEqual(len(ctx["skills_index"]), 2000)
                self.assertTrue(ctx.get("skill_ids"))

                snippets = app.resolve_task_knowledge(tid, "sql injection union select")
                self.assertTrue(snippets)
                self.assertIn("text", snippets[0])
                self.assertLessEqual(len(snippets), 3)
            finally:
                app.close()

    def test_prompt_includes_role_skills_knowledge(self) -> None:
        scope = ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[80])
        ctx = HarnessContext(
            task_id="t1",
            intent_id="i1",
            worker_id="w1",
            title="web test",
            summary="check sqli",
            action_kind="web_recon",
            params={
                "role": {"role_id": "web_app", "name": "Web 应用", "prompt": "stay in scope", "risk_ceiling": "high", "tools": []},
                "skills_index": "- web-sqli-injection: SQLi playbook",
                "skill_bodies": [{"id": "web-sqli-injection", "content": "use sqlmap"}],
                "knowledge_snippets": [{"title": "SQLi", "heading": "checks", "text": "test quote", "source": "seed.md"}],
            },
            scope_policy=scope,
        )
        prompt = build_harness_bridge_prompt(ctx, history=[], turn_index=0)
        payload = json.loads(prompt.split("\n", 1)[1])
        self.assertEqual(payload["role"]["role_id"], "web_app")
        self.assertIn("web-sqli-injection", payload["skills_index"])
        self.assertEqual(payload["skill_bodies"][0]["id"], "web-sqli-injection")
        self.assertEqual(payload["knowledge_snippets"][0]["title"], "SQLi")
        rules = "\n".join(payload["rules"])
        self.assertIn("ROLE", rules)
        self.assertIn("SKILLS", rules)
        self.assertIn("KNOWLEDGE", rules)
        self.assertIn("job_start", payload["required_json_response_schema"]["actions"][0]["tool_name"])


class TestRoleAndAllowlistGating(unittest.TestCase):
    def test_tool_allowlist_denies_unlisted_tool(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data", proxy_port=0)
            try:
                scope = ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[80])
                task = app.control.create_task("Allowlist", "allowlist test", scope)
                tid = task["task_id"]
                app.control.set_task_status(tid, TaskStatus.RUNNING)
                with app.store.transaction() as conn:
                    conn.execute(
                        "UPDATE tasks SET tool_allowlist_json = ? WHERE task_id = ?",
                        (json.dumps(["http_probe"]), tid),
                    )
                denied = app.broker.submit(
                    ActionProposal(
                        task_id=tid,
                        intent_id="i",
                        worker_id="w",
                        tool_name="port_check",
                        target="127.0.0.1",
                        params={"port": 80},
                        rationale="allowlist denies port_check",
                        estimated_impact="low",
                        idempotency_key="allow_deny_1",
                    )
                )
                self.assertEqual(denied.status, ActionStatus.DENIED)
                self.assertIn("白名单", denied.reason)
                # Meta tools are always allowed even with an allowlist.
                meta = app.broker.submit(
                    ActionProposal(
                        task_id=tid,
                        intent_id="i",
                        worker_id="w",
                        tool_name="tool_search",
                        target="127.0.0.1",
                        params={"query": "nmap"},
                        rationale="meta tool bypasses allowlist",
                        estimated_impact="low",
                        idempotency_key="allow_meta_1",
                    )
                )
                self.assertEqual(meta.status, ActionStatus.SUCCEEDED, meta.reason)
            finally:
                app.close()

    def test_role_risk_ceiling_denies_high_impact_tool(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data", proxy_port=0)
            try:
                role = app.roles.create(
                    {
                        "name": "低风险观察员",
                        "description": "low ceiling role",
                        "prompt": "only passive checks",
                        "risk_ceiling": "low",
                        "tools": [],
                    }
                )
                scope = ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[80])
                task = app.control.create_task("Ceiling", "role ceiling test", scope)
                tid = task["task_id"]
                app.control.set_task_status(tid, TaskStatus.RUNNING)
                with app.store.transaction() as conn:
                    conn.execute(
                        "UPDATE tasks SET role_id = ? WHERE task_id = ?", (role["role_id"], tid)
                    )
                denied = app.broker.submit(
                    ActionProposal(
                        task_id=tid,
                        intent_id="i",
                        worker_id="w",
                        tool_name="nmap",
                        target="127.0.0.1",
                        params={"ports": "80"},
                        rationale="nmap risk medium exceeds low ceiling",
                        estimated_impact="low",
                        idempotency_key="ceiling_deny_1",
                    )
                )
                self.assertEqual(denied.status, ActionStatus.DENIED)
                self.assertIn("风险上限", denied.reason)
            finally:
                app.close()


class TestSkillAndKbTools(unittest.TestCase):
    def test_skill_list_skill_load_kb_search_through_broker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data", proxy_port=0)
            try:
                scope = ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[80])
                task = app.control.create_task("Tools", "skill/kb tool test", scope)
                tid = task["task_id"]
                app.control.set_task_status(tid, TaskStatus.RUNNING)

                listed = app.broker.submit(
                    ActionProposal(
                        task_id=tid,
                        intent_id="i",
                        worker_id="w",
                        tool_name="skill_list",
                        target="127.0.0.1",
                        params={"limit": 5},
                        rationale="list skills",
                        estimated_impact="low",
                        idempotency_key="skill_list_1",
                    )
                )
                self.assertEqual(listed.status, ActionStatus.SUCCEEDED, listed.reason)
                payload = json.loads(listed.stdout)
                self.assertGreaterEqual(payload["total"], 18)
                skill_id = payload["skills"][0]["id"]

                loaded = app.broker.submit(
                    ActionProposal(
                        task_id=tid,
                        intent_id="i",
                        worker_id="w",
                        tool_name="skill_load",
                        target="127.0.0.1",
                        params={"skill_id": skill_id, "max_chars": 2000},
                        rationale="load playbook",
                        estimated_impact="low",
                        idempotency_key="skill_load_1",
                    )
                )
                self.assertEqual(loaded.status, ActionStatus.SUCCEEDED, loaded.reason)
                body = json.loads(loaded.stdout)
                self.assertEqual(body["id"], skill_id)
                self.assertTrue(body["content"])

                kb = app.broker.submit(
                    ActionProposal(
                        task_id=tid,
                        intent_id="i",
                        worker_id="w",
                        tool_name="kb_search",
                        target="127.0.0.1",
                        params={"query": "sql injection", "top_k": 3},
                        rationale="search knowledge base",
                        estimated_impact="low",
                        idempotency_key="kb_search_1",
                    )
                )
                self.assertEqual(kb.status, ActionStatus.SUCCEEDED, kb.reason)
                kb_payload = json.loads(kb.stdout)
                self.assertTrue(kb_payload["results"])
                self.assertIn("text", kb_payload["results"][0])
            finally:
                app.close()


class TestP2WebAPI(unittest.TestCase):
    def test_skills_roles_knowledge_routes(self) -> None:
        import urllib.request

        from xterfusion.web import WebConsoleServer

        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data", proxy_port=0)
            srv = WebConsoleServer(app, host="127.0.0.1", port=0)
            host, port = srv.start(blocking=False)
            try:
                base = f"http://{host}:{port}"

                def get(path: str):
                    with urllib.request.urlopen(base + path, timeout=10) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))

                status, skills = get("/api/skills")
                self.assertEqual(status, 200)
                self.assertGreaterEqual(skills["total"], 18)
                status, roles = get("/api/roles")
                self.assertEqual(status, 200)
                self.assertTrue(any(r["role_id"] == "recon" for r in roles["roles"]))
                status, docs = get("/api/knowledge/stats")
                self.assertEqual(status, 200)
                self.assertGreaterEqual(docs["documents"], 15)
                status, search = get("/api/knowledge/search?q=sql%20injection")
                self.assertEqual(status, 200)
                self.assertTrue(search["results"])
            finally:
                srv.stop()
                app.close()


if __name__ == "__main__":
    unittest.main()
