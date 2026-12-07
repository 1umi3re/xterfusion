"""Unit tests for the Roles subsystem (templates, seeding, CRUD, helpers)."""

from __future__ import annotations

import json
from pathlib import Path
import re
import tempfile
import unittest

from xterfusion.roles import (
    MODEL_TIERS,
    RISK_CEILINGS,
    ROLE_SCHEMA_SQL,
    SKILL_TAGS,
    RoleService,
    RoleTemplate,
    load_role_templates,
)
from xterfusion.storage import StateStore


EXPECTED_ROLE_IDS = {
    "default",
    "recon",
    "web_app",
    "api_security",
    "active_directory",
    "cloud",
    "container_k8s",
    "binary",
    "forensics",
    "post_exploitation",
    "vuln_scan",
    "ctf",
    "reporting",
}

# Tool names dispatched by the execution layer (see execution/tools_spec.py
# DEFAULT_TOOL_SPECS and execution/sandbox.py).  Kept explicit here so a typo in
# a role template fails the suite instead of silently disabling a tool.
KNOWN_TOOL_NAMES = {
    "http_probe",
    "port_check",
    "repo_inspect",
    "sandbox_write_script",
    "sandbox_cmd",
    "outbound_transfer",
    "service_fingerprint",
    "dns_enum",
    "internal_service_probe",
    "credential_vault_test",
    "lateral_hop_request",
    "ctf_workspace_inspect",
    "binary_triage",
    "gdb_batch_debug",
    "tcp_interactive",
    "crypto_helper",
    "forensics_inspect",
    "artifact_fetch",
    "archive_extract",
    "sqlite_query",
    "hash_crack",
    "credential_reuse",
    "upload_exec",
}

ROLE_FIELDS = {
    "role_id",
    "name",
    "description",
    "prompt",
    "tools",
    "skills_tags",
    "model_tier",
    "risk_ceiling",
    "max_turns",
    "categories",
    "builtin",
    "enabled",
    "created_at",
    "updated_at",
}

ROLE_DB_COLUMNS = {
    "role_id",
    "name",
    "description",
    "prompt",
    "tools_json",
    "skills_tags_json",
    "model_tier",
    "risk_ceiling",
    "max_turns",
    "categories_json",
    "builtin",
    "enabled",
    "created_at",
    "updated_at",
}


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


class TestLoadRoleTemplates(unittest.TestCase):
    def test_loads_all_thirteen_builtin_roles(self) -> None:
        templates = load_role_templates()
        self.assertEqual(len(templates), 13)
        self.assertEqual(set(templates), EXPECTED_ROLE_IDS)
        for role_id, template in templates.items():
            self.assertIsInstance(template, RoleTemplate)
            self.assertEqual(template.role_id, role_id)
            self.assertTrue(template.builtin, role_id)
            self.assertTrue(template.enabled, role_id)

    def test_templates_have_actionable_prompts(self) -> None:
        for role_id, template in load_role_templates().items():
            with self.subTest(role=role_id):
                self.assertTrue(template.name.strip())
                self.assertTrue(template.description.strip())
                self.assertTrue(template.prompt.strip())
                lines = [line for line in template.prompt.splitlines() if line.strip()]
                self.assertGreaterEqual(len(lines), 5, role_id)
                self.assertLessEqual(len(lines), 15, role_id)
                self.assertIn("验证", template.prompt, role_id)

    def test_templates_use_valid_enums_and_limits(self) -> None:
        for role_id, template in load_role_templates().items():
            with self.subTest(role=role_id):
                self.assertIn(template.model_tier, MODEL_TIERS)
                self.assertIn(template.risk_ceiling, RISK_CEILINGS)
                self.assertGreaterEqual(template.max_turns, 1)
                self.assertLessEqual(template.max_turns, 30)
                self.assertTrue(template.categories)
                self.assertTrue(template.skills_tags)
                self.assertTrue(set(template.skills_tags).issubset(set(SKILL_TAGS)), role_id)

    def test_tool_allowlists_reference_real_tools(self) -> None:
        for role_id, template in load_role_templates().items():
            with self.subTest(role=role_id):
                self.assertTrue(set(template.tools).issubset(KNOWN_TOOL_NAMES), role_id)
                self.assertEqual(len(template.tools), len(set(template.tools)))
        # The default role inherits every tool (empty allow-list).
        self.assertEqual(load_role_templates()["default"].tools, [])
        # A read-only reporting role must not hold exploitation tools.
        reporting = load_role_templates()["reporting"]
        self.assertNotIn("upload_exec", reporting.tools)
        self.assertEqual(reporting.risk_ceiling, "low")

    def test_missing_directory_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "nope"
            with self.assertRaises(ValueError) as ctx:
                load_role_templates(missing)
        self.assertIn("not found", str(ctx.exception))
        self.assertIn(str(missing), str(ctx.exception))

    def test_empty_directory_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError) as ctx:
                load_role_templates(tmp)
        self.assertIn("no role template YAML files", str(ctx.exception))

    def test_invalid_templates_report_every_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root / "broken_yaml.yaml", "not a mapping\n")
            _write(
                root / "bad_enum.yaml",
                "role_id: bad_enum\n"
                "name: 坏枚举\n"
                "prompt: |\n"
                "  测试。\n"
                "model_tier: turbo\n"
                "risk_ceiling: extreme\n"
                "max_turns: 0\n",
            )
            _write(root / "missing_fields.yaml", "role_id: missing_fields\n")
            _write(root / "anchor.yaml", "role_id: &x demo\n")
            duplicated = "role_id: demo\nname: 演示\nprompt: |\n  提示。\n"
            _write(root / "dup_a.yaml", duplicated)
            _write(root / "dup_b.yaml", duplicated)
            with self.assertRaises(ValueError) as ctx:
                load_role_templates(root)
        message = str(ctx.exception)
        self.assertIn("invalid role template(s)", message)
        for expected in (
            "broken_yaml.yaml",
            "bad_enum.yaml",
            "missing_fields.yaml",
            "anchor.yaml",
            "dup_b.yaml",
            "'model_tier'",
            "'risk_ceiling'",
            "'max_turns'",
            "'prompt'",
            "duplicate role_id",
            "YAML parse error",
        ):
            self.assertIn(expected, message)

    def test_custom_directory_applies_documented_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write(
                Path(tmp) / "demo.yaml",
                "role_id: demo_role\n"
                "name: 演示角色\n"
                "description: 仅用于测试\n"
                "prompt: |\n"
                "  演示提示词。\n"
                "  第二行。\n"
                "tools: []\n",
            )
            templates = load_role_templates(tmp)
        self.assertEqual(set(templates), {"demo_role"})
        demo = templates["demo_role"]
        self.assertEqual(demo.name, "演示角色")
        self.assertEqual(demo.tools, [])
        self.assertEqual(demo.skills_tags, [])
        self.assertEqual(demo.categories, [])
        self.assertEqual(demo.model_tier, "standard")
        self.assertEqual(demo.risk_ceiling, "high")
        self.assertEqual(demo.max_turns, 12)
        self.assertTrue(demo.builtin)
        self.assertTrue(demo.enabled)


class TestRoleService(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.store = StateStore(self.root / "state.sqlite")
        self.service = RoleService(self.store)
        self.service.ensure_schema()
        self.seed = self.service.seed_builtin()

    # ----------------------------------------------------------------- schema
    def test_ensure_schema_is_idempotent_and_matches_expected_columns(self) -> None:
        self.service.ensure_schema()  # must not raise on an existing table
        table = self.store.fetchone(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='role_templates'"
        )
        self.assertIsNotNone(table)
        columns = {row["name"]: row for row in self.store.fetchall("PRAGMA table_info(role_templates)")}
        self.assertEqual(set(columns), ROLE_DB_COLUMNS)
        self.assertEqual(columns["role_id"]["pk"], 1)
        self.assertEqual(columns["tools_json"]["dflt_value"], "'[]'")
        self.assertEqual(columns["skills_tags_json"]["dflt_value"], "'[]'")
        self.assertEqual(columns["categories_json"]["dflt_value"], "'[]'")
        self.assertEqual(columns["model_tier"]["dflt_value"], "'standard'")
        self.assertEqual(columns["risk_ceiling"]["dflt_value"], "'high'")
        self.assertEqual(columns["max_turns"]["dflt_value"], "12")
        self.assertEqual(columns["builtin"]["dflt_value"], "0")
        self.assertEqual(columns["enabled"]["dflt_value"], "1")
        self.assertEqual(columns["name"]["notnull"], 1)
        self.assertIn("CREATE TABLE IF NOT EXISTS role_templates", ROLE_SCHEMA_SQL)

    def test_seed_builtin_is_idempotent(self) -> None:
        self.assertEqual(self.seed, {"total": 13, "inserted": 13, "skipped": 0})
        self.assertEqual(
            self.service.seed_builtin(), {"total": 13, "inserted": 0, "skipped": 13}
        )
        self.assertEqual(len(self.service.list_roles()), 13)

    def test_seed_builtin_auto_creates_schema_and_accepts_templates(self) -> None:
        other = tempfile.TemporaryDirectory()
        self.addCleanup(other.cleanup)
        store = StateStore(Path(other.name) / "fresh.sqlite")
        service = RoleService(store)
        templates = {
            "seed_only": RoleTemplate(
                role_id="seed_only",
                name="种子角色",
                description="",
                prompt="种子提示。",
            )
        }
        self.assertEqual(
            service.seed_builtin(templates), {"total": 1, "inserted": 1, "skipped": 0}
        )
        role = service.get("seed_only")
        self.assertIsNotNone(role)
        self.assertTrue(role["builtin"])
        with self.assertRaises(ValueError):
            service.seed_builtin({"bad": {"role_id": "bad"}})  # type: ignore[dict-item]

    def test_reseed_does_not_overwrite_operator_edited_builtin_prompt(self) -> None:
        edited = self.service.update("default", {"prompt": "操作员修改后的提示。"})
        self.assertIsNotNone(edited)
        self.assertEqual(self.service.role_prompt("default"), "操作员修改后的提示。")
        self.service.seed_builtin()
        self.assertEqual(self.service.role_prompt("default"), "操作员修改后的提示。")

    # ------------------------------------------------------------------ reads
    def test_list_and_get_roles(self) -> None:
        roles = self.service.list_roles()
        self.assertEqual({role["role_id"] for role in roles}, EXPECTED_ROLE_IDS)
        self.assertEqual(len(roles), 13)
        for role in roles:
            self.assertEqual(set(role), ROLE_FIELDS)
            self.assertIsInstance(role["tools"], list)
            self.assertIsInstance(role["skills_tags"], list)
            self.assertIsInstance(role["categories"], list)
            self.assertIsInstance(role["builtin"], bool)
            self.assertIsInstance(role["enabled"], bool)
            self.assertIsInstance(role["max_turns"], int)
            self.assertTrue(role["updated_at"])

        default = self.service.get("default")
        self.assertIsNotNone(default)
        self.assertEqual(default["name"], "通用渗透")
        self.assertEqual(default["tools"], [])
        self.assertTrue(default["prompt"].strip())
        self.assertIsNone(self.service.get("does_not_exist"))

    def test_list_roles_enabled_filter(self) -> None:
        self.service.update("recon", {"enabled": False})
        enabled_ids = {role["role_id"] for role in self.service.list_roles(enabled_only=True)}
        self.assertNotIn("recon", enabled_ids)
        self.assertEqual(len(enabled_ids), 12)
        all_ids = {role["role_id"] for role in self.service.list_roles()}
        self.assertIn("recon", all_ids)

    # ----------------------------------------------------------------- writes
    def test_create_custom_role_defaults(self) -> None:
        role = self.service.create({"name": "自定义渗透", "prompt": "你是自定义角色。"})
        self.assertRegex(role["role_id"], re.compile(r"^role_[0-9a-f]{12}$"))
        self.assertEqual(role["name"], "自定义渗透")
        self.assertFalse(role["builtin"])
        self.assertTrue(role["enabled"])
        self.assertEqual(role["description"], "")
        self.assertEqual(role["tools"], [])
        self.assertEqual(role["skills_tags"], [])
        self.assertEqual(role["categories"], [])
        self.assertEqual(role["model_tier"], "standard")
        self.assertEqual(role["risk_ceiling"], "high")
        self.assertEqual(role["max_turns"], 12)
        self.assertTrue(role["created_at"])
        self.assertTrue(role["updated_at"])
        self.assertEqual(self.service.get(role["role_id"]), role)

    def test_create_custom_role_full_payload(self) -> None:
        payload = {
            "name": "云侦察",
            "description": "云上资产梳理",
            "prompt": "你是云侦察角色，仅做只读梳理。",
            "tools": ["http_probe", "sandbox_cmd"],
            "skills_tags": ["cloud", "auth"],
            "model_tier": "strong",
            "risk_ceiling": "low",
            "max_turns": 7,
            "categories": ["cloud", "recon"],
            "enabled": False,
            "builtin": True,  # ignored for custom roles
        }
        role = self.service.create(payload)
        self.assertFalse(role["builtin"])
        self.assertFalse(role["enabled"])
        self.assertEqual(role["description"], "云上资产梳理")
        self.assertEqual(role["tools"], ["http_probe", "sandbox_cmd"])
        self.assertEqual(role["skills_tags"], ["cloud", "auth"])
        self.assertEqual(role["model_tier"], "strong")
        self.assertEqual(role["risk_ceiling"], "low")
        self.assertEqual(role["max_turns"], 7)
        self.assertEqual(role["categories"], ["cloud", "recon"])

    def test_create_accepts_web_form_scalars(self) -> None:
        role = self.service.create(
            {
                "name": "表单角色",
                "prompt": "表单提交的提示。",
                "tools": "http_probe, port_check",
                "categories": '["web"]',
                "enabled": "false",
            }
        )
        self.assertEqual(role["tools"], ["http_probe", "port_check"])
        self.assertEqual(role["categories"], ["web"])
        self.assertFalse(role["enabled"])

    def test_create_validation_errors(self) -> None:
        invalid_payloads = [
            ({}, "name"),
            ({"name": "   "}, "name"),
            ({"name": "x"}, "prompt"),
            ({"name": "x", "prompt": "y", "model_tier": "turbo"}, "model_tier"),
            ({"name": "x", "prompt": "y", "risk_ceiling": "extreme"}, "risk_ceiling"),
            ({"name": "x", "prompt": "y", "max_turns": 0}, "max_turns"),
            ({"name": "x", "prompt": "y", "max_turns": "many"}, "max_turns"),
        ]
        for payload, field_name in invalid_payloads:
            with self.subTest(payload=payload):
                with self.assertRaises(ValueError) as ctx:
                    self.service.create(payload)
                self.assertIn(field_name, str(ctx.exception))
        self.assertEqual(len(self.service.list_roles()), 13)

    def test_update_custom_role(self) -> None:
        role = self.service.create({"name": "待更新", "prompt": "旧提示。"})
        updated = self.service.update(
            role["role_id"],
            {
                "description": "新描述",
                "prompt": "新提示。",
                "tools": ["dns_enum"],
                "skills_tags": ["osint"],
                "categories": ["recon"],
                "model_tier": "fast",
                "risk_ceiling": "critical",
                "max_turns": 3,
                "enabled": False,
            },
        )
        self.assertIsNotNone(updated)
        self.assertEqual(updated["description"], "新描述")
        self.assertEqual(updated["prompt"], "新提示。")
        self.assertEqual(updated["tools"], ["dns_enum"])
        self.assertEqual(updated["skills_tags"], ["osint"])
        self.assertEqual(updated["categories"], ["recon"])
        self.assertEqual(updated["model_tier"], "fast")
        self.assertEqual(updated["risk_ceiling"], "critical")
        self.assertEqual(updated["max_turns"], 3)
        self.assertFalse(updated["enabled"])
        self.assertEqual(self.service.get(role["role_id"]), updated)

        # An empty patch is a no-op that does not bump updated_at.
        noop = self.service.update(role["role_id"], {})
        self.assertEqual(noop, updated)

    def test_update_rejects_immutable_unknown_and_missing(self) -> None:
        role = self.service.create({"name": "不可变", "prompt": "提示。"})
        for patch, expected in (
            ({"name": "新名字"}, "immutable"),
            ({"role_id": "other_id"}, "immutable"),
            ({"builtin": True}, "immutable"),
            ({"model_tierr": "fast"}, "unknown"),
        ):
            with self.subTest(patch=patch):
                with self.assertRaises(ValueError) as ctx:
                    self.service.update(role["role_id"], patch)
                self.assertIn(expected, str(ctx.exception))
        self.assertIsNone(self.service.update("missing_role", {"enabled": False}))
        with self.assertRaises(ValueError) as ctx:
            self.service.update(role["role_id"], {"model_tier": "turbo"})
        self.assertIn("model_tier", str(ctx.exception))

    def test_update_builtin_prompt_and_enabled_allowed(self) -> None:
        updated = self.service.update(
            "web_app", {"prompt": "操作员自定义的 Web 角色提示。", "enabled": False}
        )
        self.assertIsNotNone(updated)
        self.assertTrue(updated["builtin"])
        self.assertEqual(updated["prompt"], "操作员自定义的 Web 角色提示。")
        self.assertFalse(updated["enabled"])
        self.assertEqual(self.service.get("web_app")["name"], "Web 应用")
        self.assertNotIn(
            "web_app", {role["role_id"] for role in self.service.list_roles(enabled_only=True)}
        )

    def test_delete_custom_role_and_refuse_builtin(self) -> None:
        role = self.service.create({"name": "可删除", "prompt": "提示。"})
        self.assertTrue(self.service.delete(role["role_id"]))
        self.assertIsNone(self.service.get(role["role_id"]))
        self.assertFalse(self.service.delete(role["role_id"]))

        with self.assertRaises(ValueError) as ctx:
            self.service.delete("default")
        self.assertIn("builtin", str(ctx.exception))
        self.assertIsNotNone(self.service.get("default"))
        self.assertEqual(len(self.service.list_roles()), 13)

    # ------------------------------------------------------- JSON roundtrip
    def test_json_column_roundtrip(self) -> None:
        role = self.service.create(
            {
                "name": "JSON 往返",
                "prompt": "提示。",
                "tools": ["http_probe", "port_check"],
                "skills_tags": ["web", "injection"],
                "categories": ["custom"],
            }
        )
        raw = self.store.fetchone(
            "SELECT tools_json, skills_tags_json, categories_json, builtin, enabled, max_turns "
            "FROM role_templates WHERE role_id = ?",
            (role["role_id"],),
        )
        self.assertIsNotNone(raw)
        self.assertEqual(json.loads(raw["tools_json"]), ["http_probe", "port_check"])
        self.assertEqual(json.loads(raw["skills_tags_json"]), ["web", "injection"])
        self.assertEqual(json.loads(raw["categories_json"]), ["custom"])
        self.assertEqual(raw["builtin"], 0)
        self.assertEqual(raw["enabled"], 1)
        self.assertEqual(raw["max_turns"], 12)

        hydrated = self.service.get(role["role_id"])
        self.assertEqual(hydrated["tools"], ["http_probe", "port_check"])
        listed = {item["role_id"]: item for item in self.service.list_roles()}[role["role_id"]]
        self.assertEqual(listed["tools"], ["http_probe", "port_check"])
        self.assertIsInstance(listed["builtin"], bool)

    def test_to_public_dict(self) -> None:
        raw = self.store.fetchone("SELECT * FROM role_templates WHERE role_id = 'web_app'")
        public = self.service.to_public_dict(raw)
        self.assertNotIn("tools_json", public)
        self.assertNotIn("skills_tags_json", public)
        self.assertNotIn("categories_json", public)
        self.assertIsInstance(public["builtin"], bool)
        self.assertIsInstance(public["enabled"], bool)
        self.assertIsInstance(public["tools"], list)
        self.assertTrue(public["tools"])
        self.assertEqual(public["name"], "Web 应用")

        hydrated = self.service.get("web_app")
        self.assertEqual(self.service.to_public_dict(hydrated), public)
        self.assertEqual(self.service.to_public_dict(None), {})

    # --------------------------------------------------------------- helpers
    def test_convenience_readers_match_templates(self) -> None:
        templates = load_role_templates()
        for role_id, template in templates.items():
            with self.subTest(role=role_id):
                self.assertEqual(self.service.role_prompt(role_id), template.prompt)
                self.assertEqual(self.service.tools(role_id), template.tools)
                self.assertEqual(self.service.risk_ceiling(role_id), template.risk_ceiling)
        self.assertEqual(self.service.risk_ceiling("post_exploitation"), "critical")

    def test_convenience_readers_fail_closed_for_unknown_roles(self) -> None:
        self.assertEqual(self.service.role_prompt("ghost"), "")
        self.assertEqual(self.service.tools("ghost"), [])
        # Unknown roles must fall back to the most restrictive ceiling.
        self.assertEqual(self.service.risk_ceiling("ghost"), "low")


if __name__ == "__main__":
    unittest.main()
