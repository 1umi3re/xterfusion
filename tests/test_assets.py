"""Unit tests for the asset import / enrichment / DSL subsystem (xterfusion.assets)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from xterfusion.assets import (
    ALLOWED_FIELDS,
    AssetImportService,
    AssetRecord,
    DSLParseError,
    EnrichEngine,
    bound_attributes,
    import_file,
    list_asset_counts,
    mask_config,
    parse_csv,
    parse_json,
    parse_dsl,
    query_assets,
    to_observations,
)
from xterfusion.assets.importers import MAX_IMPORT_BYTES
from xterfusion.graphs import AssetGraph
from xterfusion.models import AssetOrigin, AssetType, ScopePolicy, utc_now_iso
from xterfusion.storage import StateStore


class AssetSubsystemTestCase(unittest.TestCase):
    """Shared temp-file StateStore + AssetGraph fixture."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = StateStore(self.root / "state.sqlite")
        self.asset_graph = AssetGraph(self.store)
        self.service = AssetImportService(self.store, self.asset_graph)
        self.engines: list[EnrichEngine] = []

    def tearDown(self) -> None:
        for engine in self.engines:
            engine.stop()
        self.store.close()
        self.tmp.cleanup()

    # -- helpers -----------------------------------------------------------
    def make_engine(self, **kwargs) -> EnrichEngine:
        engine = EnrichEngine(self.store, self.asset_graph, workers=2, **kwargs)
        self.engines.append(engine)
        return engine

    def asset_by_key(self, canonical_key: str):
        record = self.asset_graph.find_by_canonical_key(canonical_key)
        self.assertIsNotNone(record, f"missing asset {canonical_key}")
        return record

    def seed_anchor(self, asset_id: str, task_id: str = "task_assets") -> None:
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO tasks
                (task_id, name, raw_goal, scope_json, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (task_id, "asset task", "test assets", "{}", "running", now, now),
            )
            node_id = f"node_{task_id}"
            conn.execute(
                """
                INSERT OR IGNORE INTO exploration_nodes
                (node_id, task_id, node_type, title, summary, status, payload_json,
                 created_by, access_count, last_accessed_at, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (node_id, task_id, "fact", "node", "node", "open", "{}", "tester", 0, now, now, now),
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO anchors
                (anchor_id, task_id, node_id, asset_id, anchor_type, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (f"anc_{task_id}", task_id, node_id, asset_id, "tested", now),
            )

    def seed_enterprise(self, enterprise_id: str, code: str, targets: list[str]) -> None:
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO enterprises
                (enterprise_id, name, code, targets_json, notes, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    enterprise_id,
                    enterprise_id,
                    code,
                    json.dumps(targets),
                    "",
                    now,
                    now,
                ),
            )


class TestImportParsers(AssetSubsystemTestCase):
    def test_parse_csv_flexible_headers_bom_blank_lines_and_bad_rows(self) -> None:
        text = (
            "\ufeffHost,Asset_Type,Owner,Port,Technologies,Region\n"
            'portal.corp.local,subdomain,web-team,443,"nginx, react",eu\n'
            "\n"
            "10.0.0.5,ip,netops,,\n"
            ",ip,broken,,\n"
        )
        errors: list[dict] = []
        records = parse_csv(text, errors=errors)
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0].value, "portal.corp.local")
        self.assertEqual(records[0].asset_type, "subdomain")
        self.assertEqual(records[0].owner, "web-team")
        self.assertEqual(records[0].attrs["port"], 443)
        self.assertEqual(records[0].attrs["technologies"], ["nginx", "react"])
        self.assertEqual(records[0].attrs["region"], "eu")
        self.assertEqual(records[0].source, "csv")
        self.assertEqual(records[1].value, "10.0.0.5")
        self.assertEqual(records[1].asset_type, "ip")
        self.assertEqual(records[1].owner, "netops")
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0]["row"], 5)
        self.assertIn("Missing asset value", errors[0]["error"])

    def test_parse_csv_value_only_headerless_and_semicolon(self) -> None:
        headerless = parse_csv("portal.corp.local\n10.0.0.5\n")
        self.assertEqual([record.value for record in headerless], ["portal.corp.local", "10.0.0.5"])
        self.assertEqual([record.asset_type for record in headerless], ["subdomain", "ip"])

        semicolon = parse_csv("host;type;owner\napi.corp.local;subdomain;api\n")
        self.assertEqual(len(semicolon), 1)
        self.assertEqual(semicolon[0].asset_type, "subdomain")
        self.assertEqual(semicolon[0].owner, "api")

    def test_parse_csv_domain_alias_and_attrs_json_column(self) -> None:
        text = 'domain,owner,attrs\nexample.com,web,"{""status"": ""active"", ""port"": 443}"\n'
        records = parse_csv(text)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].value, "example.com")
        self.assertEqual(records[0].asset_type, "root_domain")
        self.assertEqual(records[0].attrs["status"], "active")
        self.assertEqual(records[0].attrs["port"], 443)

    def test_parse_json_list_wrapped_and_nested_shapes(self) -> None:
        payload = json.dumps(
            {
                "data": {
                    "results": [
                        {"host": "www.corp.local", "type": "subdomain", "owner": "web"},
                        {
                            "asset": {
                                "ip": "10.0.0.5",
                                "type": "ip",
                                "project_id": "proj_1",
                                "technologies": ["nginx"],
                            }
                        },
                    ]
                }
            }
        )
        records = parse_json(payload)
        self.assertEqual([record.value for record in records], ["www.corp.local", "10.0.0.5"])
        self.assertEqual(records[0].asset_type, "subdomain")
        self.assertEqual(records[1].asset_type, "ip")
        self.assertEqual(records[1].attrs["technologies"], ["nginx"])
        self.assertEqual(records[1].attrs["project_id"], "proj_1")

        single = parse_json(json.dumps({"url": "https://portal.corp.local/app", "owner": "web"}))
        self.assertEqual(len(single), 1)
        self.assertEqual(single[0].asset_type, "endpoint")
        self.assertEqual(single[0].value, "https://portal.corp.local/app")

        wrapped = parse_json(json.dumps({"assets": [{"value": "corp.local", "type": "domain"}]}))
        self.assertEqual(len(wrapped), 1)
        self.assertEqual(wrapped[0].asset_type, "root_domain")

    def test_parse_json_collects_bad_entries_and_invalid_documents(self) -> None:
        errors: list[dict] = []
        records = parse_json(
            json.dumps([{"host": "a.corp.local"}, 42, {"type": "ip", "nested": {"x": 1}}]),
            errors=errors,
        )
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].value, "a.corp.local")
        self.assertEqual(len(errors), 2)
        self.assertTrue(any("no usable value" in error["error"] for error in errors))

        invalid_errors: list[dict] = []
        self.assertEqual(parse_json("{not json", errors=invalid_errors), [])
        self.assertTrue(invalid_errors)

        ndjson = parse_json('{"host": "a.corp.local", "type": "subdomain"}\n{"ip": "10.0.0.5"}\n')
        self.assertEqual(len(ndjson), 2)

    def test_import_file_by_extension_and_size_cap(self) -> None:
        csv_path = self.root / "feed.csv"
        csv_path.write_text("host,type\na.corp.local,subdomain\n", encoding="utf-8")
        self.assertEqual(len(import_file(csv_path)), 1)

        json_path = self.root / "feed.json"
        json_path.write_text(json.dumps({"assets": [{"ip": "10.0.0.5"}]}), encoding="utf-8")
        records = import_file(json_path)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].asset_type, "ip")

        unsupported = self.root / "feed.txt"
        unsupported.write_text("nope", encoding="utf-8")
        with self.assertRaises(ValueError):
            import_file(unsupported)

        with self.assertRaises(ValueError):
            import_file(self.root / "missing.csv")

        oversized = self.root / "oversized.csv"
        with oversized.open("wb") as handle:
            handle.truncate(MAX_IMPORT_BYTES + 1)
        with self.assertRaises(ValueError) as raised:
            import_file(oversized)
        self.assertIn("cap", str(raised.exception))

    def test_to_observations_dedupes_and_bounds_attributes(self) -> None:
        records = [
            AssetRecord(
                value="PORTAL.corp.local",
                asset_type="subdomain",
                attrs={"technologies": ["nginx"], "huge": "x" * 5000, "flag": True},
                source="csv",
                owner="web",
            ),
            AssetRecord(
                value="portal.corp.local",
                asset_type="subdomain",
                attrs={"technologies": ["apache"], "status": "active"},
                source="json",
            ),
            AssetRecord(value="", asset_type="ip", source="csv"),
        ]
        observations = to_observations(records)
        self.assertEqual(len(observations), 1)
        observation = observations[0]
        self.assertIs(observation.asset_type, AssetType.SUBDOMAIN)
        self.assertIs(observation.origin, AssetOrigin.EXTERNAL_IMPORT)
        self.assertEqual(observation.owner, "web")
        self.assertEqual(observation.attributes["import_source"], "csv")
        self.assertEqual(observation.attributes["technologies"], ["nginx"])
        self.assertEqual(observation.attributes["status"], "active")
        self.assertLessEqual(len(observation.attributes["huge"]), 1000)
        self.assertEqual(observation.source_ref, "import:csv")

    def test_bound_attributes_caps_keys_and_json_size(self) -> None:
        bounded = bound_attributes(
            {f"key_{index}": "y" * 2000 for index in range(64)} | {"nested": {"a": [1, 2, 3]}}
        )
        self.assertLessEqual(len(bounded), 64)
        self.assertLessEqual(len(json.dumps(bounded)), 8192)
        self.assertEqual(bound_attributes([1, 2, 3]), {})

    def test_mask_config_recurses(self) -> None:
        masked = mask_config(
            {"api_key": "sk-1", "nested": {"password": "p", "url": "https://x"}, "empty": ""}
        )
        self.assertEqual(masked["api_key"], "***")
        self.assertEqual(masked["nested"]["password"], "***")
        self.assertEqual(masked["nested"]["url"], "https://x")
        self.assertEqual(masked["empty"], "")


class TestImportService(AssetSubsystemTestCase):
    def test_import_text_into_graph_and_records_run(self) -> None:
        text = (
            "host,type,owner,url\n"
            "portal.corp.local,subdomain,web,https://portal.corp.local\n"
            "api.corp.local,subdomain,api,\n"
            "10.0.0.5,ip,netops,\n"
        )
        result = self.service.import_text(text, fmt="csv", task_id="task_assets", source="manual")
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["imported"], 3)
        self.assertEqual(result["skipped"], 0)
        self.assertEqual(result["failed"], 0)
        self.assertEqual(len(result["asset_ids"]), 3)
        self.assertGreater(result["asset_graph_version"], 0)

        self.asset_by_key("subdomain:portal.corp.local")
        self.asset_by_key("subdomain:api.corp.local")
        self.asset_by_key("host:10.0.0.5")
        # Subdomains get their parent domain wired deterministically.
        self.asset_by_key("domain:corp.local")

        run = self.service.get_run(result["run_id"])
        self.assertIsNotNone(run)
        assert run is not None
        self.assertEqual(run["status"], "completed")
        self.assertEqual(run["kind"], "csv")
        self.assertEqual(run["imported"], 3)
        self.assertTrue(run["finished_at"])

        duplicate = self.service.import_text(
            "host\nportal.corp.local\nportal.corp.local\n", fmt="csv"
        )
        self.assertEqual(duplicate["skipped"], 1)
        self.assertEqual(duplicate["imported"], 1)

    def test_import_json_and_bad_rows_are_counted(self) -> None:
        payload = json.dumps(
            {
                "assets": [
                    {"type": "subdomain", "host": "portal.corp.local", "owner": "web"},
                    {"type": "ip", "ip": "10.0.0.5"},
                    {"type": "ip"},
                ]
            }
        )
        result = self.service.import_text(payload, fmt="json", source="json")
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["imported"], 2)
        self.assertEqual(result["failed"], 1)
        self.assertEqual(len(result["errors"]), 1)

        failed_format = self.service.import_text("a,b\n", fmt="xml")
        self.assertEqual(failed_format["status"], "failed")
        self.assertIn("Unsupported import format", failed_format["error"])

    def test_import_file_service_records_run(self) -> None:
        path = self.root / "assets.csv"
        path.write_text("host,type\na.corp.local,subdomain\n", encoding="utf-8")
        result = self.service.import_file(path, task_id="task_assets")
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["imported"], 1)
        self.assertEqual(result["path"], str(path))
        run = self.service.get_run(result["run_id"])
        self.assertIsNotNone(run)
        assert run is not None
        self.assertEqual(run["status"], "completed")

        missing = self.service.import_file(self.root / "missing.csv")
        self.assertEqual(missing["status"], "failed")
        self.assertIn("does not exist", missing["error"])

    def test_source_crud_masks_secrets_and_tracks_last_sync(self) -> None:
        source = self.service.add_source(
            "feed_csv",
            kind="csv",
            name="CSV feed",
            config={"url": "https://feeds.local/a.csv", "api_key": "sk-secret", "nested": {"password": "p"}},
        )
        self.assertEqual(source["source_id"], "feed_csv")
        self.assertEqual(source["config"]["api_key"], "***")
        self.assertEqual(source["config"]["nested"]["password"], "***")
        self.assertEqual(source["config"]["url"], "https://feeds.local/a.csv")

        raw = self.service.get_source("feed_csv", public=False)
        self.assertIsNotNone(raw)
        assert raw is not None
        self.assertEqual(raw["config"]["api_key"], "sk-secret")

        with self.assertRaises(ValueError):
            self.service.add_source("feed_csv")

        updated = self.service.update_source("feed_csv", name="Renamed", enabled=False)
        self.assertIsNotNone(updated)
        assert updated is not None
        self.assertEqual(updated["name"], "Renamed")
        self.assertFalse(updated["enabled"])

        result = self.service.import_text(
            "host,type\nb.corp.local,subdomain\n", fmt="csv", source="feed_csv"
        )
        self.assertEqual(result["status"], "completed")
        refreshed = self.service.get_source("feed_csv", public=True)
        self.assertIsNotNone(refreshed)
        assert refreshed is not None
        self.assertTrue(refreshed["last_sync"])

        self.assertTrue(self.service.delete_source("feed_csv"))
        self.assertIsNone(self.service.get_source("feed_csv"))
        self.assertEqual(self.service.list_sources(), [])
        self.assertFalse(self.service.delete_source("feed_csv"))
        self.assertIsNone(self.service.update_source("feed_csv", name="nope"))

    def test_ensure_schema_is_idempotent(self) -> None:
        self.service.ensure_schema()
        self.service.ensure_schema()
        tables = {
            str(row["name"])
            for row in self.store.fetchall("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
        self.assertIn("asset_sources", tables)
        self.assertIn("asset_import_runs", tables)
        source_columns = {
            str(row["name"]) for row in self.store.fetchall("PRAGMA table_info(asset_sources)")
        }
        self.assertEqual(
            source_columns,
            {
                "source_id",
                "kind",
                "name",
                "config_json",
                "enabled",
                "last_sync",
                "created_at",
                "updated_at",
            },
        )
        run_columns = {
            str(row["name"]) for row in self.store.fetchall("PRAGMA table_info(asset_import_runs)")
        }
        self.assertEqual(
            run_columns,
            {
                "run_id",
                "source_id",
                "kind",
                "status",
                "imported",
                "skipped",
                "failed",
                "error",
                "started_at",
                "finished_at",
            },
        )
        self.assertEqual(self.service.list_runs(), [])


class TestScopeSentrySync(AssetSubsystemTestCase):
    @staticmethod
    def _scope_assets() -> list[dict]:
        return [
            {
                "type": "subdomain",
                "host": "portal.corp.local",
                "url": "https://portal.corp.local",
                "technologies": ["nginx", "react"],
                "status": "active",
                "title": "Portal",
                "project_id": "proj_a",
            },
            {
                "type": "app",
                "host": "app.corp.local",
                "url": "https://app.corp.local/login",
                "project_id": "proj_a",
            },
            {"type": "ip", "ip": "10.0.0.5", "port": 8080, "project_id": "proj_a"},
        ]

    def test_sync_scopesentry_maps_and_pages_assets(self) -> None:
        calls: list[tuple[str, dict]] = []

        def mcp_call(tool_name, arguments):
            calls.append((tool_name, dict(arguments)))
            if tool_name == "list_projects":
                return {"projects": [{"id": "proj_a"}]}
            if tool_name == "list_assets":
                self.assertEqual(arguments.get("project_id"), "proj_a")
                if not arguments.get("cursor"):
                    return {"assets": self._scope_assets()[:2], "next_cursor": "page_2", "total": 3}
                return {"assets": self._scope_assets()[2:]}
            raise AssertionError(f"unexpected MCP tool {tool_name}")

        summary = self.service.sync_scopesentry(mcp_call, project_id="", limit=5000)
        self.assertEqual(summary["status"], "completed")
        self.assertEqual(summary["projects"], ["proj_a"])
        self.assertEqual(summary["fetched"], 3)
        self.assertEqual(summary["imported"], 3)
        self.assertEqual(summary["failed"], 0)
        self.assertEqual(summary["by_type"], {"subdomain": 1, "app": 1, "ip": 1})
        self.assertEqual(calls[0][0], "list_projects")
        self.assertTrue(any(call[1].get("cursor") == "page_2" for call in calls if call[0] == "list_assets"))

        subdomain = self.asset_by_key("subdomain:portal.corp.local")
        self.assertEqual(subdomain.attributes["technologies"], ["nginx", "react"])
        self.assertEqual(subdomain.attributes["status"], "active")
        self.assertEqual(subdomain.attributes["title"], "Portal")
        self.assertEqual(subdomain.attributes["import_source"], "scopesentry")
        self.assertIsNotNone(self.asset_graph.find_by_canonical_key("endpoint:https://app.corp.local/login"))
        ip_record = self.asset_by_key("host:10.0.0.5")
        self.assertEqual(ip_record.attributes["port"], 8080)

        run = self.service.get_run(summary["run_id"])
        self.assertIsNotNone(run)
        assert run is not None
        self.assertEqual(run["kind"], "scopesentry")
        self.assertEqual(run["imported"], 3)

    def test_sync_scopesentry_type_filter_and_project_listing_failure(self) -> None:
        def mcp_call(tool_name, arguments):
            if tool_name == "list_projects":
                raise RuntimeError("list_projects unsupported")
            if tool_name == "list_assets":
                self.assertNotIn("project_id", arguments)
                return {"assets": self._scope_assets()}
            raise AssertionError(f"unexpected MCP tool {tool_name}")

        summary = self.service.sync_scopesentry(mcp_call, project_id="", types=["ip"])
        self.assertEqual(summary["status"], "completed")
        self.assertEqual(summary["imported"], 1)
        self.assertEqual(summary["by_type"], {"ip": 1})
        self.assertEqual(summary["failed"], 0)
        self.assertTrue(summary["warnings"])
        self.assertIsNotNone(self.asset_graph.find_by_canonical_key("host:10.0.0.5"))
        self.assertIsNone(self.asset_graph.find_by_canonical_key("subdomain:portal.corp.local"))

    def test_sync_scopesentry_accepts_mcp_content_envelope(self) -> None:
        def mcp_call(tool_name, arguments):
            if tool_name == "list_assets":
                payload = {"assets": [{"type": "subdomain", "host": "mcp.corp.local"}]}
                return {"content": [{"type": "text", "text": json.dumps(payload)}]}
            return {"projects": []}

        summary = self.service.sync_scopesentry(mcp_call, project_id="proj_a")
        self.assertEqual(summary["status"], "completed")
        self.assertEqual(summary["imported"], 1)
        self.assertIsNotNone(self.asset_graph.find_by_canonical_key("subdomain:mcp.corp.local"))

    def test_sync_scopesentry_accepts_list_content_blocks(self) -> None:
        def mcp_call(tool_name, arguments):
            if tool_name == "list_assets":
                payload = {"assets": [{"type": "ip", "ip": "10.4.4.4"}]}
                return [{"type": "text", "text": json.dumps(payload)}]
            return {"projects": []}

        summary = self.service.sync_scopesentry(mcp_call, project_id="proj_a")
        self.assertEqual(summary["status"], "completed")
        self.assertEqual(summary["imported"], 1)
        self.assertIsNotNone(self.asset_graph.find_by_canonical_key("host:10.4.4.4"))

    def test_sync_scopesentry_list_assets_failure_is_reported(self) -> None:
        def mcp_call(tool_name, arguments):
            raise RuntimeError("scope sentry offline")

        summary = self.service.sync_scopesentry(mcp_call, project_id="proj_a")
        self.assertEqual(summary["status"], "completed")
        self.assertEqual(summary["imported"], 0)
        self.assertGreaterEqual(summary["failed"], 1)
        self.assertTrue(summary["errors"])


class TestDSL(AssetSubsystemTestCase):
    def _seed_queryable_assets(self) -> None:
        payload = {
            "assets": [
                {
                    "type": "subdomain",
                    "host": "portal.corp.local",
                    "owner": "web",
                    "attributes": {"status": 200, "technologies": ["nginx"]},
                },
                {
                    "type": "subdomain",
                    "host": "api.corp.local",
                    "owner": "api",
                    "attributes": {"status": 404, "technologies": ["flask"]},
                },
                {"type": "ip", "ip": "10.0.0.5", "owner": "netops"},
            ]
        }
        result = self.service.import_text(json.dumps(payload), fmt="json")
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["imported"], 3)

    def test_parse_dsl_boolean_ast_and_quotes(self) -> None:
        self.assertEqual(parse_dsl(""), {"type": "all"})
        self.assertEqual(parse_dsl("   "), {"type": "all"})

        ast = parse_dsl('type = subdomain AND (owner = web OR value contains "corp")')
        self.assertEqual(ast["type"], "and")
        self.assertEqual(ast["children"][0]["type"], "condition")
        self.assertEqual(ast["children"][0]["field"], "type")
        self.assertEqual(ast["children"][0]["value"], "subdomain")
        nested = ast["children"][1]
        self.assertEqual(nested["type"], "or")
        self.assertEqual(nested["children"][1]["op"], "contains")

        text_node = parse_dsl("portal")
        self.assertEqual(text_node, {"type": "text", "value": "portal"})

        in_node = parse_dsl('owner in ("web", "api")')
        self.assertEqual(in_node["op"], "in")
        self.assertEqual(in_node["values"], ["web", "api"])

        bracket_node = parse_dsl('type in [ip, subdomain]')
        self.assertEqual(bracket_node["values"], ["ip", "subdomain"])

        not_node = parse_dsl("NOT owner = blocked")
        self.assertEqual(not_node["type"], "not")

    def test_parse_dsl_rejects_unknown_fields_and_malformed_input(self) -> None:
        for bad in (
            "evil = 1",
            "type = ",
            "(type = ip",
            "type = ip)",
            'value contains "unterminated',
            "type == ip",
            "= ip",
        ):
            with self.assertRaises(DSLParseError, msg=bad):
                parse_dsl(bad)
        self.assertTrue(issubclass(DSLParseError, ValueError))
        self.assertIn("value", ALLOWED_FIELDS)

    def test_query_assets_boolean_ops_and_injection_safety(self) -> None:
        self._seed_queryable_assets()
        keys = lambda rows: {(row["asset_type"], row["display_value"]) for row in rows}  # noqa: E731

        self.assertEqual(
            keys(query_assets(self.store, "type = subdomain AND owner = web")),
            {("subdomain", "portal.corp.local")},
        )
        self.assertEqual(
            keys(query_assets(self.store, "type = ip OR owner = api")),
            {("ip", "10.0.0.5"), ("subdomain", "api.corp.local")},
        )
        self.assertEqual(
            keys(query_assets(self.store, '(owner = web OR owner = api) AND type = subdomain')),
            {("subdomain", "portal.corp.local"), ("subdomain", "api.corp.local")},
        )
        self.assertEqual(
            keys(query_assets(self.store, "owner in (web, netops)")),
            {("domain", "corp.local"), ("subdomain", "portal.corp.local"), ("ip", "10.0.0.5")},
        )
        self.assertEqual(
            keys(query_assets(self.store, "owner != web AND type = subdomain")),
            {("subdomain", "api.corp.local")},
        )
        self.assertEqual(
            keys(query_assets(self.store, "status = 200")),
            {("subdomain", "portal.corp.local")},
        )
        self.assertEqual(
            keys(query_assets(self.store, "technology contains nginx")),
            {("subdomain", "portal.corp.local")},
        )
        self.assertEqual(
            keys(query_assets(self.store, "technology = nginx")),
            {("subdomain", "portal.corp.local")},
        )
        self.assertEqual(
            keys(query_assets(self.store, "source = external_import")),
            {
                ("domain", "corp.local"),
                ("subdomain", "portal.corp.local"),
                ("subdomain", "api.corp.local"),
                ("ip", "10.0.0.5"),
            },
        )
        self.assertEqual(
            keys(query_assets(self.store, "type = root_domain")),
            {("domain", "corp.local")},
        )
        self.assertEqual(
            keys(query_assets(self.store, "status != 404")),
            {("domain", "corp.local"), ("subdomain", "portal.corp.local"), ("ip", "10.0.0.5")},
        )
        self.assertEqual(
            keys(query_assets(self.store, "owner in web, api")),
            {
                ("domain", "corp.local"),
                ("subdomain", "portal.corp.local"),
                ("subdomain", "api.corp.local"),
            },
        )
        self.assertEqual(
            keys(query_assets(self.store, "host startswith portal")),
            {("subdomain", "portal.corp.local")},
        )
        self.assertEqual(len(query_assets(self.store, "type = subdomain", limit=1)), 1)
        self.assertGreaterEqual(len(query_assets(self.store, "subdomain", limit=50)), 1)

        injection = "value = \"x'; DROP TABLE assets; --\""
        self.assertEqual(query_assets(self.store, injection), [])
        self.assertEqual(len(self.asset_graph.list_assets()), 4)
        injection_ast = parse_dsl(injection)
        self.assertIn("DROP TABLE", injection_ast["value"])

    def test_query_assets_task_and_company_filters(self) -> None:
        self._seed_queryable_assets()
        portal = self.asset_by_key("subdomain:portal.corp.local")
        self.seed_anchor(portal.asset_id, task_id="task_assets")
        self.seed_enterprise("ent_test", "TST", ["corp.local"])

        task_rows = query_assets(self.store, "", task_id="task_assets")
        self.assertEqual([row["canonical_key"] for row in task_rows], ["subdomain:portal.corp.local"])

        task_and_dsl = query_assets(self.store, "owner = web", task_id="task_assets")
        self.assertEqual(len(task_and_dsl), 1)

        company_rows = query_assets(self.store, "", company_id="ent_test")
        self.assertEqual(
            {row["display_value"] for row in company_rows},
            {"corp.local", "portal.corp.local", "api.corp.local"},
        )
        by_code = query_assets(self.store, "type = subdomain", company_id="TST")
        self.assertEqual(len(by_code), 2)
        self.assertEqual(query_assets(self.store, "", company_id="unknown_company"), [])

        # Explicit company tagging on imported assets is honored too.
        self.service.import_text(
            json.dumps(
                {
                    "assets": [
                        {
                            "type": "subdomain",
                            "host": "tagged.corp.local",
                            "company_id": "ent_tagged",
                        }
                    ]
                }
            ),
            fmt="json",
        )
        tagged = query_assets(self.store, "type = subdomain", company_id="ent_tagged")
        self.assertEqual([row["display_value"] for row in tagged], ["tagged.corp.local"])

        task_field = query_assets(self.store, "task_id = task_assets")
        self.assertEqual(len(task_field), 1)
        self.assertEqual(query_assets(self.store, "task_id != task_assets")[0]["display_value"], "corp.local")

    def test_list_asset_counts(self) -> None:
        self._seed_queryable_assets()
        counts = list_asset_counts(self.store)
        self.assertEqual(counts["total"], 4)
        self.assertEqual(counts["by_type"]["subdomain"], 2)
        self.assertEqual(counts["by_type"]["ip"], 1)
        self.assertEqual(counts["by_type"]["domain"], 1)
        self.assertEqual(counts["by_origin"]["external_import"], 4)
        self.assertGreater(counts["asset_graph_version"], 0)


class TestEnrich(AssetSubsystemTestCase):
    def _import_subdomain(self, host: str = "portal.corp.local") -> None:
        result = self.service.import_text(f"host,type,owner\n{host},subdomain,web\n", fmt="csv")
        self.assertEqual(result["imported"], 1)

    def test_dns_enrichment_writes_ips_relation_and_cooldown(self) -> None:
        self._import_subdomain()
        subdomain = self.asset_by_key("subdomain:portal.corp.local")
        resolver_calls: list[str] = []

        def resolver(host: str) -> list[str]:
            resolver_calls.append(host)
            return ["10.9.9.9", "10.9.9.10", "not-an-ip"]

        engine = self.make_engine(resolver=resolver, cooldown_sec=300)
        self.assertTrue(engine.submit(subdomain.asset_id, kind="dns"))
        self.assertTrue(engine.drain(timeout=5))
        self.assertEqual(resolver_calls, ["portal.corp.local"])
        stats = engine.stats()
        self.assertEqual(stats["dns"], 1)
        self.assertEqual(stats["failed"], 0)

        ip_one = self.asset_by_key("host:10.9.9.9")
        ip_two = self.asset_by_key("host:10.9.9.10")
        self.assertEqual(ip_one.attributes["enrich_kind"], "dns")
        self.assertEqual(ip_one.attributes["external_source_version"], "enrich")

        refreshed = self.asset_by_key("subdomain:portal.corp.local")
        self.assertEqual(refreshed.attributes["dns_ips"], ["10.9.9.9", "10.9.9.10"])

        parent_child = {
            (relation["parent_asset_id"], relation["child_asset_id"])
            for relation in self.asset_graph.list_relations()
        }
        self.assertIn((subdomain.asset_id, ip_one.asset_id), parent_child)

        # Cooldown blocks an immediate second submission of the same asset.
        self.assertFalse(engine.submit(subdomain.asset_id, kind="dns"))
        self.assertGreaterEqual(engine.stats()["skipped"], 1)

        # Distinct assets bypass the per-asset cooldown.
        self.assertTrue(engine.submit(ip_two.asset_id, kind="auto"))
        self.assertTrue(engine.drain(timeout=5))

    def test_http_enrichment_fail_closed_then_allowed_by_scope(self) -> None:
        self.service.import_text(
            json.dumps(
                {"assets": [{"type": "app", "host": "portal.corp.local", "url": "https://portal.corp.local"}]}
            ),
            fmt="json",
        )
        app = self.asset_by_key("endpoint:https://portal.corp.local/")
        probe_calls: list[str] = []

        def prober(url: str) -> dict:
            probe_calls.append(url)
            return {
                "status": 200,
                "title": "Corp Portal",
                "technologies": ["nginx", "react"],
                "content_type": "text/html; charset=utf-8",
                "url": url,
            }

        engine = self.make_engine(http_prober=prober, cooldown_sec=300)
        self.assertTrue(engine.submit(app.asset_id, kind="http"))
        self.assertTrue(engine.drain(timeout=5))
        self.assertEqual(probe_calls, [])
        self.assertEqual(engine.stats()["denied"], 1)
        self.assertNotIn("title", self.asset_by_key("endpoint:https://portal.corp.local/").attributes)

        engine.set_scope(ScopePolicy(allowed_domains=["corp.local"], allowed_ports=[80, 443]))
        self.assertTrue(engine.submit(app.asset_id, kind="http"))
        self.assertTrue(engine.drain(timeout=5))
        self.assertEqual(probe_calls, ["https://portal.corp.local"])
        self.assertEqual(engine.stats()["http"], 1)

        enriched = self.asset_by_key("endpoint:https://portal.corp.local/")
        self.assertEqual(enriched.attributes["status"], 200)
        self.assertEqual(enriched.attributes["http_status"], 200)
        self.assertEqual(enriched.attributes["title"], "Corp Portal")
        self.assertEqual(enriched.attributes["technologies"], ["nginx", "react"])
        self.assertEqual(enriched.attributes["content_type"], "text/html; charset=utf-8")
        self.assertIn("enrich:http", enriched.attributes["source_refs"])

    def test_http_enrichment_scope_denial_for_forbidden_target(self) -> None:
        self.service.import_text(
            json.dumps(
                {
                    "assets": [
                        {
                            "type": "app",
                            "host": "evil.other.local",
                            "url": "http://evil.other.local:8080",
                        }
                    ]
                }
            ),
            fmt="json",
        )
        app = self.asset_by_key("endpoint:http://evil.other.local:8080/")
        engine = self.make_engine(
            http_prober=lambda url: {"status": 200, "title": "should not run", "url": url},
            cooldown_sec=300,
        )
        engine.set_scope(
            ScopePolicy(
                allowed_domains=["corp.local"],
                allowed_ports=[80, 443],
                forbidden_targets=["evil.other.local"],
            )
        )
        self.assertTrue(engine.submit(app.asset_id, kind="http"))
        self.assertTrue(engine.drain(timeout=5))
        self.assertGreaterEqual(engine.stats()["denied"], 1)
        self.assertNotIn("title", self.asset_by_key("endpoint:http://evil.other.local:8080/").attributes)

    def test_auto_kind_and_unknown_asset_handling(self) -> None:
        self._import_subdomain()
        engine = self.make_engine(resolver=lambda host: ["10.1.1.1"], cooldown_sec=0)
        # Unknown asset ids never raise inside the worker.
        self.assertTrue(engine.submit("ast_missing", kind="dns"))
        self.assertTrue(engine.drain(timeout=5))
        self.assertGreaterEqual(engine.stats()["skipped"], 1)

        subdomain = self.asset_by_key("subdomain:portal.corp.local")
        engine2 = self.make_engine(resolver=lambda host: ["10.1.1.2"], cooldown_sec=0)
        self.assertTrue(engine2.submit(subdomain.asset_id, kind="auto"))
        self.assertTrue(engine2.drain(timeout=5))
        self.assertIsNotNone(self.asset_graph.find_by_canonical_key("host:10.1.1.2"))

    def test_lifecycle_drain_and_validation(self) -> None:
        engine = self.make_engine()
        self.assertTrue(engine.drain(timeout=0.1))
        engine.start()
        engine.start()
        self.assertTrue(engine.stats()["running"])
        engine.stop()
        self.assertFalse(engine.stats()["running"])
        with self.assertRaises(ValueError):
            engine.submit("", kind="dns")
        with self.assertRaises(ValueError):
            engine.submit("ast_whatever", kind="bogus")
        self.assertTrue(engine.drain(timeout=0.1))


if __name__ == "__main__":
    unittest.main()
