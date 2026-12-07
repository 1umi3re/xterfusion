"""Tests for the declarative external-tool adapter framework (P1 tool fabric)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from xterfusion.execution.tools_spec import ToolRegistry
from xterfusion.storage import StateStore
from xterfusion.toolpacks import (
    AdapterCatalog,
    AdapterSpec,
    AdapterValidationError,
    build_argv,
    load_adapter_dict,
    parse_output,
    available_adapter_names,
    record_probe,
    scope_targets,
    sync_adapters,
    adapter_to_tool_spec,
)
from xterfusion.toolpacks.build import AdapterArgError
from xterfusion.toolpacks.schema import ParamSpec


def _nmap(catalog: AdapterCatalog) -> AdapterSpec:
    spec = catalog.get("nmap")
    assert spec is not None
    return spec


class TestCatalog(unittest.TestCase):
    def test_bundled_catalog_loads_without_errors(self) -> None:
        catalog = AdapterCatalog.load()
        self.assertEqual(catalog.errors, [])
        self.assertGreaterEqual(len(catalog.specs), 64)
        for name, spec in catalog.specs.items():
            self.assertEqual(spec.name, name)
            self.assertEqual(spec.validate(), [], name)
        categories = {s.category for s in catalog.specs.values()}
        self.assertTrue(
            {"network", "web", "ad", "credentials", "exploit", "binary", "forensics", "cloud", "source"}
            .issubset(categories)
        )

    def test_high_risk_tools_default_to_approval_or_deny(self) -> None:
        catalog = AdapterCatalog.load()
        for spec in catalog.specs.values():
            if spec.risk_level in ("high", "critical"):
                self.assertIn(spec.default_decision, ("ask", "deny"), spec.name)

    def test_deny_only_tools_are_exploit_gated(self) -> None:
        catalog = AdapterCatalog.load()
        denied = {s.name for s in catalog.specs.values() if s.default_decision == "deny"}
        self.assertTrue({"metasploit", "msfvenom", "chisel", "proxychains4"}.issubset(denied))

    def test_loader_rejects_invalid_spec_and_reports_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text(
                json.dumps(
                    [
                        {
                            "name": "Bad Name",
                            "display_name": "x",
                            "category": "nope",
                            "description": "",
                            "binary": "",
                        }
                    ]
                ),
                encoding="utf-8",
            )
            catalog = AdapterCatalog.load(bundled_dir=tmp)
            self.assertIn("Bad Name", catalog.errors[0] + " ".join(catalog.errors))
            self.assertEqual(catalog.specs, {})

    def test_user_dir_overrides_bundled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "override.json"
            path.write_text(
                json.dumps(
                    {
                        "name": "nmap",
                        "display_name": "custom nmap",
                        "category": "network",
                        "description": "custom",
                        "binary": "nmap",
                        "params": [
                            {
                                "name": "target",
                                "type": "string",
                                "required": True,
                                "format": "positional",
                                "position": 10,
                            }
                        ],
                        "scope": {"target_param": "target"},
                    }
                ),
                encoding="utf-8",
            )
            catalog = AdapterCatalog.load(user_dir=tmp)
            self.assertEqual(catalog.specs["nmap"].display_name, "custom nmap")


class TestBuildArgv(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog = AdapterCatalog.load()

    def test_nmap_argv(self) -> None:
        spec = _nmap(self.catalog)
        argv = build_argv(
            spec,
            {"ports": "80,443", "timing": "4", "nse_scripts": "vuln"},
            target="10.0.0.5",
        )
        self.assertEqual(
            argv[:2], ["nmap", "-sT"]
        )
        self.assertIn("-sV", argv)
        self.assertEqual(argv[-1], "10.0.0.5")
        self.assertIn("-p", argv)
        self.assertEqual(argv[argv.index("-p") + 1], "80,443")
        self.assertIn("-T4", argv)
        self.assertEqual(argv[argv.index("--script") + 1], "vuln")

    def test_masscan_concat_format(self) -> None:
        argv = build_argv(self.catalog.get("masscan"), {"ports": "80,443"}, target="10.0.0.0/24")
        self.assertIn("-p80,443", argv)

    def test_hydra_positional_order(self) -> None:
        argv = build_argv(
            self.catalog.get("hydra"),
            {"user": "admin", "password": "x", "service": "ssh"},
            target="10.0.0.9",
        )
        self.assertEqual(argv[-2:], ["10.0.0.9", "ssh"])

    def test_gobuster_subcommand_before_flags(self) -> None:
        argv = build_argv(
            self.catalog.get("gobuster"),
            {"wordlist": "/w.txt", "threads": "10"},
            target="http://10.0.0.9/",
        )
        self.assertEqual(argv[:2], ["gobuster", "dir"])
        self.assertLess(argv.index("dir"), argv.index("-u"))
        self.assertEqual(argv[argv.index("-u") + 1], "http://10.0.0.9/")

    def test_sqlmap_combined_and_flag(self) -> None:
        argv = build_argv(
            self.catalog.get("sqlmap"),
            {"level": "3", "batch": True, "data": "a=1"},
            target="http://10.0.0.9/item?id=1",
        )
        self.assertIn("--level=3", argv)
        self.assertIn("--batch", argv)
        self.assertEqual(argv[argv.index("--data") + 1], "a=1")

    def test_default_value_is_used(self) -> None:
        argv = build_argv(
            self.catalog.get("ffuf"),
            {"target": "http://10.0.0.9/FUZZ"},
        )
        self.assertEqual(argv[argv.index("-w") + 1], "/opt/xf/wordlists/common.txt")

    def test_additional_args_split_and_capped(self) -> None:
        argv = build_argv(
            _nmap(self.catalog),
            {"additional_args": "--max-retries 3 -v"},
            target="10.0.0.5",
        )
        self.assertIn("--max-retries", argv)
        self.assertIn("3", argv)
        with self.assertRaises(AdapterArgError):
            build_argv(
                _nmap(self.catalog),
                {"additional_args": " ".join(f"-x{i}" for i in range(40))},
                target="10.0.0.5",
            )

    def test_required_missing_raises(self) -> None:
        with self.assertRaises(AdapterArgError):
            build_argv(self.catalog.get("sqlmap"), {}, target="")

    def test_invalid_enum_and_control_chars_raise(self) -> None:
        with self.assertRaises(AdapterArgError):
            build_argv(_nmap(self.catalog), {"timing": "9"}, target="10.0.0.5")
        with self.assertRaises(AdapterArgError):
            build_argv(_nmap(self.catalog), {"nse_scripts": "a\nb"}, target="10.0.0.5")

    def test_target_is_injected_when_param_missing(self) -> None:
        argv = build_argv(self.catalog.get("whatweb"), {}, target="http://x.test/")
        self.assertEqual(argv[-1], "http://x.test/")

    def test_no_shell_metacharacter_expansion(self) -> None:
        # argv tokens are passed verbatim; a semicolon stays inside one token.
        argv = build_argv(
            self.catalog.get("searchsploit"),
            {"query": "apache; id"},
        )
        self.assertIn("apache; id", argv)
        self.assertNotIn("id", argv)

    def test_workspace_tools_do_not_inject_target(self) -> None:
        argv = build_argv(
            self.catalog.get("checksec"),
            {"file": "/work/samples/app"},
            target="workspace://local",
        )
        self.assertEqual(argv, ["checksec", "--file=/work/samples/app"])

    def test_scope_targets_mixed_ports_and_ranges(self) -> None:
        targets, ports, ranges = scope_targets(
            _nmap(self.catalog),
            {"target": "10.0.0.5", "ports": "80,443,8000-8100"},
        )
        self.assertEqual(targets, ["10.0.0.5"])
        self.assertEqual(ports, [80, 443])
        self.assertEqual(ranges, ["8000-8100"])

    def test_scope_targets_hostlist(self) -> None:
        spec = AdapterSpec.from_dict(
            {
                "name": "multi",
                "display_name": "multi",
                "category": "network",
                "description": "x",
                "binary": "nmap",
                "params": [
                    {"name": "targets", "type": "string", "required": True, "flag": "-iL", "format": "flag"},
                ],
                "scope": {"targets_param": "targets", "target_kind": "hostlist"},
            }
        )
        targets, _, _ = scope_targets(spec, {"targets": "10.0.0.1,10.0.0.2"})
        self.assertEqual(targets, ["10.0.0.1", "10.0.0.2"])


class TestParseOutput(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog = AdapterCatalog.load()

    def test_json_output(self) -> None:
        spec = self.catalog.get("httpx")
        # force JSON format for the test
        spec.output.format = "json"
        out = parse_output(spec, 'prefix {"a": 1} suffix', "", 0)
        self.assertEqual(out["data"], {"a": 1})
        self.assertTrue(out["ok"])

    def test_jsonl_output(self) -> None:
        spec = self.catalog.get("nuclei")
        out = parse_output(spec, '{"x":1}\nnot-json\n{"x":2}\n', "", 0)
        self.assertEqual(len(out["data"]), 3)
        self.assertEqual(out["unparsed_lines"], 1)

    def test_text_summary_and_error_pattern(self) -> None:
        spec = _nmap(self.catalog)
        out = parse_output(spec, "line1\nline2\n", "Failed to resolve target", 0)
        self.assertFalse(out["ok"])
        self.assertIn("error_patterns_matched", out)
        self.assertEqual(out["summary"], "line1\nline2")

    def test_output_capped(self) -> None:
        spec = _nmap(self.catalog)
        out = parse_output(spec, "x" * 300_000, "", 1)
        self.assertIn("truncated", out["stdout"])


class TestToolSpecSync(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.store = StateStore(Path(self.tmp.name) / "state.sqlite")
        self.registry = ToolRegistry(self.store)
        self.catalog = AdapterCatalog.load()

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def test_adapter_to_tool_spec_contract(self) -> None:
        spec = adapter_to_tool_spec(_nmap(self.catalog))
        self.assertEqual(spec["tool_name"], "nmap")
        self.assertEqual(spec["allowed_channels"], ["docker"])
        self.assertEqual(spec["default_decision"], "ask")
        # The single-target param is supplied from ActionProposal.target, not params.
        self.assertNotIn("target", spec["param_schema"]["required"])
        self.assertNotIn("target", spec["param_schema"]["properties"])
        self.assertTrue(spec["explanation_template"]["rationale"])

    def test_sync_inserts_then_skips_identical(self) -> None:
        first = sync_adapters(self.catalog, self.registry, self.store)
        self.assertGreaterEqual(first["inserted"], 64)
        self.assertEqual(first["errors"], [])
        row = self.registry.get_spec("nmap")
        self.assertIsNotNone(row)
        self.assertEqual(row["source"], "adapter")
        self.assertTrue(row["enabled"])
        second = sync_adapters(self.catalog, self.registry, self.store)
        self.assertEqual(second["skipped"], first["inserted"] + first["updated"])
        self.assertEqual(second["inserted"], 0)

    def test_operator_edit_survives_resync(self) -> None:
        sync_adapters(self.catalog, self.registry, self.store)
        self.registry.update_spec("nmap", {"default_decision": "deny"})
        row = self.registry.get_spec("nmap")
        self.assertTrue(row["user_modified"])
        sync_adapters(self.catalog, self.registry, self.store)
        again = self.registry.get_spec("nmap")
        self.assertEqual(again["default_decision"], "deny")
        self.assertTrue(again["user_modified"])

    def test_adapter_row_and_probe(self) -> None:
        sync_adapters(self.catalog, self.registry, self.store)
        rows = self.store.fetchall("SELECT * FROM tool_adapters WHERE adapter_name = 'nmap'")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["binary"], "nmap")
        self.assertIsNone(rows[0]["available"])
        record_probe(self.store, "nmap", available=False, error="not found")
        rows = self.store.fetchall("SELECT * FROM tool_adapters WHERE adapter_name = 'nmap'")
        self.assertEqual(rows[0]["available"], 0)
        self.assertEqual(rows[0]["last_probe_error"], "not found")
        names = available_adapter_names(self.store)
        self.assertNotIn("nmap", names)
        self.assertIn("sqlmap", names)  # unknown availability is treated as available

    def test_builtin_spec_not_overwritten_by_adapter_sync(self) -> None:
        self.assertEqual(self.registry.get_spec("http_probe")["source"], "builtin")


class TestSchemaValidation(unittest.TestCase):
    def _base(self, **overrides):
        data = {
            "name": "demo",
            "display_name": "Demo",
            "category": "web",
            "description": "demo tool",
            "binary": "demo",
            "params": [
                {"name": "target", "type": "string", "required": True, "format": "positional", "position": 10}
            ],
            "scope": {"target_param": "target"},
        }
        data.update(overrides)
        return data

    def test_valid_spec(self) -> None:
        self.assertIsNotNone(load_adapter_dict(self._base()))

    def test_invalid_category_and_risk(self) -> None:
        with self.assertRaises(AdapterValidationError) as ctx:
            load_adapter_dict(self._base(category="nope", risk_level="insane"))
        text = " ".join(ctx.exception.errors)
        self.assertIn("category", text)
        self.assertIn("risk_level", text)

    def test_flag_format_requires_flag(self) -> None:
        with self.assertRaises(AdapterValidationError):
            load_adapter_dict(
                self._base(
                    params=[{"name": "x", "type": "string", "format": "flag"}],
                    scope={"target_param": ""},
                )
            )

    def test_template_requires_value(self) -> None:
        with self.assertRaises(AdapterValidationError):
            load_adapter_dict(
                self._base(
                    params=[{"name": "x", "type": "string", "format": "template", "template": "-T"}],
                    scope={"target_param": ""},
                )
            )

    def test_raw_only_additional_args(self) -> None:
        with self.assertRaises(AdapterValidationError):
            load_adapter_dict(
                self._base(
                    params=[{"name": "raw", "type": "string", "format": "raw"}],
                    scope={"target_param": ""},
                )
            )

    def test_scope_reference_must_exist(self) -> None:
        with self.assertRaises(AdapterValidationError):
            load_adapter_dict(self._base(scope={"target_param": "missing"}))


if __name__ == "__main__":
    unittest.main()
