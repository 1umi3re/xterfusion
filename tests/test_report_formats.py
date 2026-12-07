"""Unit tests for deterministic finding report export formats (CSV/SARIF/Markdown/JSON)."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
import tempfile
import unittest

from xterfusion.eval.report_formats import (
    CSV_HEADERS,
    FINDINGS_JSON_SCHEMA,
    SARIF_SCHEMA_URI,
    SARIF_VERSION,
    collect_findings_payload,
    findings_to_csv,
    findings_to_json,
    findings_to_markdown,
    findings_to_sarif,
    severity_to_sarif_level,
)
from xterfusion.graphs import AssetGraph, ExplorationGraph
from xterfusion.models import (
    AssetObservation,
    AssetOrigin,
    AssetType,
    EvidenceMeta,
    EvidenceStrength,
    ExplorationNodeType,
    NodeStatus,
    ScopePolicy,
    utc_now_iso,
)
from xterfusion.storage import EvidenceStore, StateStore


class TestReportFormats(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = StateStore(self.root / "state.sqlite")
        self.evidence = EvidenceStore(self.store, self.root / "evidence")
        self.assets = AssetGraph(self.store)
        self.exp = ExplorationGraph(self.store)
        self.task_id = "task_report_01"
        self.scope = ScopePolicy(allowed_domains=["corp.local"], allowed_ports=[443])
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO tasks (task_id, name, raw_goal, scope_json, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    self.task_id,
                    "Report Task",
                    "Assess corp.local",
                    json.dumps(self.scope.to_dict()),
                    "running",
                    utc_now_iso(),
                    utc_now_iso(),
                ),
            )
        self.asset = self.assets.ingest_observation(
            AssetObservation(AssetType.DOMAIN, "corp.local", AssetOrigin.USER_SEED),
            task_id=self.task_id,
        )
        self.sqli_hash = self.evidence.put_text(
            self.task_id, "HTTP/1.1 200 OK\nSQL syntax error", source="http_probe"
        )
        self.banner_hash = self.evidence.put_text(
            self.task_id, "HTTP/1.1 200 OK\nServer: nginx/1.18", source="http_probe"
        )
        self.sqli = self.exp.add_node(
            task_id=self.task_id,
            node_type=ExplorationNodeType.FINDING,
            title="SQL injection in login form",
            summary="Error-based SQL injection allows authentication bypass",
            created_by="worker_1",
            evidence=EvidenceMeta(
                source="http_probe",
                strength=EvidenceStrength.DIRECT_OBSERVATION,
                confidence=0.95,
                invalidation_conditions="Login endpoint patched",
                evidence_hashes=[self.sqli_hash],
            ),
            payload={
                "severity": "critical",
                "vulnclass": "sqli",
                "confidence": 0.95,
                "url": "https://corp.local/login",
            },
            anchor_asset_ids=[self.asset.asset_id],
        )
        self.banner = self.exp.add_node(
            task_id=self.task_id,
            node_type=ExplorationNodeType.FINDING,
            title="Verbose server banner",
            summary="Server header discloses nginx version",
            created_by="worker_1",
            evidence=EvidenceMeta(
                source="http_probe",
                strength=EvidenceStrength.DIRECT_OBSERVATION,
                confidence=0.4,
                invalidation_conditions="Server headers scrubbed",
                evidence_hashes=[self.banner_hash],
            ),
            payload={"severity": "low", "vulnclass": "info-disclosure"},
        )
        self.exp.add_node(
            task_id=self.task_id,
            node_type=ExplorationNodeType.FACT,
            title="HTTP service on 443",
            summary="TLS endpoint reachable",
            created_by="worker_1",
            evidence=EvidenceMeta(
                source="port_check",
                strength=EvidenceStrength.DIRECT_OBSERVATION,
                confidence=0.99,
                invalidation_conditions="Service stopped",
            ),
        )

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    # -- collect_findings_payload -----------------------------------------
    def test_collect_findings_payload_maps_exploration_findings(self) -> None:
        payloads = collect_findings_payload(self.exp, self.task_id)
        self.assertEqual([payload["id"] for payload in payloads], [self.sqli.node_id, self.banner.node_id])
        sqli = payloads[0]
        self.assertEqual(sqli["title"], "SQL injection in login form")
        self.assertEqual(sqli["status"], NodeStatus.CANDIDATE.value)
        self.assertEqual(sqli["severity"], "critical")
        self.assertEqual(sqli["vulnclass"], "sqli")
        self.assertEqual(sqli["confidence"], 0.95)
        self.assertEqual(sqli["assets"], [self.asset.asset_id])
        self.assertEqual(sqli["evidence_hashes"], [self.sqli_hash])
        self.assertEqual(sqli["url"], "https://corp.local/login")
        self.assertIn("SQL injection", sqli["summary"])

        # Evidence confidence is the fallback when the payload carries none.
        self.assertEqual(payloads[1]["confidence"], 0.4)
        self.assertEqual(payloads[1]["url"], "")

        # Status filters accept enum members and raw strings, and only findings are exported.
        self.assertEqual(
            [payload["id"] for payload in collect_findings_payload(self.exp, self.task_id, ["candidate"])],
            [self.sqli.node_id, self.banner.node_id],
        )
        self.assertEqual(
            collect_findings_payload(self.exp, self.task_id, NodeStatus.VERIFIED), []
        )
        self.assertEqual(collect_findings_payload(self.exp, "task_unknown"), [])

    def test_collect_findings_payload_bounds_values(self) -> None:
        node = self.exp.add_node(
            task_id=self.task_id,
            node_type=ExplorationNodeType.FINDING,
            title="T" * 400,
            summary="S" * 5000,
            created_by="worker_1",
            evidence=EvidenceMeta(
                source="probe",
                strength=EvidenceStrength.DIRECT_OBSERVATION,
                confidence=0.5,
                invalidation_conditions="n/a",
                evidence_hashes=[f"hash{i:04d}" for i in range(150)],
            ),
            payload={
                "severity": "CRITICAL",
                "vulnclass": "v" * 600,
                "confidence": 2.0,
                "url": "https://corp.local/" + "a" * 3000,
                "assets": [f"asset{i}" for i in range(150)],
            },
        )
        payload = next(
            item
            for item in collect_findings_payload(self.exp, self.task_id)
            if item["id"] == node.node_id
        )
        self.assertEqual(payload["severity"], "critical")
        self.assertEqual(payload["confidence"], 1.0)
        self.assertEqual(len(payload["title"]), 300)
        self.assertEqual(len(payload["summary"]), 2000)
        self.assertLessEqual(len(payload["vulnclass"]), 500)
        self.assertLessEqual(len(payload["url"]), 2048)
        self.assertEqual(len(payload["evidence_hashes"]), 100)
        self.assertLessEqual(len(payload["assets"]), 100)

    # -- CSV ---------------------------------------------------------------
    def test_csv_stable_header_roundtrip_and_escaping(self) -> None:
        tricky = {
            "id": "fin_csv_01",
            "title": 'He said "hi", then\nleft',
            "severity": "MEDIUM",
            "vulnclass": "xss",
            "status": "verified",
            "confidence": 0.5,
            "assets": ["asset_a", "asset_b"],
            "evidence_hashes": ["h1", "h2"],
            "summary": "multi\nline, with comma and \"quotes\"",
        }
        text = findings_to_csv([tricky])
        self.assertTrue(text.startswith(",".join(CSV_HEADERS) + "\n"))
        self.assertTrue(text.endswith("\n"))
        self.assertNotIn("\r", text)

        rows = list(csv.reader(io.StringIO(text)))
        self.assertEqual(tuple(rows[0]), CSV_HEADERS)
        self.assertEqual(len(rows), 2)
        self.assertEqual(len(rows[1]), len(CSV_HEADERS))
        record = dict(zip(rows[0], rows[1]))
        self.assertEqual(record["id"], "fin_csv_01")
        self.assertEqual(record["title"], tricky["title"])
        self.assertEqual(record["severity"], "medium")
        self.assertEqual(record["vulnclass"], "xss")
        self.assertEqual(record["status"], "verified")
        self.assertEqual(record["confidence"], "0.5")
        self.assertEqual(record["assets"], "asset_a;asset_b")
        self.assertEqual(record["evidence_hashes"], "h1;h2")
        self.assertEqual(record["summary"], tricky["summary"])

        # Deterministic: identical input -> identical bytes; empty input -> header only.
        self.assertEqual(text, findings_to_csv([tricky]))
        self.assertEqual(findings_to_csv([]), ",".join(CSV_HEADERS) + "\n")

    def test_csv_from_collected_graph_payload(self) -> None:
        rows = list(csv.reader(io.StringIO(findings_to_csv(collect_findings_payload(self.exp, self.task_id)))))
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[1][0], self.sqli.node_id)
        self.assertEqual(rows[1][2], "critical")
        self.assertEqual(rows[1][6], self.asset.asset_id)
        self.assertEqual(rows[1][7], self.sqli_hash)
        self.assertEqual(rows[2][5], "0.4")  # evidence-confidence fallback

    # -- SARIF -------------------------------------------------------------
    def _sarif_findings(self) -> list[dict]:
        return [
            {
                "id": "f-crit",
                "title": "SQLi on login",
                "severity": "critical",
                "vulnclass": "sqli",
                "status": "verified",
                "confidence": 0.95,
                "evidence_hashes": ["h-crit"],
                "assets": ["asset-1"],
                "url": "https://corp.local/login",
                "summary": "Authentication bypass",
                "payload": {"url": "https://corp.local/login"},
            },
            {"id": "f-high", "title": "Stored XSS", "severity": "high", "vulnclass": "xss"},
            {"id": "f-med", "title": "Version leak", "severity": "medium", "vulnclass": "info-disclosure"},
            {"id": "f-low", "title": "Banner", "severity": "low", "vulnclass": "info-disclosure"},
            {"id": "f-info", "title": "Header", "severity": "informational", "vulnclass": "info-disclosure"},
            {"id": "f-odd", "title": "Unknown severity", "severity": "weird"},
        ]

    def test_sarif_structure_levels_and_locations(self) -> None:
        sarif = findings_to_sarif(self._sarif_findings(), task={"task_id": self.task_id, "name": "Report Task"})
        self.assertEqual(sarif["version"], SARIF_VERSION)
        self.assertEqual(sarif["$schema"], SARIF_SCHEMA_URI)
        self.assertEqual(len(sarif["runs"]), 1)
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "XterFusion")
        self.assertEqual(run["properties"]["task"]["task_id"], self.task_id)
        self.assertEqual(len(run["results"]), 6)
        self.assertGreaterEqual(len(run["tool"]["driver"]["rules"]), 3)
        rules = run["tool"]["driver"]["rules"]

        levels = [result["level"] for result in run["results"]]
        self.assertEqual(levels, ["error", "error", "warning", "note", "note", "warning"])
        for result in run["results"]:
            self.assertIn(result["ruleIndex"], range(len(rules)))
            self.assertEqual(result["ruleId"], rules[result["ruleIndex"]]["id"])
            self.assertIn("partialFingerprints", result)
            self.assertIn("properties", result)

        self.assertIn("locations", run["results"][0])
        self.assertEqual(
            run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "https://corp.local/login",
        )
        self.assertNotIn("locations", run["results"][1])
        self.assertEqual(run["results"][0]["properties"]["findingId"], "f-crit")
        self.assertEqual(run["results"][0]["properties"]["evidenceHashes"], ["h-crit"])
        self.assertEqual(run["results"][0]["properties"]["confidence"], 0.95)

        # Nested payload URL is honoured, and unknown severities degrade to warning.
        nested = findings_to_sarif([{"id": "f-n", "title": "Nested", "payload": {"url": "https://corp.local/x"}}])
        nested_result = nested["runs"][0]["results"][0]
        self.assertEqual(nested_result["level"], "warning")
        self.assertEqual(
            nested_result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "https://corp.local/x",
        )
        json.dumps(sarif)  # fully JSON-serializable

    def test_sarif_rules_are_deduplicated_and_fingerprints_are_stable(self) -> None:
        findings = self._sarif_findings()
        first = findings_to_sarif(findings)
        second = findings_to_sarif(json.loads(json.dumps(findings)))
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))

        rules = first["runs"][0]["tool"]["driver"]["rules"]
        rule_ids = [rule["id"] for rule in rules]
        self.assertEqual(len(rule_ids), len(set(rule_ids)))
        # Three info-disclosure findings share one rule.
        info_results = [
            result for result in first["runs"][0]["results"] if result["properties"]["vulnclass"] == "info-disclosure"
        ]
        self.assertEqual(len({result["ruleIndex"] for result in info_results}), 1)

        fingerprints = [
            result["partialFingerprints"]["xterfusionFinding/v1"]
            for result in first["runs"][0]["results"]
        ]
        self.assertEqual(len(set(fingerprints)), len(fingerprints))
        changed = [dict(finding) for finding in findings]
        changed[0] = {**changed[0], "title": "A different title"}
        changed_sarif = findings_to_sarif(changed)
        self.assertNotEqual(
            changed_sarif["runs"][0]["results"][0]["partialFingerprints"],
            first["runs"][0]["results"][0]["partialFingerprints"],
        )

        custom = findings_to_sarif([], tool_name="CustomScanner")
        self.assertEqual(custom["runs"][0]["tool"]["driver"]["name"], "CustomScanner")
        self.assertEqual(custom["runs"][0]["results"], [])
        self.assertEqual(custom["runs"][0]["tool"]["driver"]["rules"], [])

        self.assertEqual(severity_to_sarif_level("HIGH"), "error")
        self.assertEqual(severity_to_sarif_level(""), "warning")

    # -- Markdown ----------------------------------------------------------
    def test_markdown_is_deterministic_and_renders_findings(self) -> None:
        findings = [
            {
                "id": "f1",
                "title": "A | B injection",
                "summary": "Payload works\nacross lines",
                "severity": "critical",
                "status": "verified",
                "confidence": 0.9,
                "assets": ["asset-1"],
                "evidence_hashes": ["e" * 64],
                "url": "https://corp.local/a",
            }
        ]
        markdown = findings_to_markdown(findings, task={"task_id": self.task_id, "name": "Report Task"})
        self.assertEqual(
            markdown,
            findings_to_markdown(findings, task={"task_id": self.task_id, "name": "Report Task"}),
        )
        self.assertIn("# XterFusion Findings Report", markdown)
        self.assertIn("Report Task", markdown)
        self.assertIn("**Total findings:** 1", markdown)
        self.assertIn("**Severity distribution:** critical=1", markdown)
        self.assertIn("[CRITICAL] A | B injection", markdown)
        self.assertIn("A \\| B injection", markdown)  # pipes escaped in table cells
        self.assertIn("Payload works", markdown)
        self.assertIn("`" + "e" * 64 + "`", markdown)
        self.assertTrue(markdown.endswith("\n"))

        empty = findings_to_markdown([])
        self.assertIn("**Total findings:** 0", empty)
        self.assertIn("_No findings were recorded for this task._", empty)
        self.assertEqual(empty, findings_to_markdown([]))

    def test_markdown_from_collected_graph_payload(self) -> None:
        markdown = findings_to_markdown(collect_findings_payload(self.exp, self.task_id), task={"task_id": self.task_id})
        self.assertIn("SQL injection in login form", markdown)
        self.assertIn("Verbose server banner", markdown)
        self.assertNotIn("HTTP service on 443", markdown)  # facts are not findings
        self.assertIn(self.sqli_hash, markdown)

    # -- JSON --------------------------------------------------------------
    def test_json_is_deterministic_and_structured(self) -> None:
        findings = [
            {"id": "f2", "title": "SQL 注入", "severity": "high", "confidence": "0.8"},
            {"id": "f1", "title": "Banner", "severity": "low"},
        ]
        task = {"task_id": self.task_id, "name": "Report Task"}
        text = findings_to_json(findings, task=task)
        self.assertEqual(text, findings_to_json(json.loads(json.dumps(findings)), task=task))
        self.assertTrue(text.endswith("\n"))
        self.assertIn("SQL 注入", text)  # ensure_ascii=False keeps UTF-8 readable
        document = json.loads(text)
        self.assertEqual(document["schema"], FINDINGS_JSON_SCHEMA)
        self.assertEqual(document["count"], 2)
        self.assertEqual(document["task"]["task_id"], self.task_id)
        self.assertEqual([finding["id"] for finding in document["findings"]], ["f2", "f1"])
        self.assertEqual(document["findings"][0]["severity"], "high")
        self.assertEqual(document["findings"][0]["confidence"], 0.8)
        self.assertEqual(document["findings"][1]["confidence"], "")

        empty = json.loads(findings_to_json([], task=None))
        self.assertEqual(empty["task"], None)
        self.assertEqual(empty["findings"], [])
        self.assertEqual(empty["count"], 0)

    def test_json_outputs_are_stable_across_graph_collection(self) -> None:
        payloads = collect_findings_payload(self.exp, self.task_id)
        first = findings_to_json(payloads, task={"task_id": self.task_id})
        second = findings_to_json(collect_findings_payload(self.exp, self.task_id), task={"task_id": self.task_id})
        self.assertEqual(first, second)
        document = json.loads(first)
        self.assertEqual([finding["id"] for finding in document["findings"]], [self.sqli.node_id, self.banner.node_id])


if __name__ == "__main__":
    unittest.main()
