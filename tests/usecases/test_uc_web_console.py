"""Real product-surface use cases: Full Web Console (API + SPA + real browser UI)."""

from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import subprocess
import unittest
import urllib.error
import urllib.request

from xterfusion.models import ScopePolicy
from xterfusion.web import WebConsoleServer
from tests.usecases.support import ROOT, UseCaseBase, require_env


PLAYWRIGHT_PATH = os.environ.get(
    "XF_PLAYWRIGHT_PATH",
    "/home/rusmus/.npm/_npx/e41f203b7505f1fb/node_modules/playwright",
)


def _get(base: str, path: str) -> tuple[int, bytes, str]:
    req = urllib.request.Request(base + path)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=15) as resp:
            return resp.status, resp.read(), resp.headers.get("Content-Type", "")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), exc.headers.get("Content-Type", "")


class TestWebConsoleProductSurface(UseCaseBase):
    def setUp(self) -> None:
        super().setUp()
        self.app = self.make_app()
        self.server = WebConsoleServer(self.app, host="127.0.0.1", port=0)
        host, port = self.server.start(blocking=False)
        self.base = f"http://{host}:{port}"

    def tearDown(self) -> None:
        self.server.stop()
        super().tearDown()

    def test_spa_and_new_product_apis_are_live(self) -> None:
        status, body, ctype = _get(self.base, "/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", ctype)
        self.assertIn(b'id="root"', body)

        routes = [
            "/api/health",
            "/api/tool-adapters",
            "/api/mcp/servers",
            "/api/mcp/presets",
            "/api/skills",
            "/api/roles",
            "/api/knowledge/stats",
            "/api/knowledge/documents",
            "/api/asset-sources",
            "/api/assets/counts",
            "/api/assets/enrich/stats",
            "/api/notify/meta",
            "/api/notify/channels",
            "/api/notify/events",
            "/api/notify/deliveries",
            "/api/task-templates",
            "/api/task-categories",
            "/api/triggers",
            "/api/triggers/runs",
            "/api/cleanup",
            "/api/async-jobs",
            "/api/llm/records",
            "/api/llm/records/stats",
            "/api/webshells?task_id=task_none",
        ]
        for route in routes:
            ok, raw, ctype = _get(self.base, route)
            self.assertEqual(ok, 200, f"{route}: {raw[:300]!r}")
            self.assertIn("json", ctype, route)
            json.loads(raw.decode("utf-8"))

    def _post(self, path: str, payload: dict) -> tuple[int, dict]:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.base + path,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=20) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8") or "{}")

    def test_enterprise_task_creation_and_filter(self) -> None:
        status, payload = self._post(
            "/api/tasks",
            {
                "name": "UseCase Enterprise Task",
                "raw_goal": "authorized enterprise web assessment",
                "scope": {"allowed_hosts": ["127.0.0.1"], "allowed_ports": [8080]},
                "enterprise_id": "ent_acme_corp",
                "role_id": "web_app",
                "skills": ["web-sqli-injection"],
                "category": "web",
            },
        )
        self.assertEqual(status, 201, payload)
        tid = payload["task_id"]
        status, listing, _ctype = _get(self.base, "/api/tasks?enterprise_id=ent_acme_corp")
        self.assertEqual(status, 200)
        rows = json.loads(listing.decode("utf-8"))["tasks"]
        self.assertTrue(any(row["task_id"] == tid for row in rows))
        self.assertTrue(any(row["task_id"] == tid for row in rows))
        stored = self.app.store.fetchone(
            "SELECT enterprise_id FROM tasks WHERE task_id = ?", (tid,)
        )
        self.assertEqual(stored["enterprise_id"], "ent_acme_corp")

    def test_adapter_availability_probe_via_api(self) -> None:
        status, payload = self._post("/api/tool-adapters/probe", {"names": ["nmap", "ffuf"]})
        self.assertEqual(status, 200, payload)
        probes = payload.get("probes") or payload.get("results") or payload
        self.assertIn("nmap", json.dumps(probes))

    def test_side_question_and_report_export_apis(self) -> None:
        from xterfusion.models import (
            EvidenceMeta,
            EvidenceStrength,
            ExplorationNodeType,
            NodeStatus,
        )

        scope = {"allowed_hosts": ["127.0.0.1"], "allowed_ports": [8080]}
        status, payload = self._post(
            "/api/tasks",
            {"name": "UseCase Report Task", "raw_goal": "report export", "scope": scope},
        )
        self.assertEqual(status, 201, payload)
        tid = payload["task_id"]
        side_status, side = self._post(
            f"/api/tasks/{tid}/side-question",
            {"question": "当前任务状态？", "context": {"task_id": tid}},
        )
        self.assertIn(side_status, (200, 502), side)
        self.assertIn(side.get("status"), ("success", "completed", "failed"), side)

        node = self.app.exploration.add_node(
            task_id=tid,
            node_type=ExplorationNodeType.FINDING,
            title="UseCase Export Finding",
            summary="real target finding exported through the Web API",
            status=NodeStatus.CANDIDATE,
            created_by="worker_usecase",
            evidence=EvidenceMeta(
                source="http_probe",
                strength=EvidenceStrength.DIRECT_OBSERVATION,
                confidence=0.9,
                invalidation_conditions="target patched",
            ),
            payload={"vulnclass": "misconfig", "severity": "medium"},
        )
        for fmt, needle in (("csv", b"UseCase Export Finding"), ("sarif", b"2.1.0"), ("md", b"UseCase Export Finding")):
            ok, raw, ctype = _get(self.base, f"/api/tasks/{tid}/findings/export?format={fmt}")
            self.assertEqual(ok, 200, raw[:200])
            self.assertIn(needle, raw)

    def test_task_sse_stream_is_real_and_typed(self) -> None:
        scope = ScopePolicy(allow_local_workspace=True)
        task = self.app.control.create_task("SSE", "real stream use case", scope)
        tid = task["task_id"]
        host, port = self.base.split("://", 1)[1].split(":", 1)
        conn = http.client.HTTPConnection(host, int(port), timeout=10)
        conn.request("GET", f"/api/tasks/{tid}/stream")
        resp = conn.getresponse()
        self.assertEqual(resp.status, 200)
        self.assertIn("text/event-stream", resp.getheader("Content-Type", ""))
        received = b""
        try:
            while len(received) < 200:
                chunk = resp.read(200)
                if not chunk:
                    break
                received += chunk
        except Exception:  # noqa: BLE001 - stream is long-lived; a chunk is enough
            pass
        conn.close()
        self.assertIn(b"event:", received)
        self.assertIn(b"data:", received)

    def test_real_browser_ui_tabs(self) -> None:
        require_env(self, "XF_USECASE_BROWSER")
        if not Path(PLAYWRIGHT_PATH).exists():
            self.skipTest(f"Playwright module not found at {PLAYWRIGHT_PATH}")
        script = ROOT / "tests" / "usecases" / "ui_check.mjs"
        proc = subprocess.run(
            ["node", str(script), self.base],
            capture_output=True,
            text=True,
            timeout=180,
            env={**os.environ, "XF_PLAYWRIGHT_PATH": PLAYWRIGHT_PATH},
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertTrue(payload.get("ok"), payload)
        self.assertEqual(len(payload.get("results", [])), 6, payload)
        for item in payload["results"]:
            self.assertTrue(item["present"], item)
        self.assertFalse(payload.get("console_errors"), payload)


if __name__ == "__main__":
    unittest.main()
