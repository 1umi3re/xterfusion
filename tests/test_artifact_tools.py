"""Unit + local integration tests for the P1 artifact/DB/archive/credential tools.

Self-contained: ThreadingHTTPServer fixtures on 127.0.0.1, a real SQLite DB, real
zip/tar/gzip archives, and an in-memory ToolBroker stack.  No network/VPN/Docker.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import tarfile
import tempfile
import threading
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from xterfusion.control import ApprovalEngine, BudgetManager, ControlPlane
from xterfusion.execution import LocalSandboxChannel, ToolBroker
from xterfusion.execution.artifact_tools import _cap_output, tool_output_cap
from xterfusion.graphs import AssetGraph, CoverageCalculator, ExplorationGraph
from xterfusion.models import ActionProposal, ActionStatus, ScopePolicy, TaskStatus
from xterfusion.storage import EvidenceStore, StateStore


def _make_inner_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("inner.txt", "nested secret FLAG{inner_ok}")
    return buf.getvalue()


def _make_outer_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("secret.txt", "plain secret FLAG{zip_ok}")
        zf.writestr("inner.zip", _make_inner_zip())
    return buf.getvalue()


def _make_evil_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../escape.txt", "nope")
    return buf.getvalue()


def _make_sqlite_db() -> bytes:
    tmp = Path(tempfile.mkdtemp()) / "flags.db"
    con = sqlite3.connect(tmp)
    try:
        con.execute("CREATE TABLE users (id INTEGER, username TEXT, password TEXT)")
        con.execute(
            "INSERT INTO users VALUES (1, 'admin', 'FLAG{sqlite_ok}'), (2, 'guest', 'guest')"
        )
        con.commit()
    finally:
        con.close()
    data = tmp.read_bytes()
    tmp.unlink(missing_ok=True)
    return data


def _make_gzip() -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb") as gz:
        gz.write(b"gz payload FLAG{gzip_ok}")
    return buf.getvalue()


_FIXTURES: dict[str, Any] = {}


class _FixtureHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        return

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/backup.zip":
            self._send(200, _FIXTURES["outer_zip"], "application/zip")
        elif path == "/evil.zip":
            self._send(200, _FIXTURES["evil_zip"], "application/zip")
        elif path == "/flags.db":
            self._send(200, _FIXTURES["sqlite"], "application/x-sqlite3")
        elif path == "/config.php":
            self._send(200, _FIXTURES["config_text"], "text/plain")
        elif path == "/data.bin":
            self._send(200, b"A" * (1200 * 1024), "application/octet-stream")
        elif path == "/data2.bin":
            self._send(200, b"B" * (1200 * 1024), "application/octet-stream")
        elif path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://evil.invalid/steal")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/archive.tar.gz":
            self._send(200, _FIXTURES["tar_gz"], "application/gzip")
        elif path == "/payload.gz":
            self._send(200, _FIXTURES["gzip"], "application/gzip")
        elif path == "/api/admin":
            if self.headers.get("X-API-Key") == "secret_key_123":
                self._send(200, b'{"ok":true,"flag":"FLAG{key_ok}"}', "application/json")
            else:
                self._send(403, b'{"error":"forbidden"}', "application/json")
        elif path == "/uploads/shell.php":
            self._send(200, b"executed FLAG{upload_ok}", "text/plain")
        else:
            self._send(200, b"root page", "text/plain")

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        body = b'{"url":"/uploads/shell.php","status":"stored"}'
        self._send(200, body, "application/json")


class ArtifactToolTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not _FIXTURES:
            tar_buf = io.BytesIO()
            with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
                payload = b"tar payload FLAG{tar_ok}"
                info = tarfile.TarInfo("tar_secret.txt")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            _FIXTURES.update(
                {
                    "outer_zip": _make_outer_zip(),
                    "evil_zip": _make_evil_zip(),
                    "sqlite": _make_sqlite_db(),
                    "config_text": ("A" * 3000 + " FLAG{text_ok} tail").encode(),
                    "tar_gz": tar_buf.getvalue(),
                    "gzip": _make_gzip(),
                }
            )
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _FixtureHandler)
        cls.port = int(cls.server.server_address[1])
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = StateStore(self.root / "state.sqlite")
        self.evidence = EvidenceStore(self.store, self.root / "evidence")
        self.assets = AssetGraph(self.store)
        self.exp = ExplorationGraph(self.store)
        self.cov = CoverageCalculator(self.store, self.assets, self.exp, self.evidence)
        self.approval = ApprovalEngine(self.store, default_timeout_sec=5.0)
        self.budget = BudgetManager(self.store)
        self.control = ControlPlane(
            self.store, self.assets, self.exp, self.cov, self.approval, self.budget
        )
        self.channel = LocalSandboxChannel(self.root / "sandbox", store=self.store)
        self.broker = ToolBroker(
            self.store,
            self.evidence,
            self.control,
            self.approval,
            self.budget,
            self.channel,
        )
        self.scope = ScopePolicy(
            allowed_hosts=["127.0.0.1"],
            allowed_ports=[self.port],
            forbidden_targets=["169.254.169.254"],
            allow_local_workspace=True,
        )
        task = self.control.create_task("Artifact Tests", "artifact tooling", self.scope)
        self.task_id = str(task["task_id"])
        self.control.set_task_status(self.task_id, TaskStatus.RUNNING)
        self._seq = 0

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    # -- helpers -----------------------------------------------------------
    def submit(self, tool: str, params: dict[str, Any], *, target: str = "127.0.0.1",
               port: int | None = None, impact: str = "low") -> Any:
        self._seq += 1
        proposal = ActionProposal(
            task_id=self.task_id,
            intent_id="int_artifact",
            worker_id="worker_artifact",
            tool_name=tool,
            target=target,
            port=(self.port if port is None and target != "workspace://local" else port),
            params=params,
            rationale="artifact tool test action",
            estimated_impact="high" if tool == "upload_exec" else impact,
            idempotency_key=f"test_{tool}_{self._seq}",
            scope_policy=self.scope,
        )
        return self.broker.submit(proposal)

    @staticmethod
    def stdout_json(result: Any) -> dict[str, Any]:
        try:
            return json.loads(result.stdout or "{}")
        except json.JSONDecodeError:
            return {}


class TestArtifactFetch(ArtifactToolTestBase):
    def test_artifact_fetch_zip_evidence_and_determinism(self) -> None:
        res = self.submit("artifact_fetch", {"path": "/backup.zip", "auto_triage": True})
        self.assertEqual(res.status, ActionStatus.SUCCEEDED, res.stderr or res.reason)
        data = self.stdout_json(res)
        self.assertEqual(data["magic"], "ZIP archive")
        self.assertTrue(data["saved_rel_path"].startswith("work/artifacts/"))
        self.assertIn("FLAG{zip_ok}", data.get("flags_matched", []))
        # Raw bytes are content-addressed evidence and linked in node_audit artifacts.
        ev = self.evidence.get_record(data["sha256"])
        self.assertIsNotNone(ev)
        self.assertTrue(self.evidence.verify_integrity(data["sha256"]))
        artifacts = res.node_audit.get("artifacts") or []
        self.assertTrue(any(a["sha256"] == data["sha256"] for a in artifacts))
        # Deterministic: identical bytes => identical sha/path/stdout payload fields.
        res2 = self.submit("artifact_fetch", {"path": "/backup.zip", "auto_triage": False})
        data2 = self.stdout_json(res2)
        self.assertEqual(data["sha256"], data2["sha256"])
        self.assertEqual(data["saved_rel_path"], data2["saved_rel_path"])
        self.assertEqual(data["evidence_hash"], data2["evidence_hash"])

    def test_artifact_fetch_text_lfi_full_text_and_read_with(self) -> None:
        res = self.submit("artifact_fetch", {"path": "/config.php"})
        self.assertEqual(res.status, ActionStatus.SUCCEEDED, res.reason)
        data = self.stdout_json(res)
        self.assertTrue(data["is_text"])
        self.assertIn("FLAG{text_ok}", data.get("text", ""))
        self.assertIn("FLAG{text_ok}", data.get("flags_matched", []))
        read_rel = data["read_with"]["params"]["rel_path"]
        read_res = self.submit(
            "ctf_workspace_inspect",
            {"operation": "read_text", "rel_path": read_rel},
            target="workspace://local",
        )
        self.assertEqual(read_res.status, ActionStatus.SUCCEEDED, read_res.stderr)
        self.assertIn("FLAG{text_ok}", read_res.stdout)

    def test_artifact_fetch_size_limit(self) -> None:
        res = self.submit("artifact_fetch", {"path": "/data.bin", "max_bytes": 1024 * 1024})
        self.assertEqual(res.status, ActionStatus.FAILED)
        self.assertIn("artifact_too_large", res.stdout)

    def test_artifact_fetch_scope_and_redirect_jail(self) -> None:
        denied = self.submit("artifact_fetch", {"url": "http://10.99.9.9/secret"})
        self.assertIn(denied.status, (ActionStatus.FAILED, ActionStatus.DENIED))
        self.assertIn("Blocked", denied.stdout or denied.reason)
        # Cross-host redirect must not be followed; the 302 body is returned as-is.
        res = self.submit("artifact_fetch", {"path": "/redirect", "follow_redirects": True})
        self.assertEqual(res.status, ActionStatus.SUCCEEDED, res.reason)
        data = self.stdout_json(res)
        self.assertEqual(data["status_code"], 302)
        self.assertIn("127.0.0.1", data["final_url"])

    def test_artifact_quota(self) -> None:
        os.environ["XF_MAX_ARTIFACT_MB_PER_TASK"] = "1"
        try:
            first = self.submit("artifact_fetch", {"path": "/data.bin", "auto_triage": False})
            self.assertEqual(first.status, ActionStatus.SUCCEEDED, first.reason)
            second = self.submit("artifact_fetch", {"path": "/data2.bin", "auto_triage": False})
            self.assertEqual(second.status, ActionStatus.FAILED)
            self.assertIn("artifact_quota_exceeded", second.stdout)
        finally:
            os.environ.pop("XF_MAX_ARTIFACT_MB_PER_TASK", None)


class TestArchiveExtract(ArtifactToolTestBase):
    def test_archive_extract_manifest_and_cache(self) -> None:
        fetched = self.stdout_json(self.submit("artifact_fetch", {"path": "/backup.zip"}))
        res = self.submit("archive_extract", {"source": {"sha256": fetched["sha256"]}})
        self.assertEqual(res.status, ActionStatus.SUCCEEDED, res.stderr or res.reason)
        data = self.stdout_json(res)
        rels = [f["rel_path"] for f in data["files"]]
        self.assertTrue(any("secret.txt" in r for r in rels))
        self.assertIn("FLAG{zip_ok}", data.get("flags_matched", []))
        self.assertIn("manifest_evidence_hash", data)
        # Second call is served from the deterministic manifest cache.
        cached = self.stdout_json(
            self.submit("archive_extract", {"source": {"sha256": fetched["sha256"]}})
        )
        self.assertTrue(cached.get("cached"))

    def test_archive_extract_depth_one_no_nested_extraction(self) -> None:
        fetched = self.stdout_json(self.submit("artifact_fetch", {"path": "/backup.zip"}))
        triage = fetched.get("auto_triage", {}).get("archive", {})
        nested = triage.get("nested_archives") or []
        self.assertTrue(any("inner.zip" in n["rel_path"] for n in nested))
        # The inner flag is NOT surfaced by the depth-1 auto-triage of the outer archive.
        self.assertNotIn("FLAG{inner_ok}", fetched.get("text", ""))
        # An explicit second archive_extract (one depth per action) can extract it.
        rel = next(n["rel_path"] for n in nested if "inner.zip" in n["rel_path"])
        inner = self.submit("archive_extract", {"source": {"rel_path": rel}})
        self.assertEqual(inner.status, ActionStatus.SUCCEEDED, inner.stderr)
        self.assertIn("FLAG{inner_ok}", self.stdout_json(inner).get("flags_matched", []))

    def test_archive_extract_zip_slip_blocked(self) -> None:
        fetched = self.stdout_json(self.submit("artifact_fetch", {"path": "/evil.zip"}))
        res = self.submit("archive_extract", {"source": {"sha256": fetched["sha256"]}})
        self.assertEqual(res.status, ActionStatus.FAILED)
        self.assertIn("Zip-Slip", res.stdout + res.stderr)
        self.assertFalse((self.root / "escape.txt").exists())

    def test_archive_extract_tar_gz(self) -> None:
        fetched = self.stdout_json(self.submit("artifact_fetch", {"path": "/archive.tar.gz"}))
        res = self.submit("archive_extract", {"source": {"sha256": fetched["sha256"]}})
        self.assertEqual(res.status, ActionStatus.SUCCEEDED, res.stderr)
        data = self.stdout_json(res)
        self.assertTrue(any("tar_secret.txt" in f["rel_path"] for f in data["files"]))
        self.assertIn("FLAG{tar_ok}", data.get("flags_matched", []))


class TestSqliteQuery(ArtifactToolTestBase):
    def test_sqlite_query_schema_tables_rows_and_flags(self) -> None:
        fetched = self.stdout_json(self.submit("artifact_fetch", {"path": "/flags.db"}))
        tables = self.submit(
            "sqlite_query", {"source": {"sha256": fetched["sha256"]}, "operation": "tables"}
        )
        self.assertEqual(tables.status, ActionStatus.SUCCEEDED, tables.stderr)
        table_names = [t["name"] for t in self.stdout_json(tables)["tables"]]
        self.assertIn("users", table_names)
        rows = self.submit(
            "sqlite_query",
            {
                "source": {"sha256": fetched["sha256"]},
                "operation": "query",
                "sql": "SELECT id, username, password FROM users ORDER BY id",
            },
        )
        data = self.stdout_json(rows)
        self.assertEqual(data["row_count"], 2)
        self.assertIn("FLAG{sqlite_ok}", data.get("flags_matched", []))

    def test_sqlite_query_composite_one_action(self) -> None:
        before = int(
            self.store.fetchone("SELECT COUNT(*) AS c FROM actions WHERE tool_name='sqlite_query'")["c"]
        )
        res = self.submit(
            "sqlite_query",
            {
                "source": {"url": f"http://127.0.0.1:{self.port}/flags.db"},
                "operation": "query",
                "sql": "SELECT password FROM users WHERE id=1",
            },
        )
        self.assertEqual(res.status, ActionStatus.SUCCEEDED, res.stderr)
        after = int(
            self.store.fetchone("SELECT COUNT(*) AS c FROM actions WHERE tool_name='sqlite_query'")["c"]
        )
        self.assertEqual(after - before, 1)
        self.assertIn("FLAG{sqlite_ok}", res.stdout)

    def test_sqlite_query_readonly_guards_and_unchanged_db(self) -> None:
        fetched = self.stdout_json(self.submit("artifact_fetch", {"path": "/flags.db"}))
        sha = fetched["sha256"]
        saved = self.evidence.get_record(sha)
        db_path = Path(saved["storage_path"])
        before = hashlib.sha256(db_path.read_bytes()).hexdigest()
        for sql in (
            "DROP TABLE users",
            "INSERT INTO users VALUES (3,'x','y')",
            "ATTACH DATABASE '/tmp/x.db' AS other",
            "PRAGMA table_info(users)",
            "SELECT readfile('/etc/passwd')",
        ):
            res = self.submit(
                "sqlite_query",
                {"source": {"sha256": sha}, "operation": "query", "sql": sql},
            )
            self.assertIn(res.status, (ActionStatus.FAILED, ActionStatus.DENIED), sql)
        self.assertEqual(before, hashlib.sha256(db_path.read_bytes()).hexdigest())

    def test_sqlite_query_non_sqlite_and_path_jail(self) -> None:
        text = self.stdout_json(self.submit("artifact_fetch", {"path": "/config.php"}))
        not_db = self.submit(
            "sqlite_query", {"source": {"sha256": text["sha256"]}, "operation": "tables"}
        )
        self.assertEqual(not_db.status, ActionStatus.FAILED)
        self.assertIn("not_a_sqlite_file", not_db.stdout)
        jail = self.submit(
            "sqlite_query",
            {"source": {"rel_path": "../../../etc/passwd"}, "operation": "tables"},
            target="workspace://local",
        )
        self.assertIn(jail.status, (ActionStatus.FAILED, ActionStatus.DENIED))
        # Symlink inside the task workspace is rejected.
        artifacts = self.root / "sandbox" / "work" / self.task_id / "artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        link = artifacts / "link.db"
        try:
            link.symlink_to("/etc/passwd")
        except OSError:
            self.skipTest("symlinks unavailable on this platform")
        link_res = self.submit(
            "sqlite_query",
            {"source": {"rel_path": "work/artifacts/link.db"}, "operation": "tables"},
            target="workspace://local",
        )
        self.assertIn(link_res.status, (ActionStatus.FAILED, ActionStatus.DENIED))


class TestHashCrack(ArtifactToolTestBase):
    def test_hash_crack_md5_and_sha256(self) -> None:
        md5_hash = hashlib.md5(b"admin123").hexdigest()
        sha_hash = hashlib.sha256(b"letmein").hexdigest()
        res = self.submit(
            "hash_crack",
            {"hashes": [md5_hash, sha_hash], "candidates": ["nope", "admin123", "letmein"]},
            target="workspace://local",
            port=None,
        )
        self.assertEqual(res.status, ActionStatus.SUCCEEDED, res.stderr)
        data = self.stdout_json(res)
        matched = {m["hash"]: m["candidate"] for m in data["matches"]}
        self.assertEqual(matched.get(md5_hash), "admin123")
        self.assertEqual(matched.get(sha_hash), "letmein")
        self.assertGreaterEqual(data["tried"], 5)

    def test_hash_crack_from_captured_evidence_and_bounds(self) -> None:
        md5_hash = hashlib.md5(b"fromevidence").hexdigest()
        ev = self.evidence.put_text(
            task_id=self.task_id,
            text=f"leaked hash {md5_hash} and candidate fromevidence",
            source="test:evidence",
        )
        res = self.submit(
            "hash_crack",
            {
                "source_evidence_hashes": [ev],
                "candidate_source_evidence_hashes": [ev],
                "max_candidates": 10,
                "max_seconds": 3,
            },
            target="workspace://local",
            port=None,
        )
        self.assertEqual(res.status, ActionStatus.SUCCEEDED, res.stderr)
        self.assertIn("fromevidence", res.stdout)

    def test_hash_crack_bcrypt_optional(self) -> None:
        try:
            import bcrypt
        except Exception:
            self.skipTest("bcrypt module not installed")
        bcrypt_hash = bcrypt.hashpw(b"P@ssw0rd!", bcrypt.gensalt(rounds=4)).decode()
        res = self.submit(
            "hash_crack",
            {"hashes": [bcrypt_hash], "candidates": ["wrong", "P@ssw0rd!"]},
            target="workspace://local",
            port=None,
        )
        self.assertEqual(res.status, ActionStatus.SUCCEEDED, res.stderr)
        self.assertIn("P@ssw0rd!", res.stdout)


class TestCredentialReuseAndUpload(ArtifactToolTestBase):
    def _evidence(self) -> str:
        return self.evidence.put_text(
            task_id=self.task_id,
            text="config leaks API_KEY=secret_key_123",
            source="test:config",
        )

    def test_credential_reuse_ledger_and_redaction(self) -> None:
        ev = self._evidence()
        params = {
            "credential": {"kind": "header", "name": "X-API-Key", "value": "secret_key_123"},
            "source_evidence_hashes": [ev],
            "probes": [{"method": "GET", "path": "/api/admin"}],
        }
        res = self.submit("credential_reuse", params)
        self.assertEqual(res.status, ActionStatus.SUCCEEDED, res.stderr)
        data = self.stdout_json(res)
        self.assertTrue(data["probes"][0]["status_code"] == 200)
        self.assertIn("FLAG{key_ok}", data.get("flags_matched", []))
        # The secret must never be echoed into stdout/node_audit/history.
        self.assertNotIn("secret_key_123", res.stdout)
        self.assertNotIn("secret_key_123", json.dumps(res.node_audit))
        for _ in range(4):
            res = self.submit("credential_reuse", params)
            self.assertEqual(res.status, ActionStatus.SUCCEEDED, res.stderr)
        exhausted = self.submit("credential_reuse", params)
        self.assertEqual(exhausted.status, ActionStatus.FAILED)
        self.assertIn("quota exhausted", exhausted.stdout)

    def test_credential_reuse_requires_evidence_and_scope(self) -> None:
        missing = self.submit(
            "credential_reuse",
            {
                "credential": {"kind": "header", "name": "X", "value": "y"},
                "probes": [{"method": "GET", "path": "/api/admin"}],
            },
        )
        self.assertEqual(missing.status, ActionStatus.DENIED)
        self.assertIn("source_evidence_hashes", missing.reason)
        bad_ref = self.submit(
            "credential_reuse",
            {
                "credential": {"kind": "header", "name": "X", "value": "y"},
                "source_evidence_hashes": ["0" * 64],
                "probes": [{"method": "GET", "path": "/api/admin"}],
            },
        )
        self.assertEqual(bad_ref.status, ActionStatus.FAILED)
        self.assertIn("not found", bad_ref.stdout)

    def test_upload_exec_inline_and_invoke(self) -> None:
        res = self.submit(
            "upload_exec",
            {
                "payload": {
                    "kind": "inline",
                    "content": '<?php echo "FLAG{upload_ok}"; ?>',
                    "filename": "../../evil shell.php",
                },
                "upload": {"path": "/upload.php", "field": "file"},
                "invoke": [{"method": "GET", "path": "/uploads/shell.php"}],
            },
        )
        self.assertEqual(res.status, ActionStatus.SUCCEEDED, res.stderr or res.reason)
        data = self.stdout_json(res)
        self.assertEqual(data["invocations"][0]["status_code"], 200)
        self.assertIn("FLAG{upload_ok}", data.get("flags_matched", []))
        self.assertNotIn("/", data["payload_filename"])
        # Inline payload is always evidence-registered.
        ev = self.evidence.get_record(data["payload_sha256"])
        self.assertIsNotNone(ev)

    def test_upload_exec_payload_too_large(self) -> None:
        res = self.submit(
            "upload_exec",
            {
                "payload": {"kind": "inline", "content": "A" * (8 * 1024 * 1024 + 1)},
                "upload": {"path": "/upload.php"},
            },
        )
        self.assertEqual(res.status, ActionStatus.FAILED)
        self.assertIn("payload_too_large", res.stdout)


class TestOutputCap(ArtifactToolTestBase):
    def test_tool_output_self_cap(self) -> None:
        cap = tool_output_cap(self.store, "artifact_fetch")
        capped = _cap_output("x" * (cap * 2), cap)
        self.assertLessEqual(len(capped.encode("utf-8")), cap)
        self.assertIn("truncated", capped)

    def test_channel_self_caps_new_tool_output(self) -> None:
        captured: dict[str, Any] = {}

        def huge_handler(proposal: Any, scope: Any, root: Path) -> tuple[int, str, str]:
            return 0, "y" * 2_000_000, ""

        self.channel.register_tool("artifact_fetch", huge_handler)
        res = self.submit("artifact_fetch", {"path": "/whatever"})
        self.assertEqual(res.status, ActionStatus.SUCCEEDED, res.reason)
        self.assertLessEqual(len(res.stdout.encode("utf-8")), 524288 + 64)
        self.assertIn("truncated", res.stdout)
        events = self.store.fetchall(
            "SELECT event_type FROM audit_events WHERE task_id=? AND event_type='tool_output_truncated'",
            (self.task_id,),
        )
        self.assertTrue(events)
        captured["ok"] = True


if __name__ == "__main__":
    unittest.main()
