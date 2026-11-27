"""Regression tests for the legacy audit-chain backfill migration.

Older databases predate the SHA-256 audit chain; their ``audit_events`` rows
carry empty ``prev_hash``/``entry_hash`` values.  ``verify_audit_chain`` can only
validate chained rows, so a tampered legacy event used to be invisible.  These
tests pin the one-time backfill that closes that gap.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from xterfusion.storage.db import StateStore


class AuditChainBackfillTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="xf_audit_backfill_")
        self.db = Path(self._tmp.name) / "state.sqlite"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _insert_legacy(self, store: StateStore, count: int = 4) -> None:
        with store.transaction() as conn:
            for i in range(count):
                conn.execute(
                    "INSERT INTO audit_events "
                    "(event_id, task_id, actor, event_type, payload_json, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        f"evt_legacy_{i:02d}",
                        "task_legacy",
                        "legacy_actor",
                        "legacy_event",
                        f'{{"n": {i}}}',
                        f"2026-01-01T00:00:0{i}+00:00",
                    ),
                )

    def _legacy_rows(self, store: StateStore) -> list[dict]:
        return store.fetchall(
            "SELECT event_id, prev_hash, entry_hash FROM audit_events "
            "WHERE event_id LIKE 'evt_legacy_%' ORDER BY rowid ASC"
        )

    def test_legacy_rows_are_backfilled_and_verified(self) -> None:
        store = StateStore(self.db)
        self._insert_legacy(store, 4)

        before = store.verify_audit_chain()
        self.assertTrue(before["valid"])
        self.assertEqual(before["checked_events"], 0)
        self.assertEqual(before["unchained_events"], 4)

        # Re-opening the store triggers the one-time migration.
        migrated = StateStore(self.db)
        after = migrated.verify_audit_chain()
        self.assertTrue(after["valid"])
        self.assertEqual(after["unchained_events"], 0)
        self.assertEqual(after["checked_events"], after["total_events"])

        rows = self._legacy_rows(migrated)
        self.assertEqual(len(rows), 4)
        self.assertTrue(all(r["entry_hash"] for r in rows))
        self.assertEqual(rows[0]["prev_hash"], "GENESIS")
        for prev, cur in zip(rows, rows[1:]):
            self.assertEqual(cur["prev_hash"], prev["entry_hash"])

        markers = migrated.fetchall(
            "SELECT event_id FROM audit_events WHERE event_type = 'audit_chain_backfilled'"
        )
        self.assertEqual(len(markers), 1)

    def test_backfill_is_idempotent(self) -> None:
        store = StateStore(self.db)
        self._insert_legacy(store, 3)
        StateStore(self.db)  # migrate

        reopened = StateStore(self.db)
        markers = reopened.fetchall(
            "SELECT event_id FROM audit_events WHERE event_type = 'audit_chain_backfilled'"
        )
        self.assertEqual(len(markers), 1)
        res = reopened.verify_audit_chain()
        self.assertTrue(res["valid"])
        self.assertEqual(res["unchained_events"], 0)

    def test_tampering_a_formerly_legacy_event_is_detected(self) -> None:
        store = StateStore(self.db)
        self._insert_legacy(store, 3)
        migrated = StateStore(self.db)  # backfill baseline
        self.assertTrue(migrated.verify_audit_chain()["valid"])

        with migrated.transaction() as conn:
            conn.execute(
                "UPDATE audit_events SET payload_json = ? WHERE event_id = ?",
                ('{"tampered": true}', "evt_legacy_01"),
            )
        res = migrated.verify_audit_chain()
        self.assertFalse(res["valid"])
        self.assertEqual(res["broken_at_event_id"], "evt_legacy_01")
        self.assertIn("Tampered", res["reason"])

    def test_fresh_store_has_no_migration_marker(self) -> None:
        store = StateStore(self.db)
        markers = store.fetchall(
            "SELECT event_id FROM audit_events WHERE event_type = 'audit_chain_backfilled'"
        )
        self.assertEqual(markers, [])
        res = store.verify_audit_chain()
        self.assertTrue(res["valid"])
        self.assertEqual(res["unchained_events"], 0)


if __name__ == "__main__":
    unittest.main()