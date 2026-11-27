"""SHA-256 content-addressed raw evidence store for replayable audit trails (§4.3)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from xterfusion.models import utc_now_iso
from xterfusion.storage.db import StateStore


class EvidenceStore:
    """Stores raw outputs and artifacts by SHA-256 content hash with DB indexing."""

    def __init__(self, store: StateStore, root_dir: str | Path) -> None:
        self.store = store
        self.root_dir = Path(root_dir)
        self.root_dir.mkdir(parents=True, exist_ok=True)

    def put_bytes(
        self,
        task_id: str,
        content: bytes,
        source: str,
        media_type: str = "text/plain",
        metadata: dict[str, Any] | None = None,
    ) -> str:
        digest = hashlib.sha256(content).hexdigest()
        subdir = self.root_dir / digest[:2]
        subdir.mkdir(parents=True, exist_ok=True)
        path = subdir / digest
        if not path.exists():
            path.write_bytes(content)

        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO evidence
                (sha256, task_id, media_type, size_bytes, storage_path, source, metadata_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    digest,
                    task_id,
                    media_type,
                    len(content),
                    str(path),
                    source,
                    json.dumps(metadata or {}, ensure_ascii=False),
                    now,
                ),
            )
        return digest

    def put_text(
        self,
        task_id: str,
        text: str,
        source: str,
        media_type: str = "text/plain; charset=utf-8",
        metadata: dict[str, Any] | None = None,
    ) -> str:
        return self.put_bytes(
            task_id=task_id,
            content=text.encode("utf-8"),
            source=source,
            media_type=media_type,
            metadata=metadata,
        )

    def put_json(
        self,
        task_id: str,
        obj: Any,
        source: str,
        metadata: dict[str, Any] | None = None,
    ) -> str:
        encoded = json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2)
        return self.put_text(
            task_id=task_id,
            text=encoded,
            source=source,
            media_type="application/json",
            metadata=metadata,
        )

    def get_bytes(self, sha256: str) -> bytes | None:
        row = self.store.fetchone("SELECT storage_path FROM evidence WHERE sha256 = ?", (sha256,))
        if not row:
            return None
        path = Path(row["storage_path"])
        if not path.exists():
            return None
        return path.read_bytes()

    def get_text(self, sha256: str) -> str | None:
        raw = self.get_bytes(sha256)
        return raw.decode("utf-8", errors="replace") if raw is not None else None

    def verify_integrity(self, sha256: str) -> bool:
        """Verify that stored bytes exist and match their SHA-256 content hash."""
        raw = self.get_bytes(sha256)
        if raw is None:
            return False
        return hashlib.sha256(raw).hexdigest() == sha256

    def get_record(self, sha256: str) -> dict[str, Any] | None:
        row = self.store.fetchone("SELECT * FROM evidence WHERE sha256 = ?", (sha256,))
        if not row:
            return None
        row["metadata"] = json.loads(row.pop("metadata_json"))
        return row
