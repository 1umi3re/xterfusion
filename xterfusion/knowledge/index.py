"""SQLite-backed knowledge base with hybrid BM25 + embedding retrieval.

The knowledge base owns ingestion (file/Markdown/HTML/JSON/CSV), chunk storage,
embedding persistence and retrieval.  It is deliberately storage-local: all
metadata lives in the caller-provided :class:`~xterfusion.storage.db.StateStore`
database (``kb_*`` tables) so it participates in the same WAL/state lifecycle as
the rest of XterFusion.

Retrieval is a reciprocal-rank fusion of two independent signals:

* FTS5 BM25 over the ``kb_fts`` index (heading weighted above body text), and
* cosine similarity between the query embedding and stored chunk embeddings.

Either signal can be missing (no FTS5 build, embedding backend failure) without
breaking search; the surviving ranker still returns results.
"""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import re
import sqlite3
from typing import Any

from xterfusion.models import utc_now_iso
from xterfusion.storage.db import StateStore

from .chunker import chunk_text
from .embed import HashingEmbedder, tokenize
from .loaders import (
    DocumentLoadError,
    iter_document_files,
    load_document,
)

SEED_DIR = Path(__file__).resolve().parent / "seed"

MAX_CHUNK_SIZE = 100_000
RRF_K = 60
_CANDIDATE_LIMIT = 100
_QUERY_TOKEN_LIMIT = 32
_MAX_VECTOR_SCAN = 20_000
_MAX_EMBED_QUERY_CHARS = 4000

_KB_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS kb_documents (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        source_path TEXT NOT NULL DEFAULT '',
        category TEXT NOT NULL DEFAULT '',
        tags_json TEXT NOT NULL DEFAULT '[]',
        sha256 TEXT NOT NULL,
        size_bytes INTEGER NOT NULL DEFAULT 0,
        chunk_count INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_kb_documents_sha256
    ON kb_documents(sha256)
    """,
    """
    CREATE TABLE IF NOT EXISTS kb_chunks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        doc_id TEXT NOT NULL,
        ordinal INTEGER NOT NULL,
        heading TEXT NOT NULL DEFAULT '',
        text TEXT NOT NULL,
        tokens INTEGER NOT NULL DEFAULT 0,
        embedding_json TEXT NOT NULL DEFAULT '[]',
        norm REAL NOT NULL DEFAULT 0.0
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_kb_chunks_doc
    ON kb_chunks(doc_id, ordinal)
    """,
)

_KB_FTS_STATEMENT = (
    "CREATE VIRTUAL TABLE IF NOT EXISTS kb_fts "
    "USING fts5(chunk_id UNINDEXED, heading, text)"
)

_MD_HEADING_RE = re.compile(r"^#[ \t]+(.+?)[ \t]*#*[ \t]*$", re.MULTILINE)


def _normalize_tags(tags: Any) -> list[str]:
    """Normalize tags from a list/tuple/set or comma-separated string."""
    if tags is None:
        return []
    if isinstance(tags, str):
        raw: list[Any] = tags.split(",")
    elif isinstance(tags, (list, tuple)):
        raw = list(tags)
    elif isinstance(tags, (set, frozenset)):
        raw = sorted(str(item) for item in tags)
    else:
        raw = [tags]
    normalized: list[str] = []
    seen: set[str] = set()
    for item in raw:
        tag = " ".join(str(item or "").split())[:64]
        if not tag or tag.lower() in seen:
            continue
        seen.add(tag.lower())
        normalized.append(tag)
        if len(normalized) >= 32:
            break
    return normalized


def _loads_tags(raw: Any) -> list[str]:
    try:
        value = json.loads(raw or "[]")
    except (TypeError, ValueError):
        return []
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if str(item or "").strip()]


def _strip_heading_prefix(heading: str, text: str) -> str:
    if not heading:
        return text
    if text == heading:
        return ""
    prefix = f"{heading}\n\n"
    if text.startswith(prefix):
        return text[len(prefix) :]
    if text.startswith(heading):
        return text[len(heading) :].lstrip("\n")
    return text


def _overlap_size(previous: str, current: str, limit: int) -> int:
    cap = min(max(int(limit), 16), len(previous), len(current))
    for size in range(cap, 0, -1):
        if previous[-size:] == current[:size]:
            return size
    return 0


def _stitch(pieces: list[str], overlap: int) -> str:
    result = ""
    for piece in pieces:
        if not piece:
            continue
        if not result:
            result = piece
            continue
        size = _overlap_size(result, piece, overlap)
        result += piece[size:] if size else f"\n{piece}"
    return result


def _reconstruct_text(rows: list[dict[str, Any]], overlap: int = 200) -> str:
    """Rebuild approximate source text from stored chunks (used by reindex)."""
    sections: list[tuple[str, list[str]]] = []
    for row in rows:
        heading = str(row.get("heading") or "")
        if not sections or sections[-1][0] != heading:
            sections.append((heading, []))
        sections[-1][1].append(
            _strip_heading_prefix(heading, str(row.get("text") or ""))
        )
    parts: list[str] = []
    for heading, pieces in sections:
        body = _stitch(pieces, overlap)
        if heading and body:
            parts.append(f"# {heading}\n\n{body}")
        elif heading:
            parts.append(f"# {heading}")
        elif body:
            parts.append(body)
    return "\n\n".join(parts)


class KnowledgeBase:
    """Ingest, index and search a local document corpus.

    ``embedder`` defaults to the deterministic offline :class:`HashingEmbedder`.
    Pass :func:`~xterfusion.knowledge.embed.embedder_from_store` (or a custom
    embedder) to use an online OpenAI-compatible endpoint instead.
    """

    def __init__(
        self,
        store: StateStore,
        root_dir: str | Path,
        embedder: Any | None = None,
        chunk_size: int = 1600,
        overlap: int = 200,
    ) -> None:
        self.store = store
        self.root_dir = Path(root_dir).expanduser()
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self.root_dir = self.root_dir.resolve()
        self.embedder = embedder if embedder is not None else HashingEmbedder()
        self.chunk_size = max(1, min(int(chunk_size), MAX_CHUNK_SIZE))
        self.overlap = max(0, int(overlap))
        if self.overlap >= self.chunk_size:
            self.overlap = self.chunk_size // 4
        self._schema_ready = False
        self._max_vector_scan = _MAX_VECTOR_SCAN
        self.fts_available = True
        self.last_embed_error = ""
        self.last_fts_error = ""

    # ------------------------------------------------------------------ schema
    def ensure_schema(self) -> None:
        """Create the ``kb_*`` tables (idempotent) and probe FTS5 availability."""
        if self._schema_ready:
            return
        with self.store.transaction() as conn:
            for statement in _KB_SCHEMA_STATEMENTS:
                conn.execute(statement)
            if self.fts_available:
                try:
                    conn.execute(_KB_FTS_STATEMENT)
                except sqlite3.OperationalError as exc:
                    self.fts_available = False
                    self.last_fts_error = f"FTS5 unavailable: {exc}"
        self._schema_ready = True

    def _ensure(self) -> None:
        if not self._schema_ready:
            self.ensure_schema()

    # -------------------------------------------------------------- ingestion
    def ingest_text(
        self,
        title: str,
        text: str,
        category: str = "",
        tags: list[str] | None = None,
        source_path: str = "",
    ) -> dict[str, Any]:
        """Ingest one in-memory document; content-addressed and idempotent.

        The document id is derived from ``sha256(text)``, so re-ingesting the
        same content replaces/updates the same row instead of duplicating it.
        Re-ingesting unchanged content with unchanged metadata is a no-op
        (``updated`` is ``False``).
        """
        self._ensure()
        if text is None:
            text = ""
        if not isinstance(text, str):
            text = str(text)
        normalized = text.replace("\r\n", "\n").replace("\r", "\n")
        payload = normalized.encode("utf-8", errors="replace")
        digest = hashlib.sha256(payload).hexdigest()
        doc_id = f"kbdoc_{digest[:16]}"
        clean_title = str(title or "").strip() or str(source_path or "").strip() or doc_id
        clean_title = clean_title[:400]
        clean_category = str(category or "").strip()[:200]
        clean_source = str(source_path or "").strip()[:1024]
        tag_list = _normalize_tags(tags)
        size_bytes = len(payload)
        now = utc_now_iso()

        existing = self.store.fetchone(
            "SELECT * FROM kb_documents WHERE id = ?", (doc_id,)
        )
        if existing is not None and str(existing.get("sha256") or "") == digest:
            changed = not self._metadata_matches(
                existing, clean_title, clean_source, clean_category, tag_list
            )
            if not changed:
                return {
                    "doc_id": doc_id,
                    "title": str(existing.get("title") or clean_title),
                    "chunks": int(existing.get("chunk_count") or 0),
                    "updated": False,
                }
            with self.store.transaction() as conn:
                conn.execute(
                    """
                    UPDATE kb_documents
                    SET title = ?, source_path = ?, category = ?, tags_json = ?,
                        size_bytes = ?
                    WHERE id = ?
                    """,
                    (
                        clean_title,
                        clean_source,
                        clean_category,
                        json.dumps(tag_list, ensure_ascii=False),
                        size_bytes,
                        doc_id,
                    ),
                )
            return {
                "doc_id": doc_id,
                "title": clean_title,
                "chunks": int(existing.get("chunk_count") or 0),
                "updated": True,
            }

        chunks = (
            chunk_text(normalized, self.chunk_size, self.overlap)
            if normalized.strip()
            else []
        )
        vectors = self._embed_chunks(chunks)
        with self.store.transaction() as conn:
            if existing is not None:
                self._delete_chunk_rows(conn, doc_id)
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO kb_documents
                    (id, title, source_path, category, tags_json, sha256,
                     size_bytes, chunk_count, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                    """,
                    (
                        doc_id,
                        clean_title,
                        clean_source,
                        clean_category,
                        json.dumps(tag_list, ensure_ascii=False),
                        digest,
                        size_bytes,
                        now,
                    ),
                )
            else:
                conn.execute(
                    """
                    UPDATE kb_documents
                    SET title = ?, source_path = ?, category = ?, tags_json = ?,
                        sha256 = ?, size_bytes = ?, chunk_count = 0
                    WHERE id = ?
                    """,
                    (
                        clean_title,
                        clean_source,
                        clean_category,
                        json.dumps(tag_list, ensure_ascii=False),
                        digest,
                        size_bytes,
                        doc_id,
                    ),
                )
            chunk_count = self._insert_chunk_rows(conn, doc_id, chunks, vectors)
            conn.execute(
                "UPDATE kb_documents SET chunk_count = ? WHERE id = ?",
                (chunk_count, doc_id),
            )
        return {
            "doc_id": doc_id,
            "title": clean_title,
            "chunks": chunk_count,
            "updated": existing is not None,
        }

    def ingest_path(
        self,
        path: str | Path,
        *,
        allow_outside_root: bool = False,
    ) -> dict[str, Any]:
        """Ingest a single supported file after resolving it inside the corpus root."""
        self._ensure()
        resolved = self._resolve_ingest_path(path, allow_outside_root)
        title, text = load_document(resolved)
        category = ""
        if resolved.parent != self.root_dir and resolved.parent.name:
            category = resolved.parent.name
        return self.ingest_text(
            title,
            text,
            category=category,
            tags=[],
            source_path=self._source_label(resolved),
        )

    def ingest_dir(
        self,
        directory: str | Path,
        recursive: bool = True,
        *,
        allow_outside_root: bool = False,
    ) -> dict[str, Any]:
        """Recursively ingest supported files; per-file failures are isolated."""
        self._ensure()
        resolved = self._resolve_ingest_path(directory, allow_outside_root)
        if not resolved.is_dir():
            raise DocumentLoadError(f"not a directory: {resolved}")
        files = iter_document_files(resolved, recursive=recursive)
        results: list[dict[str, Any]] = []
        errors: list[dict[str, str]] = []
        for file_path in files:
            try:
                result = self.ingest_path(
                    file_path, allow_outside_root=allow_outside_root
                )
            except Exception as exc:  # one bad document must not abort the sweep
                errors.append(
                    {"path": str(file_path), "error": f"{type(exc).__name__}: {exc}"[:300]}
                )
                continue
            results.append(result)
        return self._summary(len(files), results, errors)

    def ingest_seed(self) -> dict[str, Any]:
        """Ingest the bundled ``seed/*.md`` corpus shipped with the package."""
        self._ensure()
        seed_files = sorted(SEED_DIR.glob("*.md")) if SEED_DIR.is_dir() else []
        results: list[dict[str, Any]] = []
        errors: list[dict[str, str]] = []
        for path in seed_files:
            try:
                title, text = load_document(path)
                match = _MD_HEADING_RE.search(text)
                category = (
                    match.group(1).strip() if match else path.stem.replace("-", " ")
                )
                result = self.ingest_text(
                    title,
                    text,
                    category=category,
                    tags=["seed"],
                    source_path=f"seed/{path.name}",
                )
            except Exception as exc:
                errors.append(
                    {"path": str(path), "error": f"{type(exc).__name__}: {exc}"[:300]}
                )
                continue
            results.append(result)
        return self._summary(len(seed_files), results, errors)

    # ---------------------------------------------------------------- reading
    def list_documents(self) -> list[dict[str, Any]]:
        self._ensure()
        rows = self.store.fetchall(
            """
            SELECT id, title, source_path, category, tags_json, sha256,
                   size_bytes, chunk_count, created_at
            FROM kb_documents
            ORDER BY title COLLATE NOCASE ASC, id ASC
            """
        )
        return [
            {
                "doc_id": str(row["id"]),
                "title": str(row["title"]),
                "source_path": str(row["source_path"] or ""),
                "category": str(row["category"] or ""),
                "tags": _loads_tags(row["tags_json"]),
                "sha256": str(row["sha256"]),
                "size_bytes": int(row["size_bytes"] or 0),
                "chunk_count": int(row["chunk_count"] or 0),
                "created_at": str(row["created_at"]),
            }
            for row in rows
        ]

    def stats(self) -> dict[str, Any]:
        self._ensure()
        documents = int(
            self.store.fetchone("SELECT COUNT(*) AS c FROM kb_documents")["c"]
        )
        chunks = int(self.store.fetchone("SELECT COUNT(*) AS c FROM kb_chunks")["c"])
        fts_chunks = 0
        if self.fts_available:
            try:
                fts_chunks = int(
                    self.store.fetchone("SELECT COUNT(*) AS c FROM kb_fts")["c"]
                )
            except sqlite3.Error:
                self.fts_available = False
        embedding_dim = int(getattr(self.embedder, "dim", 0) or 0)
        sample = self.store.fetchone(
            """
            SELECT embedding_json FROM kb_chunks
            WHERE embedding_json != '[]' AND embedding_json != ''
            ORDER BY id ASC LIMIT 1
            """
        )
        if sample is not None:
            try:
                stored = json.loads(sample["embedding_json"])
                if isinstance(stored, list) and stored:
                    embedding_dim = len(stored)
            except (TypeError, ValueError):
                pass
        categories: dict[str, int] = {}
        for row in self.store.fetchall(
            "SELECT category, COUNT(*) AS c FROM kb_documents GROUP BY category"
        ):
            categories[str(row["category"] or "uncategorized")] = int(row["c"])
        return {
            "documents": documents,
            "chunks": chunks,
            "embedding_dim": embedding_dim,
            "embedder": str(getattr(self.embedder, "name", type(self.embedder).__name__)),
            "fts_enabled": bool(self.fts_available),
            "fts_chunks": fts_chunks,
            "categories": categories,
        }

    def delete_document(self, doc_id: str) -> bool:
        """Delete a document, its chunks and its FTS rows; False when absent."""
        self._ensure()
        clean_id = str(doc_id or "").strip()
        if not clean_id:
            return False
        existing = self.store.fetchone(
            "SELECT id FROM kb_documents WHERE id = ?", (clean_id,)
        )
        if existing is None:
            return False
        with self.store.transaction() as conn:
            self._delete_chunk_rows(conn, clean_id)
            conn.execute("DELETE FROM kb_documents WHERE id = ?", (clean_id,))
        return True

    def reindex(self) -> dict[str, Any]:
        """Rebuild every document's chunks/embeddings from its stored chunk text.

        Source files are not re-read here (that is ``ingest_path``); reindex is a
        pure derived-index rebuild, useful after changing the embedding backend
        or repairing the FTS index.  It is idempotent for Markdown-ish content.
        """
        self._ensure()
        docs = self.store.fetchall(
            "SELECT id FROM kb_documents ORDER BY created_at ASC, id ASC"
        )
        self._reset_fts_index()
        total_chunks = 0
        errors: list[dict[str, str]] = []
        for doc in docs:
            doc_id = str(doc["id"])
            try:
                rows = self.store.fetchall(
                    """
                    SELECT ordinal, heading, text FROM kb_chunks
                    WHERE doc_id = ? ORDER BY ordinal ASC, id ASC
                    """,
                    (doc_id,),
                )
                source_text = _reconstruct_text(rows, self.overlap)
                chunks = (
                    chunk_text(source_text, self.chunk_size, self.overlap)
                    if source_text.strip()
                    else []
                )
                vectors = self._embed_chunks(chunks)
                with self.store.transaction() as conn:
                    self._delete_chunk_rows(conn, doc_id)
                    chunk_count = self._insert_chunk_rows(
                        conn, doc_id, chunks, vectors
                    )
                    conn.execute(
                        "UPDATE kb_documents SET chunk_count = ? WHERE id = ?",
                        (chunk_count, doc_id),
                    )
                total_chunks += chunk_count
            except Exception as exc:
                errors.append(
                    {"doc_id": doc_id, "error": f"{type(exc).__name__}: {exc}"[:300]}
                )
        return {
            "documents": len(docs),
            "chunks": total_chunks,
            "updated": len(docs) - len(errors),
            "failed": len(errors),
            "errors": errors,
        }

    # ---------------------------------------------------------------- search
    def search(
        self,
        query: str,
        top_k: int = 5,
        max_chars: int = 6000,
    ) -> list[dict[str, Any]]:
        """Hybrid retrieval: RRF fusion of FTS5 BM25 and cosine similarity.

        Returns at most ``top_k`` hits as
        ``{doc_id, title, source_path, heading, text, score, origin}`` and stops
        adding chunks once the accumulated text would exceed ``max_chars``.
        """
        self._ensure()
        if query is None:
            return []
        if not isinstance(query, str):
            query = str(query)
        query = query.strip()
        if not query:
            return []
        try:
            limit = max(1, int(top_k))
        except (TypeError, ValueError):
            limit = 5
        try:
            budget = int(max_chars)
        except (TypeError, ValueError):
            budget = 6000
        if budget <= 0:
            return []

        fts_ids = self._fts_search(query)
        vector_ids = self._vector_search(query)
        scores: dict[int, float] = {}
        origins: dict[int, set[str]] = {}
        for origin, ids in (("fts", fts_ids), ("vector", vector_ids)):
            for rank, chunk_id in enumerate(ids, start=1):
                scores[chunk_id] = scores.get(chunk_id, 0.0) + 1.0 / (RRF_K + rank)
                origins.setdefault(chunk_id, set()).add(origin)
        if not scores:
            return []
        ranked = sorted(scores, key=lambda chunk_id: (-scores[chunk_id], chunk_id))
        rows = self._load_chunk_rows(ranked)

        results: list[dict[str, Any]] = []
        used_chars = 0
        for chunk_id in ranked:
            row = rows.get(chunk_id)
            if row is None:
                continue
            text = str(row["text"] or "")
            remaining = budget - used_chars
            if len(text) > remaining:
                if not results and remaining > 0:
                    text = text[:remaining]
                else:
                    break
            origin_set = origins.get(chunk_id, set())
            origin = "hybrid" if len(origin_set) > 1 else (
                next(iter(origin_set), "fts")
            )
            results.append(
                {
                    "doc_id": str(row["doc_id"]),
                    "title": str(row["title"] or ""),
                    "source_path": str(row["source_path"] or ""),
                    "heading": str(row["heading"] or ""),
                    "text": text,
                    "score": scores[chunk_id],
                    "origin": origin,
                }
            )
            used_chars += len(text)
            if len(results) >= limit:
                break
        return results

    # ------------------------------------------------------------- internals
    def _reset_fts_index(self) -> None:
        """Recreate (if needed) and empty the FTS index, or degrade if unavailable."""
        try:
            with self.store.transaction() as conn:
                conn.execute(_KB_FTS_STATEMENT)
                conn.execute("DELETE FROM kb_fts")
            self.fts_available = True
        except sqlite3.Error as exc:
            self.fts_available = False
            self.last_fts_error = f"FTS rebuild failed: {exc}"[:300]

    def _metadata_matches(
        self,
        existing: dict[str, Any],
        title: str,
        source_path: str,
        category: str,
        tags: list[str],
    ) -> bool:
        return (
            str(existing.get("title") or "") == title
            and str(existing.get("source_path") or "") == source_path
            and str(existing.get("category") or "") == category
            and _loads_tags(existing.get("tags_json")) == tags
        )

    def _resolve_ingest_path(
        self, path: str | Path, allow_outside_root: bool
    ) -> Path:
        candidate = Path(path).expanduser()
        if not candidate.is_absolute():
            candidate = self.root_dir / candidate
        try:
            resolved = candidate.resolve(strict=False)
        except OSError as exc:
            raise DocumentLoadError(f"cannot resolve path {path}: {exc}") from exc
        if allow_outside_root:
            return resolved
        allowed_roots = [self.root_dir]
        try:
            allowed_roots.append(SEED_DIR.resolve())
        except OSError:  # pragma: no cover - defensive
            pass
        for base in allowed_roots:
            try:
                resolved.relative_to(base)
            except ValueError:
                continue
            return resolved
        raise DocumentLoadError(
            f"path escapes the knowledge root {self.root_dir}: {path}"
        )

    def _source_label(self, resolved: Path) -> str:
        for base, prefix in ((self.root_dir, ""), (SEED_DIR, "seed/")):
            try:
                relative = resolved.relative_to(base)
            except ValueError:
                continue
            return f"{prefix}{relative.as_posix()}"
        return str(resolved)

    def _summary(
        self,
        files: int,
        results: list[dict[str, Any]],
        errors: list[dict[str, str]],
    ) -> dict[str, Any]:
        return {
            "files": files,
            "ingested": len(results),
            "updated": sum(1 for result in results if result["updated"]),
            "unchanged": sum(1 for result in results if not result["updated"]),
            "failed": len(errors),
            "errors": errors,
            "doc_ids": [str(result["doc_id"]) for result in results],
        }

    def _embed_chunks(self, chunks: list[dict[str, Any]]) -> list[list[float]]:
        if not chunks:
            return []
        texts = [str(chunk.get("text") or "") for chunk in chunks]
        try:
            vectors = self.embedder.embed(texts)
        except Exception as exc:
            self.last_embed_error = f"{type(exc).__name__}: {exc}"[:500]
            return [[] for _ in texts]
        if not isinstance(vectors, list) or len(vectors) != len(texts):
            self.last_embed_error = "embedding backend returned a mismatched batch"
            return [[] for _ in texts]
        return [
            [float(value) for value in vector] if vector else [] for vector in vectors
        ]

    def _insert_chunk_rows(
        self,
        conn: sqlite3.Connection,
        doc_id: str,
        chunks: list[dict[str, Any]],
        vectors: list[list[float]],
    ) -> int:
        inserted = 0
        for index, chunk in enumerate(chunks):
            heading = str(chunk.get("heading") or "")
            text = str(chunk.get("text") or "")
            vector = vectors[index] if index < len(vectors) else []
            norm = math.sqrt(sum(value * value for value in vector)) if vector else 0.0
            cursor = conn.execute(
                """
                INSERT INTO kb_chunks
                (doc_id, ordinal, heading, text, tokens, embedding_json, norm)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    doc_id,
                    int(chunk.get("ordinal", index)),
                    heading,
                    text,
                    len(tokenize(text)),
                    json.dumps(vector, separators=(",", ":")) if vector else "[]",
                    norm,
                ),
            )
            chunk_row_id = int(cursor.lastrowid)
            inserted += 1
            if self.fts_available:
                try:
                    conn.execute(
                        "INSERT INTO kb_fts(rowid, chunk_id, heading, text) VALUES (?, ?, ?, ?)",
                        (chunk_row_id, chunk_row_id, heading, text),
                    )
                except sqlite3.Error as exc:
                    self.fts_available = False
                    self.last_fts_error = f"FTS insert failed: {exc}"
        return inserted

    def _delete_chunk_rows(self, conn: sqlite3.Connection, doc_id: str) -> None:
        chunk_ids = [
            int(row["id"])
            for row in conn.execute(
                "SELECT id FROM kb_chunks WHERE doc_id = ?", (doc_id,)
            ).fetchall()
        ]
        if chunk_ids and self.fts_available:
            placeholders = ",".join("?" for _ in chunk_ids)
            try:
                conn.execute(
                    f"DELETE FROM kb_fts WHERE chunk_id IN ({placeholders})",
                    tuple(chunk_ids),
                )
            except sqlite3.Error as exc:
                self.fts_available = False
                self.last_fts_error = f"FTS delete failed: {exc}"
        conn.execute("DELETE FROM kb_chunks WHERE doc_id = ?", (doc_id,))

    def _build_fts_query(self, query: str) -> str:
        tokens: list[str] = []
        seen: set[str] = set()
        for token in tokenize(query):
            if len(token) > 64 or token in seen:
                continue
            seen.add(token)
            tokens.append(token)
            if len(tokens) >= _QUERY_TOKEN_LIMIT:
                break
        if not tokens:
            return ""
        return " OR ".join(f'"{token}"' for token in tokens)

    def _fts_search(self, query: str) -> list[int]:
        if not self.fts_available:
            return []
        fts_query = self._build_fts_query(query)
        if not fts_query:
            return []
        try:
            rows = self.store.fetchall(
                """
                SELECT chunk_id FROM kb_fts
                WHERE kb_fts MATCH ?
                ORDER BY bm25(kb_fts, 0.0, 2.0, 1.0) ASC
                LIMIT ?
                """,
                (fts_query, _CANDIDATE_LIMIT),
            )
        except sqlite3.Error as exc:
            self.last_fts_error = f"FTS query failed: {exc}"[:300]
            if "no such table" in str(exc) or "no such module" in str(exc):
                self.fts_available = False
            return []
        chunk_ids: list[int] = []
        for row in rows:
            if row.get("chunk_id") is None:
                continue
            chunk_ids.append(int(row["chunk_id"]))
        return chunk_ids

    def _vector_search(self, query: str) -> list[int]:
        try:
            vectors = self.embedder.embed([query[:_MAX_EMBED_QUERY_CHARS]])
        except Exception as exc:
            self.last_embed_error = f"{type(exc).__name__}: {exc}"[:500]
            return []
        if not vectors:
            return []
        query_vector = [float(value) for value in vectors[0]] if vectors[0] else []
        query_norm = math.sqrt(sum(value * value for value in query_vector))
        if not query_vector or query_norm <= 0.0:
            return []
        rows = self.store.fetchall(
            """
            SELECT id, embedding_json, norm FROM kb_chunks
            ORDER BY id DESC LIMIT ?
            """,
            (int(self._max_vector_scan),),
        )
        scored: list[tuple[float, int]] = []
        for row in rows:
            try:
                vector = json.loads(row["embedding_json"] or "[]")
            except (TypeError, ValueError):
                continue
            if not isinstance(vector, list) or len(vector) != len(query_vector):
                continue
            norm = float(row["norm"] or 0.0)
            if norm <= 0.0:
                continue
            dot = sum(
                query_value * float(chunk_value)
                for query_value, chunk_value in zip(query_vector, vector)
            )
            similarity = dot / (query_norm * norm)
            if similarity > 0.0:
                scored.append((similarity, int(row["id"])))
        if not scored:
            return []
        scored.sort(key=lambda item: (-item[0], item[1]))
        return [chunk_id for _, chunk_id in scored[:_CANDIDATE_LIMIT]]

    def _load_chunk_rows(self, chunk_ids: list[int]) -> dict[int, dict[str, Any]]:
        if not chunk_ids:
            return {}
        placeholders = ",".join("?" for _ in chunk_ids)
        rows = self.store.fetchall(
            f"""
            SELECT c.id AS chunk_id, c.doc_id, c.heading, c.text,
                   d.title, d.source_path
            FROM kb_chunks AS c
            JOIN kb_documents AS d ON d.id = c.doc_id
            WHERE c.id IN ({placeholders})
            """,
            tuple(chunk_ids),
        )
        return {int(row["chunk_id"]): row for row in rows}


__all__ = ["KnowledgeBase", "SEED_DIR", "RRF_K", "DocumentLoadError"]
