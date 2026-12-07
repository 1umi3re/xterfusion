"""Unit tests for the Knowledge Base / RAG subsystem (offline only, no network)."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import urllib.error

from xterfusion.knowledge import (
    DocumentLoadError,
    EmbeddingError,
    HashingEmbedder,
    KnowledgeBase,
    OpenAIEmbedder,
    chunk_text,
    embedder_from_store,
    load_document,
    tokenize,
)
from xterfusion.knowledge import loaders as loaders_module
from xterfusion.storage import StateStore


class TestChunker(unittest.TestCase):
    def test_empty_input_is_safe(self) -> None:
        self.assertEqual(chunk_text(""), [])
        self.assertEqual(chunk_text("   \n\t\n  "), [])
        self.assertEqual(chunk_text(None), [])

    def test_character_windows_with_overlap_and_cap(self) -> None:
        text = "abcdefghij" * 10  # 100 chars, no whitespace at window edges
        chunks = chunk_text(text, chunk_size=30, overlap=10)
        self.assertEqual(len(chunks), 5)
        self.assertEqual(chunks[0]["text"], text[:30])
        self.assertEqual(chunks[1]["text"], text[20:50])
        for previous, current in zip(chunks, chunks[1:]):
            self.assertEqual(previous["text"][-10:], current["text"][:10])
        self.assertEqual(
            [chunk["ordinal"] for chunk in chunks], [0, 1, 2, 3, 4]
        )
        self.assertEqual(set(chunks[0]), {"ordinal", "heading", "text"})

        capped = chunk_text("x" * 10_000, chunk_size=10, overlap=0)
        self.assertEqual(len(capped), 500)

    def test_heading_path_prefix_is_preserved(self) -> None:
        markdown = (
            "# Top\n"
            "intro body\n"
            "## Child\n"
            "child body\n"
            "### Grand\n"
            "grand body\n"
            "## Sibling\n"
        )
        chunks = chunk_text(markdown, chunk_size=200, overlap=20)
        headings = [chunk["heading"] for chunk in chunks]
        self.assertEqual(
            headings,
            ["Top", "Top > Child", "Top > Child > Grand", "Top > Sibling"],
        )
        for chunk in chunks:
            self.assertTrue(chunk["text"].startswith(chunk["heading"]))
        self.assertIn("intro body", chunks[0]["text"])
        self.assertEqual(chunks[-1]["text"], "Top > Sibling")

    def test_headings_inside_code_fences_are_ignored(self) -> None:
        markdown = (
            "# Title\n"
            "body text\n"
            "```bash\n"
            "# not a real heading\n"
            "echo hi\n"
            "```\n"
            "after fence\n"
        )
        chunks = chunk_text(markdown)
        self.assertEqual(len(chunks), 1)
        self.assertEqual(chunks[0]["heading"], "Title")
        self.assertIn("# not a real heading", chunks[0]["text"])


class TestLoaders(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_html_loader_extracts_text_and_title(self) -> None:
        path = self.root / "page.html"
        path.write_text(
            "<html><head><title>Doc Title</title>"
            "<script>var secret = 1;</script></head>"
            "<body><h1>Heading</h1><p>Hello &amp; world</p>"
            "<ul><li>one</li><li>two</li></ul></body></html>",
            encoding="utf-8",
        )
        title, text = load_document(path)
        self.assertEqual(title, "Doc Title")
        self.assertIn("Hello & world", text)
        self.assertIn("one", text)
        self.assertIn("two", text)
        self.assertNotIn("<", text)
        self.assertNotIn("secret", text)

    def test_json_loader_flattens_strings(self) -> None:
        path = self.root / "data.json"
        path.write_text(
            json.dumps(
                {
                    "title": "My JSON Doc",
                    "nested": {"key": "deep value"},
                    "items": ["alpha", "beta"],
                    "count": 3,
                }
            ),
            encoding="utf-8",
        )
        title, text = load_document(path)
        self.assertEqual(title, "My JSON Doc")
        self.assertIn("nested.key: deep value", text)
        self.assertIn("alpha", text)
        self.assertIn("beta", text)
        self.assertIn("count: 3", text)

    def test_csv_loader_renders_header_rows(self) -> None:
        path = self.root / "people.csv"
        path.write_text(
            "name,role\nAlice,Admin\nBob,User\n", encoding="utf-8"
        )
        title, text = load_document(path)
        self.assertEqual(title, "people")
        self.assertIn("name: Alice | role: Admin", text)
        self.assertIn("name: Bob | role: User", text)

    def test_markdown_title_and_txt_fallback(self) -> None:
        md = self.root / "guide.md"
        md.write_text("# Guide Heading\n\nbody\n", encoding="utf-8")
        self.assertEqual(load_document(md), ("Guide Heading", "# Guide Heading\n\nbody"))
        txt = self.root / "notes.txt"
        txt.write_text("plain notes", encoding="utf-8")
        self.assertEqual(load_document(txt), ("notes", "plain notes"))

    def test_loader_rejects_unsupported_and_oversized(self) -> None:
        binary = self.root / "report.pdf"
        binary.write_bytes(b"%PDF-1.4")
        with self.assertRaises(DocumentLoadError):
            load_document(binary)

        big = self.root / "big.txt"
        big.write_text("0123456789" * 3, encoding="utf-8")
        with mock.patch.object(loaders_module, "MAX_LOAD_BYTES", 10):
            with self.assertRaises(DocumentLoadError):
                load_document(big)

        directory = self.root / "folder.md"
        directory.mkdir()
        with self.assertRaises(DocumentLoadError):
            load_document(directory)


class TestHashingEmbedder(unittest.TestCase):
    def test_deterministic_and_l2_normalized(self) -> None:
        first = HashingEmbedder(dim=64)
        second = HashingEmbedder(dim=64)
        texts = ["union select from users", "cross site scripting payload"]
        vectors_a = first.embed(texts)
        vectors_b = second.embed(texts)
        self.assertEqual(vectors_a, vectors_b)
        self.assertEqual([len(vector) for vector in vectors_a], [64, 64])
        self.assertNotEqual(vectors_a[0], vectors_a[1])
        for vector in vectors_a:
            norm = sum(value * value for value in vector) ** 0.5
            self.assertAlmostEqual(norm, 1.0, places=9)

    def test_empty_text_and_tokenization(self) -> None:
        embedder = HashingEmbedder(dim=32)
        self.assertEqual(embedder.embed([]), [])
        empty_vector = embedder.embed([""])[0]
        self.assertEqual(len(empty_vector), 32)
        self.assertTrue(all(value == 0.0 for value in empty_vector))
        tokens = tokenize("Hello 你好世界 world")
        self.assertIn("hello", tokens)
        self.assertIn("你好世界", tokens)


class _FakeStore:
    def __init__(self, row: dict | None) -> None:
        self._row = row

    def fetchone(self, sql: str, params: tuple = ()) -> dict | None:
        return self._row


class TestEmbedderResolution(unittest.TestCase):
    def test_embedder_from_store_prefers_online_only_with_model(self) -> None:
        profile = {
            "base_url": "http://llm.invalid/v1",
            "api_key": "key",
            "model_id": "chat-model",
        }
        self.assertIsInstance(
            embedder_from_store(_FakeStore(profile)), HashingEmbedder
        )
        with mock.patch.dict(
            "os.environ", {"XTERFUSION_EMBEDDING_MODEL": "text-embedding-test"}
        ):
            online = embedder_from_store(_FakeStore(profile))
            self.assertIsInstance(online, OpenAIEmbedder)
            self.assertEqual(online.model, "text-embedding-test")
            self.assertIsInstance(
                embedder_from_store(_FakeStore(None)), HashingEmbedder
            )


class _FakeResponse:
    def __init__(self, payload: dict) -> None:
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *args: object) -> None:
        return None


class TestOpenAIEmbedder(unittest.TestCase):
    def test_batches_and_payload(self) -> None:
        captured: list[dict] = []

        def fake_urlopen(request, timeout=0):  # type: ignore[no-untyped-def]
            payload = json.loads(request.data)
            captured.append(
                {
                    "model": payload["model"],
                    "count": len(payload["input"]),
                    "auth": request.headers.get("Authorization"),
                }
            )
            return _FakeResponse(
                {
                    "data": [
                        {"index": index, "embedding": [1.0, 0.0, 0.5]}
                        for index in range(len(payload["input"]))
                    ]
                }
            )

        embedder = OpenAIEmbedder(
            "http://llm.invalid/v1/", "test-key", "text-embedding-test"
        )
        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            vectors = embedder.embed([f"text {index}" for index in range(40)])
        self.assertEqual(len(vectors), 40)
        self.assertEqual([entry["count"] for entry in captured], [32, 8])
        self.assertEqual({entry["model"] for entry in captured}, {"text-embedding-test"})
        self.assertEqual(
            {entry["auth"] for entry in captured}, {"Bearer test-key"}
        )
        self.assertEqual(embedder.dim, 3)

    def test_http_failure_raises_embedding_error(self) -> None:
        def failing_urlopen(request, timeout=0):  # type: ignore[no-untyped-def]
            error = urllib.error.HTTPError(
                request.full_url, 500, "boom", None, io.BytesIO(b"upstream error")
            )
            error.close()
            raise error

        embedder = OpenAIEmbedder("http://llm.invalid/v1", "k", "m")
        with mock.patch("urllib.request.urlopen", side_effect=failing_urlopen):
            with self.assertRaises(EmbeddingError):
                embedder.embed(["hello"])


class KnowledgeBaseTestCase(unittest.TestCase):
    """Shared temp database/corpus fixture."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.store = StateStore(self.base / "state.sqlite")
        self.root = self.base / "kb"
        self.kb = KnowledgeBase(
            self.store,
            self.root,
            embedder=HashingEmbedder(dim=64),
            chunk_size=400,
            overlap=80,
        )

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def _chunk_count(self) -> int:
        return int(self.store.fetchone("SELECT COUNT(*) AS c FROM kb_chunks")["c"])

    def _fts_count(self) -> int:
        return int(self.store.fetchone("SELECT COUNT(*) AS c FROM kb_fts")["c"])


class TestKnowledgeBaseIngestion(KnowledgeBaseTestCase):
    def test_schema_is_idempotent(self) -> None:
        self.kb.ensure_schema()
        self.kb.ensure_schema()
        tables = {
            row["name"]
            for row in self.store.fetchall(
                "SELECT name FROM sqlite_master WHERE type IN ('table', 'virtual table')"
            )
        }
        self.assertTrue({"kb_documents", "kb_chunks", "kb_fts"} <= tables)
        self.assertTrue(self.kb.fts_available)

    def test_ingest_idempotency_by_sha256(self) -> None:
        text = "# Topic\n\nunique marker alpha payload"
        first = self.kb.ingest_text(
            "Doc A", text, category="web", tags=["alpha", "beta"]
        )
        second = self.kb.ingest_text(
            "Doc A", text, category="web", tags=["alpha", "beta"]
        )
        self.assertEqual(first["doc_id"], second["doc_id"])
        self.assertFalse(second["updated"])
        self.assertEqual(first["chunks"], second["chunks"])
        self.assertGreaterEqual(first["chunks"], 1)

        documents = self.kb.list_documents()
        self.assertEqual(len(documents), 1)
        self.assertEqual(
            documents[0]["sha256"], hashlib.sha256(text.encode("utf-8")).hexdigest()
        )
        self.assertEqual(documents[0]["tags"], ["alpha", "beta"])

        renamed = self.kb.ingest_text(
            "Doc A renamed", text, category="web", tags=["alpha", "beta"]
        )
        self.assertEqual(renamed["doc_id"], first["doc_id"])
        self.assertTrue(renamed["updated"])
        self.assertEqual(len(self.kb.list_documents()), 1)
        self.assertEqual(self.kb.list_documents()[0]["title"], "Doc A renamed")

    def test_empty_document_is_stored_without_chunks(self) -> None:
        result = self.kb.ingest_text("Empty", "   \n ")
        self.assertEqual(result["chunks"], 0)
        documents = self.kb.list_documents()
        self.assertEqual(len(documents), 1)
        self.assertEqual(documents[0]["chunk_count"], 0)

    def test_ingest_path_and_dir_with_bad_file_isolation(self) -> None:
        docs_dir = self.root / "docs"
        (docs_dir / "nested").mkdir(parents=True)
        (docs_dir / "good.md").write_text(
            "# Good\n\nvalid content marker", encoding="utf-8"
        )
        (docs_dir / "nested" / "extra.txt").write_text(
            "second valid document", encoding="utf-8"
        )
        (docs_dir / "bad.json").write_text("{not valid json", encoding="utf-8")
        (docs_dir / "ignored.pdf").write_bytes(b"%PDF")

        result = self.kb.ingest_dir("docs")
        self.assertEqual(result["files"], 3)  # pdf is not a supported document
        self.assertEqual(result["ingested"], 2)
        self.assertEqual(result["failed"], 1)
        self.assertEqual(len(result["errors"]), 1)
        self.assertIn("bad.json", result["errors"][0]["path"])
        self.assertEqual(len(self.kb.list_documents()), 2)

        single = self.kb.ingest_path(self.root / "docs" / "good.md")
        self.assertIn("doc_id", single)
        self.assertEqual(self._chunk_count(), self._fts_count())

    def test_ingest_path_rejects_escaping_root(self) -> None:
        outside = self.base / "outside.md"
        outside.write_text("# Outside\n\nshould not be ingestible", encoding="utf-8")
        with self.assertRaises(DocumentLoadError):
            self.kb.ingest_path(outside)
        allowed = self.kb.ingest_path(outside, allow_outside_root=True)
        self.assertIn("doc_id", allowed)
        self.assertEqual(len(self.kb.list_documents()), 1)

    def test_default_embedder_is_offline_hashing(self) -> None:
        default_kb = KnowledgeBase(self.store, self.base / "kb-default")
        self.assertIsInstance(default_kb.embedder, HashingEmbedder)

    def test_embedding_backend_failure_degrades_to_fts(self) -> None:
        class BrokenEmbedder:
            name = "broken"
            dim = 0

            def embed(self, texts):  # type: ignore[no-untyped-def]
                raise EmbeddingError("backend down")

        kb = KnowledgeBase(
            self.store,
            self.base / "kb-broken",
            embedder=BrokenEmbedder(),
            chunk_size=400,
            overlap=80,
        )
        result = kb.ingest_text("Broken Backend Doc", "# Broken\n\nfallback marker token")
        self.assertGreaterEqual(result["chunks"], 1)
        self.assertIn("backend down", kb.last_embed_error)
        hits = kb.search("fallback marker", top_k=3)
        self.assertGreaterEqual(len(hits), 1)
        self.assertEqual(hits[0]["origin"], "fts")
        self.assertEqual(kb.stats()["embedding_dim"], 0)


class TestKnowledgeBaseSearch(KnowledgeBaseTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.sql_doc = self.kb.ingest_text(
            "SQL Injection Basics",
            "# SQL Injection\n\nunion select payload causes database error",
            category="web",
        )["doc_id"]
        self.xss_doc = self.kb.ingest_text(
            "Cross Site Scripting Basics",
            "# XSS\n\nscript alert payload in browser",
            category="web",
        )["doc_id"]
        self.other_doc = self.kb.ingest_text(
            "Cloud IAM Notes",
            "# Cloud IAM\n\nrole trust policy wildcard principal",
            category="cloud",
        )["doc_id"]

    def test_hybrid_search_finds_expected_document(self) -> None:
        results = self.kb.search("union select", top_k=3)
        self.assertGreaterEqual(len(results), 1)
        self.assertEqual(results[0]["doc_id"], self.sql_doc)
        self.assertEqual(results[0]["origin"], "hybrid")
        self.assertEqual(
            set(results[0]),
            {"doc_id", "title", "source_path", "heading", "text", "score", "origin"},
        )
        self.assertGreater(results[0]["score"], 0.0)
        scores = [hit["score"] for hit in results]
        self.assertEqual(scores, sorted(scores, reverse=True))

        # Both rankers must contribute to the top hit for it to be "hybrid".
        self.assertTrue(self.kb._fts_search("union select"))
        self.assertTrue(self.kb._vector_search("union select"))

    def test_search_returns_empty_for_no_tokens(self) -> None:
        self.assertEqual(self.kb.search(""), [])
        self.assertEqual(self.kb.search("   "), [])
        self.assertEqual(self.kb.search("!!!"), [])

    def test_search_respects_max_chars(self) -> None:
        long_text = "# Long\n\n" + ("alpha beta gamma delta " * 80)
        self.kb.ingest_text("Long Document", long_text)
        results = self.kb.search("alpha beta", top_k=10, max_chars=100)
        self.assertGreaterEqual(len(results), 1)
        self.assertLessEqual(sum(len(hit["text"]) for hit in results), 100)
        tiny = self.kb.search("alpha beta", top_k=10, max_chars=1)
        self.assertLessEqual(sum(len(hit["text"]) for hit in tiny), 1)
        self.assertEqual(self.kb.search("alpha", max_chars=0), [])

    def test_search_degrades_gracefully_without_fts(self) -> None:
        self.kb.fts_available = False
        results = self.kb.search("wildcard principal", top_k=3)
        self.assertGreaterEqual(len(results), 1)
        self.assertEqual(results[0]["doc_id"], self.other_doc)
        self.assertEqual(results[0]["origin"], "vector")

    def test_delete_cascades_chunks_and_fts(self) -> None:
        before_chunks = self._chunk_count()
        self.assertEqual(self._fts_count(), before_chunks)
        self.assertTrue(self.kb.delete_document(self.xss_doc))
        self.assertFalse(self.kb.delete_document(self.xss_doc))
        self.assertFalse(self.kb.delete_document("kbdoc_missing"))

        documents = self.kb.list_documents()
        self.assertEqual(len(documents), 2)
        self.assertNotIn(self.xss_doc, {doc["doc_id"] for doc in documents})
        self.assertEqual(self._chunk_count(), self._fts_count())
        results = self.kb.search("script alert browser", top_k=5)
        self.assertNotIn(self.xss_doc, {hit["doc_id"] for hit in results})


class TestKnowledgeBaseStatsAndReindex(KnowledgeBaseTestCase):
    def test_stats_and_list_documents(self) -> None:
        self.kb.ingest_text("Doc One", "# One\n\nalpha body", category="web", tags=["a"])
        self.kb.ingest_text("Doc Two", "# Two\n\nbeta body", category="cloud")
        stats = self.kb.stats()
        self.assertEqual(stats["documents"], 2)
        self.assertGreaterEqual(stats["chunks"], 2)
        self.assertEqual(stats["chunks"], self._chunk_count())
        self.assertEqual(stats["fts_chunks"], stats["chunks"])
        self.assertTrue(stats["fts_enabled"])
        self.assertEqual(stats["embedding_dim"], 64)
        self.assertEqual(stats["categories"], {"web": 1, "cloud": 1})
        titles = [document["title"] for document in self.kb.list_documents()]
        self.assertEqual(titles, ["Doc One", "Doc Two"])

    def test_reindex_rebuilds_chunks_and_fts(self) -> None:
        doc_id = self.kb.ingest_text(
            "Structured Doc",
            "# Alpha\n\nfirst section body words\n\n## Beta\n\nsecond section body words",
        )["doc_id"]
        before = [
            (row["heading"], row["text"])
            for row in self.store.fetchall(
                "SELECT heading, text FROM kb_chunks WHERE doc_id = ? ORDER BY ordinal",
                (doc_id,),
            )
        ]
        self.assertEqual(len(before), 2)

        first = self.kb.reindex()
        self.assertEqual(first["documents"], 1)
        self.assertEqual(first["failed"], 0)
        after = [
            (row["heading"], row["text"])
            for row in self.store.fetchall(
                "SELECT heading, text FROM kb_chunks WHERE doc_id = ? ORDER BY ordinal",
                (doc_id,),
            )
        ]
        self.assertEqual(before, after)
        self.assertEqual(self._chunk_count(), self._fts_count())
        self.assertGreaterEqual(len(self.kb.search("second section", top_k=3)), 1)

        second = self.kb.reindex()
        self.assertEqual(second["chunks"], first["chunks"])

    def test_reindex_after_embedder_change(self) -> None:
        self.kb.ingest_text("Doc", "# Doc\n\nrebuild embeddings body")
        self.kb.embedder = HashingEmbedder(dim=32)
        result = self.kb.reindex()
        self.assertEqual(result["failed"], 0)
        self.assertEqual(self.kb.stats()["embedding_dim"], 32)
        self.assertGreaterEqual(len(self.kb.search("rebuild embeddings", top_k=2)), 1)

    def test_search_survives_missing_fts_table_and_reindex_repairs_it(self) -> None:
        self.kb.ingest_text("Doc", "# Doc\n\nuniquefalcon marker content")
        self.store.execute("DROP TABLE kb_fts")
        self.kb.fts_available = True
        results = self.kb.search("uniquefalcon", top_k=2)
        self.assertGreaterEqual(len(results), 1)
        self.assertFalse(self.kb.fts_available)
        self.assertTrue(self.kb.last_fts_error)

        repaired = self.kb.reindex()
        self.assertEqual(repaired["failed"], 0)
        self.assertTrue(self.kb.fts_available)
        stats = self.kb.stats()
        self.assertEqual(stats["fts_chunks"], stats["chunks"])
        self.assertEqual(self.kb.search("uniquefalcon", top_k=2)[0]["origin"], "hybrid")


class TestSeedCorpus(KnowledgeBaseTestCase):
    def test_seed_ingest_creates_full_corpus(self) -> None:
        result = self.kb.ingest_seed()
        self.assertGreaterEqual(result["ingested"], 15)
        self.assertEqual(result["failed"], 0)
        stats = self.kb.stats()
        self.assertGreaterEqual(stats["documents"], 15)
        self.assertGreaterEqual(stats["chunks"], 15)
        self.assertEqual(stats["fts_chunks"], stats["chunks"])
        self.assertIn("SQL Injection Testing Guide", stats["categories"])
        self.assertIn("Verification and Reporting Standards", stats["categories"])

        again = self.kb.ingest_seed()
        self.assertEqual(again["ingested"], result["ingested"])
        self.assertEqual(again["updated"], 0)
        self.assertEqual(again["unchanged"], again["ingested"])
        self.assertEqual(self.kb.stats()["documents"], stats["documents"])

    def test_seed_corpus_is_searchable(self) -> None:
        self.kb.ingest_seed()
        results = self.kb.search("kerberoasting delegation certificate services", top_k=5)
        self.assertGreaterEqual(len(results), 1)
        sources = {hit["source_path"] for hit in results}
        self.assertIn("seed/active-directory-enumeration.md", sources)
        results = self.kb.search("SSRF metadata endpoint", top_k=5)
        self.assertIn("seed/ssrf-cloud-metadata.md", {hit["source_path"] for hit in results})


if __name__ == "__main__":
    unittest.main()
