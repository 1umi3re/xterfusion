"""Knowledge Base / RAG subsystem: ingestion, local embedding index and hybrid search.

Public surface::

    chunk_text(text, chunk_size=1600, overlap=200) -> list[dict]
    load_document(path) -> (title, text)
    HashingEmbedder(dim=512).embed(texts) -> list[list[float]]
    OpenAIEmbedder(base_url, api_key, model, timeout=120).embed(texts)
    embedder_from_store(store) -> HashingEmbedder | OpenAIEmbedder
    KnowledgeBase(store, root_dir, embedder=None, chunk_size=1600, overlap=200)

The knowledge base stores documents/chunks in the shared
:class:`~xterfusion.storage.db.StateStore` SQLite database (``kb_documents``,
``kb_chunks`` and the standalone FTS5 table ``kb_fts``) and never performs
network I/O unless an online embedder is explicitly supplied.
"""

from .chunker import MAX_CHUNKS_PER_DOC, chunk_text
from .embed import (
    EmbeddingError,
    HashingEmbedder,
    OpenAIEmbedder,
    cosine_similarity,
    embedder_from_store,
    tokenize,
)
from .index import KnowledgeBase
from .loaders import (
    DocumentLoadError,
    SUPPORTED_EXTENSIONS,
    iter_document_files,
    load_document,
)

__all__ = [
    "MAX_CHUNKS_PER_DOC",
    "EmbeddingError",
    "HashingEmbedder",
    "OpenAIEmbedder",
    "KnowledgeBase",
    "DocumentLoadError",
    "SUPPORTED_EXTENSIONS",
    "chunk_text",
    "cosine_similarity",
    "embedder_from_store",
    "iter_document_files",
    "load_document",
    "tokenize",
]
