"""Embedding backends for the knowledge base: offline hashing and OpenAI-compatible HTTP.

``HashingEmbedder`` is a deterministic, dependency-free (no numpy) feature
hasher over word unigrams/bigrams; it is the safe default so the knowledge base
works without any LLM profile configured.  ``OpenAIEmbedder`` talks to any
OpenAI-compatible ``POST {base_url}/embeddings`` endpoint for higher-quality
vectors.  Both expose the same tiny interface::

    embedder.embed(["some text", "more text"]) -> [[float, ...], ...]

``embedder_from_store`` is a convenience resolver for callers that want to use
the currently active LLM profile when one is available.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
from typing import Any
import urllib.error
import urllib.request

_CJK = r"\u3400-\u4dbf\u4e00-\u9fff"
_TOKEN_RE = re.compile(rf"[a-z0-9_]+|[{_CJK}]", re.IGNORECASE)
_CJK_RUN_RE = re.compile(rf"[{_CJK}]{{2,}}")

_BATCH_SIZE = 32


class EmbeddingError(RuntimeError):
    """Raised when an embedding backend cannot produce vectors."""


def tokenize(text: str) -> list[str]:
    """Lowercase ``text`` into search/embedding tokens (word pieces + CJK runs)."""
    lowered = str(text or "").lower()
    tokens = _TOKEN_RE.findall(lowered)
    tokens.extend(_CJK_RUN_RE.findall(lowered))
    return tokens


def cosine_similarity(left: list[float], right: list[float]) -> float:
    """Cosine similarity of two equal-length vectors (0.0 when degenerate)."""
    if not left or len(left) != len(right):
        return 0.0
    dot = sum(a * b for a, b in zip(left, right))
    left_norm = math.sqrt(sum(a * a for a in left))
    right_norm = math.sqrt(sum(b * b for b in right))
    if left_norm <= 0.0 or right_norm <= 0.0:
        return 0.0
    return dot / (left_norm * right_norm)


class HashingEmbedder:
    """Deterministic offline embedding via BLAKE2b feature hashing.

    Each token (and token bigram) is hashed to a bucket and a sign; the resulting
    sparse vector is L2-normalized.  Determinism is guaranteed across processes
    and Python runs because BLAKE2b is a fixed, keyed cryptographic hash and no
    randomized hashing (``hash()``) is used.
    """

    name = "hashing"

    def __init__(self, dim: int = 512) -> None:
        try:
            dim_int = int(dim)
        except (TypeError, ValueError) as exc:
            raise ValueError("dim must be a positive integer") from exc
        if dim_int <= 0:
            raise ValueError("dim must be a positive integer")
        self.dim = dim_int

    def embed(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        return [self._embed_one(text) for text in texts]

    def embed_one(self, text: str) -> list[float]:
        return self._embed_one(text)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"HashingEmbedder(dim={self.dim})"

    def _embed_one(self, text: str) -> list[float]:
        vector = [0.0] * self.dim
        tokens = tokenize(text)
        if not tokens:
            return vector
        features: list[tuple[str, float]] = [(token, 1.0) for token in tokens]
        features.extend(
            (f"{left}\x1f{right}", 0.5) for left, right in zip(tokens, tokens[1:])
        )
        for feature, weight in features:
            digest = hashlib.blake2b(
                feature.encode("utf-8"), digest_size=16, person=b"xterfusion-kb"
            ).digest()
            index = int.from_bytes(digest[:8], "big") % self.dim
            sign = 1.0 if digest[8] & 1 else -1.0
            vector[index] += sign * weight
        norm = math.sqrt(sum(value * value for value in vector))
        if norm <= 0.0:
            return vector
        return [value / norm for value in vector]


class OpenAIEmbedder:
    """OpenAI-compatible ``/embeddings`` client using urllib (stdlib only)."""

    name = "openai"

    def __init__(
        self,
        base_url: str,
        api_key: str,
        model: str,
        timeout: float = 120,
    ) -> None:
        base = str(base_url or "").strip().rstrip("/")
        if not base:
            raise ValueError("base_url is required for OpenAIEmbedder")
        self.base_url = base
        self.api_key = str(api_key or "")
        self.model = str(model or "").strip()
        if not self.model:
            raise ValueError("model is required for OpenAIEmbedder")
        self.timeout = float(timeout)
        self.dim = 0

    @property
    def endpoint(self) -> str:
        return f"{self.base_url}/embeddings"

    def embed(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        vectors: list[list[float]] = []
        for start in range(0, len(texts), _BATCH_SIZE):
            batch = [str(text or "") for text in texts[start : start + _BATCH_SIZE]]
            vectors.extend(self._embed_batch(batch))
        return vectors

    def _embed_batch(self, batch: list[str]) -> list[list[float]]:
        body = json.dumps({"model": self.model, "input": batch}).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "xterfusion-knowledge/1.0",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        request = urllib.request.Request(
            self.endpoint, data=body, headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", "replace")[:300]
            except Exception:  # pragma: no cover - defensive
                detail = ""
            raise EmbeddingError(
                f"embedding endpoint returned HTTP {exc.code}: {detail}"
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise EmbeddingError(f"embedding request failed: {exc}") from exc
        try:
            payload = json.loads(raw.decode("utf-8"))
            items = sorted(payload["data"], key=lambda item: int(item.get("index", 0)))
            vectors = [[float(value) for value in item["embedding"]] for item in items]
        except (ValueError, KeyError, TypeError, UnicodeDecodeError) as exc:
            raise EmbeddingError("embedding response was malformed") from exc
        if len(vectors) != len(batch):
            raise EmbeddingError(
                f"embedding response returned {len(vectors)} vectors for {len(batch)} inputs"
            )
        if vectors and vectors[0]:
            self.dim = len(vectors[0])
        return vectors


def embedder_from_store(
    store: Any,
    model: str = "",
    timeout: float = 120.0,
) -> HashingEmbedder | OpenAIEmbedder:
    """Resolve an embedder from the active LLM profile, falling back to hashing.

    An online embedder is only selected when the store exposes an active
    ``llm_profiles`` row with a ``base_url`` *and* an embedding model name is
    available (argument or ``XTERFUSION_EMBEDDING_MODEL``).  Chat model ids are
    not reused as embedding models; set the env var (or pass ``model``) to point
    at the provider's embedding model.
    """
    model_name = str(model or os.environ.get("XTERFUSION_EMBEDDING_MODEL") or "").strip()
    row: dict[str, Any] | None = None
    if model_name:
        try:
            row = store.fetchone(
                """
                SELECT base_url, api_key, model_id FROM llm_profiles
                WHERE is_active = 1 AND base_url != ''
                ORDER BY updated_at DESC LIMIT 1
                """
            )
        except Exception:  # pragma: no cover - store without llm_profiles
            row = None
    if row and row.get("base_url"):
        try:
            return OpenAIEmbedder(
                str(row["base_url"]),
                str(row.get("api_key") or ""),
                model_name,
                timeout=timeout,
            )
        except ValueError:  # pragma: no cover - defensive
            pass
    return HashingEmbedder()
