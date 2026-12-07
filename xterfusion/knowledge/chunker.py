"""Markdown-aware character-window chunking for the knowledge base (§ RAG ingestion).

The chunker is intentionally dependency-free and deterministic: the same input
text and parameters always produce the same chunk list, which keeps re-ingestion
and :meth:`KnowledgeBase.reindex` idempotent.  Headings are tracked as a path
(``"Parent > Child"``) and the path is embedded as a textual prefix of every
chunk so retrieval results keep their document context.
"""

from __future__ import annotations

import re
from typing import Any

MAX_CHUNKS_PER_DOC = 500
DEFAULT_CHUNK_SIZE = 1600
DEFAULT_OVERLAP = 200

_HEADING_RE = re.compile(r"^(#{1,6})[ \t]+(.+?)[ \t]*#*[ \t]*$")
_FENCE_RE = re.compile(r"^[ \t]*(```|~~~)")


def _split_sections(text: str) -> list[tuple[str, str]]:
    """Split Markdown text into ``(heading_path, body)`` sections.

    Headings inside fenced code blocks are ignored so that shell/Python comments
    starting with ``#`` do not corrupt the heading hierarchy.
    """
    sections: list[tuple[str, str]] = []
    stack: list[tuple[int, str]] = []
    buffer: list[str] = []
    heading = ""
    in_fence = False

    def flush() -> None:
        nonlocal buffer
        sections.append((heading, "\n".join(buffer).strip("\n")))
        buffer = []

    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        if _FENCE_RE.match(line):
            in_fence = not in_fence
            buffer.append(line)
            continue
        if not in_fence:
            match = _HEADING_RE.match(line)
            if match:
                flush()
                level = len(match.group(1))
                title = match.group(2).strip()
                stack = [(lvl, text_) for lvl, text_ in stack if lvl < level]
                stack.append((level, title))
                heading = " > ".join(text_ for _, text_ in stack)
                continue
        buffer.append(line)
    flush()
    return sections


def _windows(body: str, chunk_size: int, overlap: int) -> list[str]:
    """Split ``body`` into stripped character windows with ``overlap`` characters."""
    if not body.strip():
        return []
    chunk_size = max(1, int(chunk_size))
    overlap = max(0, int(overlap))
    if overlap >= chunk_size:
        overlap = max(0, chunk_size // 4)
    step = max(1, chunk_size - overlap)
    pieces: list[str] = []
    start = 0
    total = len(body)
    while start < total and len(pieces) < MAX_CHUNKS_PER_DOC:
        end = min(start + chunk_size, total)
        piece = body[start:end].strip()
        if piece:
            pieces.append(piece)
        if end >= total:
            break
        start += step
    return pieces


def chunk_text(
    text: str,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    overlap: int = DEFAULT_OVERLAP,
) -> list[dict[str, Any]]:
    """Chunk ``text`` into heading-aware overlapping windows.

    Returns a list of ``{"ordinal": int, "heading": str, "text": str}`` dicts,
    capped at :data:`MAX_CHUNKS_PER_DOC`.  Empty or whitespace-only input yields
    an empty list.  ``text`` is prefixed with the section heading path (when one
    exists) so each chunk carries enough context to stand alone.
    """
    if text is None:
        return []
    if not isinstance(text, str):
        text = str(text)
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if not normalized.strip():
        return []

    chunks: list[dict[str, Any]] = []
    ordinal = 0
    for heading, body in _split_sections(normalized):
        pieces = _windows(body, chunk_size, overlap)
        if not pieces and heading:
            # A heading-only section still matters (checklist title etc.).
            pieces = [""]
        for piece in pieces:
            if heading and piece:
                display = f"{heading}\n\n{piece}"
            elif heading:
                display = heading
            else:
                display = piece
            chunks.append({"ordinal": ordinal, "heading": heading, "text": display})
            ordinal += 1
            if len(chunks) >= MAX_CHUNKS_PER_DOC:
                return chunks
    return chunks
