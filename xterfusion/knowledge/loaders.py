"""File loaders that convert supported documents into ``(title, text)`` pairs.

Supported formats: Markdown/text (``.md``, ``.markdown``, ``.txt``), HTML
(``.html``/``.htm`` via :mod:`html.parser`), JSON (recursively flattened string
values) and CSV (rows rendered as ``header: value`` lines).  All loaders enforce
a 5 MB byte cap and reject non-regular files (devices, FIFOs, directories) so a
hostile corpus entry cannot wedge or balloon the ingestion path.
"""

from __future__ import annotations

import csv
import io
import json
import os
from html.parser import HTMLParser
from pathlib import Path
import re
import stat

MAX_LOAD_BYTES = 5 * 1024 * 1024
MAX_CSV_ROWS = 5000
MAX_JSON_LINES = 5000

SUPPORTED_EXTENSIONS = frozenset(
    {".md", ".markdown", ".txt", ".html", ".htm", ".json", ".csv"}
)
SKIP_DIR_NAMES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "__pycache__",
        ".venv",
        ".venv-dsh",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        "dist",
        "build",
    }
)

_MD_HEADING_RE = re.compile(r"^#[ \t]+(.+?)[ \t]*#*[ \t]*$", re.MULTILINE)
_WHITESPACE_RE = re.compile(r"[ \t\f\v]+")


class DocumentLoadError(ValueError):
    """Raised when a document path cannot be loaded safely."""


class _HTMLTextExtractor(HTMLParser):
    """Tiny HTML-to-text extractor built on the stdlib parser."""

    _BLOCK_TAGS = frozenset(
        {
            "address",
            "article",
            "aside",
            "blockquote",
            "br",
            "dd",
            "div",
            "dl",
            "dt",
            "footer",
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "header",
            "hr",
            "li",
            "main",
            "nav",
            "ol",
            "p",
            "pre",
            "section",
            "table",
            "td",
            "th",
            "tr",
            "ul",
        }
    )
    _SKIP_TAGS = frozenset({"script", "style", "noscript", "template", "svg"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._parts: list[str] = []
        self._title_parts: list[str] = []
        self._h1_parts: list[str] = []
        self._in_title = False
        self._in_h1 = False
        self._skip_depth = 0
        self.title = ""
        self.first_h1 = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag in self._SKIP_TAGS:
            self._skip_depth += 1
        if tag == "title":
            self._in_title = True
        if tag == "h1" and not self.first_h1:
            self._in_h1 = True
        if tag in self._BLOCK_TAGS:
            self._parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in self._SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
        if tag == "title":
            self._in_title = False
            self.title = _squash(" ".join(self._title_parts))
        if tag == "h1":
            self._in_h1 = False
            self.first_h1 = _squash(" ".join(self._h1_parts))
        if tag in self._BLOCK_TAGS:
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)
        elif self._in_h1:
            self._h1_parts.append(data)
        elif self._skip_depth == 0:
            self._parts.append(data)

    def text(self) -> str:
        raw = "".join(self._parts).replace("\r\n", "\n").replace("\r", "\n")
        lines = [_WHITESPACE_RE.sub(" ", line).strip() for line in raw.split("\n")]
        return "\n".join(line for line in lines if line)


def _squash(value: str) -> str:
    return " ".join(str(value or "").split())


def _read_text(path: Path) -> str:
    """Read a file as UTF-8 with the 5 MB guard applied to the decoded bytes."""
    try:
        info = path.stat()
    except OSError as exc:
        raise DocumentLoadError(f"cannot stat {path}: {exc}") from exc
    if not stat.S_ISREG(info.st_mode):
        raise DocumentLoadError(f"not a regular file: {path}")
    if info.st_size > MAX_LOAD_BYTES:
        raise DocumentLoadError(
            f"{path} is {info.st_size} bytes, exceeds the {MAX_LOAD_BYTES} byte cap"
        )
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise DocumentLoadError(f"cannot read {path}: {exc}") from exc
    if len(raw) > MAX_LOAD_BYTES:
        raise DocumentLoadError(
            f"{path} grew past the {MAX_LOAD_BYTES} byte cap while reading"
        )
    return raw.decode("utf-8-sig", errors="replace")


def _first_md_heading(text: str) -> str:
    match = _MD_HEADING_RE.search(text)
    return match.group(1).strip() if match else ""


def _flatten_json(value: object, prefix: str = "") -> list[str]:
    """Flatten a JSON value into ``path: value`` lines for string/scalar leaves."""
    lines: list[str] = []

    def walk(node: object, label: str) -> None:
        if len(lines) >= MAX_JSON_LINES:
            return
        if isinstance(node, dict):
            for key, item in node.items():
                child = f"{label}.{key}" if label else str(key)
                if isinstance(item, str):
                    if item.strip():
                        lines.append(f"{child}: {item}")
                elif isinstance(item, (dict, list)):
                    walk(item, child)
                elif item is not None:
                    lines.append(f"{child}: {item}")
        elif isinstance(node, list):
            for index, item in enumerate(node):
                walk(item, f"{label}[{index}]" if label else f"[{index}]")
        elif isinstance(node, str):
            if node.strip():
                lines.append(node if not label else f"{label}: {node}")
        elif node is not None:
            lines.append(f"{label}: {node}" if label else str(node))

    walk(value, prefix)
    return lines


def _csv_text(text: str, path: Path) -> str:
    delimiter = ","
    try:
        dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t|")
        delimiter = dialect.delimiter
    except csv.Error:
        pass
    try:
        rows = list(csv.reader(io.StringIO(text), delimiter=delimiter))
    except csv.Error as exc:
        raise DocumentLoadError(f"invalid CSV {path}: {exc}") from exc
    rows = [row for row in rows if any(cell.strip() for cell in row)]
    if not rows:
        return ""
    header = [cell.strip() for cell in rows[0]]
    has_header = len(rows) > 1 and any(header) and len(header) > 1
    lines: list[str] = []
    for row in rows[1:] if has_header else rows:
        cells = [cell.strip() for cell in row]
        if has_header:
            pairs = [
                f"{header[index] or f'col{index + 1}'}: {cell}"
                for index, cell in enumerate(cells)
                if cell
            ]
            lines.append(" | ".join(pairs) if pairs else "")
        else:
            lines.append(" | ".join(cell for cell in cells if cell))
        if len(lines) >= MAX_CSV_ROWS:
            break
    return "\n".join(line for line in lines if line)


def load_document(path: str | Path) -> tuple[str, str]:
    """Load one supported document, returning ``(title, text)``.

    Raises :class:`DocumentLoadError` for unsupported extensions, non-regular
    files, oversized files and malformed JSON/CSV payloads.
    """
    document_path = Path(path)
    extension = document_path.suffix.lower()
    if extension not in SUPPORTED_EXTENSIONS:
        raise DocumentLoadError(
            f"unsupported document extension {extension or '(none)'}: {document_path}"
        )
    raw_text = _read_text(document_path)
    fallback_title = document_path.stem

    if extension in {".md", ".markdown"}:
        heading = _first_md_heading(raw_text)
        return (heading or fallback_title, raw_text.strip())
    if extension == ".txt":
        return (fallback_title, raw_text.strip())
    if extension in {".html", ".htm"}:
        extractor = _HTMLTextExtractor()
        try:
            extractor.feed(raw_text)
            extractor.close()
        except Exception as exc:  # pragma: no cover - HTMLParser is very lenient
            raise DocumentLoadError(f"invalid HTML {document_path}: {exc}") from exc
        text = extractor.text()
        title = extractor.title or extractor.first_h1 or fallback_title
        return (title, text)
    if extension == ".json":
        try:
            payload = json.loads(raw_text)
        except (json.JSONDecodeError, ValueError) as exc:
            raise DocumentLoadError(f"invalid JSON {document_path}: {exc}") from exc
        title = fallback_title
        if isinstance(payload, dict):
            for key in ("title", "name", "subject", "heading"):
                candidate = payload.get(key)
                if isinstance(candidate, str) and candidate.strip():
                    title = candidate.strip()
                    break
        text = "\n".join(_flatten_json(payload))
        return (title, text)
    # .csv
    return (fallback_title, _csv_text(raw_text, document_path))


def iter_document_files(root: str | Path, recursive: bool = True) -> list[Path]:
    """Return supported files under ``root`` in deterministic order.

    Hidden files/directories and common vendor/cache directories are skipped so
    ingesting a repository does not pull in ``.git`` internals.
    """
    base = Path(root)
    if not base.is_dir():
        return []
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(
            name
            for name in dirnames
            if not name.startswith(".") and name not in SKIP_DIR_NAMES
        )
        if not recursive:
            dirnames[:] = []
        for name in sorted(filenames):
            if name.startswith("."):
                continue
            candidate = Path(dirpath) / name
            if candidate.suffix.lower() in SUPPORTED_EXTENSIONS:
                found.append(candidate)
    return found
