"""Agent Skills package schema: frontmatter parsing, validation, and file listing.

A skill package is a directory that contains a ``SKILL.md`` file: a ``---`` delimited
YAML frontmatter block (parsed by :mod:`xterfusion.yamlmini`) followed by a markdown
body.  The directory name is the skill id and must equal the ``name`` frontmatter field.

Only the Agent Skills frontmatter keys are interpreted (``name``, ``description``,
``license``, ``compatibility``, ``metadata`` and ``allowed-tools``); any other keys are
tolerated and ignored so newer ``SKILL.md`` revisions do not break discovery.

Optional ``scripts/`` and ``references/`` subdirectories hold helper files.  They are
listed (relative path, name, size) but never executed by the registry: skill content is
advisory methodology for the agent, not a root-level capability.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import Any, Iterable

from xterfusion.yamlmini import YAMLParseError, parse_frontmatter


SKILL_FILE_NAME = "SKILL.md"
SKILL_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,63}$")
MAX_DESCRIPTION_CHARS = 1024
MAX_NAME_CHARS = 64
SCRIPT_SUBDIR = "scripts"
REFERENCE_SUBDIR = "references"


class SkillValidationError(ValueError):
    """Raised when a skill package is structurally invalid.

    ``errors`` carries every problem found so a single reload can report all of them.
    """

    def __init__(self, errors: list[str]) -> None:
        self.errors = list(errors)
        super().__init__("; ".join(self.errors))


@dataclass
class SkillSummary:
    """Metadata-only view of one skill package (progressive disclosure level 1)."""

    id: str
    name: str
    description: str
    tags: list[str] = field(default_factory=list)
    license: str = ""
    version: str = ""
    path: str = ""
    allowed_tools: list[str] = field(default_factory=list)
    sections: list[str] = field(default_factory=list)

    def matches_tags(self, tags: Iterable[str] | None) -> bool:
        """True when the skill carries at least one of the requested tags."""
        wanted = _normalized_tags(tags)
        if not wanted:
            return True
        present = {tag.lower() for tag in self.tags}
        return any(tag in present for tag in wanted)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "tags": list(self.tags),
            "license": self.license,
            "version": self.version,
            "path": self.path,
            "allowed_tools": list(self.allowed_tools),
            "sections": list(self.sections),
        }


def parse_skill_document(
    text: str,
    *,
    skill_id: str,
    path: str = "",
) -> tuple[SkillSummary, str]:
    """Parse and validate one ``SKILL.md`` document.

    ``skill_id`` is the package directory name; it must equal the frontmatter ``name``.
    Returns ``(summary, body)`` or raises :class:`SkillValidationError` with all problems.
    """
    try:
        data, body = parse_frontmatter(text)
    except YAMLParseError as exc:
        raise SkillValidationError([f"invalid frontmatter: {exc}"]) from exc
    if not isinstance(data, dict):
        raise SkillValidationError(["frontmatter must be a mapping"])

    metadata = data.get("metadata")
    meta = metadata if isinstance(metadata, dict) else {}

    name = _text(data.get("name"))
    description = _collapse(_text(data.get("description")))

    errors: list[str] = []
    if not name:
        errors.append("missing required frontmatter field 'name'")
    elif len(name) > MAX_NAME_CHARS or not SKILL_NAME_RE.match(name):
        errors.append(
            f"invalid name {name!r}: must match {SKILL_NAME_RE.pattern}"
        )
    elif skill_id and name != skill_id:
        errors.append(
            f"directory name {skill_id!r} does not match frontmatter name {name!r}"
        )
    if not description:
        errors.append("missing required frontmatter field 'description'")
    elif len(description) > MAX_DESCRIPTION_CHARS:
        errors.append(
            f"description too long ({len(description)} > {MAX_DESCRIPTION_CHARS} chars)"
        )
    if not body.strip():
        errors.append("markdown body is empty")
    if errors:
        raise SkillValidationError(errors)

    tags = _string_list(meta.get("tags", data.get("tags")))
    allowed_tools = _string_list(
        data.get(
            "allowed-tools",
            data.get("allowed_tools", meta.get("allowed-tools", meta.get("allowed_tools"))),
        )
    )
    summary = SkillSummary(
        id=name,
        name=name,
        description=description,
        tags=tags,
        license=_text(data.get("license")) or _text(meta.get("license")),
        version=_text(meta.get("version")) or _text(data.get("version")),
        path=path,
        allowed_tools=allowed_tools,
        sections=extract_sections(body),
    )
    return summary, body


def read_skill_package(pack_dir: str | Path) -> tuple[SkillSummary, str]:
    """Read and validate the ``SKILL.md`` inside ``pack_dir``."""
    directory = Path(pack_dir)
    skill_file = directory / SKILL_FILE_NAME
    try:
        text = skill_file.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise SkillValidationError([f"cannot read {SKILL_FILE_NAME}: {exc}"]) from exc
    return parse_skill_document(
        text,
        skill_id=directory.name,
        path=str(directory.resolve()),
    )


def extract_sections(body: str) -> list[str]:
    """Return the ordered ``##`` heading titles of a markdown body (``###`` excluded)."""
    return [title for _index, title in _headings(body)]


def extract_section(body: str, selector: str) -> str | None:
    """Return the ``##`` block whose heading starts with ``selector`` (case-insensitive).

    Prefix matches win over substring matches.  The returned block includes the heading
    line and every following line up to the next ``##`` heading.  ``None`` means no
    heading matched; callers decide how to fall back.
    """
    wanted = _collapse(_text(selector)).lower()
    if not wanted:
        return None
    lines = body.splitlines()
    headings = _headings(body)
    if not headings:
        return None
    match: tuple[int, str] | None = None
    for index, title in headings:
        if title.lower().startswith(wanted):
            match = (index, title)
            break
    if match is None:
        for index, title in headings:
            if wanted in title.lower():
                match = (index, title)
                break
    if match is None:
        return None
    start = match[0]
    end = len(lines)
    for index, _title in headings:
        if index > start:
            end = index
            break
    block = lines[start:end]
    while block and not block[-1].strip():
        block.pop()
    return "\n".join(block).strip()


def package_files(
    pack_dir: str | Path,
    *,
    subdir: str | None = None,
    include_skill_file: bool = False,
) -> list[dict[str, Any]]:
    """List files inside a skill package as relative-path/size records.

    Each record has ``path`` (POSIX path relative to the package), ``name``, ``size``
    in bytes, and ``kind`` (``script``, ``reference`` or ``asset``).  ``subdir`` limits
    the listing to one package subdirectory.
    """
    base = Path(pack_dir)
    if not base.is_dir():
        return []
    prefix = f"{subdir.strip('/')}/" if subdir else ""
    try:
        candidates = sorted(base.rglob("*"))
    except OSError:
        return []
    records: list[dict[str, Any]] = []
    for path in candidates:
        if not path.is_file():
            continue
        relative = path.relative_to(base).as_posix()
        if relative == SKILL_FILE_NAME and not include_skill_file:
            continue
        if prefix and not relative.startswith(prefix):
            continue
        try:
            size = path.stat().st_size
        except OSError:
            size = 0
        records.append(
            {
                "path": relative,
                "name": path.name,
                "size": size,
                "kind": _file_kind(relative),
            }
        )
    return records


def one_line(text: str, limit: int = 0) -> str:
    """Collapse whitespace to a single line and optionally truncate with ``...``."""
    collapsed = _collapse(text)
    if limit and limit > 0 and len(collapsed) > limit:
        if limit <= 3:
            return collapsed[:limit]
        return collapsed[: limit - 3] + "..."
    return collapsed


def _headings(body: str) -> list[tuple[int, str]]:
    headings: list[tuple[int, str]] = []
    for index, line in enumerate(body.splitlines()):
        title = _heading_title(line)
        if title:
            headings.append((index, title))
    return headings


def _heading_title(line: str) -> str:
    stripped = line.lstrip()
    if not stripped.startswith("##"):
        return ""
    if len(stripped) > 2 and stripped[2] not in " \t":
        return ""
    title = stripped[2:].strip().rstrip("#").strip()
    return title


def _file_kind(relative: str) -> str:
    if relative.startswith(f"{SCRIPT_SUBDIR}/"):
        return "script"
    if relative.startswith(f"{REFERENCE_SUBDIR}/"):
        return "reference"
    return "asset"


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    return str(value).strip()


def _collapse(text: str) -> str:
    return " ".join(text.split())


def _string_list(value: Any) -> list[str]:
    """Normalize a scalar or sequence frontmatter value into a de-duplicated string list."""
    if value is None:
        return []
    raw: list[str] = []
    if isinstance(value, str):
        if "," in value or "\n" in value:
            raw = [part for part in re.split(r"[,\n]", value)]
        else:
            raw = value.split()
    elif isinstance(value, dict):
        raw = [str(key) for key in value]
    elif isinstance(value, (list, tuple, set)):
        raw = [_text(item) for item in value]
    else:
        raw = [_text(value)]
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        item = item.strip()
        if not item:
            continue
        key = item.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def _normalized_tags(tags: Iterable[str] | str | None) -> set[str]:
    if tags is None:
        return set()
    if isinstance(tags, str):
        items: Iterable[Any] = [tags]
    else:
        items = tags
    normalized: set[str] = set()
    for item in items:
        text = _text(item).lower()
        if text:
            normalized.add(text)
    return normalized
