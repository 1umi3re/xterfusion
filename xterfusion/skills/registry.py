"""Skill registry: package discovery, validation errors, and progressive disclosure.

The registry scans two directory trees:

* the bundled catalog shipped with the repository (``xterfusion/skillpacks``);
* an optional user directory whose packages override bundled packages by skill id.

Discovery never raises for a bad package: every invalid package is appended to
:attr:`SkillRegistry.errors` and the remaining packages keep loading.  Content is only
read from disk when :meth:`SkillRegistry.load` is called, so an index render is cheap
and a skill body never enters the prompt unless the agent explicitly asks for it.
"""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any, Iterable

from xterfusion.skills.schema import (
    REFERENCE_SUBDIR,
    SCRIPT_SUBDIR,
    SKILL_FILE_NAME,
    SkillSummary,
    SkillValidationError,
    extract_section,
    one_line,
    package_files,
    read_skill_package,
)


BUNDLED_SKILLS_DIR = Path(__file__).resolve().parent.parent / "skillpacks"
INDEX_DESCRIPTION_CHARS = 100
DEFAULT_LOAD_MAX_CHARS = 12000
DEFAULT_INDEX_MAX_CHARS = 2000
_TRUNCATION_NOTE = "\n... [truncated: {shown}/{total} skills shown]"
_TRUNCATION_MIN_NOTE = "\n... [truncated]"
_SEARCH_TOKEN_RE = re.compile(r"[^a-z0-9+#.\-]+")


class SkillRegistry:
    """In-memory catalog of validated skill packages."""

    def __init__(
        self,
        bundled_dir: str | Path | None = None,
        user_dir: str | Path | None = None,
    ) -> None:
        self.bundled_dir = Path(bundled_dir) if bundled_dir else BUNDLED_SKILLS_DIR
        self.user_dir = Path(user_dir) if user_dir else None
        self.errors: list[str] = []
        self.skills: dict[str, SkillSummary] = {}
        self.reload()

    # -- discovery ---------------------------------------------------------------
    def reload(self) -> int:
        """Rescan both directories, resetting :attr:`errors`; return the skill count."""
        self.errors = []
        self.skills = {}
        self.skills.update(self._scan_dir(self.bundled_dir, source="bundled"))
        if self.user_dir is not None:
            self.skills.update(self._scan_dir(self.user_dir, source="user"))
        return len(self.skills)

    def _scan_dir(self, directory: Path, *, source: str) -> dict[str, SkillSummary]:
        loaded: dict[str, SkillSummary] = {}
        if not directory.is_dir():
            return loaded
        try:
            pack_dirs = sorted(path for path in directory.iterdir() if path.is_dir())
        except OSError as exc:
            self.errors.append(f"{source}: cannot scan {directory}: {exc}")
            return loaded
        for pack_dir in pack_dirs:
            if not (pack_dir / SKILL_FILE_NAME).is_file():
                continue
            try:
                summary, _body = read_skill_package(pack_dir)
            except SkillValidationError as exc:
                self.errors.extend(
                    f"{source}:{pack_dir.name}: {message}" for message in exc.errors
                )
                continue
            except (OSError, UnicodeError) as exc:
                self.errors.append(
                    f"{source}:{pack_dir.name}: unreadable package: {exc}"
                )
                continue
            loaded[summary.id] = summary
        return loaded

    # -- lookup ------------------------------------------------------------------
    def list(self, tags: Iterable[str] | str | None = None) -> list[SkillSummary]:
        """Return summaries sorted by id, optionally filtered by any requested tag."""
        wanted = _requested_tags(tags)
        summaries = [
            summary
            for summary in self.skills.values()
            if not wanted or wanted & {tag.lower() for tag in summary.tags}
        ]
        return sorted(summaries, key=lambda summary: summary.id)

    def get(self, skill_id: str) -> SkillSummary | None:
        """Return one summary by id (case-insensitive), or ``None`` when unknown."""
        key = str(skill_id or "").strip().lower()
        return self.skills.get(key)

    def search(self, query: str, limit: int = 10) -> list[SkillSummary]:
        """Rank skills against a free-text query over id/name/tags/description/sections."""
        text = str(query or "").strip().lower()
        if not text:
            return []
        tokens = [token for token in _SEARCH_TOKEN_RE.split(text) if token] or [text]
        scored: list[tuple[int, str, SkillSummary]] = []
        for summary in self.skills.values():
            score = _score_summary(summary, text, tokens)
            if score:
                scored.append((score, summary.id, summary))
        scored.sort(key=lambda item: (-item[0], item[1]))
        return [item[2] for item in scored[: _limit(limit)]]

    # -- progressive disclosure --------------------------------------------------
    def load(
        self,
        skill_id: str,
        section: str | None = None,
        max_chars: int | None = DEFAULT_LOAD_MAX_CHARS,
    ) -> dict[str, Any]:
        """Return one skill body (optionally one ``##`` section), bounded by ``max_chars``.

        ``content`` is what the caller may place in the prompt: the selected section when
        ``section`` matches a heading (case-insensitive prefix), otherwise the full body,
        truncated at ``max_chars`` with an explicit marker when ``truncated`` is True.
        ``body`` is always the untruncated markdown body.  ``scripts`` and ``files`` list
        package helper files as relative path/size records.
        """
        summary = self.get(skill_id)
        if summary is None:
            raise KeyError(f"unknown skill: {skill_id!r}")
        pack_dir = Path(summary.path)
        try:
            _fresh, body = read_skill_package(pack_dir)
        except SkillValidationError as exc:
            raise KeyError(f"skill {skill_id!r} is no longer valid: {exc}") from exc
        content = body
        if section is not None and str(section).strip():
            selected = extract_section(body, str(section))
            if selected is not None:
                content = selected
        content, truncated = _truncate(content, max_chars)
        return {
            "id": summary.id,
            "name": summary.name,
            "description": summary.description,
            "tags": list(summary.tags),
            "content": content,
            "body": body,
            "truncated": truncated,
            "sections": list(summary.sections),
            "scripts": package_files(pack_dir, subdir=SCRIPT_SUBDIR),
            "files": package_files(pack_dir),
        }

    def render_index(
        self,
        tags: Iterable[str] | str | None = None,
        max_chars: int | None = DEFAULT_INDEX_MAX_CHARS,
    ) -> str:
        """Render a compact one-line-per-skill index, truncated with a note over budget."""
        summaries = self.list(tags)
        if not summaries:
            return ""
        lines = [
            f"- {summary.id}: {one_line(summary.description, INDEX_DESCRIPTION_CHARS)}"
            for summary in summaries
        ]
        full = "\n".join(lines)
        if max_chars is None or len(full) <= max_chars:
            return full
        return _bounded_index(lines, max_chars)

    # -- helper file listings ----------------------------------------------------
    def files(self, skill_id: str) -> list[dict[str, Any]]:
        """List every package file except ``SKILL.md`` as relative path/size records."""
        summary = self._require(skill_id)
        return package_files(summary.path)

    def scripts(self, skill_id: str) -> list[dict[str, Any]]:
        """List files under the package ``scripts/`` directory."""
        summary = self._require(skill_id)
        return package_files(summary.path, subdir=SCRIPT_SUBDIR)

    def references(self, skill_id: str) -> list[dict[str, Any]]:
        """List files under the package ``references/`` directory."""
        summary = self._require(skill_id)
        return package_files(summary.path, subdir=REFERENCE_SUBDIR)

    def list_files(self, skill_id: str) -> list[dict[str, Any]]:
        return self.files(skill_id)

    def list_scripts(self, skill_id: str) -> list[dict[str, Any]]:
        return self.scripts(skill_id)

    def list_references(self, skill_id: str) -> list[dict[str, Any]]:
        return self.references(skill_id)

    def _require(self, skill_id: str) -> SkillSummary:
        summary = self.get(skill_id)
        if summary is None:
            raise KeyError(f"unknown skill: {skill_id!r}")
        return summary

    # -- convenience -------------------------------------------------------------
    def ids(self) -> list[str]:
        return sorted(self.skills)

    def __len__(self) -> int:
        return len(self.skills)

    def __contains__(self, skill_id: object) -> bool:
        return self.get(str(skill_id)) is not None

    def __iter__(self) -> Any:
        return iter(self.list())


def _requested_tags(tags: Iterable[str] | str | None) -> set[str]:
    if tags is None:
        return set()
    if isinstance(tags, str):
        items: Iterable[Any] = [tags]
    else:
        items = tags
    wanted: set[str] = set()
    for item in items:
        text = str(item or "").strip().lower()
        if text:
            wanted.add(text)
    return wanted


def _limit(limit: int | None) -> int:
    if limit is None:
        return 10
    try:
        return max(0, int(limit))
    except (TypeError, ValueError):
        return 10


def _score_summary(summary: SkillSummary, text: str, tokens: list[str]) -> int:
    skill_id = summary.id.lower()
    name = summary.name.lower()
    tags = " ".join(summary.tags).lower()
    description = summary.description.lower()
    sections = " ".join(summary.sections).lower()
    score = 0
    for token in tokens:
        if token == skill_id:
            score += 12
        elif token in skill_id:
            score += 6
        if token != skill_id and token in name:
            score += 4
        if token in tags:
            score += 5
        if token in description:
            score += 2
        if token in sections:
            score += 1
    if text in description:
        score += 5
    if text in skill_id:
        score += 3
    return score


def _truncate(text: str, max_chars: int | None) -> tuple[str, bool]:
    if max_chars is None:
        return text, False
    try:
        budget = max(0, int(max_chars))
    except (TypeError, ValueError):
        return text, False
    if len(text) <= budget:
        return text, False
    note = f"\n... [truncated: {len(text)} chars total]"
    if budget <= len(note):
        return text[:budget], True
    return text[: budget - len(note)] + note, True


def _bounded_index(lines: list[str], max_chars: int) -> str:
    try:
        budget = max(0, int(max_chars))
    except (TypeError, ValueError):
        return "\n".join(lines)
    if budget <= 0:
        return ""
    kept: list[str] = []
    used = 0
    for line in lines:
        candidate = used + (1 if kept else 0) + len(line)
        remaining = len(lines) - len(kept) - 1
        note = (
            _TRUNCATION_NOTE.format(shown=len(kept) + 1, total=len(lines))
            if remaining > 0
            else ""
        )
        if candidate + len(note) > budget:
            break
        kept.append(line)
        used = candidate
    if kept:
        remaining = len(lines) - len(kept)
        note = _TRUNCATION_NOTE.format(shown=len(kept), total=len(lines))
        return "\n".join(kept) + note if remaining > 0 else "\n".join(kept)
    note = _TRUNCATION_MIN_NOTE
    if budget <= len(note):
        return "\n".join(lines)[:budget]
    return "\n".join(lines)[: budget - len(note)] + note
