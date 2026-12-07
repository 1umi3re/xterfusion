"""Agent Skills subsystem: bundled/user skill packages and progressive disclosure.

Public surface:
    SkillSummary                                        (schema)
    parse_skill_document / read_skill_package           (schema)
    extract_sections / extract_section / package_files  (schema)
    SkillRegistry / BUNDLED_SKILLS_DIR                  (registry)

A skill is a directory containing ``SKILL.md`` (frontmatter + markdown playbook).
Discovery validates every package without raising; bad packages are reported through
``SkillRegistry.errors``.  Agents first receive :meth:`SkillRegistry.render_index`
(compact), then :meth:`SkillRegistry.load` (body or one section, bounded by ``max_chars``)
only for the skills they decide to use.
"""

from xterfusion.skills.registry import (
    BUNDLED_SKILLS_DIR,
    DEFAULT_INDEX_MAX_CHARS,
    DEFAULT_LOAD_MAX_CHARS,
    SkillRegistry,
)
from xterfusion.skills.schema import (
    MAX_DESCRIPTION_CHARS,
    REFERENCE_SUBDIR,
    SCRIPT_SUBDIR,
    SKILL_FILE_NAME,
    SKILL_NAME_RE,
    SkillSummary,
    SkillValidationError,
    extract_section,
    extract_sections,
    one_line,
    package_files,
    parse_skill_document,
    read_skill_package,
)

__all__ = [
    "BUNDLED_SKILLS_DIR",
    "DEFAULT_INDEX_MAX_CHARS",
    "DEFAULT_LOAD_MAX_CHARS",
    "MAX_DESCRIPTION_CHARS",
    "REFERENCE_SUBDIR",
    "SCRIPT_SUBDIR",
    "SKILL_FILE_NAME",
    "SKILL_NAME_RE",
    "SkillRegistry",
    "SkillSummary",
    "SkillValidationError",
    "extract_section",
    "extract_sections",
    "one_line",
    "package_files",
    "parse_skill_document",
    "read_skill_package",
]
