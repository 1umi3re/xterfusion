"""Role template catalogue and runtime-effective Role service (Roles subsystem).

Roles are the operator-facing "personas" bound to a task: each role carries a
system prompt, a tool allow-list (empty list = inherit every tool), skill tags,
a model tier, a risk ceiling and a turn budget.  Builtin role definitions live
in ``xterfusion/rolestemplates/*.yaml`` and are seeded into the
``role_templates`` table; custom roles are created/edited/deleted through the
Web API.

Template validation policy
--------------------------
:func:`load_role_templates` is *fail-fast but exhaustive*: every YAML file in
the directory is parsed and validated, all problems are collected, and a single
``ValueError`` is raised whose message lists each offending file plus an
actionable reason (missing field, bad enum value, duplicate ``role_id``, ...).
A single typo therefore never leaves the seeded catalogue half-loaded.

The service itself is deliberately dependency-free (stdlib + ``yamlmini``) and
only uses :class:`~xterfusion.storage.db.StateStore`'s public helpers
(``transaction`` / ``fetchone`` / ``fetchall``); it never touches another
subsystem's tables.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import re
from typing import Any

from xterfusion.models import new_id, utc_now_iso
from xterfusion.storage.db import StateStore
from xterfusion.yamlmini import YAMLParseError, load_file


#: Default location of the builtin role template YAML files.
DEFAULT_TEMPLATES_DIR = Path(__file__).resolve().parents[1] / "rolestemplates"

#: Model tiers understood by the LLM routing layer.
MODEL_TIERS: tuple[str, ...] = ("fast", "standard", "strong")

#: Risk ceilings understood by the approval / execution layers, ordered from
#: most restrictive to most permissive.
RISK_CEILINGS: tuple[str, ...] = ("low", "medium", "high", "critical")

#: Skill tags owned by the Skills subsystem (advisory vocabulary for templates).
SKILL_TAGS: tuple[str, ...] = (
    "web",
    "injection",
    "auth",
    "ssrf",
    "ad",
    "cloud",
    "k8s",
    "binary",
    "mobile",
    "forensics",
    "osint",
    "source",
    "privesc",
    "post-exploitation",
    "reporting",
    "ai-llm",
    "opsec",
)

ROLE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS role_templates (
    role_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    prompt TEXT NOT NULL DEFAULT '',
    tools_json TEXT NOT NULL DEFAULT '[]',
    skills_tags_json TEXT NOT NULL DEFAULT '[]',
    model_tier TEXT NOT NULL DEFAULT 'standard',
    risk_ceiling TEXT NOT NULL DEFAULT 'high',
    max_turns INTEGER NOT NULL DEFAULT 12,
    categories_json TEXT NOT NULL DEFAULT '[]',
    builtin INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
)
""".strip()

_ROLE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

#: Full set of writable columns, kept in one place so INSERT/SELECT stay in sync.
_ROLE_COLUMNS: tuple[str, ...] = (
    "role_id",
    "name",
    "description",
    "prompt",
    "tools_json",
    "skills_tags_json",
    "model_tier",
    "risk_ceiling",
    "max_turns",
    "categories_json",
    "builtin",
    "enabled",
    "created_at",
    "updated_at",
)

#: Fields allowed in a template YAML document.
_TEMPLATE_FIELDS: frozenset[str] = frozenset(
    {
        "role_id",
        "name",
        "description",
        "prompt",
        "tools",
        "skills_tags",
        "model_tier",
        "risk_ceiling",
        "max_turns",
        "categories",
        "builtin",
        "enabled",
    }
)

_LIST_FIELDS: tuple[str, ...] = ("tools", "skills_tags", "categories")

#: Fields a caller may change through :meth:`RoleService.update`.  ``role_id``
#: and ``name`` are identity fields and therefore immutable.
_UPDATABLE_FIELDS: frozenset[str] = frozenset(
    {
        "description",
        "prompt",
        "tools",
        "skills_tags",
        "model_tier",
        "risk_ceiling",
        "max_turns",
        "categories",
        "enabled",
    }
)


@dataclass
class RoleTemplate:
    """Declarative definition of one builtin role loaded from YAML."""

    role_id: str
    name: str
    description: str
    prompt: str
    tools: list[str] = field(default_factory=list)
    skills_tags: list[str] = field(default_factory=list)
    model_tier: str = "standard"
    risk_ceiling: str = "high"
    max_turns: int = 12
    categories: list[str] = field(default_factory=list)
    builtin: bool = True
    enabled: bool = True


# ---------------------------------------------------------------------------
# small parsing / coercion helpers
# ---------------------------------------------------------------------------
def _strict_str_list(raw: Any, field_name: str) -> list[str]:
    """Validate a template list field (must be a YAML sequence of strings)."""
    if not isinstance(raw, list):
        raise ValueError(f"'{field_name}' must be a list of strings, got {type(raw).__name__}")
    result: list[str] = []
    for index, item in enumerate(raw):
        if not isinstance(item, str) or not item.strip():
            raise ValueError(
                f"'{field_name}[{index}]' must be a non-empty string, got {item!r}"
            )
        value = item.strip()
        if value not in result:
            result.append(value)
    return result


def _coerce_str_list(raw: Any, field_name: str) -> list[str]:
    """Lenient list coercion used by the REST payload path.

    Accepts a JSON array string, a comma-separated string (simple web forms),
    ``None`` (empty list) or an iterable of scalars; preserves order, dedupes.
    """
    if raw is None:
        return []
    items: list[Any]
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return []
        try:
            decoded = json.loads(text)
        except json.JSONDecodeError:
            decoded = [part for part in text.replace("，", ",").split(",")]
        items = decoded if isinstance(decoded, list) else [decoded]
    elif isinstance(raw, (list, tuple, set, frozenset)):
        items = list(raw)
    else:
        raise ValueError(f"'{field_name}' must be a list of strings, got {type(raw).__name__}")
    result: list[str] = []
    for item in items:
        if isinstance(item, bool) or item is None:
            raise ValueError(f"'{field_name}' must only contain strings, got {item!r}")
        value = str(item).strip()
        if value and value not in result:
            result.append(value)
    return result


def _require_text(raw: Any, field_name: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"'{field_name}' is required and must be a non-empty string")
    return raw.strip()


def _enum_value(raw: Any, allowed: tuple[str, ...], field_name: str) -> str:
    value = str(raw).strip() if raw is not None else ""
    if value not in allowed:
        raise ValueError(f"'{field_name}' must be one of {list(allowed)}, got {raw!r}")
    return value


def _coerce_max_turns(raw: Any) -> int:
    if isinstance(raw, bool):
        raise ValueError(f"'max_turns' must be a positive integer, got {raw!r}")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise ValueError(f"'max_turns' must be a positive integer, got {raw!r}") from None
    if value < 1:
        raise ValueError(f"'max_turns' must be a positive integer, got {raw!r}")
    return value


def _coerce_bool(raw: Any) -> bool:
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        lowered = raw.strip().lower()
        if lowered in {"true", "yes", "on", "1"}:
            return True
        if lowered in {"false", "no", "off", "0", ""}:
            return False
    if isinstance(raw, int):
        return bool(raw)
    return bool(raw)


def _dump_list(values: list[str]) -> str:
    return json.dumps(list(values), ensure_ascii=False)


def _decode_list(raw: Any) -> list[str]:
    """Best-effort decode of a ``*_json`` column into a list of strings."""
    if isinstance(raw, list):
        return [str(item) for item in raw]
    if not isinstance(raw, str) or not raw.strip():
        return []
    try:
        decoded = json.loads(raw)
    except json.JSONDecodeError:
        return []
    if not isinstance(decoded, list):
        return []
    return [str(item) for item in decoded]


# ---------------------------------------------------------------------------
# template loading / validation
# ---------------------------------------------------------------------------
def _list_field_problems(data: dict[str, Any], field_name: str) -> list[str]:
    if field_name not in data:
        return []
    raw = data[field_name]
    if not isinstance(raw, list):
        return [f"'{field_name}' must be a list of strings, got {type(raw).__name__}"]
    problems = []
    for index, item in enumerate(raw):
        if not isinstance(item, str) or not item.strip():
            problems.append(
                f"'{field_name}[{index}]' must be a non-empty string, got {item!r}"
            )
    return problems


def _template_problems(data: Any) -> list[str]:
    """Return every validation problem for one parsed template document."""
    if not isinstance(data, dict):
        return [f"top-level document must be a mapping, got {type(data).__name__}"]
    problems: list[str] = []

    unknown = sorted(set(data) - _TEMPLATE_FIELDS)
    if unknown:
        problems.append(
            f"unknown field(s) {', '.join(unknown)}; allowed fields: "
            f"{', '.join(sorted(_TEMPLATE_FIELDS))}"
        )

    for required in ("role_id", "name", "prompt"):
        value = data.get(required)
        if not isinstance(value, str) or not value.strip():
            problems.append(f"'{required}' is required and must be a non-empty string")

    role_id = data.get("role_id")
    if isinstance(role_id, str) and role_id.strip() and not _ROLE_ID_RE.match(role_id.strip()):
        problems.append(
            f"'role_id' must match {_ROLE_ID_RE.pattern} (lowercase letters, digits, "
            f"'_' or '-'), got {role_id!r}"
        )

    if "description" in data and not isinstance(data["description"], str):
        problems.append(f"'description' must be a string, got {type(data['description']).__name__}")

    for field_name in _LIST_FIELDS:
        problems.extend(_list_field_problems(data, field_name))

    for field_name, allowed in (("model_tier", MODEL_TIERS), ("risk_ceiling", RISK_CEILINGS)):
        if field_name in data and data[field_name] not in allowed:
            problems.append(f"'{field_name}' must be one of {list(allowed)}, got {data[field_name]!r}")

    if "max_turns" in data:
        raw_turns = data["max_turns"]
        if isinstance(raw_turns, bool) or not isinstance(raw_turns, int) or raw_turns < 1:
            problems.append(f"'max_turns' must be a positive integer, got {raw_turns!r}")

    for field_name in ("builtin", "enabled"):
        if field_name in data and not isinstance(data[field_name], bool):
            problems.append(f"'{field_name}' must be a boolean, got {data[field_name]!r}")
    return problems


def _build_template(data: dict[str, Any]) -> RoleTemplate:
    """Materialise a validated mapping into a :class:`RoleTemplate`."""
    return RoleTemplate(
        role_id=str(data["role_id"]).strip(),
        name=str(data["name"]).strip(),
        description=str(data.get("description") or "").strip(),
        prompt=str(data["prompt"]).strip(),
        tools=_strict_str_list(data.get("tools", []), "tools"),
        skills_tags=_strict_str_list(data.get("skills_tags", []), "skills_tags"),
        model_tier=str(data.get("model_tier", "standard")),
        risk_ceiling=str(data.get("risk_ceiling", "high")),
        max_turns=int(data.get("max_turns", 12)),
        categories=_strict_str_list(data.get("categories", []), "categories"),
        builtin=bool(data.get("builtin", True)),
        enabled=bool(data.get("enabled", True)),
    )


def load_role_templates(directory: str | Path | None = None) -> dict[str, RoleTemplate]:
    """Load and validate every ``*.yaml`` role template in *directory*.

    Parameters
    ----------
    directory:
        Directory holding the template files.  Defaults to
        :data:`DEFAULT_TEMPLATES_DIR` (``xterfusion/rolestemplates``).

    Returns
    -------
    dict[str, RoleTemplate]
        Mapping ``role_id -> RoleTemplate``, ordered by filename.  Every file is
        parsed before an error is raised, so all problems are reported at once.

    Raises
    ------
    ValueError
        When the directory is missing/empty, a file is not valid YAML within the
        supported subset, a field is missing/invalid, or two files declare the
        same ``role_id``.  The message names each offending file and reason.
    """
    root = Path(directory) if directory is not None else DEFAULT_TEMPLATES_DIR
    if not root.is_dir():
        raise ValueError(
            f"role template directory not found: {root} "
            "(pass an existing directory or omit to use the builtin templates)"
        )
    paths = sorted(root.glob("*.yaml"))
    if not paths:
        raise ValueError(f"no role template YAML files (*.yaml) found in {root}")

    templates: dict[str, RoleTemplate] = {}
    sources: dict[str, str] = {}
    errors: list[str] = []
    for path in paths:
        try:
            data = load_file(path)
        except YAMLParseError as exc:
            errors.append(f"{path.name}: YAML parse error: {exc}")
            continue
        except OSError as exc:
            errors.append(f"{path.name}: cannot read file: {exc}")
            continue
        problems = _template_problems(data)
        if problems:
            errors.extend(f"{path.name}: {problem}" for problem in problems)
            continue
        template = _build_template(data)
        if template.role_id in templates:
            errors.append(
                f"{path.name}: duplicate role_id {template.role_id!r} "
                f"(already defined by {sources[template.role_id]})"
            )
            continue
        templates[template.role_id] = template
        sources[template.role_id] = path.name

    if errors:
        detail = "\n".join(f"  - {error}" for error in errors)
        raise ValueError(f"invalid role template(s) in {root}:\n{detail}")
    return templates


# ---------------------------------------------------------------------------
# DB-backed service
# ---------------------------------------------------------------------------
class RoleService:
    """Read/write access to the runtime-effective role catalogue."""

    def __init__(self, store: StateStore) -> None:
        self.store = store

    # ------------------------------------------------------------------ schema
    def ensure_schema(self) -> None:
        """Create the ``role_templates`` table if it does not exist (idempotent)."""
        with self.store.transaction() as conn:
            conn.execute(ROLE_SCHEMA_SQL)

    # -------------------------------------------------------------- hydration
    @staticmethod
    def _hydrate(row: dict[str, Any]) -> dict[str, Any]:
        role = dict(row)
        role["tools"] = _decode_list(role.pop("tools_json", "[]"))
        role["skills_tags"] = _decode_list(role.pop("skills_tags_json", "[]"))
        role["categories"] = _decode_list(role.pop("categories_json", "[]"))
        role["builtin"] = bool(role.get("builtin"))
        role["enabled"] = bool(role.get("enabled"))
        try:
            role["max_turns"] = int(role.get("max_turns") or 12)
        except (TypeError, ValueError):
            role["max_turns"] = 12
        return role

    @staticmethod
    def to_public_dict(role: dict[str, Any] | None) -> dict[str, Any]:
        """Return a JSON-safe role dict (decoded arrays/bools, no ``*_json`` keys).

        Accepts either a hydrated dict from :meth:`get`/:meth:`list_roles` or a
        raw ``role_templates`` row, which keeps Web handlers simple.  ``None``
        becomes ``{}`` so callers can serialise unconditionally.
        """
        if not role:
            return {}
        data = dict(role)
        for field_name, json_key in (
            ("tools", "tools_json"),
            ("skills_tags", "skills_tags_json"),
            ("categories", "categories_json"),
        ):
            if isinstance(data.get(field_name), list):
                data[field_name] = [str(item) for item in data[field_name]]
            else:
                data[field_name] = _decode_list(data.get(json_key, "[]"))
            data.pop(json_key, None)
        data["builtin"] = bool(data.get("builtin"))
        data["enabled"] = bool(data.get("enabled"))
        try:
            data["max_turns"] = int(data.get("max_turns") or 12)
        except (TypeError, ValueError):
            data["max_turns"] = 12
        return data

    # ------------------------------------------------------------------- seed
    def seed_builtin(self, templates: dict[str, RoleTemplate] | None = None) -> dict[str, int]:
        """Idempotently seed builtin roles with ``INSERT OR IGNORE``.

        Existing rows (including operator-edited prompts) are never overwritten.
        ``templates`` defaults to :func:`load_role_templates`; pass an explicit
        mapping in tests or for a different template directory.

        Returns ``{"total": N, "inserted": X, "skipped": Y}``.
        """
        self.ensure_schema()
        if templates is None:
            templates = load_role_templates()
        elif not isinstance(templates, dict):
            raise ValueError(
                f"templates must be a mapping of role_id -> RoleTemplate, got {type(templates).__name__}"
            )
        rows: list[tuple[object, ...]] = []
        now = utc_now_iso()
        placeholders = ", ".join("?" for _ in _ROLE_COLUMNS)
        insert_sql = (
            f"INSERT OR IGNORE INTO role_templates ({', '.join(_ROLE_COLUMNS)}) "
            f"VALUES ({placeholders})"
        )
        for role_id in sorted(templates):
            template = templates[role_id]
            if not isinstance(template, RoleTemplate):
                raise ValueError(
                    f"templates[{role_id!r}] must be a RoleTemplate, got {type(template).__name__}"
                )
            if template.role_id != role_id:
                raise ValueError(
                    f"templates[{role_id!r}].role_id is {template.role_id!r}; "
                    "mapping key and role_id must match"
                )
            rows.append(
                (
                    template.role_id,
                    template.name,
                    template.description,
                    template.prompt,
                    _dump_list(template.tools),
                    _dump_list(template.skills_tags),
                    template.model_tier,
                    template.risk_ceiling,
                    template.max_turns,
                    _dump_list(template.categories),
                    # Seeding is the builtin path regardless of the template flag.
                    1,
                    1 if template.enabled else 0,
                    now,
                    now,
                )
            )
        inserted = 0
        # One transaction: a failed seed never leaves a partially seeded catalogue.
        with self.store.transaction() as conn:
            for params in rows:
                cursor = conn.execute(insert_sql, params)
                if cursor.rowcount > 0:
                    inserted += 1
        return {"total": len(rows), "inserted": inserted, "skipped": len(rows) - inserted}

    # ------------------------------------------------------------------ reads
    def list_roles(self, enabled_only: bool = False) -> list[dict[str, Any]]:
        sql = "SELECT * FROM role_templates"
        if enabled_only:
            sql += " WHERE enabled = 1"
        sql += " ORDER BY builtin DESC, role_id ASC"
        return [self._hydrate(row) for row in self.store.fetchall(sql)]

    def get(self, role_id: str) -> dict[str, Any] | None:
        row = self.store.fetchone(
            "SELECT * FROM role_templates WHERE role_id = ?", (str(role_id),)
        )
        return self._hydrate(row) if row is not None else None

    def role_prompt(self, role_id: str) -> str:
        """System prompt for *role_id*; empty string for an unknown role."""
        row = self.store.fetchone(
            "SELECT prompt FROM role_templates WHERE role_id = ?", (str(role_id),)
        )
        return str(row["prompt"]) if row is not None else ""

    def risk_ceiling(self, role_id: str) -> str:
        """Risk ceiling for *role_id*.

        Unknown roles fall back to the most restrictive ceiling (``"low"``) so a
        stale role reference can never widen approval scope.
        """
        row = self.store.fetchone(
            "SELECT risk_ceiling FROM role_templates WHERE role_id = ?", (str(role_id),)
        )
        value = str(row["risk_ceiling"]) if row is not None else ""
        return value if value in RISK_CEILINGS else "low"

    def tools(self, role_id: str) -> list[str]:
        """Tool allow-list for *role_id* (``[]`` = inherit all tools)."""
        row = self.store.fetchone(
            "SELECT tools_json FROM role_templates WHERE role_id = ?", (str(role_id),)
        )
        return _decode_list(row.get("tools_json")) if row is not None else []

    # ----------------------------------------------------------------- writes
    def create(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Create a custom role (generated ``role_<hex>`` id) and return it."""
        if not isinstance(payload, dict):
            raise ValueError(f"role payload must be a mapping, got {type(payload).__name__}")
        name = _require_text(payload.get("name"), "name")
        prompt = _require_text(payload.get("prompt"), "prompt")
        description = str(payload.get("description") or "")
        tools = _coerce_str_list(payload.get("tools"), "tools")
        skills_tags = _coerce_str_list(payload.get("skills_tags"), "skills_tags")
        categories = _coerce_str_list(payload.get("categories"), "categories")
        model_tier = _enum_value(payload.get("model_tier", "standard"), MODEL_TIERS, "model_tier")
        risk_ceiling = _enum_value(
            payload.get("risk_ceiling", "high"), RISK_CEILINGS, "risk_ceiling"
        )
        max_turns = _coerce_max_turns(payload.get("max_turns", 12))
        enabled = _coerce_bool(payload.get("enabled", True))

        role_id = new_id("role")
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                f"INSERT INTO role_templates ({', '.join(_ROLE_COLUMNS)}) "
                f"VALUES ({', '.join('?' for _ in _ROLE_COLUMNS)})",
                (
                    role_id,
                    name,
                    description,
                    prompt,
                    _dump_list(tools),
                    _dump_list(skills_tags),
                    model_tier,
                    risk_ceiling,
                    max_turns,
                    _dump_list(categories),
                    0,
                    1 if enabled else 0,
                    now,
                    now,
                ),
            )
        return self.get(role_id) or {}

    def update(self, role_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        """Patch a role; ``role_id`` and ``name`` are immutable.

        Builtin roles may be patched too (notably their prompt); the builtin flag
        itself is immutable.  Returns ``None`` when *role_id* does not exist.
        """
        existing = self.get(role_id)
        if existing is None:
            return None
        if not isinstance(patch, dict):
            raise ValueError(f"patch must be a mapping, got {type(patch).__name__}")
        for immutable in ("role_id", "name"):
            if immutable in patch:
                raise ValueError(f"'{immutable}' is immutable for roles; create a new role instead")
        if "builtin" in patch and _coerce_bool(patch["builtin"]) != bool(existing["builtin"]):
            raise ValueError("'builtin' is immutable for roles")
        unknown = sorted(set(patch) - _UPDATABLE_FIELDS - {"builtin"})
        if unknown:
            raise ValueError(
                f"unknown patch field(s) {', '.join(unknown)}; "
                f"updatable fields: {', '.join(sorted(_UPDATABLE_FIELDS))}"
            )

        fields: dict[str, Any] = {}
        if "description" in patch:
            fields["description"] = str(patch["description"] or "")
        if "prompt" in patch:
            fields["prompt"] = _require_text(patch["prompt"], "prompt")
        if "tools" in patch:
            fields["tools_json"] = _dump_list(_coerce_str_list(patch["tools"], "tools"))
        if "skills_tags" in patch:
            fields["skills_tags_json"] = _dump_list(
                _coerce_str_list(patch["skills_tags"], "skills_tags")
            )
        if "categories" in patch:
            fields["categories_json"] = _dump_list(
                _coerce_str_list(patch["categories"], "categories")
            )
        if "model_tier" in patch:
            fields["model_tier"] = _enum_value(patch["model_tier"], MODEL_TIERS, "model_tier")
        if "risk_ceiling" in patch:
            fields["risk_ceiling"] = _enum_value(
                patch["risk_ceiling"], RISK_CEILINGS, "risk_ceiling"
            )
        if "max_turns" in patch:
            fields["max_turns"] = _coerce_max_turns(patch["max_turns"])
        if "enabled" in patch:
            fields["enabled"] = 1 if _coerce_bool(patch["enabled"]) else 0

        if not fields:
            return existing
        fields["updated_at"] = utc_now_iso()
        assignments = ", ".join(f"{column} = ?" for column in fields)
        with self.store.transaction() as conn:
            conn.execute(
                f"UPDATE role_templates SET {assignments} WHERE role_id = ?",
                (*fields.values(), existing["role_id"]),
            )
        return self.get(existing["role_id"])

    def delete(self, role_id: str) -> bool:
        """Delete a custom role.  Builtin roles are refused (disable instead)."""
        existing = self.get(role_id)
        if existing is None:
            return False
        if existing["builtin"]:
            raise ValueError(
                f"builtin role {existing['role_id']!r} cannot be deleted; "
                "set enabled=false to disable it instead"
            )
        with self.store.transaction() as conn:
            cursor = conn.execute(
                "DELETE FROM role_templates WHERE role_id = ?", (existing["role_id"],)
            )
            return cursor.rowcount > 0


__all__ = [
    "DEFAULT_TEMPLATES_DIR",
    "MODEL_TIERS",
    "RISK_CEILINGS",
    "ROLE_SCHEMA_SQL",
    "SKILL_TAGS",
    "RoleService",
    "RoleTemplate",
    "load_role_templates",
]
