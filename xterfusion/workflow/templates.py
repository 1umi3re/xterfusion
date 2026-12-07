"""Task templates and categories: reusable task blueprints applied to the Control Plane.

A *task template* is a database-backed blueprint for a new assessment task: name,
raw goal, scope, optional role / skill / tool allow-list / budget hints, category and
tags.  :class:`TemplateService` owns the ``task_templates`` and ``task_categories``
tables; :meth:`TemplateService.apply_template` is the subsystem's only task-creation
path and always delegates to ``ControlPlane.create_task`` so authorization scope and
audit semantics stay owned by the Control Plane.

Reference validation is *loose by design*: this module never imports the application
layer.  ``role_id`` is checked against ``role_templates`` only when that table exists
(the Roles subsystem creates it lazily), the template category is resolved against the
workflow's own category table, and the created task row is enriched only with columns
the ``tasks`` table actually has (``category`` is written when the schema provides it,
which keeps the subsystem compatible with both the current and a category-extended
tasks schema).
"""

from __future__ import annotations

import json
import re
import sqlite3
from typing import Any

from xterfusion.models import ScopePolicy, new_id, utc_now_iso
from xterfusion.storage.db import StateStore

from .schema import ensure_workflow_schema


#: Maximum length of a derived natural key (URL/route friendly).
MAX_NKEY_LEN = 64

#: Task-template columns owned by this module, in insertion order.
_TEMPLATE_COLUMNS: tuple[str, ...] = (
    "template_id",
    "name",
    "description",
    "nkey",
    "goal",
    "scope_json",
    "role_id",
    "skills_json",
    "tool_allowlist_json",
    "budget_json",
    "category",
    "tags_json",
    "enabled",
    "created_at",
    "updated_at",
)

#: Override keys accepted by :meth:`TemplateService.apply_template`.
_OVERRIDE_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "task_name",
        "goal",
        "raw_goal",
        "description",
        "scope",
        "role_id",
        "skills",
        "tool_allowlist",
        "budget",
        "category",
        "tags",
    }
)

_NKEY_SEPARATOR_RE = re.compile(r"[^a-z0-9]+")


def normalize_nkey(value: Any) -> str:
    """Return the lowercase, hyphen-separated natural key for *value*.

    ``"My Recon Tasks!"`` becomes ``"my-recon-tasks"``.  A value containing no ASCII
    letter or digit cannot form a key and raises :class:`ValueError` with an actionable
    message.
    """
    text = str(value or "").strip().lower()
    nkey = _NKEY_SEPARATOR_RE.sub("-", text).strip("-")
    if not nkey:
        raise ValueError(
            f"cannot derive an nkey from {value!r}: it must contain at least one ASCII "
            "letter or digit"
        )
    if len(nkey) > MAX_NKEY_LEN:
        nkey = nkey[:MAX_NKEY_LEN].strip("-")
    return nkey


def _clean_name(value: Any, label: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"{label} is required and must not be blank")
    return text


def _dump(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)


def _loads(raw: Any, default: Any) -> Any:
    """Best-effort JSON decode for values read back from the database."""
    if raw is None or raw == "":
        return default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(str(raw))
    except (TypeError, ValueError):
        return default


def _safe_dict(raw: Any) -> dict[str, Any]:
    value = _loads(raw, {})
    return dict(value) if isinstance(value, dict) else {}


def _safe_list(raw: Any) -> list[str]:
    value = _loads(raw, [])
    if not isinstance(value, list):
        return []
    return [str(item) for item in value]


def _coerce_list(value: Any, label: str) -> list[str]:
    """Normalize a list-valued field (list/tuple/set, single string or JSON array)."""
    if value is None:
        return []
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        if text.startswith("["):
            try:
                decoded = json.loads(text)
            except ValueError as exc:
                raise ValueError(f"{label} must be a JSON array or a sequence: {exc}") from exc
            if not isinstance(decoded, list):
                raise ValueError(f"{label} must be a JSON array or a sequence")
            return [str(item) for item in decoded]
        return [text]
    if isinstance(value, (list, tuple, set, frozenset)):
        return [str(item) for item in value]
    raise ValueError(
        f"{label} must be a sequence of strings, got {type(value).__name__}"
    )


def _coerce_dict(value: Any, label: str) -> dict[str, Any]:
    """Normalize a mapping-valued field (mapping or JSON object string)."""
    if value is None:
        return {}
    if isinstance(value, dict):
        return dict(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return {}
        try:
            decoded = json.loads(text)
        except ValueError as exc:
            raise ValueError(f"{label} must be a JSON object or mapping: {exc}") from exc
        if isinstance(decoded, dict):
            return dict(decoded)
        raise ValueError(f"{label} must be a JSON object or mapping")
    raise ValueError(
        f"{label} must be a mapping/JSON object, got {type(value).__name__}"
    )


def _scope_dict(scope: Any) -> dict[str, Any]:
    """Validate *scope* and return the serialized :class:`ScopePolicy` dictionary."""
    if scope is None:
        return {}
    if isinstance(scope, ScopePolicy):
        return scope.to_dict()
    data = _coerce_dict(scope, "scope")
    try:
        return ScopePolicy.from_dict(data).to_dict()
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid template scope: {exc}") from exc


class TemplateService:
    """CRUD for task templates/categories plus template instantiation."""

    def __init__(self, store: StateStore) -> None:
        self.store = store

    # ------------------------------------------------------------------ schema
    def ensure_schema(self) -> None:
        """Create the workflow tables if needed (idempotent)."""
        ensure_workflow_schema(self.store)

    # ----------------------------------------------------------------- helpers
    def _table_exists(self, table: str) -> bool:
        row = self.store.fetchone(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
        )
        return row is not None

    def _table_columns(self, table: str) -> set[str]:
        return {str(row.get("name", "")) for row in self.store.fetchall(f"PRAGMA table_info({table})")}

    def _assert_nkey_free(self, table: str, nkey: str, id_column: str, own_id: str) -> None:
        row = self.store.fetchone(f"SELECT {id_column} FROM {table} WHERE nkey = ?", (nkey,))
        if row is not None and str(row.get(id_column, "")) != own_id:
            raise ValueError(
                f"nkey {nkey!r} is already taken by {table}.{id_column}={row.get(id_column)!r}; "
                "choose a different name (or pass an explicit nkey)"
            )

    def _validate_role(self, role_id: str) -> None:
        """Loose role check: only enforced when the Roles schema is present."""
        if not role_id:
            return
        if not self._table_exists("role_templates"):
            return
        row = self.store.fetchone(
            "SELECT role_id FROM role_templates WHERE role_id = ?", (role_id,)
        )
        if row is None:
            raise ValueError(
                f"unknown role_id {role_id!r}; create the role first or leave role_id blank"
            )

    def _resolve_category(self, category: Any) -> str:
        """Return the category nkey for *category* (accepts id or nkey; ``""`` = none)."""
        text = str(category or "").strip()
        if not text:
            return ""
        row = self.store.fetchone(
            "SELECT nkey FROM task_categories WHERE category_id = ? OR nkey = ? LIMIT 1",
            (text, text),
        )
        if row is None:
            raise ValueError(
                f"unknown task category {text!r}; create it with "
                "TemplateService.create_category() first (or leave the category blank)"
            )
        return str(row["nkey"])

    # -------------------------------------------------------------- categories
    def create_category(self, name: str, category_id: str = "") -> dict[str, Any]:
        """Create a task category; *name* also derives the unique ``nkey``."""
        clean_name = _clean_name(name, "category name")
        nkey = normalize_nkey(clean_name)
        cid = str(category_id or "").strip() or new_id("tcat")
        self._assert_nkey_free("task_categories", nkey, "category_id", cid)
        now = utc_now_iso()
        try:
            with self.store.transaction() as conn:
                conn.execute(
                    "INSERT INTO task_categories (category_id, name, nkey, created_at) "
                    "VALUES (?, ?, ?, ?)",
                    (cid, clean_name, nkey, now),
                )
        except sqlite3.IntegrityError as exc:
            raise ValueError(
                f"cannot create task category {clean_name!r}: {exc}"
            ) from exc
        created = self.get_category(cid)
        if created is None:  # pragma: no cover - defensive, row was just inserted
            raise ValueError(f"failed to read back task category {cid!r}")
        return created

    def get_category(self, identifier: str) -> dict[str, Any] | None:
        """Fetch a category by ``category_id`` first, then by ``nkey``."""
        text = str(identifier or "").strip()
        if not text:
            return None
        row = self.store.fetchone(
            "SELECT * FROM task_categories WHERE category_id = ?", (text,)
        )
        if row is None:
            row = self.store.fetchone(
                "SELECT * FROM task_categories WHERE nkey = ?", (text,)
            )
        return dict(row) if row is not None else None

    def list_categories(self) -> list[dict[str, Any]]:
        """List categories ordered by natural key."""
        return [
            dict(row)
            for row in self.store.fetchall(
                "SELECT * FROM task_categories ORDER BY nkey ASC, category_id ASC"
            )
        ]

    def update_category(self, identifier: str, name: str | None = None) -> dict[str, Any]:
        """Update a category name (and derived ``nkey``); dependent templates follow."""
        row = self.get_category(identifier)
        if row is None:
            raise ValueError(f"unknown task category {identifier!r}")
        category_id = str(row["category_id"])
        new_name = _clean_name(name, "category name") if name is not None else str(row["name"])
        old_nkey = str(row["nkey"])
        new_nkey = normalize_nkey(new_name)
        if new_nkey != old_nkey:
            self._assert_nkey_free("task_categories", new_nkey, "category_id", category_id)
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE task_categories SET name = ?, nkey = ? WHERE category_id = ?",
                (new_name, new_nkey, category_id),
            )
            if new_nkey != old_nkey and self._table_exists("task_templates"):
                conn.execute(
                    "UPDATE task_templates SET category = ?, updated_at = ? WHERE category = ?",
                    (new_nkey, now, old_nkey),
                )
        updated = self.get_category(category_id)
        if updated is None:  # pragma: no cover - defensive
            raise ValueError(f"task category {category_id!r} disappeared during update")
        return updated

    def delete_category(self, identifier: str) -> bool:
        """Delete an unused category; refuses while templates still reference it."""
        row = self.get_category(identifier)
        if row is None:
            return False
        category_id = str(row["category_id"])
        nkey = str(row["nkey"])
        if self._table_exists("task_templates"):
            usage = self.store.fetchone(
                "SELECT COUNT(*) AS count FROM task_templates WHERE category = ?", (nkey,)
            )
            count = int(usage["count"]) if usage else 0
            if count:
                raise ValueError(
                    f"task category {row['name']!r} is used by {count} template(s); "
                    "delete or recategorize those templates first"
                )
        with self.store.transaction() as conn:
            cursor = conn.execute(
                "DELETE FROM task_categories WHERE category_id = ?", (category_id,)
            )
        return cursor.rowcount > 0

    # --------------------------------------------------------------- templates
    @staticmethod
    def _hydrate(row: dict[str, Any]) -> dict[str, Any]:
        template = dict(row)
        template["scope"] = _safe_dict(template.pop("scope_json", "{}"))
        template["budget"] = _safe_dict(template.pop("budget_json", "{}"))
        template["skills"] = _safe_list(template.pop("skills_json", "[]"))
        template["tool_allowlist"] = _safe_list(template.pop("tool_allowlist_json", "[]"))
        template["tags"] = _safe_list(template.pop("tags_json", "[]"))
        template["enabled"] = bool(template.get("enabled", 1))
        template["category"] = str(template.get("category") or "")
        return template

    def _template_row(self, identifier: str) -> dict[str, Any] | None:
        text = str(identifier or "").strip()
        if not text:
            return None
        row = self.store.fetchone(
            "SELECT * FROM task_templates WHERE template_id = ?", (text,)
        )
        if row is None:
            row = self.store.fetchone(
                "SELECT * FROM task_templates WHERE nkey = ?", (text,)
            )
        return dict(row) if row is not None else None

    def get_template(self, identifier: str) -> dict[str, Any] | None:
        """Fetch a template by ``template_id`` first, then by ``nkey``."""
        row = self._template_row(identifier)
        return self._hydrate(row) if row is not None else None

    def list_templates(
        self, category: str = "", enabled_only: bool = False
    ) -> list[dict[str, Any]]:
        """List templates, optionally filtered by category (id or nkey) / enabled state."""
        clauses: list[str] = []
        params: list[Any] = []
        text = str(category or "").strip()
        if text:
            resolved = self.get_category(text)
            clauses.append("category = ?")
            params.append(str(resolved["nkey"]) if resolved is not None else text)
        if enabled_only:
            clauses.append("enabled = 1")
        sql = "SELECT * FROM task_templates"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY nkey ASC, template_id ASC"
        return [self._hydrate(row) for row in self.store.fetchall(sql, tuple(params))]

    def create_template(
        self,
        name: str,
        goal: str = "",
        description: str = "",
        scope: Any = None,
        role_id: str = "",
        skills: Any = None,
        tool_allowlist: Any = None,
        budget: Any = None,
        category: str = "",
        tags: Any = None,
        enabled: bool = True,
        template_id: str = "",
        nkey: str = "",
    ) -> dict[str, Any]:
        """Create a task template.  ``nkey`` defaults to the normalized ``name``."""
        clean_name = _clean_name(name, "template name")
        tid = str(template_id or "").strip() or new_id("tmpl")
        key = normalize_nkey(nkey) if str(nkey or "").strip() else normalize_nkey(clean_name)
        clean_role = str(role_id or "").strip()
        self._validate_role(clean_role)
        category_nkey = self._resolve_category(category)
        scope_data = _scope_dict(scope)
        budget_data = _coerce_dict(budget, "budget")
        skills_list = _coerce_list(skills, "skills")
        allowlist = _coerce_list(tool_allowlist, "tool_allowlist")
        tag_list = _coerce_list(tags, "tags")
        self._assert_nkey_free("task_templates", key, "template_id", tid)
        now = utc_now_iso()
        values = (
            tid,
            clean_name,
            str(description or ""),
            key,
            str(goal or ""),
            _dump(scope_data),
            clean_role,
            _dump(skills_list),
            _dump(allowlist),
            _dump(budget_data),
            category_nkey,
            _dump(tag_list),
            1 if enabled else 0,
            now,
            now,
        )
        placeholders = ", ".join("?" for _ in _TEMPLATE_COLUMNS)
        try:
            with self.store.transaction() as conn:
                conn.execute(
                    f"INSERT INTO task_templates ({', '.join(_TEMPLATE_COLUMNS)}) "
                    f"VALUES ({placeholders})",
                    values,
                )
        except sqlite3.IntegrityError as exc:
            raise ValueError(f"cannot create task template {clean_name!r}: {exc}") from exc
        created = self.get_template(tid)
        if created is None:  # pragma: no cover - defensive
            raise ValueError(f"failed to read back task template {tid!r}")
        return created

    def update_template(
        self,
        identifier: str,
        name: str | None = None,
        goal: str | None = None,
        description: str | None = None,
        scope: Any = None,
        role_id: str | None = None,
        skills: Any = None,
        tool_allowlist: Any = None,
        budget: Any = None,
        category: str | None = None,
        tags: Any = None,
        enabled: bool | None = None,
        nkey: str | None = None,
    ) -> dict[str, Any]:
        """Update a template partially; ``None`` means "leave unchanged"."""
        row = self._template_row(identifier)
        if row is None:
            raise ValueError(f"unknown task template {identifier!r}")
        template_id = str(row["template_id"])
        updates: dict[str, Any] = {}
        if name is not None:
            updates["name"] = _clean_name(name, "template name")
        if nkey is not None:
            updates["nkey"] = normalize_nkey(nkey)
        elif name is not None:
            updates["nkey"] = normalize_nkey(updates["name"])
        if goal is not None:
            updates["goal"] = str(goal)
        if description is not None:
            updates["description"] = str(description)
        if scope is not None:
            updates["scope_json"] = _dump(_scope_dict(scope))
        if role_id is not None:
            clean_role = str(role_id or "").strip()
            self._validate_role(clean_role)
            updates["role_id"] = clean_role
        if skills is not None:
            updates["skills_json"] = _dump(_coerce_list(skills, "skills"))
        if tool_allowlist is not None:
            updates["tool_allowlist_json"] = _dump(_coerce_list(tool_allowlist, "tool_allowlist"))
        if budget is not None:
            updates["budget_json"] = _dump(_coerce_dict(budget, "budget"))
        if category is not None:
            updates["category"] = self._resolve_category(category)
        if tags is not None:
            updates["tags_json"] = _dump(_coerce_list(tags, "tags"))
        if enabled is not None:
            updates["enabled"] = 1 if enabled else 0
        if "nkey" in updates:
            self._assert_nkey_free("task_templates", str(updates["nkey"]), "template_id", template_id)
        updates["updated_at"] = utc_now_iso()
        assignments = ", ".join(f"{column} = ?" for column in updates)
        try:
            with self.store.transaction() as conn:
                conn.execute(
                    f"UPDATE task_templates SET {assignments} WHERE template_id = ?",
                    tuple(updates.values()) + (template_id,),
                )
        except sqlite3.IntegrityError as exc:
            raise ValueError(f"cannot update task template {template_id!r}: {exc}") from exc
        updated = self.get_template(template_id)
        if updated is None:  # pragma: no cover - defensive
            raise ValueError(f"task template {template_id!r} disappeared during update")
        return updated

    def delete_template(self, identifier: str) -> bool:
        """Delete a template; refuses while an enabled/disabled trigger still uses it."""
        row = self._template_row(identifier)
        if row is None:
            return False
        template_id = str(row["template_id"])
        if self._table_exists("triggers"):
            usage = self.store.fetchone(
                "SELECT COUNT(*) AS count FROM triggers WHERE template_id = ?", (template_id,)
            )
            count = int(usage["count"]) if usage else 0
            if count:
                raise ValueError(
                    f"task template {row['name']!r} is used by {count} trigger(s); "
                    "delete those triggers first"
                )
        with self.store.transaction() as conn:
            cursor = conn.execute(
                "DELETE FROM task_templates WHERE template_id = ?", (template_id,)
            )
        return cursor.rowcount > 0

    # ----------------------------------------------------------- instantiation
    def apply_template(
        self,
        control: Any,
        template_id: str,
        overrides: dict[str, Any] | None = None,
        task_name: str = "",
    ) -> dict[str, Any]:
        """Create a task from a template through ``control.create_task``.

        The template's ``scope_json`` is materialized into a
        :class:`~xterfusion.models.ScopePolicy`; the freshly created task row is then
        enriched in one transaction with the role, skill ids and tool allow-list (and
        the template category when the tasks schema has a ``category`` column).

        ``overrides`` accepts ``name``/``task_name``, ``goal``/``raw_goal``,
        ``description``, ``scope``, ``role_id``, ``skills``, ``tool_allowlist``,
        ``budget``, ``category`` and ``tags``.  Unknown keys, unknown templates,
        disabled templates and unknown roles (when the Roles schema exists) are
        rejected before any task is created.
        """
        template = self.get_template(template_id)
        if template is None:
            raise ValueError(f"unknown task template {template_id!r}")
        if not template["enabled"]:
            raise ValueError(
                f"task template {template['nkey']!r} is disabled; enable it before applying"
            )
        if overrides is None:
            over = {}
        elif isinstance(overrides, dict):
            over = dict(overrides)
        else:
            raise ValueError(
                f"overrides must be a mapping, got {type(overrides).__name__}"
            )
        unknown = sorted(set(over) - _OVERRIDE_KEYS)
        if unknown:
            raise ValueError(
                f"unknown template override key(s): {', '.join(unknown)}; "
                f"allowed keys: {', '.join(sorted(_OVERRIDE_KEYS))}"
            )

        name = task_name or over.get("name") or over.get("task_name") or template["name"]
        name = _clean_name(name, "task name")
        goal = over.get("goal", over.get("raw_goal", template["goal"]))
        description = over.get("description", template["description"])
        goal_text = (
            str(goal or "").strip()
            or str(description or "").strip()
            or name
        )
        scope_value = over.get("scope", template["scope"])
        if isinstance(scope_value, ScopePolicy):
            scope_policy = scope_value
        else:
            scope_policy = ScopePolicy.from_dict(_coerce_dict(scope_value, "scope"))
        role_id = str(over.get("role_id", template["role_id"]) or "").strip()
        skills = _coerce_list(over.get("skills", template["skills"]), "skills")
        allowlist = _coerce_list(
            over.get("tool_allowlist", template["tool_allowlist"]), "tool_allowlist"
        )
        category = self._resolve_category(over.get("category", template["category"]))
        tags = _coerce_list(over.get("tags", template["tags"]), "tags")
        budget = _coerce_dict(over.get("budget", template["budget"]), "budget")
        self._validate_role(role_id)

        created = control.create_task(name, goal_text, scope_policy)
        if not isinstance(created, dict):
            raise ValueError("control.create_task() must return a mapping with a task_id")
        task_id = str(created.get("task_id") or "").strip()
        if not task_id:
            raise ValueError("control.create_task() did not return a task_id")

        task_columns = self._table_columns("tasks")
        updates: dict[str, Any] = {
            "role_id": role_id,
            "skills_json": _dump(skills),
            "tool_allowlist_json": _dump(allowlist),
        }
        if "category" in task_columns:
            updates["category"] = category
        # Keep the update compatible with older tasks schemas missing a column.
        updates = {
            column: value for column, value in updates.items() if column in task_columns
        }
        updates["updated_at"] = utc_now_iso()
        assignments = ", ".join(f"{column} = ?" for column in updates)
        with self.store.transaction() as conn:
            cursor = conn.execute(
                f"UPDATE tasks SET {assignments} WHERE task_id = ?",
                tuple(updates.values()) + (task_id,),
            )
        if cursor.rowcount == 0:
            raise ValueError(
                f"task row {task_id!r} does not exist; control.create_task() contract violated"
            )

        result = dict(created)
        result.update(
            {
                "task_id": task_id,
                "template_id": template["template_id"],
                "template_nkey": template["nkey"],
                "scope": scope_policy.to_dict(),
                "role_id": role_id,
                "skills": skills,
                "skills_json": _dump(skills),
                "tool_allowlist": allowlist,
                "tool_allowlist_json": _dump(allowlist),
                "category": category,
                "tags": tags,
                "budget": budget,
            }
        )
        return result


__all__ = [
    "MAX_NKEY_LEN",
    "TemplateService",
    "normalize_nkey",
]
