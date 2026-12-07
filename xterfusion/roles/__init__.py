"""Roles subsystem: builtin role templates plus the DB-backed role catalogue."""

from __future__ import annotations

from .service import (
    DEFAULT_TEMPLATES_DIR,
    MODEL_TIERS,
    RISK_CEILINGS,
    ROLE_SCHEMA_SQL,
    SKILL_TAGS,
    RoleService,
    RoleTemplate,
    load_role_templates,
)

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
