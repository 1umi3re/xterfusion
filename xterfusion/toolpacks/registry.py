"""Adapter catalog loading, DB synchronisation, and prompt metadata helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any, Callable

from xterfusion.toolpacks.build import describe_params
from xterfusion.toolpacks.schema import (
    AdapterSpec,
    AdapterValidationError,
    load_adapter_dict,
)


BUNDLED_ADAPTER_DIR = Path(__file__).resolve().parent / "adapters"
USER_ADAPTER_SUBDIR = "toolpacks"


@dataclass
class AdapterCatalog:
    specs: dict[str, AdapterSpec] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    @classmethod
    def load(
        cls,
        bundled_dir: str | Path | None = None,
        user_dir: str | Path | None = None,
    ) -> "AdapterCatalog":
        catalog = cls()
        bundled = Path(bundled_dir) if bundled_dir else BUNDLED_ADAPTER_DIR
        bundled_specs = _load_dir(bundled, catalog.errors, source="bundled")
        catalog.specs.update(bundled_specs)
        if user_dir:
            user_path = Path(user_dir)
            if user_path.is_dir():
                user_specs = _load_dir(user_path, catalog.errors, source="user")
                for name, spec in user_specs.items():
                    catalog.specs[name] = spec
        return catalog

    def get(self, name: str) -> AdapterSpec | None:
        return self.specs.get(str(name or "").strip().lower())

    def names(self) -> list[str]:
        return sorted(self.specs)

    def enabled_specs(self) -> list[AdapterSpec]:
        return [self.specs[n] for n in self.names() if self.specs[n].enabled]

    def by_category(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for name in self.names():
            out.setdefault(self.specs[name].category, []).append(name)
        return out


def _load_dir(
    directory: Path,
    errors: list[str],
    *,
    source: str,
) -> dict[str, AdapterSpec]:
    loaded: dict[str, AdapterSpec] = {}
    if not directory.is_dir():
        return loaded
    for path in sorted(directory.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            errors.append(f"{source}:{path.name}: cannot read JSON: {exc}")
            continue
        raw_items: list[dict[str, Any]]
        if isinstance(data, list):
            raw_items = data
        elif isinstance(data, dict) and isinstance(data.get("adapters"), list):
            raw_items = data["adapters"]
        elif isinstance(data, dict):
            raw_items = [data]
        else:
            errors.append(f"{source}:{path.name}: expected object or list")
            continue
        for raw in raw_items:
            if not isinstance(raw, dict):
                errors.append(f"{source}:{path.name}: adapter entry is not an object")
                continue
            try:
                spec = load_adapter_dict(raw)
            except AdapterValidationError as exc:
                errors.extend(f"{source}:{path.name}: {e}" for e in exc.errors)
                continue
            if spec.name in loaded:
                errors.append(f"{source}:{path.name}: duplicate adapter '{spec.name}'")
                continue
            loaded[spec.name] = spec
    return loaded


def adapter_to_tool_spec(spec: AdapterSpec) -> dict[str, Any]:
    """Convert an AdapterSpec into the ToolRegistry spec contract."""
    return {
        "tool_name": spec.name,
        "display_name": spec.display_name,
        "category": spec.category,
        "description": spec.description,
        "risk_level": spec.risk_level,
        "default_decision": spec.default_decision,
        "is_idempotent": spec.is_idempotent,
        "max_timeout_sec": spec.max_timeout_sec,
        "rate_limit_rpm": spec.rate_limit_rpm,
        "max_output_bytes": spec.max_output_bytes,
        "require_explanation": spec.require_explanation,
        "require_cleanup_on_write": spec.require_cleanup_on_write,
        "allowed_channels": list(spec.allowed_channels),
        "param_schema": describe_params(
            spec,
            exclude={spec.scope.target_param} if spec.scope.target_param else set(),
        ),
        "explanation_template": {
            "rationale": "说明调用该外部工具的依据、目标与预期收益",
            "expected_observation": "预期观察到的输出信号（端口/服务/漏洞/凭据/文件等）",
            "estimated_impact": f"语义风险等级：{spec.risk_level}",
            "cleanup_plan": (
                "如产生临时文件/会话，说明清理方式"
                if spec.require_cleanup_on_write
                else "只读/探测类调用，无目标侧持久化副作用"
            ),
        },
        "enabled": spec.enabled,
    }


def sync_adapters(
    catalog: AdapterCatalog,
    tool_registry: Any,
    store: Any | None = None,
) -> dict[str, Any]:
    """Upsert every adapter into ``tool_specs`` and ``tool_adapters``."""
    inserted = updated = skipped = 0
    for name in catalog.names():
        spec = catalog.specs[name]
        result = tool_registry.sync_shipped_spec(
            adapter_to_tool_spec(spec),
            source="adapter",
            spec_hash=spec.spec_hash(),
            execution_mode=spec.execution_mode,
            adapter_meta={
                "binary": spec.binary,
                "category": spec.category,
                "proxy": spec.proxy,
                "network": spec.network,
                "privileged": spec.privileged,
                "base_args": list(spec.base_args),
                "positional_mode": spec.positional_mode,
            },
        )
        if result == "inserted":
            inserted += 1
        elif result == "updated":
            updated += 1
        else:
            skipped += 1
        if store is not None:
            _upsert_adapter_row(store, spec)
    return {
        "total": len(catalog.specs),
        "inserted": inserted,
        "updated": updated,
        "skipped": skipped,
        "errors": list(catalog.errors),
    }


def _upsert_adapter_row(store: Any, spec: AdapterSpec) -> None:
    now = _now_iso()
    with store.transaction() as conn:
        conn.execute(
            """
            INSERT INTO tool_adapters
            (adapter_name, display_name, category, binary, risk_level, default_decision,
             execution_mode, enabled, available, version, install_hint, spec_hash,
             last_probe_at, last_probe_error, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, '', ?, ?, '', '', ?, ?)
            ON CONFLICT(adapter_name) DO UPDATE SET
                display_name = excluded.display_name,
                category = excluded.category,
                binary = excluded.binary,
                risk_level = excluded.risk_level,
                default_decision = excluded.default_decision,
                execution_mode = excluded.execution_mode,
                enabled = excluded.enabled,
                install_hint = excluded.install_hint,
                spec_hash = excluded.spec_hash,
                updated_at = excluded.updated_at
            """,
            (
                spec.name,
                spec.display_name,
                spec.category,
                spec.binary,
                spec.risk_level,
                spec.default_decision,
                spec.execution_mode,
                1 if spec.enabled else 0,
                spec.availability.install_hint,
                spec.spec_hash(),
                now,
                now,
            ),
        )


def record_probe(
    store: Any,
    adapter_name: str,
    *,
    available: bool,
    version: str = "",
    error: str = "",
) -> None:
    now = _now_iso()
    with store.transaction() as conn:
        conn.execute(
            """
            UPDATE tool_adapters
            SET available = ?, version = ?, last_probe_at = ?, last_probe_error = ?,
                updated_at = ?
            WHERE adapter_name = ?
            """,
            (1 if available else 0, version[:500], now, error[:2000], now, adapter_name),
        )


def list_adapter_rows(store: Any) -> list[dict[str, Any]]:
    return store.fetchall("SELECT * FROM tool_adapters ORDER BY category ASC, adapter_name ASC")


def available_adapter_names(store: Any) -> set[str]:
    """Names whose last probe succeeded (unknown availability is treated as available)."""
    names: set[str] = set()
    for row in store.fetchall(
        "SELECT adapter_name, available FROM tool_adapters WHERE enabled = 1"
    ):
        if row["available"] in (1, None):
            names.add(str(row["adapter_name"]))
    return names


def probe_adapters(
    catalog: AdapterCatalog,
    probe: Callable[[AdapterSpec], tuple[bool, str, str]],
) -> dict[str, dict[str, Any]]:
    """Run ``probe(spec) -> (available, version, error)`` for every enabled adapter."""
    results: dict[str, dict[str, Any]] = {}
    for spec in catalog.enabled_specs():
        try:
            available, version, error = probe(spec)
        except Exception as exc:  # noqa: BLE001 - probe failures must not abort the run
            available, version, error = False, "", f"{type(exc).__name__}: {exc}"
        results[spec.name] = {
            "available": bool(available),
            "version": version,
            "error": error,
        }
    return results


def _now_iso() -> str:
    from xterfusion.models import utc_now_iso

    return utc_now_iso()
