"""Declarative external-tool adapter specifications (schema, validation, defaults).

An adapter is a JSON document that describes one external CLI tool: how to build its
argv deterministically, how to bind scope parameters, how to parse its output, and how
risky it is.  The runtime never executes a shell: every adapter produces an argv list
which is executed inside the hardened PentestChannel container.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import re
from typing import Any


ADAPTER_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")

VALID_CATEGORIES = frozenset(
    {
        "network",
        "recon",
        "web",
        "ad",
        "credentials",
        "exploit",
        "binary",
        "forensics",
        "cloud",
        "source",
        "tunnel",
        "misc",
    }
)
VALID_RISK = frozenset({"low", "medium", "high", "critical"})
VALID_DECISIONS = frozenset({"allow", "ask", "deny"})
VALID_PARAM_TYPES = frozenset({"string", "int", "float", "bool", "enum", "stringlist"})
VALID_FORMATS = frozenset({"flag", "combined", "concat", "template", "positional", "raw"})
VALID_TARGET_KINDS = frozenset(
    {"host", "domain", "url", "ip", "cidr", "hostlist", "workspace", "none"}
)
VALID_POSITIONAL_MODES = frozenset({"before_flags", "after_flags"})
VALID_OUTPUT_FORMATS = frozenset({"text", "json", "jsonl"})
VALID_EXECUTION_MODES = frozenset({"sync", "background"})
VALID_CHANNELS = frozenset({"docker", "kali", "local", "managed_node", "mcp", "webshell"})


class AdapterValidationError(ValueError):
    """Raised when an adapter specification is structurally invalid."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__("; ".join(errors))


@dataclass
class ParamSpec:
    name: str
    type: str = "string"
    required: bool = False
    description: str = ""
    flag: str = ""
    format: str = "flag"
    template: str = ""
    position: int = 0
    default: Any = None
    enum: list[str] = field(default_factory=list)
    pattern: str = ""
    max_items: int = 64
    max_length: int = 512

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ParamSpec":
        return cls(
            name=str(data.get("name", "")).strip(),
            type=str(data.get("type", "string")).strip().lower(),
            required=bool(data.get("required", False)),
            description=str(data.get("description", "")).strip(),
            flag=str(data.get("flag", "")).strip(),
            format=str(data.get("format", "flag")).strip().lower(),
            template=str(data.get("template", "")),
            position=int(data.get("position", 0) or 0),
            default=data.get("default"),
            enum=[str(v) for v in (data.get("enum") or [])],
            pattern=str(data.get("pattern", "")),
            max_items=int(data.get("max_items", 64) or 64),
            max_length=int(data.get("max_length", 512) or 512),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "type": self.type,
            "required": self.required,
            "format": self.format,
        }
        if self.description:
            out["description"] = self.description
        if self.flag:
            out["flag"] = self.flag
        if self.template:
            out["template"] = self.template
        if self.format == "positional":
            out["position"] = self.position
        if self.default is not None:
            out["default"] = self.default
        if self.enum:
            out["enum"] = list(self.enum)
        if self.pattern:
            out["pattern"] = self.pattern
        if self.max_items != 64:
            out["max_items"] = self.max_items
        if self.max_length != 512:
            out["max_length"] = self.max_length
        return out


@dataclass
class ScopeBinding:
    """How an adapter's target/ports params map onto ScopePolicy checks."""

    target_param: str = "target"
    targets_param: str = ""
    ports_param: str = ""
    port_range_param: str = ""
    target_kind: str = "host"
    allow_workspace: bool = False

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "ScopeBinding":
        data = data or {}
        return cls(
            target_param=str(data.get("target_param", "target")),
            targets_param=str(data.get("targets_param", "")),
            ports_param=str(data.get("ports_param", "")),
            port_range_param=str(data.get("port_range_param", "")),
            target_kind=str(data.get("target_kind", "host")).strip().lower(),
            allow_workspace=bool(data.get("allow_workspace", False)),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_param": self.target_param,
            "targets_param": self.targets_param,
            "ports_param": self.ports_param,
            "port_range_param": self.port_range_param,
            "target_kind": self.target_kind,
            "allow_workspace": self.allow_workspace,
        }


@dataclass
class OutputSpec:
    format: str = "text"
    error_patterns: list[str] = field(default_factory=list)
    summary_lines: int = 8
    max_parse_bytes: int = 4 * 1024 * 1024

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "OutputSpec":
        data = data or {}
        return cls(
            format=str(data.get("format", "text")).strip().lower(),
            error_patterns=[str(p) for p in (data.get("error_patterns") or [])],
            summary_lines=int(data.get("summary_lines", 8) or 8),
            max_parse_bytes=int(data.get("max_parse_bytes", 4 * 1024 * 1024) or 4 * 1024 * 1024),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "error_patterns": list(self.error_patterns),
            "summary_lines": self.summary_lines,
        }


@dataclass
class AvailabilitySpec:
    version_args: list[str] = field(default_factory=lambda: ["--version"])
    install_hint: str = ""
    optional: bool = True

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "AvailabilitySpec":
        data = data or {}
        return cls(
            version_args=[str(a) for a in (data.get("version_args") or ["--version"])],
            install_hint=str(data.get("install_hint", "")),
            optional=bool(data.get("optional", True)),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "version_args": list(self.version_args),
            "install_hint": self.install_hint,
            "optional": self.optional,
        }


@dataclass
class AdapterSpec:
    name: str
    display_name: str
    category: str
    description: str
    binary: str
    short_description: str = ""
    risk_level: str = "medium"
    default_decision: str = "ask"
    is_idempotent: bool = True
    max_timeout_sec: float = 120.0
    rate_limit_rpm: int = 30
    max_output_bytes: int = 262144
    require_explanation: bool = True
    require_cleanup_on_write: bool = False
    execution_mode: str = "sync"
    allowed_channels: list[str] = field(default_factory=lambda: ["docker"])
    base_args: list[str] = field(default_factory=list)
    positional_mode: str = "after_flags"
    privileged: bool = False
    proxy: str = "none"
    network: bool = True
    params: list[ParamSpec] = field(default_factory=list)
    scope: ScopeBinding = field(default_factory=ScopeBinding)
    output: OutputSpec = field(default_factory=OutputSpec)
    availability: AvailabilitySpec = field(default_factory=AvailabilitySpec)
    examples: list[str] = field(default_factory=list)
    enabled: bool = True
    version: str = "1"

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AdapterSpec":
        return cls(
            name=str(data.get("name", "")).strip(),
            display_name=str(data.get("display_name", "")).strip() or str(data.get("name", "")),
            category=str(data.get("category", "misc")).strip().lower(),
            description=str(data.get("description", "")).strip(),
            short_description=str(data.get("short_description", "")).strip(),
            binary=str(data.get("binary", "")).strip(),
            risk_level=str(data.get("risk_level", "medium")).strip().lower(),
            default_decision=str(data.get("default_decision", "ask")).strip().lower(),
            is_idempotent=bool(data.get("is_idempotent", True)),
            max_timeout_sec=float(data.get("max_timeout_sec", 120.0) or 120.0),
            rate_limit_rpm=int(data.get("rate_limit_rpm", 30) or 30),
            max_output_bytes=int(data.get("max_output_bytes", 262144) or 262144),
            require_explanation=bool(data.get("require_explanation", True)),
            require_cleanup_on_write=bool(data.get("require_cleanup_on_write", False)),
            execution_mode=str(data.get("execution_mode", "sync")).strip().lower(),
            allowed_channels=[
                str(c).strip().lower() for c in (data.get("allowed_channels") or ["docker"])
            ],
            base_args=[str(a) for a in (data.get("base_args") or [])],
            positional_mode=str(data.get("positional_mode", "after_flags")).strip().lower(),
            privileged=bool(data.get("privileged", False)),
            proxy=str(data.get("proxy", "none")).strip().lower(),
            network=bool(data.get("network", True)),
            params=[ParamSpec.from_dict(p) for p in (data.get("params") or [])],
            scope=ScopeBinding.from_dict(data.get("scope")),
            output=OutputSpec.from_dict(data.get("output")),
            availability=AvailabilitySpec.from_dict(data.get("availability")),
            examples=[str(e) for e in (data.get("examples") or [])],
            enabled=bool(data.get("enabled", True)),
            version=str(data.get("version", "1")),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "display_name": self.display_name,
            "category": self.category,
            "description": self.description,
            "short_description": self.short_description,
            "binary": self.binary,
            "risk_level": self.risk_level,
            "default_decision": self.default_decision,
            "is_idempotent": self.is_idempotent,
            "max_timeout_sec": self.max_timeout_sec,
            "rate_limit_rpm": self.rate_limit_rpm,
            "max_output_bytes": self.max_output_bytes,
            "require_explanation": self.require_explanation,
            "require_cleanup_on_write": self.require_cleanup_on_write,
            "execution_mode": self.execution_mode,
            "allowed_channels": list(self.allowed_channels),
            "base_args": list(self.base_args),
            "positional_mode": self.positional_mode,
            "privileged": self.privileged,
            "proxy": self.proxy,
            "network": self.network,
            "params": [p.to_dict() for p in self.params],
            "scope": self.scope.to_dict(),
            "output": self.output.to_dict(),
            "availability": self.availability.to_dict(),
            "examples": list(self.examples),
            "enabled": self.enabled,
            "version": self.version,
        }

    def spec_hash(self) -> str:
        import hashlib

        payload = json.dumps(self.to_dict(), sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def param(self, name: str) -> ParamSpec | None:
        for p in self.params:
            if p.name == name:
                return p
        return None

    def validate(self) -> list[str]:
        errors: list[str] = []
        if not ADAPTER_NAME_RE.match(self.name):
            errors.append(f"name '{self.name}' must match {ADAPTER_NAME_RE.pattern}")
        if not self.display_name:
            errors.append(f"{self.name}: display_name is required")
        if self.category not in VALID_CATEGORIES:
            errors.append(f"{self.name}: category '{self.category}' is not one of {sorted(VALID_CATEGORIES)}")
        if self.risk_level not in VALID_RISK:
            errors.append(f"{self.name}: risk_level '{self.risk_level}' invalid")
        if self.default_decision not in VALID_DECISIONS:
            errors.append(f"{self.name}: default_decision '{self.default_decision}' invalid")
        if self.execution_mode not in VALID_EXECUTION_MODES:
            errors.append(f"{self.name}: execution_mode '{self.execution_mode}' invalid")
        if self.positional_mode not in VALID_POSITIONAL_MODES:
            errors.append(f"{self.name}: positional_mode '{self.positional_mode}' invalid")
        if self.proxy not in {"none", "http", "socks", "auto"}:
            errors.append(f"{self.name}: proxy '{self.proxy}' invalid")
        if not self.binary:
            errors.append(f"{self.name}: binary is required")
        if not self.description:
            errors.append(f"{self.name}: description is required")
        if not self.allowed_channels:
            errors.append(f"{self.name}: allowed_channels must not be empty")
        for ch in self.allowed_channels:
            if ch not in VALID_CHANNELS:
                errors.append(f"{self.name}: allowed_channel '{ch}' invalid")
        if self.max_timeout_sec <= 0 or self.max_timeout_sec > 3600:
            errors.append(f"{self.name}: max_timeout_sec must be in (0, 3600]")
        if self.rate_limit_rpm <= 0:
            errors.append(f"{self.name}: rate_limit_rpm must be > 0")
        if self.max_output_bytes <= 0:
            errors.append(f"{self.name}: max_output_bytes must be > 0")
        if self.scope.target_kind not in VALID_TARGET_KINDS:
            errors.append(f"{self.name}: scope.target_kind '{self.scope.target_kind}' invalid")
        if self.output.format not in VALID_OUTPUT_FORMATS:
            errors.append(f"{self.name}: output.format '{self.output.format}' invalid")
        for pattern in self.output.error_patterns:
            try:
                re.compile(pattern)
            except re.error as exc:
                errors.append(f"{self.name}: invalid error_pattern {pattern!r}: {exc}")

        seen: set[str] = set()
        raw_count = 0
        for p in self.params:
            if not p.name or not re.match(r"^[a-z][a-z0-9_]{0,63}$", p.name):
                errors.append(f"{self.name}: param name '{p.name}' invalid")
                continue
            if p.name in seen:
                errors.append(f"{self.name}: duplicate param '{p.name}'")
            seen.add(p.name)
            if p.type not in VALID_PARAM_TYPES:
                errors.append(f"{self.name}.{p.name}: type '{p.type}' invalid")
            if p.format not in VALID_FORMATS:
                errors.append(f"{self.name}.{p.name}: format '{p.format}' invalid")
                continue
            if p.format == "raw":
                raw_count += 1
                if p.name != "additional_args":
                    errors.append(
                        f"{self.name}.{p.name}: raw format is only allowed for 'additional_args'"
                    )
            elif p.format in ("flag", "combined", "concat") and not p.flag:
                errors.append(f"{self.name}.{p.name}: flag is required for format '{p.format}'")
            elif p.format == "template":
                if "{value}" not in p.template:
                    errors.append(f"{self.name}.{p.name}: template must contain '{{value}}'")
            elif p.format == "positional":
                if p.position < 0:
                    errors.append(f"{self.name}.{p.name}: position must be >= 0")
            if p.format != "raw" and not p.flag and p.format not in ("positional", "template"):
                errors.append(f"{self.name}.{p.name}: no way to render parameter")
            if p.type == "enum" and not p.enum:
                errors.append(f"{self.name}.{p.name}: enum type requires non-empty enum")
            if p.pattern:
                try:
                    re.compile(p.pattern)
                except re.error as exc:
                    errors.append(f"{self.name}.{p.name}: invalid pattern: {exc}")
            if p.max_items <= 0 or p.max_items > 4096:
                errors.append(f"{self.name}.{p.name}: max_items out of range")
            if p.max_length <= 0 or p.max_length > 65536:
                errors.append(f"{self.name}.{p.name}: max_length out of range")
        if raw_count > 1:
            errors.append(f"{self.name}: only one raw parameter is allowed")

        for ref_field, ref_name in (
            ("target_param", self.scope.target_param),
            ("targets_param", self.scope.targets_param),
            ("ports_param", self.scope.ports_param),
            ("port_range_param", self.scope.port_range_param),
        ):
            if not ref_name:
                continue
            target = self.param(ref_name)
            if target is None:
                errors.append(
                    f"{self.name}: scope.{ref_field}='{ref_name}' has no matching param"
                )
            elif target.format == "raw":
                errors.append(f"{self.name}: scope.{ref_field} cannot reference a raw param")
        return errors


def load_adapter_dict(data: dict[str, Any]) -> AdapterSpec:
    spec = AdapterSpec.from_dict(data)
    errors = spec.validate()
    if errors:
        raise AdapterValidationError(errors)
    return spec
