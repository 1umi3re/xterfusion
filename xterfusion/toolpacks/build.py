"""Deterministic argv construction for external tool adapters.

No shell is ever used: every parameter is rendered into explicit argv tokens.  The
resulting argv is executed inside the hardened PentestChannel container, where the
execution-side scope check runs a second time.
"""

from __future__ import annotations

import re
import shlex
from typing import Any

from xterfusion.toolpacks.schema import AdapterSpec, ParamSpec


class AdapterArgError(ValueError):
    """Raised when adapter parameters cannot be rendered safely."""


_TRUE = {"1", "true", "yes", "on", "y", "t"}
_FALSE = {"0", "false", "no", "off", "n", "f", ""}


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().lower() in _TRUE


def _coerce(p: ParamSpec, value: Any) -> Any:
    if p.type == "bool":
        return _as_bool(value)
    if p.type == "int":
        if isinstance(value, bool):
            raise AdapterArgError(f"param '{p.name}' expects int, got bool")
        try:
            return int(str(value).strip())
        except (TypeError, ValueError) as exc:
            raise AdapterArgError(f"param '{p.name}' expects int, got {value!r}") from exc
    if p.type == "float":
        try:
            return float(str(value).strip())
        except (TypeError, ValueError) as exc:
            raise AdapterArgError(f"param '{p.name}' expects float, got {value!r}") from exc
    if p.type == "enum":
        text = str(value).strip()
        if text not in p.enum:
            raise AdapterArgError(
                f"param '{p.name}' must be one of {p.enum}, got {text!r}"
            )
        return text
    if p.type == "stringlist":
        if isinstance(value, (list, tuple)):
            items = [str(v) for v in value]
        else:
            items = [part for part in re.split(r"[\s,]+", str(value)) if part]
        if len(items) > p.max_items:
            raise AdapterArgError(
                f"param '{p.name}' has {len(items)} items (max {p.max_items})"
            )
        for item in items:
            if "\x00" in item or "\n" in item or "\r" in item:
                raise AdapterArgError(f"param '{p.name}' item contains control characters")
            if len(item) > p.max_length:
                raise AdapterArgError(f"param '{p.name}' item exceeds {p.max_length} chars")
            if p.pattern and not re.fullmatch(p.pattern, item):
                raise AdapterArgError(f"param '{p.name}' item {item!r} fails pattern")
        return items
    text = str(value)
    if "\x00" in text or "\n" in text or "\r" in text:
        raise AdapterArgError(f"param '{p.name}' contains control characters")
    if len(text) > p.max_length:
        raise AdapterArgError(f"param '{p.name}' exceeds {p.max_length} characters")
    if p.pattern and not re.fullmatch(p.pattern, text):
        raise AdapterArgError(f"param '{p.name}' value {text!r} fails pattern {p.pattern!r}")
    if p.type == "string":
        return text
    return text


def split_additional_args(raw: Any, max_tokens: int = 32, max_len: int = 1024) -> list[str]:
    text = str(raw or "")
    if not text.strip():
        return []
    if len(text) > max_len:
        raise AdapterArgError(f"additional_args exceeds {max_len} characters")
    try:
        tokens = shlex.split(text)
    except ValueError as exc:
        raise AdapterArgError(f"additional_args cannot be parsed: {exc}") from exc
    if len(tokens) > max_tokens:
        raise AdapterArgError(f"additional_args has {len(tokens)} tokens (max {max_tokens})")
    for token in tokens:
        if "\x00" in token:
            raise AdapterArgError("additional_args contains NUL")
    return tokens


def _render_param(p: ParamSpec, value: Any) -> list[str] | tuple[int, str]:
    if p.format == "flag":
        if isinstance(value, bool):
            return [p.flag] if value else []
        return [p.flag, str(value)]
    if p.format == "combined":
        return [f"{p.flag}={value}"]
    if p.format == "concat":
        return [f"{p.flag}{value}"]
    if p.format == "template":
        return [p.template.replace("{value}", str(value))]
    if p.format == "positional":
        return (int(p.position), str(value))
    raise AdapterArgError(f"param '{p.name}' has unsupported format '{p.format}'")


def build_argv(
    spec: AdapterSpec,
    params: dict[str, Any] | None,
    target: str | None = None,
    *,
    extra_env_ignored: bool = False,
) -> list[str]:
    """Render a fully-formed argv list for one adapter invocation."""
    del extra_env_ignored  # kept for signature stability
    values: dict[str, Any] = dict(params or {})

    target_param = spec.scope.target_param
    if target is not None and target_param and not values.get(target_param):
        values[target_param] = target

    argv: list[str] = [spec.binary, *[str(a) for a in spec.base_args]]
    positional: list[tuple[int, str]] = []
    flag_tokens: list[str] = []

    for p in spec.params:
        raw_value = values.get(p.name, p.default)
        if raw_value is None or raw_value == "" or raw_value == []:
            if p.required:
                raise AdapterArgError(f"required param '{p.name}' is missing")
            continue
        if p.format == "raw":
            flag_tokens.extend(split_additional_args(raw_value))
            continue
        coerced = _coerce(p, raw_value)
        if p.type == "bool" and not coerced:
            continue
        if p.type == "stringlist":
            for item in coerced:
                rendered = _render_param(p, item)
                if isinstance(rendered, tuple):
                    positional.append(rendered)
                else:
                    flag_tokens.extend(rendered)
            continue
        rendered = _render_param(p, coerced)
        if isinstance(rendered, tuple):
            positional.append(rendered)
        else:
            flag_tokens.extend(rendered)

    positional.sort(key=lambda item: item[0])
    positional_tokens = [token for _, token in positional]

    if spec.positional_mode == "before_flags":
        argv.extend(positional_tokens)
        argv.extend(flag_tokens)
    else:
        argv.extend(flag_tokens)
        argv.extend(positional_tokens)

    for token in argv:
        if not isinstance(token, str) or "\x00" in token:
            raise AdapterArgError("rendered argv contains an invalid token")
    if len(argv) > 512:
        raise AdapterArgError(f"rendered argv has {len(argv)} tokens (max 512)")
    return argv


def scope_targets(
    spec: AdapterSpec,
    params: dict[str, Any] | None,
    proposal_target: str = "",
) -> tuple[list[str], list[int], list[str]]:
    """Return ``(targets, ports, port_ranges)`` for batch scope validation.

    A ``ports`` string may mix single ports and ranges (``80,443,8000-8100``); every
    range is validated against ``ScopePolicy`` by the caller before execution.
    """
    values = dict(params or {})
    targets: list[str] = []
    targets_param = spec.scope.targets_param
    if targets_param and values.get(targets_param):
        raw = values[targets_param]
        if isinstance(raw, (list, tuple)):
            targets = [str(t).strip() for t in raw if str(t).strip()]
        else:
            targets = [part for part in re.split(r"[\s,;]+", str(raw)) if part]
    if not targets:
        single = str(values.get(spec.scope.target_param, "") or proposal_target).strip()
        if single:
            targets = [single]

    ports: list[int] = []
    port_ranges: list[str] = []
    raw_sources: list[Any] = []
    if spec.scope.ports_param and values.get(spec.scope.ports_param):
        raw_sources.append(values[spec.scope.ports_param])
    if spec.scope.port_range_param and values.get(spec.scope.port_range_param):
        raw_sources.append(values[spec.scope.port_range_param])
    for raw_ports in raw_sources:
        if isinstance(raw_ports, (list, tuple)):
            raw_iter = raw_ports
        else:
            raw_iter = re.split(r"[\s,]+", str(raw_ports))
        for item in raw_iter:
            text = str(item).strip()
            if not text:
                continue
            if "-" in text or ":" in text:
                port_ranges.append(text)
                continue
            try:
                ports.append(int(text))
            except ValueError as exc:
                raise AdapterArgError(f"invalid port value {text!r}") from exc
    return targets, ports, port_ranges


def describe_params(
    spec: AdapterSpec, *, exclude: set[str] | None = None
) -> dict[str, Any]:
    """Prompt-friendly parameter schema for tool_help output.

    ``exclude`` removes params supplied out-of-band by the broker (e.g. the
    single-target scope param, which comes from ActionProposal.target).
    """
    excluded = {str(x) for x in (exclude or set())}
    required: list[str] = []
    optional: list[str] = []
    props: dict[str, str] = {}
    for p in spec.params:
        if p.name in excluded:
            continue
        props[p.name] = p.description or f"{p.type} parameter"
        if p.required:
            required.append(p.name)
        else:
            optional.append(p.name)
    return {"required": required, "optional": optional, "properties": props}
