"""Asset import: CSV/JSON parsing, normalization, and external-feed synchronization.

The module is deliberately stdlib-only and side-effect free during parsing.  It
turns loosely typed files and ScopeSentry-style MCP payloads into
:class:`AssetRecord` values, then converts them to canonical
:class:`xterfusion.models.AssetObservation` objects consumed by
:class:`xterfusion.graphs.AssetGraph`.

Import vocabulary
-----------------
``AssetRecord.asset_type`` uses the six import categories used by external
attack-surface feeds::

    root_domain | subdomain | ip | app | service | endpoint

They are mapped to the richer :class:`xterfusion.models.AssetType` enum when
observations are built (``root_domain -> domain``, ``app -> endpoint``,
``cidr value -> cidr`` etc.).  Unknown/aliased feed type spellings are tolerated
and inferred from the value instead of rejecting the whole import.

Persistence
-----------
:class:`AssetImportService` owns two bookkeeping tables (created lazily via
``ensure_schema``):

* ``asset_sources`` - configured feeds (csv/json/scopesentry/manual) with
  JSON config; secrets are masked on public reads.
* ``asset_import_runs`` - one row per import/sync attempt with counters.

The actual asset truth is never duplicated here: every successful import lands
in the deterministic Asset Graph through ``AssetGraph.import_external_batch``.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import Any, Callable, Iterable

from xterfusion.graphs.asset_graph import AssetGraph, canonicalize_asset
from xterfusion.models import (
    AssetObservation,
    AssetOrigin,
    AssetType,
    new_id,
    utc_now_iso,
)
from xterfusion.storage.db import StateStore


MAX_IMPORT_BYTES = 50 * 1024 * 1024

CANONICAL_ASSET_TYPES: tuple[str, ...] = (
    "root_domain",
    "subdomain",
    "ip",
    "app",
    "service",
    "endpoint",
)

#: Maximum size of a single asset ``attrs`` mapping persisted into the graph.
MAX_ATTR_KEYS = 32
MAX_ATTR_STR = 1000
MAX_ATTR_ITEMS = 20
MAX_ATTR_DEPTH = 3
MAX_ATTR_JSON = 8192


@dataclass
class AssetRecord:
    """Normalized external asset record produced by the import parsers.

    ``asset_type`` is one of :data:`CANONICAL_ASSET_TYPES`; ``attrs`` carries
    auxiliary feed data (technologies, port, status, url, ...).  ``source`` is
    the provenance label (``csv|json|scopesentry|manual``) and is propagated to
    the graph through the observation's ``source_ref``/attributes.
    """

    value: str
    asset_type: str = "endpoint"
    attrs: dict[str, Any] = field(default_factory=dict)
    source: str = "manual"
    owner: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "asset_type": self.asset_type,
            "attrs": dict(self.attrs),
            "source": self.source,
            "owner": self.owner,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any], source: str = "manual") -> "AssetRecord":
        return cls(
            value=str(data.get("value", "")),
            asset_type=str(data.get("asset_type", "endpoint")),
            attrs=dict(data.get("attrs", {})),
            source=str(data.get("source", source)),
            owner=str(data.get("owner", "")),
        )


# ---------------------------------------------------------------------------
# Type aliases and inference
# ---------------------------------------------------------------------------

_ASSET_TYPE_ALIASES: dict[str, str] = {
    # root domains
    "root_domain": "root_domain",
    "rootdomain": "root_domain",
    "root": "root_domain",
    "root_domain_name": "root_domain",
    "domain": "root_domain",
    "apex": "root_domain",
    "apex_domain": "root_domain",
    "base_domain": "root_domain",
    "registrable_domain": "root_domain",
    # subdomains
    "subdomain": "subdomain",
    "sub_domain": "subdomain",
    "sub": "subdomain",
    "host": "subdomain",
    "hostname": "subdomain",
    "fqdn": "subdomain",
    "dns": "subdomain",
    # ip / networks
    "ip": "ip",
    "ipv4": "ip",
    "ipv6": "ip",
    "ip_addr": "ip",
    "ip_address": "ip",
    "ipaddress": "ip",
    "address": "ip",
    "cidr": "ip",
    "network": "ip",
    "netblock": "ip",
    "internal_host": "ip",
    "internal": "ip",
    # applications
    "app": "app",
    "application": "app",
    "webapp": "app",
    "web_app": "app",
    "web": "app",
    "website": "app",
    "site": "app",
    "portal": "app",
    # services / ports
    "service": "service",
    "svc": "service",
    "port": "service",
    "ports": "service",
    "tcp": "service",
    "udp": "service",
    # endpoints
    "endpoint": "endpoint",
    "endpoints": "endpoint",
    "url": "endpoint",
    "uri": "endpoint",
    "link": "endpoint",
    "path": "endpoint",
}

_VALUE_KEYS: tuple[str, ...] = (
    "value",
    "host",
    "hostname",
    "fqdn",
    "subdomain",
    "domain",
    "ip",
    "ip_address",
    "address",
    "url",
    "uri",
    "endpoint",
    "target",
    "asset",
    "name",
)

_TYPE_KEYS: tuple[str, ...] = ("asset_type", "type", "kind", "category", "record_type")
_OWNER_KEYS: tuple[str, ...] = (
    "owner",
    "team",
    "business_owner",
    "department",
    "assignee",
    "responsible",
)
_ATTR_KEYS: tuple[str, ...] = (
    "attributes",
    "attrs",
    "metadata",
    "meta",
    "properties",
    "extra",
    "details",
)
_TECH_KEYS: tuple[str, ...] = (
    "technologies",
    "technology",
    "tech",
    "tech_stack",
    "fingerprints",
    "cpe",
)
_EXTRA_ATTR_KEYS: tuple[str, ...] = (
    "port",
    "url",
    "status",
    "title",
    "tags",
    "project_id",
    "project",
    "company_id",
    "company",
    "os",
    "version",
    "banner",
    "protocol",
    "scheme",
    "resolved_ip",
    "first_seen",
    "last_seen",
    "description",
    "severity",
)

_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_HOST_PORT_RE = re.compile(r"^(?P<host>[^:/\s]+):(?P<port>\d{1,5})$")


def normalize_asset_type(raw: Any, value: str = "") -> str:
    """Map a feed-supplied ``type`` spelling to one of the six import categories.

    Unknown spellings are inferred from the value so a single bad ``type`` cell
    never rejects the asset row.
    """
    key = re.sub(r"[\s\-]+", "_", str(raw or "").strip().lower()).strip("_")
    if key in _ASSET_TYPE_ALIASES:
        return _ASSET_TYPE_ALIASES[key]
    return infer_asset_type(value)


def infer_asset_type(value: str) -> str:
    """Best-effort classification of a bare value into an import category."""
    raw = str(value or "").strip()
    if not raw:
        return "endpoint"
    if "://" in raw:
        return "endpoint"
    host_port = _HOST_PORT_RE.match(raw)
    if host_port:
        return "service"
    try:
        ipaddress.ip_address(raw)
        return "ip"
    except ValueError:
        pass
    if "/" in raw:
        try:
            ipaddress.ip_network(raw, strict=False)
            return "ip"
        except ValueError:
            return "endpoint"
    labels = [part for part in raw.strip(".").split(".") if part]
    if len(labels) == 2 and all(_is_dns_label(part) for part in labels):
        return "root_domain"
    if len(labels) >= 3 and all(_is_dns_label(part) for part in labels):
        return "subdomain"
    if raw.isdigit():
        return "service"
    return "endpoint"


def _is_dns_label(label: str) -> bool:
    return bool(label) and bool(re.fullmatch(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", label.lower()))


def graph_asset_type(record: AssetRecord) -> AssetType:
    """Map an :class:`AssetRecord` category to the graph :class:`AssetType`."""
    asset_type = record.asset_type
    if asset_type == "root_domain":
        return AssetType.DOMAIN
    if asset_type == "subdomain":
        return AssetType.SUBDOMAIN
    if asset_type == "ip":
        if "/" in record.value:
            try:
                ipaddress.ip_network(record.value, strict=False)
                return AssetType.CIDR
            except ValueError:
                pass
        return AssetType.IP
    if asset_type == "app":
        return AssetType.ENDPOINT
    if asset_type == "service":
        return AssetType.SERVICE
    if asset_type == "endpoint":
        return AssetType.ENDPOINT
    return AssetType.ENDPOINT


# ---------------------------------------------------------------------------
# Attribute bounding / coercion helpers
# ---------------------------------------------------------------------------


def _bound_value(value: Any, depth: int) -> Any:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        if isinstance(value, float) and (value != value or value in (float("inf"), float("-inf"))):
            return None
        return value
    if isinstance(value, str):
        return value if len(value) <= MAX_ATTR_STR else value[: MAX_ATTR_STR - 1] + "…"
    if isinstance(value, dict):
        if depth >= MAX_ATTR_DEPTH:
            return None
        bounded: dict[str, Any] = {}
        for key, item in list(value.items())[:MAX_ATTR_KEYS]:
            converted = _bound_value(item, depth + 1)
            if converted is not None:
                bounded[str(key)] = converted
        return bounded
    if isinstance(value, (list, tuple, set)):
        if depth >= MAX_ATTR_DEPTH:
            return None
        items: list[Any] = []
        for item in list(value)[:MAX_ATTR_ITEMS]:
            converted = _bound_value(item, depth + 1)
            if converted is not None:
                items.append(converted)
        return items
    return _bound_value(str(value), depth + 1)


def bound_attributes(attrs: Any) -> dict[str, Any]:
    """Bound attribute size so arbitrary feed payloads cannot bloat the graph."""
    if not isinstance(attrs, dict):
        return {}
    bounded: dict[str, Any] = {}
    for key, value in list(attrs.items())[:MAX_ATTR_KEYS]:
        name = str(key).strip()
        if not name:
            continue
        converted = _bound_value(value, 0)
        if converted is not None:
            bounded[name] = converted
    while len(bounded) > 1:
        try:
            if len(json.dumps(bounded, ensure_ascii=False, default=str)) <= MAX_ATTR_JSON:
                break
        except (TypeError, ValueError):
            break
        bounded.popitem()
    return bounded


def _coerce_scalar(value: str) -> Any:
    text = str(value).strip()
    low = text.lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    if low in ("null", "none", ""):
        return "" if text == "" else None
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        return text


def _coerce_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [item for item in value if item is not None]
    text = str(value).strip()
    if not text:
        return []
    if text.startswith("["):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                return parsed
        except (json.JSONDecodeError, TypeError):
            pass
    return [part.strip() for part in re.split(r"[,;|]", text) if part.strip()]


def _clean_text(text: Any) -> str:
    raw = text if isinstance(text, str) else str(text or "")
    if raw.startswith("\ufeff"):
        raw = raw[1:]
    return raw


def _add_error(errors: list[dict[str, Any]] | None, message: str, **context: Any) -> None:
    if errors is None:
        return
    entry: dict[str, Any] = {"error": message}
    entry.update(context)
    errors.append(entry)


# ---------------------------------------------------------------------------
# Record construction shared by CSV and JSON parsers
# ---------------------------------------------------------------------------


def _build_record(
    value: Any,
    raw_type: Any,
    owner: Any,
    attrs: dict[str, Any],
    source: str,
    errors: list[dict[str, Any]] | None = None,
    **context: Any,
) -> AssetRecord | None:
    text = str(value or "").strip()
    if not text:
        _add_error(errors, "Missing asset value", **context)
        return None
    if len(text) > 2048:
        text = text[:2048]
        attrs.setdefault("value_truncated", True)
    declared = re.sub(r"[\s\-]+", "_", str(raw_type or "").strip().lower()).strip("_") if raw_type else ""
    if declared:
        if declared in _ASSET_TYPE_ALIASES:
            asset_type = _ASSET_TYPE_ALIASES[declared]
        else:
            asset_type = infer_asset_type(text)
            if declared not in CANONICAL_ASSET_TYPES:
                attrs.setdefault("declared_type", declared)
    else:
        asset_type = infer_asset_type(text)
    return AssetRecord(
        value=text,
        asset_type=asset_type,
        attrs=bound_attributes(dict(attrs)),
        source=str(source or "manual"),
        owner=str(owner or "").strip(),
    )


# ---------------------------------------------------------------------------
# CSV parsing
# ---------------------------------------------------------------------------

_VALUE_HEADERS: set[str] = {
    "value",
    "host",
    "hostname",
    "fqdn",
    "domain",
    "subdomain",
    "ip",
    "ip_address",
    "ipaddress",
    "address",
    "asset",
    "target",
    "url",
    "uri",
    "endpoint",
}

_FIELD_HEADERS: dict[str, str] = {
    "type": "type",
    "asset_type": "type",
    "asset_type_name": "type",
    "kind": "type",
    "category": "type",
    "owner": "owner",
    "team": "owner",
    "business_owner": "owner",
    "department": "owner",
    "assignee": "owner",
    "source": "source",
    "origin": "source",
    "feed": "source",
    "port": "port",
    "ports": "port",
    "url": "attr:url",
    "uri": "attr:url",
    "status": "status",
    "title": "title",
    "name": "title",
    "technologies": "technologies",
    "technology": "technologies",
    "tech": "technologies",
    "tech_stack": "technologies",
    "fingerprints": "technologies",
    "tags": "tags",
    "labels": "tags",
    "parent": "parent",
    "parent_value": "parent",
    "company": "company_id",
    "company_id": "company_id",
    "project": "project_id",
    "project_id": "project_id",
    "attrs": "attrs",
    "attributes": "attrs",
    "metadata": "attrs",
    "meta": "attrs",
    "properties": "attrs",
    "extra": "attrs",
}

_KNOWN_ATTR_FIELDS: set[str] = {
    "port",
    "status",
    "title",
    "technologies",
    "tags",
    "parent",
    "company_id",
    "project_id",
}

_FIRST_HEADER_NAMES: set[str] = {
    "value",
    "host",
    "hostname",
    "ip",
    "url",
    "domain",
    "type",
    "owner",
    "asset",
    "target",
    "endpoint",
    "name",
}


def _normalize_header(cell: str) -> str:
    return re.sub(r"[\s\-]+", "_", (cell or "").strip().lower()).strip("_")


def _map_header(header: list[str]) -> tuple[dict[int, str], bool]:
    """Return ``(column->canonical field, header_detected)`` for a CSV header row."""
    normalized = [_normalize_header(cell) for cell in header]
    known = [name for name in normalized if name in _VALUE_HEADERS or name in _FIELD_HEADERS]
    if not known:
        return {}, False
    first = normalized[0] if normalized else ""
    if len(known) < 2 and first not in _FIRST_HEADER_NAMES:
        return {}, False
    value_index = next(
        (index for index, name in enumerate(normalized) if name in _VALUE_HEADERS),
        None,
    )
    if value_index is None and "name" in normalized:
        value_index = normalized.index("name")
    if value_index is None:
        return {}, False
    mapping: dict[int, str] = {}
    for index, name in enumerate(normalized):
        if not name:
            continue
        if index == value_index:
            mapping[index] = "value"
        elif name in _FIELD_HEADERS:
            mapping[index] = _FIELD_HEADERS[name]
        else:
            mapping[index] = f"attr:{name}"
    return mapping, True


def _parse_attrs_cell(cell: str) -> dict[str, Any]:
    text = (cell or "").strip()
    if not text:
        return {}
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    attrs: dict[str, Any] = {}
    for part in re.split(r"[;&]", text):
        part = part.strip()
        if not part:
            continue
        if "=" in part:
            key, _, raw_value = part.partition("=")
        elif ":" in part:
            key, _, raw_value = part.partition(":")
        else:
            attrs.setdefault("tags", []).append(part)
            continue
        key = key.strip()
        if key:
            attrs[key] = _coerce_scalar(raw_value.strip())
    return attrs


def _row_to_record_fields(
    row: list[str],
    mapping: dict[int, str],
    *,
    headerless: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Split one CSV row into ``(named fields, extra attrs)``."""
    fields: dict[str, Any] = {}
    attrs: dict[str, Any] = {}
    for index, cell in enumerate(row):
        field_name = mapping.get(index)
        if field_name is None:
            continue
        text = str(cell or "").strip()
        if not text:
            continue
        if field_name.startswith("attr:"):
            attrs[field_name[5:]] = _coerce_scalar(text)
        elif field_name == "attrs":
            attrs.update(_parse_attrs_cell(text))
        elif field_name == "technologies":
            attrs["technologies"] = _coerce_list(text)
        elif field_name == "port":
            try:
                attrs["port"] = int(text)
            except ValueError:
                attrs["port"] = text
        elif field_name in _KNOWN_ATTR_FIELDS:
            attrs[field_name] = _coerce_scalar(text)
        else:
            fields[field_name] = text
    if headerless:
        # Positional fallback: value, type, owner, port/attrs.
        for index, cell in enumerate(row):
            text = str(cell or "").strip()
            if not text:
                continue
            if index == 0:
                fields.setdefault("value", text)
            elif index == 1:
                fields.setdefault("type", text)
            elif index == 2:
                fields.setdefault("owner", text)
            else:
                attrs.setdefault(f"col_{index}", _coerce_scalar(text))
    return fields, attrs


def parse_csv(text: str, errors: list[dict[str, Any]] | None = None) -> list[AssetRecord]:
    """Parse flexible CSV text into :class:`AssetRecord` values.

    Header names are matched case-insensitively and tolerate common aliases
    (``host``/``value``/``domain``/``ip``/``url`` and ``type``/``asset_type``...).
    A UTF-8 BOM, blank lines, ragged rows and per-row failures are tolerated:
    bad rows are appended to ``errors`` (when a list is provided) and skipped.
    """
    raw = _clean_text(text)
    if not raw.strip():
        return []
    delimiter = ","
    try:
        dialect = csv.Sniffer().sniff(raw[:4096], delimiters=",;\t|")
        delimiter = dialect.delimiter
    except csv.Error:
        pass
    try:
        rows = list(csv.reader(io.StringIO(raw), delimiter=delimiter))
    except csv.Error as exc:
        _add_error(errors, f"CSV parse error: {exc}")
        return []

    header_index = next(
        (index for index, row in enumerate(rows) if any(str(cell).strip() for cell in row)),
        None,
    )
    if header_index is None:
        return []
    header_row = rows[header_index]
    mapping, header_detected = _map_header(header_row)
    if header_detected:
        data_rows = rows[header_index + 1 :]
        first_line = header_index + 2
    else:
        mapping = {}
        data_rows = rows[header_index:]
        first_line = header_index + 1

    records: list[AssetRecord] = []
    for offset, row in enumerate(data_rows):
        line_no = first_line + offset
        if not any(str(cell).strip() for cell in row):
            continue
        try:
            fields, attrs = _row_to_record_fields(row, mapping, headerless=not header_detected)
            value = fields.get("value", "")
            record = _build_record(
                value=value,
                raw_type=fields.get("type", ""),
                owner=fields.get("owner", ""),
                attrs=attrs,
                source=str(fields.get("source") or "csv"),
                errors=errors,
                row=line_no,
            )
        except (TypeError, ValueError) as exc:
            _add_error(errors, f"Invalid row: {exc}", row=line_no)
            continue
        if record is not None:
            records.append(record)
    return records


# ---------------------------------------------------------------------------
# JSON parsing
# ---------------------------------------------------------------------------

_JSON_LIST_KEYS: tuple[str, ...] = (
    "assets",
    "data",
    "results",
    "items",
    "records",
    "hosts",
    "entries",
    "rows",
)


def _looks_like_asset_dict(payload: dict[str, Any]) -> bool:
    return any(key in payload and not isinstance(payload.get(key), (dict, list)) for key in _VALUE_KEYS)


def _unwrap_payload(payload: Any) -> list[Any]:
    if isinstance(payload, list):
        return payload
    if not isinstance(payload, dict):
        return []
    for key in _JSON_LIST_KEYS:
        candidate = payload.get(key)
        if isinstance(candidate, list):
            return candidate
        if isinstance(candidate, dict):
            nested = _unwrap_payload(candidate)
            if nested:
                return nested
    if _looks_like_asset_dict(payload):
        return [payload]
    return []


def _first_scalar(mapping: dict[str, Any], keys: Iterable[str]) -> str:
    for key in keys:
        candidate = mapping.get(key)
        if isinstance(candidate, dict):
            candidate = _first_scalar(candidate, keys)
        if isinstance(candidate, (str, int, float)) and str(candidate).strip():
            return str(candidate).strip()
    return ""


def _flatten_item(item: dict[str, Any]) -> dict[str, Any]:
    """Merge a nested ``asset``/``host_info`` sub-document into the outer mapping."""
    merged = dict(item)
    for key in ("asset", "host_info", "host", "details", "data"):
        nested = merged.get(key)
        if isinstance(nested, dict):
            merged.pop(key, None)
            merged.update({k: v for k, v in nested.items() if v not in (None, "", [], {})})
            break
    return merged


def _record_from_mapping(
    item: Any,
    source: str,
    errors: list[dict[str, Any]] | None = None,
    index: int | None = None,
) -> AssetRecord | None:
    context: dict[str, Any] = {"index": index} if index is not None else {}
    if not isinstance(item, dict):
        _add_error(errors, "JSON asset entry is not an object", **context)
        return None
    data = _flatten_item(item)
    value = _first_scalar(data, _VALUE_KEYS)
    if not value:
        _add_error(errors, "JSON asset entry has no usable value", **context)
        return None
    raw_type = _first_scalar(data, _TYPE_KEYS)
    owner = _first_scalar(data, _OWNER_KEYS)

    attrs: dict[str, Any] = {}
    for key in _ATTR_KEYS:
        container = data.get(key)
        if isinstance(container, dict):
            for attr_key, attr_value in container.items():
                attrs.setdefault(str(attr_key), attr_value)
    for key in _TECH_KEYS:
        if key in data and data[key] not in (None, "", [], {}):
            attrs.setdefault("technologies", _coerce_list(data[key]))
    for key in _EXTRA_ATTR_KEYS:
        if key in data and data[key] not in (None, "", [], {}):
            attrs.setdefault(key, data[key])
    known_keys = set(_VALUE_KEYS) | set(_TYPE_KEYS) | set(_OWNER_KEYS) | set(_ATTR_KEYS)
    known_keys |= set(_TECH_KEYS) | set(_EXTRA_ATTR_KEYS)
    for key, attr_value in data.items():
        if key in known_keys or attr_value in (None, "", [], {}):
            continue
        attrs.setdefault(str(key), attr_value)
    if isinstance(attrs.get("port"), str):
        try:
            attrs["port"] = int(str(attrs["port"]).strip())
        except ValueError:
            pass
    return _build_record(
        value=value,
        raw_type=raw_type,
        owner=owner,
        attrs=attrs,
        source=source,
        errors=errors,
        **context,
    )


def parse_json(text: str, errors: list[dict[str, Any]] | None = None) -> list[AssetRecord]:
    """Parse JSON (list / wrapped list / single object / NDJSON) into records."""
    raw = _clean_text(text)
    if not raw.strip():
        _add_error(errors, "Empty JSON document")
        return []
    payload: Any = None
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        # Tolerate newline-delimited JSON feeds.
        ndjson_items: list[Any] = []
        bad_lines = 0
        for line_no, line in enumerate(raw.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                ndjson_items.extend(_unwrap_payload(json.loads(stripped)))
            except json.JSONDecodeError:
                bad_lines += 1
                _add_error(errors, "Invalid JSON line", line=line_no)
        if ndjson_items:
            return _records_from_items(ndjson_items, "json", errors)
        _add_error(errors, f"Invalid JSON: {exc.msg} (line {exc.lineno})")
        return []
    items = _unwrap_payload(payload)
    if not items:
        _add_error(errors, "JSON document contains no asset entries")
        return []
    return _records_from_items(items, "json", errors)


def _records_from_items(
    items: list[Any],
    source: str,
    errors: list[dict[str, Any]] | None,
) -> list[AssetRecord]:
    records: list[AssetRecord] = []
    for index, item in enumerate(items):
        record = _record_from_mapping(item, source, errors=errors, index=index)
        if record is not None:
            records.append(record)
    return records


# ---------------------------------------------------------------------------
# File import
# ---------------------------------------------------------------------------


def _decode_file_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig", errors="replace")
    except (UnicodeDecodeError, OSError):
        return path.read_text(encoding="latin-1", errors="replace")


def parse_file(path: str | Path, errors: list[dict[str, Any]] | None = None) -> list[AssetRecord]:
    """Read a CSV/JSON file within the 50MB cap and parse it into records."""
    file_path = Path(path)
    if not file_path.exists():
        raise ValueError(f"Asset import file does not exist: {file_path}")
    size = file_path.stat().st_size
    if size > MAX_IMPORT_BYTES:
        raise ValueError(
            f"Asset import file {file_path.name} is {size} bytes which exceeds the "
            f"{MAX_IMPORT_BYTES} byte cap."
        )
    suffix = file_path.suffix.lower()
    text = _decode_file_text(file_path)
    if suffix == ".csv":
        return parse_csv(text, errors=errors)
    if suffix in (".json", ".jsonl", ".ndjson"):
        return parse_json(text, errors=errors)
    raise ValueError(
        f"Unsupported asset import file extension {suffix or '<none>'!r}; expected .csv or .json."
    )


def import_file(path: str | Path, errors: list[dict[str, Any]] | None = None) -> list[AssetRecord]:
    """Import a local CSV/JSON asset feed into :class:`AssetRecord` values."""
    return parse_file(path, errors=errors)


# ---------------------------------------------------------------------------
# Records -> AssetObservation
# ---------------------------------------------------------------------------


def to_observations(records: Iterable[AssetRecord]) -> list[AssetObservation]:
    """Convert import records into graph observations, deduplicated by canonical key.

    Later duplicates only fill missing attributes so first-seen provenance wins.
    Attribute payloads are bounded by :func:`bound_attributes`.
    """
    observations: list[AssetObservation] = []
    seen: dict[str, AssetObservation] = {}
    for record in records:
        if not isinstance(record, AssetRecord) or not str(record.value or "").strip():
            continue
        asset_type = graph_asset_type(record)
        value = str(record.value).strip()
        attrs = dict(record.attrs or {})
        if record.asset_type == "app":
            candidate = attrs.get("url") or attrs.get("endpoint") or attrs.get("base_url")
            if isinstance(candidate, str) and "://" in candidate.strip():
                value = candidate.strip()
        try:
            dedupe_key = canonicalize_asset(asset_type, value)[0]
        except (ValueError, TypeError):
            dedupe_key = f"{asset_type.value}:{value.lower()}"
        attrs.setdefault("import_source", record.source or "manual")
        attrs.setdefault("import_asset_type", record.asset_type)
        if dedupe_key in seen:
            existing = seen[dedupe_key]
            for key, attr_value in attrs.items():
                if key not in existing.attributes:
                    existing.attributes[key] = attr_value
            if not existing.owner and record.owner:
                existing.owner = record.owner
            continue
        observation = AssetObservation(
            asset_type=asset_type,
            value=value,
            origin=AssetOrigin.EXTERNAL_IMPORT,
            owner=str(record.owner or ""),
            attributes=bound_attributes(attrs),
            source_ref=f"import:{record.source}" if record.source else "import",
        )
        seen[dedupe_key] = observation
        observations.append(observation)
    return observations


# ---------------------------------------------------------------------------
# Persistence schema + helpers
# ---------------------------------------------------------------------------

ASSET_IMPORT_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS asset_sources (
        source_id TEXT PRIMARY KEY,
        kind TEXT NOT NULL DEFAULT 'manual',
        name TEXT NOT NULL DEFAULT '',
        config_json TEXT NOT NULL DEFAULT '{}',
        enabled INTEGER NOT NULL DEFAULT 1,
        last_sync TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS asset_import_runs (
        run_id TEXT PRIMARY KEY,
        source_id TEXT NOT NULL DEFAULT '',
        kind TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'running',
        imported INTEGER NOT NULL DEFAULT 0,
        skipped INTEGER NOT NULL DEFAULT 0,
        failed INTEGER NOT NULL DEFAULT 0,
        error TEXT NOT NULL DEFAULT '',
        started_at TEXT NOT NULL,
        finished_at TEXT NOT NULL DEFAULT ''
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_asset_import_runs_source
    ON asset_import_runs(source_id, started_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_asset_import_runs_started
    ON asset_import_runs(started_at DESC)
    """,
)

_SECRET_WORDS: set[str] = {
    "key",
    "keys",
    "apikey",
    "token",
    "tokens",
    "secret",
    "secrets",
    "password",
    "passwd",
    "passphrase",
    "credential",
    "credentials",
    "authorization",
    "auth",
    "cookie",
    "cookies",
    "session",
    "signing",
    "private",
}

_SECRET_MARKERS: tuple[str, ...] = (
    "api_key",
    "apikey",
    "access_key",
    "private_key",
    "secret_key",
    "signing_key",
    "auth_token",
    "bearer",
)


def _is_secret_key(key: Any) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "_", str(key or "").lower()).strip("_")
    if not normalized:
        return False
    if any(marker in normalized for marker in _SECRET_MARKERS):
        return True
    for part in normalized.split("_"):
        if part in _SECRET_WORDS or part.rstrip("s") in _SECRET_WORDS:
            return True
    return False


def _is_empty_secret(value: Any) -> bool:
    return value is None or value == "" or value == [] or value == {}


def mask_config(config: Any) -> Any:
    """Recursively mask secret-looking values in a config structure."""
    if isinstance(config, dict):
        masked: dict[str, Any] = {}
        for key, value in config.items():
            if _is_secret_key(key) and not _is_empty_secret(value):
                masked[str(key)] = "***"
            else:
                masked[str(key)] = mask_config(value)
        return masked
    if isinstance(config, list):
        return [mask_config(item) for item in config]
    return config


def _loads_config(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return dict(raw)
    try:
        parsed = json.loads(str(raw or "{}"))
    except (json.JSONDecodeError, TypeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


class AssetImportService:
    """Import bookkeeping + parsing service on top of the deterministic Asset Graph."""

    def __init__(self, store: StateStore, asset_graph: AssetGraph | None = None) -> None:
        self.store = store
        self.asset_graph = asset_graph if asset_graph is not None else AssetGraph(store)
        self.ensure_schema()

    # -- schema ------------------------------------------------------------
    def ensure_schema(self) -> None:
        """Create the ``asset_sources``/``asset_import_runs`` tables idempotently."""
        with self.store.transaction() as conn:
            for statement in ASSET_IMPORT_SCHEMA_STATEMENTS:
                conn.execute(statement)

    # -- source CRUD -------------------------------------------------------
    @staticmethod
    def _row_to_source(row: dict[str, Any], public: bool = True) -> dict[str, Any]:
        config = _loads_config(row.get("config_json"))
        if public:
            config = mask_config(config)
        return {
            "source_id": str(row.get("source_id", "")),
            "kind": str(row.get("kind", "")),
            "name": str(row.get("name", "")),
            "config": config,
            "config_json": json.dumps(config, ensure_ascii=False, default=str),
            "enabled": bool(row.get("enabled", 1)),
            "last_sync": str(row.get("last_sync", "")),
            "created_at": str(row.get("created_at", "")),
            "updated_at": str(row.get("updated_at", "")),
        }

    def add_source(
        self,
        source_id: str = "",
        kind: str = "manual",
        name: str = "",
        config: dict[str, Any] | None = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        """Register a new import source; raises ``ValueError`` on duplicate id."""
        normalized_id = str(source_id or "").strip() or new_id("asrc")
        if self.store.fetchone(
            "SELECT source_id FROM asset_sources WHERE source_id = ?", (normalized_id,)
        ):
            raise ValueError(f"Asset source already exists: {normalized_id}")
        now = utc_now_iso()
        config_dict = dict(config or {})
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO asset_sources
                (source_id, kind, name, config_json, enabled, last_sync, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, '', ?, ?)
                """,
                (
                    normalized_id,
                    str(kind or "manual").strip() or "manual",
                    str(name or "").strip(),
                    json.dumps(config_dict, ensure_ascii=False, default=str),
                    1 if enabled else 0,
                    now,
                    now,
                ),
            )
        source = self.get_source(normalized_id, public=True)
        assert source is not None
        return source

    def get_source(self, source_id: str, public: bool = True) -> dict[str, Any] | None:
        row = self.store.fetchone(
            "SELECT * FROM asset_sources WHERE source_id = ?", (str(source_id or "").strip(),)
        )
        return self._row_to_source(row, public=public) if row else None

    def update_source(
        self,
        source_id: str,
        *,
        name: str | None = None,
        kind: str | None = None,
        config: dict[str, Any] | None = None,
        enabled: bool | None = None,
    ) -> dict[str, Any] | None:
        """Partially update a source; returns the masked record or ``None`` if absent."""
        normalized_id = str(source_id or "").strip()
        if self.get_source(normalized_id, public=False) is None:
            return None
        sets: list[str] = []
        params: list[Any] = []
        if name is not None:
            sets.append("name = ?")
            params.append(str(name).strip())
        if kind is not None:
            sets.append("kind = ?")
            params.append(str(kind).strip() or "manual")
        if config is not None:
            sets.append("config_json = ?")
            params.append(json.dumps(dict(config), ensure_ascii=False, default=str))
        if enabled is not None:
            sets.append("enabled = ?")
            params.append(1 if enabled else 0)
        if not sets:
            return self.get_source(normalized_id, public=True)
        sets.append("updated_at = ?")
        params.append(utc_now_iso())
        params.append(normalized_id)
        with self.store.transaction() as conn:
            conn.execute(f"UPDATE asset_sources SET {', '.join(sets)} WHERE source_id = ?", tuple(params))
        return self.get_source(normalized_id, public=True)

    def delete_source(self, source_id: str) -> bool:
        with self.store.transaction() as conn:
            cursor = conn.execute(
                "DELETE FROM asset_sources WHERE source_id = ?", (str(source_id or "").strip(),)
            )
            return int(cursor.rowcount or 0) > 0

    def list_sources(self, public: bool = True) -> list[dict[str, Any]]:
        rows = self.store.fetchall("SELECT * FROM asset_sources ORDER BY created_at ASC, rowid ASC")
        return [self._row_to_source(row, public=public) for row in rows]

    def _touch_source(self, source_id: str) -> None:
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE asset_sources SET last_sync = ?, updated_at = ? WHERE source_id = ?",
                (now, now, source_id),
            )

    # -- run bookkeeping ---------------------------------------------------
    def _create_run(self, kind: str, source_id: str = "") -> str:
        run_id = new_id("arun")
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO asset_import_runs
                (run_id, source_id, kind, status, imported, skipped, failed, error,
                 started_at, finished_at)
                VALUES (?, ?, ?, 'running', 0, 0, 0, '', ?, '')
                """,
                (run_id, str(source_id or ""), str(kind or ""), utc_now_iso()),
            )
        return run_id

    def _finish_run(
        self,
        run_id: str,
        status: str,
        imported: int = 0,
        skipped: int = 0,
        failed: int = 0,
        error: str = "",
    ) -> None:
        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE asset_import_runs
                SET status = ?, imported = ?, skipped = ?, failed = ?, error = ?, finished_at = ?
                WHERE run_id = ?
                """,
                (status, int(imported), int(skipped), int(failed), str(error), utc_now_iso(), run_id),
            )

    @staticmethod
    def _row_to_run(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "run_id": str(row.get("run_id", "")),
            "source_id": str(row.get("source_id", "")),
            "kind": str(row.get("kind", "")),
            "status": str(row.get("status", "")),
            "imported": int(row.get("imported", 0) or 0),
            "skipped": int(row.get("skipped", 0) or 0),
            "failed": int(row.get("failed", 0) or 0),
            "error": str(row.get("error", "")),
            "started_at": str(row.get("started_at", "")),
            "finished_at": str(row.get("finished_at", "")),
        }

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        row = self.store.fetchone(
            "SELECT * FROM asset_import_runs WHERE run_id = ?", (str(run_id or "").strip(),)
        )
        return self._row_to_run(row) if row else None

    def list_runs(self, limit: int = 50) -> list[dict[str, Any]]:
        bounded = max(1, min(int(limit or 50), 500))
        rows = self.store.fetchall(
            "SELECT * FROM asset_import_runs ORDER BY started_at DESC, rowid DESC LIMIT ?",
            (bounded,),
        )
        return [self._row_to_run(row) for row in rows]

    # -- text imports ------------------------------------------------------
    def import_text(
        self,
        text: str,
        fmt: str = "csv",
        task_id: str = "",
        source: str = "manual",
    ) -> dict[str, Any]:
        """Parse ``text`` and import it into the Asset Graph, recording one run."""
        normalized_fmt = (fmt or "csv").strip().lower()
        if normalized_fmt in ("jsonl", "ndjson"):
            normalized_fmt = "json"
        if normalized_fmt not in ("csv", "json"):
            run_id = self._create_run(kind=normalized_fmt or "unknown")
            error = f"Unsupported import format: {fmt!r} (expected 'csv' or 'json')"
            self._finish_run(run_id, "failed", error=error)
            return {
                "status": "failed",
                "run_id": run_id,
                "error": error,
                "imported": 0,
                "skipped": 0,
                "failed": 0,
                "errors": [],
                "asset_ids": [],
                "asset_graph_version": self.asset_graph.get_version(),
            }
        source_id = ""
        if source and self.store.fetchone(
            "SELECT source_id FROM asset_sources WHERE source_id = ?", (str(source),)
        ):
            source_id = str(source)
        run_id = self._create_run(kind=normalized_fmt, source_id=source_id)
        errors: list[dict[str, Any]] = []
        try:
            records = (
                parse_csv(text, errors=errors)
                if normalized_fmt == "csv"
                else parse_json(text, errors=errors)
            )
            observations = to_observations(records)
            skipped = max(0, len(records) - len(observations))
            if observations:
                batch = self.asset_graph.import_external_batch(
                    observations,
                    task_id=task_id or "global",
                    source_version=str(source or normalized_fmt),
                )
            else:
                batch = {
                    "imported_count": 0,
                    "asset_graph_version": self.asset_graph.get_version(),
                    "asset_ids": [],
                }
            self._finish_run(
                run_id,
                "completed",
                imported=len(observations),
                skipped=skipped,
                failed=len(errors),
            )
            if source_id:
                self._touch_source(source_id)
            return {
                "status": "completed",
                "run_id": run_id,
                "fmt": normalized_fmt,
                "source": str(source or ""),
                "task_id": task_id or "global",
                "imported": len(observations),
                "skipped": skipped,
                "failed": len(errors),
                "errors": errors[:50],
                "asset_ids": list(batch.get("asset_ids", [])),
                "asset_graph_version": int(batch.get("asset_graph_version", 0) or 0),
            }
        except Exception as exc:  # pragma: no cover - defensive boundary
            self._finish_run(run_id, "failed", failed=len(errors), error=str(exc))
            return {
                "status": "failed",
                "run_id": run_id,
                "error": str(exc),
                "imported": 0,
                "skipped": 0,
                "failed": len(errors),
                "errors": errors[:50],
                "asset_ids": [],
                "asset_graph_version": self.asset_graph.get_version(),
            }

    def import_file(self, path: str | Path, task_id: str = "", source: str = "") -> dict[str, Any]:
        """Import a local CSV/JSON file, recording one run (50MB cap enforced)."""
        file_path = Path(path)
        suffix = file_path.suffix.lower().lstrip(".")
        fmt = "json" if suffix in ("json", "jsonl", "ndjson") else ("csv" if suffix == "csv" else suffix)
        try:
            if not file_path.exists():
                raise ValueError(f"Asset import file does not exist: {file_path}")
            size = file_path.stat().st_size
            if size > MAX_IMPORT_BYTES:
                raise ValueError(
                    f"Asset import file {file_path.name} is {size} bytes which exceeds the "
                    f"{MAX_IMPORT_BYTES} byte cap."
                )
            if fmt not in ("csv", "json"):
                raise ValueError(
                    f"Unsupported asset import file extension {file_path.suffix!r}; "
                    "expected .csv or .json."
                )
            text = _decode_file_text(file_path)
        except Exception as exc:
            run_id = self._create_run(kind=fmt or "unknown")
            self._finish_run(run_id, "failed", error=str(exc))
            return {
                "status": "failed",
                "run_id": run_id,
                "path": str(file_path),
                "error": str(exc),
                "imported": 0,
                "skipped": 0,
                "failed": 0,
                "errors": [],
                "asset_ids": [],
                "asset_graph_version": self.asset_graph.get_version(),
            }
        result = self.import_text(
            text,
            fmt=fmt,
            task_id=task_id,
            source=source or fmt,
        )
        result["path"] = str(file_path)
        return result

    # -- ScopeSentry MCP synchronization ----------------------------------
    @staticmethod
    def _mcp_payload(payload: Any) -> Any:
        """Unwrap MCP ``content``/``structuredContent`` envelopes into plain JSON."""
        if isinstance(payload, list):
            blocks = [
                block
                for block in payload
                if isinstance(block, dict)
                and block.get("type") == "text"
                and isinstance(block.get("text"), str)
            ]
            if blocks and len(blocks) == len(payload):
                merged: dict[str, Any] = {}
                listed: list[Any] = []
                for block in blocks:
                    try:
                        parsed = json.loads(block["text"])
                    except json.JSONDecodeError:
                        continue
                    if isinstance(parsed, dict):
                        merged.update(parsed)
                    elif isinstance(parsed, list):
                        listed.extend(parsed)
                if listed:
                    merged.setdefault("items", []).extend(listed)
                if merged:
                    return merged
            return payload
        if not isinstance(payload, dict):
            return payload
        structured = payload.get("structuredContent")
        if isinstance(structured, (dict, list)):
            return structured
        content = payload.get("content")
        if isinstance(content, list):
            merged: dict[str, Any] = {}
            for block in content:
                text = block.get("text") if isinstance(block, dict) else None
                if not isinstance(text, str):
                    continue
                try:
                    parsed = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if isinstance(parsed, dict):
                    merged.update(parsed)
                elif isinstance(parsed, list):
                    merged.setdefault("items", []).extend(parsed)
            if merged:
                return merged
        result = payload.get("result")
        if isinstance(result, (dict, list)) and "content" not in payload:
            return result
        return payload

    @staticmethod
    def _extract_items(payload: Any, keys: tuple[str, ...] = _JSON_LIST_KEYS) -> list[Any]:
        if isinstance(payload, list):
            return payload
        if not isinstance(payload, dict):
            return []
        for key in keys:
            candidate = payload.get(key)
            if isinstance(candidate, list):
                return candidate
            if isinstance(candidate, dict):
                for nested_key in keys:
                    nested = candidate.get(nested_key)
                    if isinstance(nested, list):
                        return nested
        return []

    @staticmethod
    def _paging_info(payload: Any) -> dict[str, Any]:
        info: dict[str, Any] = {}
        containers = [payload] if isinstance(payload, dict) else []
        if isinstance(payload, dict):
            for key in ("data", "meta", "pagination", "page_info"):
                if isinstance(payload.get(key), dict):
                    containers.append(payload[key])
        for container in containers:
            for key in ("next_cursor", "next", "next_page_token", "cursor"):
                value = container.get(key)
                if isinstance(value, str) and value.strip():
                    info.setdefault("next_cursor", value.strip())
            for key in ("has_more", "has_next", "more"):
                if key in container:
                    info.setdefault("has_more", bool(container.get(key)))
            for key in ("total", "total_count", "count"):
                if key in container and isinstance(container.get(key), int):
                    info.setdefault("total", int(container.get(key)))
        return info

    def _scopesentry_pages(
        self,
        mcp_call: Callable[[str, dict[str, Any]], Any],
        project_id: str,
        limit: int,
        errors: list[dict[str, Any]],
        max_pages: int = 100,
    ):
        """Yield pages of raw ScopeSentry asset dicts (paging-tolerant generator)."""
        page_size = max(1, min(int(limit or 5000), 500))
        arguments: dict[str, Any] = {"limit": page_size}
        if project_id:
            arguments["project_id"] = project_id
        fetched = 0
        for _page in range(max_pages):
            try:
                response = self._mcp_payload(mcp_call("list_assets", dict(arguments)))
            except Exception as exc:
                _add_error(errors, f"list_assets failed: {exc}", project_id=project_id)
                return
            items = self._extract_items(response)
            if not items:
                return
            yield items
            fetched += len(items)
            if fetched >= limit:
                return
            paging = self._paging_info(response)
            next_cursor = paging.get("next_cursor")
            has_more = paging.get("has_more")
            total = paging.get("total")
            if total is not None and fetched >= total:
                return
            if next_cursor:
                arguments["cursor"] = next_cursor
                continue
            if has_more is False:
                return
            if has_more or len(items) >= page_size:
                arguments["offset"] = fetched
                continue
            return

    def _scopesentry_projects(
        self,
        mcp_call: Callable[[str, dict[str, Any]], Any],
        errors: list[dict[str, Any]],
        warnings: list[dict[str, Any]] | None = None,
    ) -> list[str]:
        try:
            response = self._mcp_payload(mcp_call("list_projects", {"limit": 500}))
        except Exception as exc:
            _add_error(warnings if warnings is not None else errors, f"list_projects failed: {exc}")
            return []
        project_ids: list[str] = []
        for item in self._extract_items(response, ("projects", "data", "results", "items", "records")):
            if isinstance(item, dict):
                for key in ("project_id", "id", "project", "uid", "name"):
                    candidate = item.get(key)
                    if isinstance(candidate, (str, int)) and str(candidate).strip():
                        project_ids.append(str(candidate).strip())
                        break
            elif isinstance(item, (str, int)) and str(item).strip():
                project_ids.append(str(item).strip())
        return project_ids

    @staticmethod
    def _scopesentry_record(item: dict[str, Any]) -> AssetRecord | None:
        """Map one ScopeSentry asset dict (host/subdomain/domain/ip/port/url...) to a record."""
        if not isinstance(item, dict):
            return None
        data = dict(item)
        for nested_key in ("asset", "host_info", "details"):
            nested = data.get(nested_key)
            if isinstance(nested, dict):
                data.pop(nested_key, None)
                data.update({k: v for k, v in nested.items() if v not in (None, "", [], {})})
                break
        declared = _first_scalar(data, _TYPE_KEYS)
        host = _first_scalar(data, ("host", "hostname", "fqdn", "subdomain", "domain"))
        ip = _first_scalar(data, ("ip", "ip_address", "address", "resolved_ip"))
        url = _first_scalar(data, ("url", "uri", "endpoint", "base_url"))
        fallback = _first_scalar(data, ("value", "name"))
        raw_port = data.get("port")
        port: int | None = None
        try:
            if raw_port is not None and str(raw_port).strip():
                port = int(str(raw_port).strip())
        except (TypeError, ValueError):
            port = None

        declared_key = re.sub(r"[\s\-]+", "_", declared.lower()).strip("_") if declared else ""
        asset_type = (
            _ASSET_TYPE_ALIASES[declared_key]
            if declared_key in _ASSET_TYPE_ALIASES
            else infer_asset_type(url or host or ip or "")
        )
        if asset_type == "subdomain" and host:
            labels = [part for part in host.strip(".").split(".") if part]
            if len(labels) == 2:
                asset_type = "root_domain"

        value = ""
        if asset_type == "app":
            value = url or host or ip or fallback
        elif asset_type == "endpoint":
            value = url or host or ip or fallback
        elif asset_type == "ip":
            value = ip or host or fallback
        elif asset_type == "service":
            if host and port is not None:
                value = f"{host}:{port}"
            elif ip and port is not None:
                value = f"{ip}:{port}"
            else:
                value = url or host or ip or fallback
        else:  # root_domain / subdomain
            value = host or ip or fallback
        value = str(value or "").strip()
        if not value:
            return None

        attrs: dict[str, Any] = {}
        for key in _ATTR_KEYS:
            container = data.get(key)
            if isinstance(container, dict):
                for attr_key, attr_value in container.items():
                    attrs.setdefault(str(attr_key), attr_value)
        for key in _TECH_KEYS:
            if data.get(key) not in (None, "", [], {}):
                attrs.setdefault("technologies", _coerce_list(data[key]))
        for key in ("status", "title", "url", "port", "project_id", "project", "company_id", "tags", "description"):
            if data.get(key) not in (None, "", [], {}):
                attrs.setdefault(key, data[key])
        if port is not None:
            attrs["port"] = port
        if declared_key and declared_key not in CANONICAL_ASSET_TYPES:
            attrs.setdefault("declared_type", declared_key)
        owner = _first_scalar(data, _OWNER_KEYS)
        return _build_record(
            value=value,
            raw_type=asset_type,
            owner=owner,
            attrs=attrs,
            source="scopesentry",
        )

    def sync_scopesentry(
        self,
        mcp_call: Callable[[str, dict[str, Any]], Any],
        project_id: str = "",
        types: list[str] | None = None,
        limit: int = 5000,
    ) -> dict[str, Any]:
        """Sync assets from a ScopeSentry MCP endpoint through ``mcp_call``.

        ``mcp_call(tool_name, arguments)`` is supplied by the caller (MCP layer).
        ``list_assets`` is paged when the server advertises a cursor/offset;
        when ``project_id`` is empty ``list_projects`` is used to enumerate
        projects first.  At most ``limit`` (hard cap 5000) assets are imported
        per asset type.  The mapped records go through the regular import path
        so dedupe/versioning/audit stay deterministic.
        """
        cap = max(1, min(int(limit or 5000), 5000))
        type_filter = {
            normalize_asset_type(item) for item in (types or []) if str(item or "").strip()
        }
        run_id = self._create_run(kind="scopesentry", source_id="scopesentry")
        errors: list[dict[str, Any]] = []
        warnings: list[dict[str, Any]] = []
        projects: list[str] = []
        records: list[AssetRecord] = []
        per_type: dict[str, int] = {}
        seen: set[tuple[str, str]] = set()
        fetched = 0
        try:
            if project_id:
                projects = [str(project_id).strip()]
            else:
                projects = self._scopesentry_projects(mcp_call, errors, warnings)
            target_projects = projects or [""]
            for pid in target_projects:
                for page in self._scopesentry_pages(mcp_call, pid, cap, errors):
                    fetched += len(page)
                    for item in page:
                        record = self._scopesentry_record(item)
                        if record is None:
                            _add_error(errors, "Unmappable ScopeSentry asset entry", project_id=pid)
                            continue
                        if type_filter and record.asset_type not in type_filter:
                            continue
                        if per_type.get(record.asset_type, 0) >= cap:
                            continue
                        dedupe = (record.asset_type, record.value.strip().lower())
                        if dedupe in seen:
                            continue
                        seen.add(dedupe)
                        per_type[record.asset_type] = per_type.get(record.asset_type, 0) + 1
                        records.append(record)
            observations = to_observations(records)
            skipped = max(0, len(records) - len(observations))
            if observations:
                batch = self.asset_graph.import_external_batch(
                    observations,
                    task_id="global",
                    source_version="scopesentry",
                )
            else:
                batch = {
                    "asset_graph_version": self.asset_graph.get_version(),
                    "asset_ids": [],
                }
            self._finish_run(
                run_id,
                "completed",
                imported=len(observations),
                skipped=skipped,
                failed=len(errors),
            )
            if self.get_source("scopesentry", public=False) is not None:
                self._touch_source("scopesentry")
            return {
                "status": "completed",
                "run_id": run_id,
                "source": "scopesentry",
                "fetched": fetched,
                "imported": len(observations),
                "skipped": skipped,
                "failed": len(errors),
                "by_type": dict(per_type),
                "projects": projects,
                "errors": errors[:50],
                "warnings": warnings[:20],
                "asset_ids": list(batch.get("asset_ids", [])),
                "asset_graph_version": int(batch.get("asset_graph_version", 0) or 0),
            }
        except Exception as exc:  # pragma: no cover - defensive boundary
            self._finish_run(run_id, "failed", failed=len(errors), error=str(exc))
            return {
                "status": "failed",
                "run_id": run_id,
                "source": "scopesentry",
                "fetched": fetched,
                "imported": 0,
                "skipped": 0,
                "failed": len(errors),
                "by_type": dict(per_type),
                "projects": projects,
                "errors": errors[:50] + [{"error": str(exc)}],
                "warnings": warnings[:20],
                "asset_ids": [],
                "asset_graph_version": self.asset_graph.get_version(),
            }
