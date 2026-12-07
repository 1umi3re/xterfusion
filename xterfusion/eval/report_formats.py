"""Deterministic finding report exporters: CSV, SARIF 2.1.0, Markdown, and JSON.

The helpers in this module are pure functions over plain finding dicts (the
shape produced by :func:`collect_findings_payload`).  They are stdlib-only,
perform no I/O, and never embed wall-clock timestamps, so identical input always
yields byte-identical output.

"Finding dict" input shape (all keys optional; extra keys are ignored)::

    {
        "id": "fin_...",             # aliases: node_id, finding_id
        "title": "...",
        "summary": "...",
        "severity": "critical",      # critical/high/medium/low/info (+aliases)
        "vulnclass": "sqli",         # alias: vuln_class, vulnerability_class, category
        "status": "verified",
        "confidence": 0.92,          # falls back to payload/evidence confidence
        "assets": ["asset_..."],
        "evidence_hashes": ["<sha256>"],
        "url": "https://...",        # SARIF physicalLocation when present
        "payload": {...},            # nested values are accepted as fallbacks
    }

SARIF output follows 2.1.0: ``runs[0].tool.driver.rules`` are de-duplicated by
vuln class, each result carries a stable ``partialFingerprints`` entry so
re-imports update instead of duplicating, and ``critical``/``high`` map to
``error``, ``medium`` to ``warning``, ``low``/``info`` to ``note``.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import re
from collections.abc import Iterable, Mapping
from typing import Any

from xterfusion.models import ExplorationNodeType, NodeStatus


#: Stable CSV column order (the first row of every export).
CSV_HEADERS: tuple[str, ...] = (
    "id",
    "title",
    "severity",
    "vulnclass",
    "status",
    "confidence",
    "assets",
    "evidence_hashes",
    "summary",
)

#: Versioned schema identifier for :func:`findings_to_json` documents.
FINDINGS_JSON_SCHEMA = "xterfusion.findings.v1"

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
SARIF_FINGERPRINT_KEY = "xterfusionFinding/v1"

#: Mapping from XterFusion severity to SARIF result level.
SEVERITY_TO_SARIF_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}
_DEFAULT_SARIF_LEVEL = "warning"

_SEVERITY_ALIASES: dict[str, str] = {
    "critical": "critical",
    "crit": "critical",
    "severe": "high",
    "high": "high",
    "medium": "medium",
    "moderate": "medium",
    "med": "medium",
    "low": "low",
    "minor": "low",
    "info": "info",
    "informational": "info",
    "none": "info",
    "negligible": "low",
}

MAX_ID_CHARS = 256
MAX_TITLE_CHARS = 300
MAX_SUMMARY_CHARS = 2000
MAX_URL_CHARS = 2048
MAX_LIST_ITEMS = 100
MAX_LIST_ITEM_CHARS = 500
MAX_CONFIDENCE_DECIMALS = 4
_MAX_BOUNDED_DEPTH = 4
_MAX_BOUNDED_DICT_KEYS = 50


# ---------------------------------------------------------------------------
# Normalization helpers
# ---------------------------------------------------------------------------


def _text(value: Any, limit: int = MAX_SUMMARY_CHARS) -> str:
    """Return a deterministic, length-bounded string for ``value`` (never raises)."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    try:
        text = value if isinstance(value, str) else str(value)
    except Exception:  # pragma: no cover - defensive against hostile __str__
        return ""
    return text[: max(0, int(limit))]


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _first(mapping: Mapping[str, Any], keys: Iterable[str], default: Any = None) -> Any:
    """Return the first present, non-None value among ``keys``."""
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return default


def _normalize_severity(value: Any) -> str:
    """Canonicalize severity spellings to critical/high/medium/low/info (or '')."""
    text = _text(value, 64).strip().lower()
    return _SEVERITY_ALIASES.get(text, text)


def severity_to_sarif_level(severity: Any) -> str:
    """Map a severity string to a SARIF result level (unknown -> ``warning``)."""
    return SEVERITY_TO_SARIF_LEVEL.get(_normalize_severity(severity), _DEFAULT_SARIF_LEVEL)


def _coerce_confidence(value: Any) -> float | str:
    """Return confidence as a bounded float in [0, 1], or '' when not numeric."""
    if value is None or isinstance(value, bool):
        return ""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return ""
    if not math.isfinite(number):
        return ""
    return round(min(1.0, max(0.0, number)), MAX_CONFIDENCE_DECIMALS)


def _format_confidence(value: float | str) -> str:
    return f"{value:g}" if isinstance(value, float) else ""


def _string_list(value: Any, limit: int = MAX_LIST_ITEMS) -> list[str]:
    """Normalize an arbitrary value into a bounded, de-duplicated list of strings."""
    if value is None:
        return []
    if isinstance(value, Mapping):
        raw_items: Iterable[Any] = sorted((str(key) for key in value), key=str)
    elif isinstance(value, (set, frozenset)):
        raw_items = sorted(value, key=lambda item: (type(item).__name__, str(item)))
    elif isinstance(value, (str, bytes)):
        raw_items = [value]
    elif isinstance(value, Iterable):
        raw_items = value
    else:
        raw_items = [value]
    items: list[str] = []
    for item in raw_items:
        if len(items) >= max(0, int(limit)):
            break
        text = _text(item, MAX_LIST_ITEM_CHARS).strip()
        if text and text not in items:
            items.append(text)
    return items


def _bounded_json(value: Any, depth: int = 0) -> Any:
    """Return a deterministic, JSON-safe and size-bounded copy of ``value``."""
    if depth > _MAX_BOUNDED_DEPTH:
        return _text(value, MAX_LIST_ITEM_CHARS)
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else _text(value, 64)
    if isinstance(value, bytes):
        return _text(value.decode("utf-8", errors="replace"), MAX_LIST_ITEM_CHARS)
    if isinstance(value, str):
        return _text(value, MAX_LIST_ITEM_CHARS)
    if isinstance(value, Mapping):
        pairs = sorted(((str(key), item) for key, item in value.items()), key=lambda pair: pair[0])
        return {
            key: _bounded_json(item, depth + 1)
            for key, item in pairs[:_MAX_BOUNDED_DICT_KEYS]
        }
    if isinstance(value, (set, frozenset)):
        ordered = sorted(value, key=lambda item: (type(item).__name__, str(item)))
        return [_bounded_json(item, depth + 1) for item in ordered[:MAX_LIST_ITEMS]]
    if isinstance(value, (list, tuple)):
        return [_bounded_json(item, depth + 1) for item in list(value)[:MAX_LIST_ITEMS]]
    return _text(value, MAX_LIST_ITEM_CHARS)


def _normalize_task(task: Any) -> dict[str, Any] | None:
    """Bound an optional task metadata mapping for embedding in a report."""
    if task is None:
        return None
    bounded = _bounded_json(task)
    if isinstance(bounded, Mapping):
        return dict(bounded) if bounded else None
    text = _text(bounded, MAX_SUMMARY_CHARS).strip()
    return {"value": text} if text else None


def _vulnclass(payload: Mapping[str, Any]) -> str:
    for key in ("vulnclass", "vuln_class", "vulnerability_class", "category", "cwe", "rule_id"):
        value = payload.get(key)
        if value not in (None, ""):
            return _text(value, MAX_LIST_ITEM_CHARS).strip()
    return ""


def _finding_url(finding: Mapping[str, Any], payload: Mapping[str, Any]) -> str:
    url = _first(finding, ("url",)) or _first(payload, ("url", "target_url"))
    return _text(url, MAX_URL_CHARS).strip()


def _normalize_finding(finding: Any) -> dict[str, Any]:
    """Coerce a loosely typed finding dict into the canonical report row shape."""
    raw = _mapping(finding)
    payload = _mapping(raw.get("payload"))
    evidence = _mapping(raw.get("evidence"))

    finding_id = _first(raw, ("id", "node_id", "finding_id"))
    if finding_id is None:
        finding_id = _first(payload, ("id", "node_id", "finding_id"))
    title = _first(raw, ("title", "name")) or _first(payload, ("title", "name"))
    summary = _first(raw, ("summary", "description")) or _first(payload, ("summary", "description"))
    vulnclass = _first(
        raw, ("vulnclass", "vuln_class", "vulnerability_class", "category", "rule_id")
    )
    if vulnclass in (None, ""):
        vulnclass = _vulnclass(payload)

    confidence_raw = _first(raw, ("confidence",))
    if confidence_raw is None:
        confidence_raw = _first(payload, ("confidence",))
    if confidence_raw is None:
        confidence_raw = evidence.get("confidence")

    evidence_hashes = raw.get("evidence_hashes")
    if evidence_hashes is None:
        evidence_hashes = payload.get("evidence_hashes")
    if evidence_hashes is None:
        evidence_hashes = evidence.get("evidence_hashes")

    assets = raw.get("assets")
    if assets is None:
        assets = payload.get("assets")
    if assets is None:
        assets = payload.get("asset_ids")

    status = _first(raw, ("status",))
    if status is None:
        status = _first(payload, ("status",))

    severity_source = _first(raw, ("severity",))
    if severity_source is None:
        severity_source = _first(payload, ("severity", "cvss_severity", "risk", "risk_level"))

    return {
        "id": _text(finding_id, MAX_ID_CHARS).strip(),
        "title": _text(title, MAX_TITLE_CHARS).strip(),
        "severity": _normalize_severity(severity_source),
        "vulnclass": _text(vulnclass, MAX_LIST_ITEM_CHARS).strip(),
        "status": _text(status, 64).strip(),
        "confidence": _coerce_confidence(confidence_raw),
        "assets": _string_list(assets),
        "evidence_hashes": _string_list(evidence_hashes),
        "url": _finding_url(raw, payload),
        "summary": _text(summary, MAX_SUMMARY_CHARS).strip(),
    }


# ---------------------------------------------------------------------------
# Exploration-graph collection
# ---------------------------------------------------------------------------


def _status_filter(statuses: Any) -> set[str] | None:
    """Normalize the optional ``statuses`` filter to a set of status values."""
    if statuses is None:
        return None
    if isinstance(statuses, (str, NodeStatus)):
        statuses = (statuses,)
    try:
        items = list(statuses)
    except TypeError:
        return None
    wanted: set[str] = set()
    for item in items:
        if isinstance(item, NodeStatus):
            wanted.add(item.value)
        else:
            text = _text(item, 64).strip().lower()
            if text:
                wanted.add(text)
    return wanted or None


def collect_findings_payload(
    exploration_graph: Any,
    task_id: str,
    statuses: Iterable[NodeStatus | str] | NodeStatus | str | None = None,
) -> list[dict[str, Any]]:
    """Map a task's exploration FINDING nodes to plain, bounded report dicts.

    Ordering follows the graph's deterministic ``list_nodes`` order (creation
    order).  ``statuses`` optionally restricts the export to the given
    :class:`NodeStatus` values (enums or string values).
    """
    wanted = _status_filter(statuses)
    nodes = exploration_graph.list_nodes(str(task_id), node_type=ExplorationNodeType.FINDING)
    payloads: list[dict[str, Any]] = []
    for node in nodes:
        node_status = node.status.value
        if wanted is not None and node_status not in wanted:
            continue
        payload = _mapping(node.payload)
        evidence = node.evidence
        evidence_hashes = list(evidence.evidence_hashes) if evidence is not None else []
        if not evidence_hashes:
            evidence_hashes = payload.get("evidence_hashes") or []

        try:
            anchor_asset_ids = [
                _text(asset_id, MAX_LIST_ITEM_CHARS).strip()
                for asset_id in exploration_graph.get_node_anchor_asset_ids(node.node_id)
            ]
        except Exception:  # pragma: no cover - a graph read must never break an export
            anchor_asset_ids = []
        assets = _string_list(anchor_asset_ids + _string_list(
            payload.get("assets") if payload.get("assets") is not None else payload.get("asset_ids")
        ))

        confidence = _coerce_confidence(payload.get("confidence"))
        if confidence == "" and evidence is not None:
            confidence = _coerce_confidence(evidence.confidence)

        payloads.append(
            {
                "id": _text(node.node_id, MAX_ID_CHARS),
                "title": _text(node.title, MAX_TITLE_CHARS),
                "summary": _text(node.summary, MAX_SUMMARY_CHARS),
                "status": node_status,
                "severity": _normalize_severity(
                    _first(payload, ("severity", "cvss_severity", "risk", "risk_level"))
                ),
                "vulnclass": _vulnclass(payload),
                "confidence": confidence,
                "assets": assets,
                "evidence_hashes": _string_list(evidence_hashes),
                "url": _text(_first(payload, ("url", "target_url")), MAX_URL_CHARS).strip(),
            }
        )
    return payloads


# ---------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------


def findings_to_csv(findings: list[dict[str, Any]]) -> str:
    """Render findings as deterministic UTF-8 CSV with a stable header row.

    Rows follow the input order; fields are formatted by the CSV writer, so
    commas, quotes, and newlines inside titles/summaries round-trip cleanly
    through :func:`csv.reader`.  ``assets``/``evidence_hashes`` are joined with
    ``;``.
    """
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_HEADERS)
    for finding in findings or []:
        view = _normalize_finding(finding)
        writer.writerow(
            (
                view["id"],
                view["title"],
                view["severity"],
                view["vulnclass"],
                view["status"],
                _format_confidence(view["confidence"]),
                ";".join(view["assets"]),
                ";".join(view["evidence_hashes"]),
                view["summary"],
            )
        )
    return buffer.getvalue()


# ---------------------------------------------------------------------------
# SARIF 2.1.0
# ---------------------------------------------------------------------------


def _sarif_rule_id(finding: Mapping[str, Any]) -> str:
    base = (
        _text(finding.get("vulnclass"), 120).strip()
        or _text(finding.get("title"), 120).strip()
        or _text(finding.get("id"), 120).strip()
        or "unknown"
    )
    slug = re.sub(r"[^a-z0-9]+", "-", base.lower()).strip("-")
    return slug[:120] or "xterfusion-finding"


def _sarif_message(finding: Mapping[str, Any]) -> str:
    title = _text(finding.get("title"), MAX_TITLE_CHARS).strip()
    summary = _text(finding.get("summary"), MAX_SUMMARY_CHARS).strip()
    if title and summary and summary != title:
        message = f"{title}: {summary}"
    else:
        message = title or summary
    return _text(message or "XterFusion finding", MAX_SUMMARY_CHARS)


def _finding_fingerprint(finding: Mapping[str, Any]) -> str:
    """Stable content fingerprint so SARIF consumers correlate re-exported findings."""
    material = json.dumps(
        {
            "id": finding.get("id", ""),
            "title": finding.get("title", ""),
            "severity": finding.get("severity", ""),
            "vulnclass": finding.get("vulnclass", ""),
            "url": finding.get("url", ""),
            "evidence_hashes": list(finding.get("evidence_hashes") or []),
        },
        ensure_ascii=False,
        sort_keys=True,
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _sarif_result_properties(finding: Mapping[str, Any]) -> dict[str, Any]:
    properties: dict[str, Any] = {
        "findingId": finding.get("id", ""),
        "severity": finding.get("severity", ""),
        "vulnclass": finding.get("vulnclass", ""),
        "status": finding.get("status", ""),
        "assets": list(finding.get("assets") or []),
        "evidenceHashes": list(finding.get("evidence_hashes") or []),
    }
    confidence = finding.get("confidence")
    if isinstance(confidence, float):
        properties["confidence"] = confidence
    return properties


def findings_to_sarif(
    findings: list[dict[str, Any]],
    *,
    task: Any = None,
    tool_name: str = "XterFusion",
) -> dict[str, Any]:
    """Render findings as a SARIF 2.1.0 log document.

    Rules are de-duplicated by normalized vulnerability class; results carry
    ``partialFingerprints`` (stable across exports) and ``properties`` (finding
    id, severity, status, assets, evidence hashes).  A ``physicalLocation`` with
    the finding URL is emitted when the finding exposes a URL either at the top
    level or in its payload.
    """
    normalized = [_normalize_finding(finding) for finding in findings or []]
    task_view = _normalize_task(task)
    rules: list[dict[str, Any]] = []
    rule_index: dict[str, int] = {}
    results: list[dict[str, Any]] = []
    for finding in normalized:
        rule_id = _sarif_rule_id(finding)
        if rule_id not in rule_index:
            rule_index[rule_id] = len(rules)
            short_description = _text(
                finding["vulnclass"] or finding["title"] or "XterFusion finding",
                MAX_TITLE_CHARS,
            ).strip() or "XterFusion finding"
            rules.append(
                {
                    "id": rule_id,
                    "name": rule_id,
                    "shortDescription": {"text": short_description},
                }
            )
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "ruleIndex": rule_index[rule_id],
            "level": severity_to_sarif_level(finding["severity"]),
            "message": {"text": _sarif_message(finding)},
            "partialFingerprints": {SARIF_FINGERPRINT_KEY: _finding_fingerprint(finding)},
            "properties": _sarif_result_properties(finding),
        }
        if finding["url"]:
            result["locations"] = [
                {"physicalLocation": {"artifactLocation": {"uri": finding["url"]}}}
            ]
        results.append(result)

    driver: dict[str, Any] = {
        "name": _text(tool_name, 200).strip() or "XterFusion",
        "rules": rules,
    }
    run: dict[str, Any] = {"tool": {"driver": driver}, "results": results}
    if task_view is not None:
        run["properties"] = {"task": task_view}
    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [run],
    }


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------


def _md_inline(value: Any) -> str:
    """Render a value as one inline Markdown cell (pipes/newlines neutralized)."""
    return (
        _text(value, MAX_TITLE_CHARS)
        .replace("|", "\\|")
        .replace("\r\n", " ")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _markdown_severity_summary(normalized: list[dict[str, Any]]) -> str:
    counts: dict[str, int] = {}
    for finding in normalized:
        key = finding["severity"] or "unknown"
        counts[key] = counts.get(key, 0) + 1
    known = ["critical", "high", "medium", "low", "info"]
    ordered = [key for key in known if key in counts]
    ordered.extend(sorted(key for key in counts if key not in known))
    return ", ".join(f"{key}={counts[key]}" for key in ordered)


def findings_to_markdown(findings: list[dict[str, Any]], *, task: Any = None) -> str:
    """Render findings as a deterministic Markdown findings report."""
    normalized = [_normalize_finding(finding) for finding in findings or []]
    task_view = _normalize_task(task)
    lines: list[str] = ["# XterFusion Findings Report", ""]
    if task_view is not None:
        lines.extend(["## Task", ""])
        for key in sorted(task_view):
            value = task_view[key]
            if isinstance(value, (Mapping, list)):
                rendered = json.dumps(value, ensure_ascii=False, sort_keys=True)
            else:
                rendered = _md_inline(value)
            lines.append(f"- **{_md_inline(key)}:** {rendered}")
        lines.append("")

    lines.append(f"**Total findings:** {len(normalized)}")
    if normalized:
        lines.append(f"- **Severity distribution:** {_markdown_severity_summary(normalized)}")
    lines.append("")

    if not normalized:
        lines.extend(["_No findings were recorded for this task._", ""])
        return "\n".join(lines)

    lines.extend(
        [
            "| # | Severity | Status | Title | Assets | Evidence |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for index, finding in enumerate(normalized, start=1):
        assets = ", ".join(finding["assets"]) or "—"
        evidence = ", ".join(hash_[:16] for hash_ in finding["evidence_hashes"]) or "—"
        lines.append(
            "| {index} | {severity} | {status} | {title} | {assets} | {evidence} |".format(
                index=index,
                severity=_md_inline(finding["severity"] or "—"),
                status=_md_inline(finding["status"] or "—"),
                title=_md_inline(finding["title"] or finding["id"] or "Untitled finding"),
                assets=_md_inline(assets),
                evidence=_md_inline(evidence),
            )
        )
    lines.extend(["", "## Findings", ""])
    for index, finding in enumerate(normalized, start=1):
        heading = f"### {index}. " + (
            f"[{finding['severity'].upper()}] " if finding["severity"] else ""
        ) + (finding["title"] or finding["id"] or "Untitled finding")
        lines.extend([heading, ""])
        meta: list[str] = []
        if finding["status"]:
            meta.append(f"Status: `{_md_inline(finding['status'])}`")
        if finding["vulnclass"]:
            meta.append(f"Vulnerability class: `{_md_inline(finding['vulnclass'])}`")
        if isinstance(finding["confidence"], float):
            meta.append(f"Confidence: {_format_confidence(finding['confidence'])}")
        if finding["id"]:
            meta.append(f"ID: `{_md_inline(finding['id'])}`")
        if meta:
            lines.append("- " + " · ".join(meta))
        if finding["assets"]:
            lines.append("- Assets: " + ", ".join(f"`{_md_inline(asset)}`" for asset in finding["assets"]))
        if finding["evidence_hashes"]:
            lines.append(
                "- Evidence (SHA-256): "
                + ", ".join(f"`{_md_inline(hash_)}`" for hash_ in finding["evidence_hashes"])
            )
        if finding["url"]:
            lines.append(f"- URL: {_md_inline(finding['url'])}")
        lines.extend(["", finding["summary"] or "_No summary provided._", ""])
    return "\n".join(lines).rstrip("\n") + "\n"


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------


def findings_to_json(findings: list[dict[str, Any]], *, task: Any = None) -> str:
    """Render findings as a deterministic, pretty-printed JSON document.

    The document is ``{schema, task, count, findings}`` with keys sorted, so
    byte-for-byte comparisons are safe for caching and deduplication.
    """
    normalized = [_normalize_finding(finding) for finding in findings or []]
    document = {
        "schema": FINDINGS_JSON_SCHEMA,
        "task": _normalize_task(task),
        "count": len(normalized),
        "findings": normalized,
    }
    return json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2) + "\n"


__all__ = [
    "CSV_HEADERS",
    "FINDINGS_JSON_SCHEMA",
    "SARIF_FINGERPRINT_KEY",
    "SARIF_SCHEMA_URI",
    "SARIF_VERSION",
    "SEVERITY_TO_SARIF_LEVEL",
    "collect_findings_payload",
    "findings_to_csv",
    "findings_to_json",
    "findings_to_markdown",
    "findings_to_sarif",
    "severity_to_sarif_level",
]
