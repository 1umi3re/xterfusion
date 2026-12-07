"""Output parsing / summarisation for external tool adapters."""

from __future__ import annotations

import json
import re
from typing import Any

from xterfusion.toolpacks.schema import AdapterSpec


MAX_RETURN_CHARS = 120_000


def _cap(text: str, limit: int = MAX_RETURN_CHARS) -> str:
    if len(text) <= limit:
        return text
    head = text[: limit // 2]
    tail = text[-(limit // 2) :]
    return f"{head}\n... [truncated {len(text) - limit} chars] ...\n{tail}"


def _first_json(stdout: str) -> Any:
    text = stdout.strip()
    if not text:
        return None
    candidates = [text]
    for open_ch, close_ch in (("{", "}"), ("[", "]")):
        start = text.find(open_ch)
        end = text.rfind(close_ch)
        if start != -1 and end > start:
            candidates.append(text[start : end + 1])
    for candidate in candidates:
        try:
            return json.loads(candidate)
        except (ValueError, TypeError):
            continue
    return None


def parse_output(
    spec: AdapterSpec,
    stdout: str,
    stderr: str,
    exit_code: int,
) -> dict[str, Any]:
    """Return a bounded structured summary suitable for agent consumption/evidence."""
    out_text = stdout or ""
    err_text = stderr or ""
    parse_budget = int(spec.output.max_parse_bytes)
    parse_text = out_text[:parse_budget]
    summary_lines = max(1, int(spec.output.summary_lines))

    result: dict[str, Any] = {
        "tool": spec.name,
        "exit_code": int(exit_code),
        "stdout_chars": len(out_text),
        "stderr_chars": len(err_text),
        "output_format": spec.output.format,
    }

    if spec.output.format == "json":
        parsed = _first_json(parse_text)
        if parsed is not None:
            result["data"] = parsed
        else:
            result["data"] = None
            result["parse_note"] = "stdout is not valid JSON; falling back to text summary"
    elif spec.output.format == "jsonl":
        rows: list[Any] = []
        bad = 0
        for line in parse_text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except ValueError:
                bad += 1
                if len(rows) < 5:
                    rows.append({"_unparsed": line[:500]})
            if len(rows) >= 5000:
                result["parse_note"] = "jsonl rows truncated at 5000"
                break
        result["data"] = rows
        if bad:
            result["unparsed_lines"] = bad

    non_empty = [line for line in out_text.splitlines() if line.strip()]
    if "data" not in result:
        result["summary"] = "\n".join(non_empty[:summary_lines])
    if len(non_empty) > summary_lines:
        result["summary_truncated"] = True
        result["total_lines"] = len(non_empty)

    if err_text.strip():
        err_lines = [line for line in err_text.splitlines() if line.strip()]
        result["stderr_summary"] = "\n".join(err_lines[:summary_lines])

    error_hits: list[str] = []
    haystack = f"{parse_text}\n{err_text}"
    for pattern in spec.output.error_patterns:
        try:
            if re.search(pattern, haystack):
                error_hits.append(pattern)
        except re.error:
            continue
    if error_hits:
        result["error_patterns_matched"] = error_hits
    result["ok"] = int(exit_code) == 0 and not error_hits
    if int(exit_code) != 0:
        result["error"] = f"adapter exited with code {int(exit_code)}"
    elif error_hits:
        result["error"] = f"adapter output matched error patterns: {error_hits}"

    raw = _cap(out_text)
    result["stdout"] = raw
    if err_text.strip():
        result["stderr"] = _cap(err_text)
    return result
