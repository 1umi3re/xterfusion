"""Minimal, dependency-free YAML subset parser.

Supports exactly the shapes used by XterFusion skill packages and role templates:

* top-level and nested mappings (2-space indentation)
* scalar values (plain, single/double quoted), booleans, integers, floats, null
* block scalars (``|``, ``|-``, ``>``, ``>-``)
* sequences of scalars or mappings (``- item`` / ``- key: value``)
* inline flow lists (``[a, b, c]``)
* full-line comments

It is intentionally not a general YAML implementation: anchors, aliases, multi-document
streams, tags, merge keys and complex flow maps are rejected rather than mis-parsed.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any


class YAMLParseError(ValueError):
    """Raised when the input is not within the supported YAML subset."""


_TRUE = {"true", "yes", "on"}
_FALSE = {"false", "no", "off"}
_NULL = {"null", "~", ""}


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _ignorable(line: str) -> bool:
    stripped = line.strip()
    return not stripped or stripped.startswith("#")


def _strip_comment(text: str) -> str:
    """Strip a full-line or trailing `` #`` comment outside quotes."""
    quote = ""
    for index, char in enumerate(text):
        if quote:
            if char == quote:
                quote = ""
            continue
        if char in ('"', "'"):
            quote = char
            continue
        if char == "#" and (index == 0 or text[index - 1] in " \t"):
            return text[:index].rstrip()
    return text.rstrip()


def _scalar(raw: str) -> Any:
    text = raw.strip()
    if not text:
        return None
    if text in ("{}", "[]"):
        return {} if text == "{}" else []
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_scalar(part) for part in _split_flow(inner)]
    if (text.startswith('"') and text.endswith('"') and len(text) >= 2) or (
        text.startswith("'") and text.endswith("'") and len(text) >= 2
    ):
        return _unquote(text)
    lowered = text.lower()
    if lowered in _TRUE:
        return True
    if lowered in _FALSE:
        return False
    if lowered in _NULL:
        return None
    try:
        if text.lstrip("-").isdigit():
            return int(text)
        return float(text)
    except ValueError:
        return text


def _unquote(text: str) -> str:
    quote = text[0]
    body = text[1:-1]
    if quote == "'":
        return body.replace("''", "'")
    out: list[str] = []
    escaped = False
    for char in body:
        if escaped:
            out.append({"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}.get(char, char))
            escaped = False
        elif char == "\\":
            escaped = True
        else:
            out.append(char)
    return "".join(out)


def _split_flow(text: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    quote = ""
    depth = 0
    for char in text:
        if quote:
            current.append(char)
            if char == quote:
                quote = ""
            continue
        if char in ('"', "'"):
            quote = char
            current.append(char)
            continue
        if char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
        if char == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
            continue
        current.append(char)
    if current:
        parts.append("".join(current).strip())
    return [p for p in parts if p]


def _block_scalar(
    lines: list[str], start: int, parent_indent: int, style: str
) -> tuple[str, int]:
    """Consume a block scalar starting at ``start``; return (value, next_index)."""
    collected: list[str] = []
    index = start
    block_indent: int | None = None
    while index < len(lines):
        line = lines[index]
        if not line.strip():
            collected.append("")
            index += 1
            continue
        indent = _indent_of(line)
        if indent <= parent_indent:
            break
        if block_indent is None:
            block_indent = indent
        if indent < block_indent:
            break
        collected.append(line[block_indent:])
        index += 1
    # Trim trailing blank lines introduced by the boundary.
    while collected and collected[-1] == "":
        collected.pop()
    if style.startswith(">"):
        paragraphs: list[str] = []
        current: list[str] = []
        for line in collected:
            if line == "":
                paragraphs.append(" ".join(current).strip())
                current = []
            else:
                current.append(line.strip())
        if current:
            paragraphs.append(" ".join(current).strip())
        value = "\n".join(p for p in paragraphs if p != "")
        if style.endswith("-"):
            value = value.rstrip()
        else:
            value = value + "\n" if value else value
    else:
        value = "\n".join(collected)
        if not style.endswith("-"):
            value += "\n" if value else ""
    return value, index


def _key_value(line: str) -> tuple[str, str]:
    text = line.strip()
    quote = ""
    for index, char in enumerate(text):
        if quote:
            if char == quote:
                quote = ""
            continue
        if char in ('"', "'"):
            quote = char
            continue
        if char == ":" and (index + 1 == len(text) or text[index + 1] in " \t"):
            return text[:index].strip().strip('"').strip("'"), text[index + 1 :].strip()
    raise YAMLParseError(f"expected 'key: value' but got {line!r}")


def _parse_block(lines: list[str], start: int, indent: int) -> tuple[Any, int]:
    index = start
    # Skip leading blank lines at this level.
    while index < len(lines) and _ignorable(lines[index]):
        index += 1
    if index >= len(lines):
        return None, index
    is_list = lines[index][_indent_of(lines[index]) :].startswith("- ")

    if is_list:
        items: list[Any] = []
        while index < len(lines):
            line = lines[index]
            if _ignorable(line):
                index += 1
                continue
            if _indent_of(line) != indent or not line[indent:].startswith("- "):
                if _indent_of(line) < indent:
                    break
                if _indent_of(line) == indent:
                    break
                index += 1
                continue
            rest = line[indent + 2 :].strip()
            if not rest:
                index += 1
                value, index = _parse_block(lines, index, indent + 2)
                items.append(value)
                continue
            if ":" in rest and not rest.startswith(("'", '"')) and _looks_mapping(rest):
                # "- key: value" starts a mapping item.
                key, raw_value = _key_value(rest)
                item: dict[str, Any] = {}
                index += 1
                if raw_value in ("|", "|-", ">", ">-"):
                    value, index = _block_scalar(lines, index, indent + 2, raw_value)
                    item[key] = value
                elif raw_value:
                    item[key] = _scalar(raw_value)
                else:
                    value, index = _parse_block(lines, index, indent + 4)
                    item[key] = value
                # Consume further keys of the same mapping item.
                while index < len(lines):
                    nxt = lines[index]
                    if _ignorable(nxt):
                        index += 1
                        continue
                    nxt_indent = _indent_of(nxt)
                    if nxt_indent != indent + 2:
                        break
                    nkey, nraw = _key_value(nxt)
                    index += 1
                    if nraw in ("|", "|-", ">", ">-"):
                        nvalue, index = _block_scalar(lines, index, indent + 2, nraw)
                        item[nkey] = nvalue
                    elif nraw:
                        item[nkey] = _scalar(nraw)
                    else:
                        nvalue, index = _parse_block(lines, index, indent + 4)
                        item[nkey] = nvalue
                items.append(item)
                continue
            items.append(_scalar(rest))
            index += 1
        return items, index

    mapping: dict[str, Any] = {}
    while index < len(lines):
        line = lines[index]
        if _ignorable(line):
            index += 1
            continue
        line_indent = _indent_of(line)
        if line_indent < indent:
            break
        if line_indent > indent:
            raise YAMLParseError(f"unexpected indentation at line {index + 1}: {line!r}")
        key, raw_value = _key_value(_strip_comment(line))
        index += 1
        if raw_value in ("|", "|-", ">", ">-"):
            value, index = _block_scalar(lines, index, indent, raw_value)
            mapping[key] = value
        elif raw_value:
            mapping[key] = _scalar(raw_value)
        else:
            value, index = _parse_block(lines, index, _next_indent(lines, index, indent))
            mapping[key] = value
    return mapping, index


def _next_indent(lines: list[str], start: int, parent: int) -> int:
    index = start
    while index < len(lines):
        if not _ignorable(lines[index]):
            return _indent_of(lines[index])
        index += 1
    return parent + 2


def _looks_mapping(text: str) -> bool:
    quote = ""
    for index, char in enumerate(text):
        if quote:
            if char == quote:
                quote = ""
            continue
        if char in ('"', "'"):
            quote = char
            continue
        if char == ":" and (index + 1 == len(text) or text[index + 1] in " \t"):
            return True
    return False


def loads(text: str) -> Any:
    """Parse a YAML subset document."""
    if not text or not text.strip():
        return {}
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    # Reject unsupported constructs early for actionable errors.
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped in ("---", "..."):
            continue
        if stripped.startswith(("&", "*", "!!", "<<")) or " &" in line or " *" in line:
            raise YAMLParseError(f"line {number}: anchors/aliases/tags are not supported")
    significant = [
        (i, line) for i, line in enumerate(lines)
        if line.strip() and not line.lstrip().startswith("#") and line.strip() not in ("---", "...")
    ]
    if not significant:
        return {}
    first_index, first_line = significant[0]
    base_indent = _indent_of(first_line)
    # Feed the parser only from the first significant line onward.
    value, _ = _parse_block(lines, first_index, base_indent)
    return value


def load_file(path: str | Path) -> Any:
    return loads(Path(path).read_text(encoding="utf-8"))


def parse_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    """Split a ``---`` delimited front matter block from a markdown body."""
    raw = text.lstrip("\ufeff")
    lines = raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if not lines or lines[0].strip() != "---":
        raise YAMLParseError("document must start with '---' front matter")
    end = None
    for index in range(1, len(lines)):
        if lines[index].strip() == "---":
            end = index
            break
    if end is None:
        raise YAMLParseError("front matter must end with '---'")
    front = "\n".join(lines[1:end])
    body = "\n".join(lines[end + 1 :]).strip()
    data = loads(front) if front.strip() else {}
    if not isinstance(data, dict):
        raise YAMLParseError("front matter must be a mapping")
    return data, body
