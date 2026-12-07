"""Asset query DSL: a small boolean filter language compiled to parameterized SQL.

Grammar (keywords are case-insensitive; implicit ``AND`` between adjacent terms)::

    expr       := or_expr
    or_expr    := and_expr ( "OR" and_expr )*
    and_expr   := unary ( "AND"? unary )*
    unary      := "NOT"? primary
    primary    := "(" expr ")" | condition | STRING | BARE_WORD
    condition  := FIELD OP VALUE
    OP         := "=" | "!=" | "contains" | "startswith" | "in"
    VALUE      := STRING | BARE_WORD | "(" value ("," value)* ")" | "[" ... "]"

Examples::

    type = subdomain AND value contains "corp"
    (type = ip OR type = endpoint) AND NOT owner = "unassigned"
    owner in ("web", "platform") OR technology contains nginx
    portal

The parser returns a JSON-friendly AST; :func:`query_assets` compiles it to SQL
over the ``assets`` table.  Every value becomes a bind parameter and every
field is whitelisted, so DSL text can never inject SQL.  Unknown fields raise
:class:`DSLParseError` (a ``ValueError``).

AST node shapes::

    {"type": "all"}
    {"type": "condition", "field": "type", "op": "=", "value": "ip",
     "values": ["ip"]}
    {"type": "text", "value": "portal"}
    {"type": "and"|"or", "children": [node, ...]}
    {"type": "not", "children": [node]}
"""

from __future__ import annotations

import json
from typing import Any

from xterfusion.storage.db import StateStore


#: Fields a user is allowed to filter on.  Anything else is rejected.
ALLOWED_FIELDS: tuple[str, ...] = (
    "value",
    "host",
    "type",
    "asset_type",
    "owner",
    "source",
    "port",
    "status",
    "technology",
    "task_id",
)

ALLOWED_OPS: tuple[str, ...] = ("=", "!=", "contains", "startswith", "in")

_WORD_OPS: frozenset[str] = frozenset(ALLOWED_OPS)

_TYPE_VALUE_ALIASES: dict[str, str] = {
    "root_domain": "domain",
    "rootdomain": "domain",
    "domain": "domain",
    "subdomain": "subdomain",
    "ip": "ip",
    "ip_address": "ip",
    "app": "endpoint",
    "application": "endpoint",
    "endpoint": "endpoint",
    "service": "service",
    "port": "port",
    "cidr": "cidr",
    "internal_host": "internal_host",
}

_FIELD_EXPRESSIONS: dict[str, tuple[str, ...]] = {
    "value": ("LOWER(a.display_value)", "LOWER(a.canonical_key)"),
    "host": ("LOWER(a.display_value)", "LOWER(a.canonical_key)"),
    "type": ("LOWER(a.asset_type)",),
    "asset_type": ("LOWER(a.asset_type)",),
    "owner": ("LOWER(a.owner)",),
}

_STATUS_EXPR = (
    "LOWER(CAST(COALESCE("
    "json_extract(a.attributes_json, '$.status'), "
    "json_extract(a.attributes_json, '$.http_status'), "
    "json_extract(a.attributes_json, '$.enrich_status'), '') AS TEXT))"
)

_SOURCE_EXPR = "LOWER(a.origins_json)"
_TECHNOLOGY_EXPR = "LOWER(a.attributes_json)"

MAX_RESULT_LIMIT = 1000
DEFAULT_RESULT_LIMIT = 200


class DSLParseError(ValueError):
    """Raised when DSL text is malformed or references a non-whitelisted field."""


# ---------------------------------------------------------------------------
# Tokenizer
# ---------------------------------------------------------------------------

_SINGLE_CHAR_TOKENS: dict[str, str] = {
    "(": "lparen",
    ")": "rparen",
    "[": "lbracket",
    "]": "rbracket",
    ",": "comma",
}
_WORD_STOP_CHARS = frozenset('()[],=!<>~"\'')
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r"}


def _tokenize(text: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char.isspace():
            index += 1
            continue
        kind = _SINGLE_CHAR_TOKENS.get(char)
        if kind is not None:
            tokens.append((kind, char))
            index += 1
            continue
        if char in "\"'":
            quote = char
            index += 1
            buffer: list[str] = []
            closed = False
            while index < length:
                current = text[index]
                if current == "\\" and index + 1 < length:
                    following = text[index + 1]
                    buffer.append(_ESCAPES.get(following, following))
                    index += 2
                    continue
                if current == quote:
                    closed = True
                    index += 1
                    break
                buffer.append(current)
                index += 1
            if not closed:
                raise DSLParseError("Unterminated quoted string in asset query.")
            tokens.append(("string", "".join(buffer)))
            continue
        if char == "!":
            if index + 1 < length and text[index + 1] == "=":
                tokens.append(("op", "!="))
                index += 2
                continue
            raise DSLParseError("Unknown operator '!'; did you mean '!='?")
        if char == "=":
            tokens.append(("op", "="))
            index += 1
            continue
        start = index
        while index < length and not text[index].isspace() and text[index] not in _WORD_STOP_CHARS:
            index += 1
        if start == index:
            raise DSLParseError(f"Unexpected character in asset query: {char!r}")
        word = text[start:index]
        lowered = word.lower()
        if lowered in _WORD_OPS:
            tokens.append(("op", lowered))
        elif lowered == "and":
            tokens.append(("and", lowered))
        elif lowered == "or":
            tokens.append(("or", lowered))
        elif lowered == "not":
            tokens.append(("not", lowered))
        else:
            tokens.append(("word", word))
    return tokens


# ---------------------------------------------------------------------------
# Recursive-descent parser
# ---------------------------------------------------------------------------


class _Parser:
    def __init__(self, tokens: list[tuple[str, str]]) -> None:
        self.tokens = tokens
        self.position = 0

    def _peek(self, offset: int = 0) -> tuple[str, str] | None:
        index = self.position + offset
        if 0 <= index < len(self.tokens):
            return self.tokens[index]
        return None

    def _advance(self) -> tuple[str, str]:
        token = self._peek()
        if token is None:
            raise DSLParseError("Unexpected end of asset query.")
        self.position += 1
        return token

    def parse(self) -> dict[str, Any]:
        if not self.tokens:
            return {"type": "all"}
        node = self._parse_or()
        remaining = self._peek()
        if remaining is not None:
            raise DSLParseError(f"Unexpected token {remaining[1]!r} in asset query.")
        return node

    def _parse_or(self) -> dict[str, Any]:
        children = [self._parse_and()]
        while self._peek() is not None and self._peek()[0] == "or":
            self._advance()
            children.append(self._parse_and())
        return children[0] if len(children) == 1 else {"type": "or", "children": children}

    def _parse_and(self) -> dict[str, Any]:
        children = [self._parse_unary()]
        while True:
            token = self._peek()
            if token is None or token[0] in ("or", "rparen", "rbracket", "comma"):
                break
            if token[0] == "and":
                self._advance()
                children.append(self._parse_unary())
                continue
            # Implicit AND between adjacent primaries.
            children.append(self._parse_unary())
        return children[0] if len(children) == 1 else {"type": "and", "children": children}

    def _parse_unary(self) -> dict[str, Any]:
        token = self._peek()
        if token is not None and token[0] == "not":
            self._advance()
            return {"type": "not", "children": [self._parse_unary()]}
        return self._parse_primary()

    def _parse_primary(self) -> dict[str, Any]:
        token = self._peek()
        if token is None:
            raise DSLParseError("Unexpected end of asset query.")
        kind, raw = token
        if kind == "lparen":
            self._advance()
            node = self._parse_or()
            closing = self._peek()
            if closing is None or closing[0] != "rparen":
                raise DSLParseError("Missing closing ')' in asset query.")
            self._advance()
            return node
        if kind == "string":
            self._advance()
            return {"type": "text", "value": raw}
        if kind == "word":
            following = self._peek(1)
            if following is not None and (
                following[0] == "op" or (following[0] == "word" and following[1].lower() in _WORD_OPS)
            ):
                return self._parse_condition()
            self._advance()
            return {"type": "text", "value": raw}
        if kind == "op":
            raise DSLParseError(f"Unexpected operator {raw!r} in asset query.")
        raise DSLParseError(f"Unexpected token {raw!r} in asset query.")

    def _parse_condition(self) -> dict[str, Any]:
        field = self._advance()[1].lower()
        if field not in ALLOWED_FIELDS:
            raise DSLParseError(
                f"Unknown asset query field {field!r}; allowed fields: {', '.join(ALLOWED_FIELDS)}."
            )
        op_token = self._peek()
        if op_token is None:
            raise DSLParseError(f"Missing operator after field {field!r}.")
        self._advance()
        op = op_token[1].lower()
        if op not in ALLOWED_OPS:
            raise DSLParseError(
                f"Unknown asset query operator {op!r}; allowed operators: {', '.join(ALLOWED_OPS)}."
            )
        if op == "in":
            values = self._parse_value_list()
            if not values:
                raise DSLParseError(f"'in' requires at least one value for field {field!r}.")
            return {
                "type": "condition",
                "field": field,
                "op": op,
                "value": values[0],
                "values": values,
            }
        value_token = self._peek()
        if value_token is None or value_token[0] in (
            "and",
            "or",
            "not",
            "op",
            "lparen",
            "rparen",
            "lbracket",
            "rbracket",
            "comma",
        ):
            raise DSLParseError(f"Expected a value after {field} {op}.")
        self._advance()
        return {
            "type": "condition",
            "field": field,
            "op": op,
            "value": value_token[1],
            "values": [value_token[1]],
        }

    def _parse_value_list(self) -> list[str]:
        token = self._peek()
        if token is None:
            return []
        if token[0] in ("lparen", "lbracket"):
            closing_kind = "rparen" if token[0] == "lparen" else "rbracket"
            self._advance()
            values: list[str] = []
            while True:
                current = self._peek()
                if current is None:
                    raise DSLParseError("Unterminated value list in asset query.")
                if current[0] == closing_kind or current[0] in ("rparen", "rbracket"):
                    self._advance()
                    break
                if current[0] == "comma":
                    self._advance()
                    continue
                if current[0] in ("op", "and", "or", "not"):
                    raise DSLParseError(f"Invalid value list token {current[1]!r} in asset query.")
                self._advance()
                values.append(current[1])
                if self._peek() is not None and self._peek()[0] == "comma":
                    self._advance()
            return values
        self._advance()
        values = [token[1]]
        # Tolerate an unbracketed comma list: ``owner in web, api``.
        while self._peek() is not None and self._peek()[0] == "comma":
            self._advance()
            following = self._peek()
            if following is None or following[0] in (
                "rparen",
                "rbracket",
                "and",
                "or",
                "not",
                "op",
            ):
                break
            self._advance()
            values.append(following[1])
        if token[0] == "string":
            return [part.strip() for value in values for part in value.split(",") if part.strip()]
        return values


def parse_dsl(text: str) -> dict[str, Any]:
    """Parse asset query DSL text into a JSON-friendly AST.

    Raises :class:`DSLParseError` (``ValueError``) on malformed input, unknown
    fields, or trailing garbage.  Empty/whitespace-only input yields
    ``{"type": "all"}``.
    """
    if text is None:
        return {"type": "all"}
    raw = str(text).strip()
    if not raw:
        return {"type": "all"}
    return _Parser(_tokenize(raw)).parse()


# ---------------------------------------------------------------------------
# SQL compilation
# ---------------------------------------------------------------------------


def _escape_like(value: str) -> str:
    return str(value).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _emit_or(clauses: list[str]) -> str:
    if not clauses:
        return "0=1"
    if len(clauses) == 1:
        return clauses[0]
    return "(" + " OR ".join(clauses) + ")"


def _normalize_condition_value(field: str, raw: Any) -> str:
    value = str(raw).strip().lower()
    if field in ("type", "asset_type"):
        return _TYPE_VALUE_ALIASES.get(value, value)
    return value


def _condition_sql(condition: dict[str, Any], params: list[Any]) -> str:
    field = str(condition.get("field", "")).lower()
    op = str(condition.get("op", "=")).lower()
    values = [str(item) for item in condition.get("values", [condition.get("value", "")])]
    if field == "task_id":
        return _task_id_sql(op, values, params)
    if field == "port":
        return _port_sql(op, values, params)
    if field in ("type", "asset_type"):
        expressions = _FIELD_EXPRESSIONS["type"]
        kind = "plain"
    elif field == "status":
        expressions = (_STATUS_EXPR,)
        kind = "plain"
    elif field == "source":
        expressions = (_SOURCE_EXPR,)
        kind = "element"
    elif field == "technology":
        expressions = (_TECHNOLOGY_EXPR,)
        kind = "element"
    else:
        expressions = _FIELD_EXPRESSIONS.get(field, _FIELD_EXPRESSIONS["value"])
        kind = "plain"
    normalized = [_normalize_condition_value(field, item) for item in values]
    if op == "!=":
        return "NOT " + _positive_sql(op="=", expressions=expressions, values=normalized, params=params, kind=kind)
    return _positive_sql(op=op, expressions=expressions, values=normalized, params=params, kind=kind)


def _positive_sql(
    op: str,
    expressions: tuple[str, ...],
    values: list[str],
    params: list[Any],
    kind: str,
) -> str:
    clauses: list[str] = []
    if op in ("=", "in"):
        for expression in expressions:
            if kind == "element":
                for value in values:
                    clauses.append(f"{expression} LIKE ? ESCAPE '\\'")
                    params.append(f'%"{_escape_like(value)}"%')
            else:
                placeholders = ", ".join("?" for _ in values)
                clauses.append(f"{expression} IN ({placeholders})")
                params.extend(values)
    elif op == "contains":
        for expression in expressions:
            for value in values:
                clauses.append(f"{expression} LIKE ? ESCAPE '\\'")
                params.append(f"%{_escape_like(value)}%")
    elif op == "startswith":
        for expression in expressions:
            for value in values:
                clauses.append(f"{expression} LIKE ? ESCAPE '\\'")
                params.append(f"{_escape_like(value)}%")
    else:  # pragma: no cover - ops are validated by the parser
        raise DSLParseError(f"Unsupported operator: {op!r}")
    return _emit_or(clauses)


def _port_sql(op: str, values: list[str], params: list[Any]) -> str:
    if op == "!=":
        return "NOT " + _port_sql("=", values, params)
    clauses: list[str] = []
    for raw in values:
        value = str(raw).strip().lower()
        if not value:
            continue
        escaped = _escape_like(value)
        if op in ("=", "in"):
            clauses.append(
                "(CAST(json_extract(a.attributes_json, '$.port') AS TEXT) = ? "
                "OR LOWER(a.canonical_key) LIKE ? ESCAPE '\\' "
                "OR LOWER(a.display_value) LIKE ? ESCAPE '\\')"
            )
            params.extend([value, f"%:{escaped}", f"%:{escaped}"])
        elif op == "contains":
            clauses.append(
                "(LOWER(a.canonical_key) LIKE ? ESCAPE '\\' "
                "OR LOWER(a.attributes_json) LIKE ? ESCAPE '\\')"
            )
            params.extend([f"%{escaped}%", f"%{escaped}%"])
        elif op == "startswith":
            clauses.append("LOWER(a.canonical_key) LIKE ? ESCAPE '\\'")
            params.append(f"%:{escaped}%")
        else:  # pragma: no cover - ops are validated by the parser
            raise DSLParseError(f"Unsupported operator for port: {op!r}")
    return _emit_or(clauses)


def _task_id_sql(op: str, values: list[str], params: list[Any]) -> str:
    if op in ("=", "in"):
        placeholders = ", ".join("?" for _ in values)
        params.extend(values)
        return (
            "EXISTS (SELECT 1 FROM anchors an WHERE an.asset_id = a.asset_id "
            f"AND an.task_id IN ({placeholders}))"
        )
    if op == "!=":
        return "NOT " + _task_id_sql("=", values, params)
    pattern = f"%{_escape_like(values[0].lower())}%" if values else "%"
    if op == "startswith" and values:
        pattern = f"{_escape_like(values[0].lower())}%"
    params.append(pattern)
    return (
        "EXISTS (SELECT 1 FROM anchors an WHERE an.asset_id = a.asset_id "
        "AND LOWER(an.task_id) LIKE ? ESCAPE '\\')"
    )


def _text_sql(value: str, params: list[Any]) -> str:
    pattern = f"%{_escape_like(str(value).strip().lower())}%"
    params.extend([pattern, pattern, pattern, pattern])
    return (
        "(LOWER(a.display_value) LIKE ? ESCAPE '\\' "
        "OR LOWER(a.canonical_key) LIKE ? ESCAPE '\\' "
        "OR LOWER(a.owner) LIKE ? ESCAPE '\\' "
        "OR LOWER(a.attributes_json) LIKE ? ESCAPE '\\')"
    )


def _ast_to_sql(node: dict[str, Any], params: list[Any]) -> str:
    node_type = str(node.get("type", ""))
    if node_type == "all":
        return "1=1"
    if node_type == "condition":
        return _condition_sql(node, params)
    if node_type == "text":
        return _text_sql(str(node.get("value", "")), params)
    if node_type == "not":
        children = node.get("children") or []
        if not children:
            return "0=1"
        return f"NOT ({_ast_to_sql(children[0], params)})"
    if node_type in ("and", "or"):
        children = node.get("children") or []
        compiled = [_ast_to_sql(child, params) for child in children]
        if not compiled:
            return "1=1" if node_type == "and" else "0=1"
        joiner = " AND " if node_type == "and" else " OR "
        return "(" + joiner.join(compiled) + ")"
    raise DSLParseError(f"Unknown AST node type: {node_type!r}")


def _company_sql(store: StateStore, company_id: str) -> tuple[str, list[Any]]:
    """Restrict assets to an enterprise's target tokens or explicit company tag.

    Assets imported from external feeds may carry an explicit ``company_id``
    attribute; those are always included.  For a known enterprise the target
    tokens are also matched against the display/canonical value (mirroring the
    console's per-enterprise asset count).
    """
    normalized = str(company_id or "").strip()
    if not normalized:
        return "1=1", []
    clauses: list[str] = [
        "LOWER(a.attributes_json) LIKE ? ESCAPE '\\'",
    ]
    params: list[Any] = [f'%"company_id": "{_escape_like(normalized.lower())}"%']
    row = store.fetchone(
        "SELECT targets_json FROM enterprises WHERE enterprise_id = ?", (normalized,)
    )
    if row is None:
        row = store.fetchone(
            "SELECT targets_json FROM enterprises WHERE code = ? COLLATE NOCASE", (normalized,)
        )
    if row is None:
        # Unknown enterprise: fall back to explicit per-asset company tagging /
        # value mentions rather than silently returning everything.
        token = f"%{_escape_like(normalized.lower())}%"
        clauses.append(
            "(LOWER(a.display_value) LIKE ? ESCAPE '\\' "
            "OR LOWER(a.canonical_key) LIKE ? ESCAPE '\\')"
        )
        params.extend([token, token])
        return _emit_or(clauses), params
    try:
        targets = json.loads(row.get("targets_json") or "[]")
    except (json.JSONDecodeError, TypeError):
        targets = []
    for token in [str(item).strip() for item in targets if str(item).strip()]:
        pattern = f"%{_escape_like(token.lower())}%"
        clauses.append(
            "(LOWER(a.display_value) LIKE ? ESCAPE '\\' "
            "OR LOWER(a.canonical_key) LIKE ? ESCAPE '\\')"
        )
        params.extend([pattern, pattern])
    return _emit_or(clauses), params


def _coerce_limit(limit: Any) -> int:
    try:
        value = int(limit)
    except (TypeError, ValueError):
        return DEFAULT_RESULT_LIMIT
    if value <= 0:
        return DEFAULT_RESULT_LIMIT
    return min(value, MAX_RESULT_LIMIT)


def _load_json(raw: Any, default: Any) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(str(raw or ""))
    except (json.JSONDecodeError, TypeError):
        return default


def _row_to_asset_dict(row: dict[str, Any]) -> dict[str, Any]:
    display_value = str(row.get("display_value", ""))
    return {
        "asset_id": str(row.get("asset_id", "")),
        "asset_type": str(row.get("asset_type", "")),
        "canonical_key": str(row.get("canonical_key", "")),
        "display_value": display_value,
        "value": display_value,
        "origins": _load_json(row.get("origins_json"), []),
        "owner": str(row.get("owner", "")),
        "attributes": _load_json(row.get("attributes_json"), {}),
        "version": int(row.get("version", 0) or 0),
        "created_at": str(row.get("created_at", "")),
        "updated_at": str(row.get("updated_at", "")),
    }


def query_assets(
    store: StateStore,
    dsl_text: str,
    task_id: str = "",
    company_id: str = "",
    limit: int = DEFAULT_RESULT_LIMIT,
) -> list[dict[str, Any]]:
    """Query the Asset Graph with DSL text and return matching asset dicts.

    ``task_id`` restricts results to assets anchored to that task (join through
    the ``anchors`` table); ``company_id`` restricts to an enterprise's target
    tokens.  All user-controlled values are bound as SQL parameters.
    """
    ast = parse_dsl(dsl_text)
    params: list[Any] = []
    where_clause = _ast_to_sql(ast, params)
    clauses = [where_clause]
    if str(task_id or "").strip():
        clauses.append(
            "a.asset_id IN (SELECT an.asset_id FROM anchors an WHERE an.task_id = ?)"
        )
        params.append(str(task_id).strip())
    if str(company_id or "").strip():
        company_clause, company_params = _company_sql(store, str(company_id))
        clauses.append(company_clause)
        params.extend(company_params)
    bounded_limit = _coerce_limit(limit)
    sql = (
        "SELECT a.* FROM assets a WHERE "
        + " AND ".join(clauses)
        + " ORDER BY a.created_at ASC, a.rowid ASC LIMIT ?"
    )
    params.append(bounded_limit)
    rows = store.fetchall(sql, tuple(params))
    return [_row_to_asset_dict(row) for row in rows]


def list_asset_counts(store: StateStore) -> dict[str, Any]:
    """Aggregate asset totals by type and origin (plus graph version)."""
    by_type: dict[str, int] = {}
    for row in store.fetchall(
        "SELECT asset_type, COUNT(*) AS count FROM assets GROUP BY asset_type ORDER BY asset_type ASC"
    ):
        by_type[str(row["asset_type"])] = int(row.get("count", 0) or 0)
    by_origin: dict[str, int] = {}
    for row in store.fetchall("SELECT origins_json FROM assets"):
        for origin in _load_json(row.get("origins_json"), []):
            key = str(origin)
            by_origin[key] = by_origin.get(key, 0) + 1
    version_row = store.fetchone("SELECT value FROM asset_meta WHERE key = 'asset_graph_version'")
    version = int(version_row["value"]) if version_row else 0
    return {
        "total": sum(by_type.values()),
        "by_type": by_type,
        "by_origin": by_origin,
        "asset_graph_version": version,
    }
