"""MCP server registry, tool discovery, ToolSpec synchronisation and call routing."""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from typing import Any

from xterfusion.mcp.protocol import MCPClient, MCPError, content_to_text, expand_mapping
from xterfusion.models import new_id, utc_now_iso


DEFAULT_SCOPE_PARAM_NAMES = [
    "url",
    "uri",
    "target",
    "host",
    "hostname",
    "domain",
    "ip",
    "address",
    "base_url",
    "endpoint",
]

SAFE_NAME_RE = re.compile(r"[^a-z0-9]+")

MCP_PRESETS: list[dict[str, Any]] = [
    {
        "preset": "filesystem",
        "name": "filesystem",
        "transport": "stdio",
        "command": "npx",
        "args": ["-y", "@modelcontextprotocol/server-filesystem", "/work"],
        "description": "Official filesystem MCP server (workspace read/write; enabled tools default ask).",
        "default_decision": "ask",
        "risk_level": "medium",
    },
    {
        "preset": "scopesentry",
        "name": "ScopeSentry",
        "transport": "http",
        "url": "http://127.0.0.1:8082/mcp",
        "headers": {"X-API-Key": "ssk_xxx"},
        "description": "ScopeSentry ASM platform MCP endpoint (project/asset/task sync).",
        "default_decision": "allow",
        "risk_level": "low",
    },
    {
        "preset": "browser",
        "name": "browser",
        "transport": "stdio",
        "command": "node",
        "args": ["<repo>/xterfusion/browser_mcp/server.mjs"],
        "description": "Bundled Playwright browser automation MCP server (requires Node + Playwright).",
        "default_decision": "ask",
        "risk_level": "high",
    },
    {
        "preset": "burp",
        "name": "burp",
        "transport": "http",
        "url": "http://127.0.0.1:9876/sse",
        "description": "Burp Suite MCP bridge (HTTP/SSE endpoint provided by the Burp extension).",
        "default_decision": "ask",
        "risk_level": "high",
    },
]


def safe_name(value: str, fallback: str = "item") -> str:
    raw = SAFE_NAME_RE.sub("_", str(value or "").strip().lower()).strip("_")
    raw = re.sub(r"_+", "_", raw)
    return (raw or fallback)[:48]


class MCPManager:
    """Owns MCP server rows, discovered tool specs, and calls through the broker path."""

    def __init__(
        self,
        store: Any,
        tool_registry: Any,
        *,
        client_factory: Any = None,
        default_timeout_sec: float = 30.0,
        sandbox_root: Any = None,
    ) -> None:
        self.store = store
        self.tool_registry = tool_registry
        self.client_factory = client_factory or MCPClient
        self.default_timeout_sec = float(default_timeout_sec)
        self.sandbox_root = sandbox_root
        self._failures: dict[str, int] = {}
        self._persistent_clients: dict[str, Any] = {}
        self._persistent_lock = threading.Lock()

    # ------------------------------------------------------------------ servers
    def add_server(
        self,
        *,
        name: str,
        transport: str = "stdio",
        command: str = "",
        args: list[str] | None = None,
        env: dict[str, str] | None = None,
        url: str = "",
        headers: dict[str, str] | None = None,
        description: str = "",
        enabled: bool = True,
        network: bool = False,
        tls_insecure: bool = False,
        timeout_sec: float | None = None,
        risk_level: str = "high",
        default_decision: str = "ask",
        scope_param_names: list[str] | None = None,
    ) -> dict[str, Any]:
        name = str(name or "").strip()
        if not name:
            raise ValueError("MCP server name is required")
        transport = str(transport or "stdio").strip().lower()
        if transport not in ("stdio", "sse", "http"):
            raise ValueError("transport must be stdio|sse|http")
        if transport == "stdio" and not str(command or "").strip():
            raise ValueError("stdio transport requires command")
        if transport in ("sse", "http") and not str(url or "").strip():
            raise ValueError(f"{transport} transport requires url")
        level = str(risk_level or "high").strip().lower()
        if level not in ("low", "medium", "high", "critical"):
            raise ValueError("risk_level must be low|medium|high|critical")
        decision = str(default_decision or "ask").strip().lower()
        if decision not in ("allow", "ask", "deny"):
            raise ValueError("default_decision must be allow|ask|deny")

        existing_safe = {
            str(r["safe_name"]) for r in self.store.fetchall("SELECT safe_name FROM mcp_servers")
        }
        safe = safe_name(name)
        if safe in existing_safe:
            raise ValueError(f"another MCP server already uses safe name '{safe}'")
        now = utc_now_iso()
        server_id = new_id("mcps")
        scope_names = scope_param_names if scope_param_names is not None else DEFAULT_SCOPE_PARAM_NAMES
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO mcp_servers
                (server_id, name, safe_name, transport, command, args_json, env_json, url,
                 headers_json, description, enabled, network, tls_insecure, timeout_sec,
                 risk_level, default_decision, scope_param_names_json, last_status,
                 last_error, last_discovered_at, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', '', ?, ?)
                """,
                (
                    server_id,
                    name,
                    safe,
                    transport,
                    str(command or ""),
                    json.dumps([str(a) for a in (args or [])], ensure_ascii=False),
                    json.dumps(dict(env or {}), ensure_ascii=False),
                    str(url or ""),
                    json.dumps(dict(headers or {}), ensure_ascii=False),
                    str(description or ""),
                    1 if enabled else 0,
                    1 if network else 0,
                    1 if tls_insecure else 0,
                    float(timeout_sec or self.default_timeout_sec),
                    level,
                    decision,
                    json.dumps(list(scope_names), ensure_ascii=False),
                    now,
                    now,
                ),
            )
        self.store.record_audit(
            task_id="global_system",
            actor="mcp_manager",
            event_type="mcp_server_added",
            payload={"server_id": server_id, "name": name, "transport": transport},
        )
        return self.get_server(server_id, public=True)  # type: ignore[return-value]

    def update_server(self, server_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        row = self.get_server(server_id, public=False)
        if row is None:
            raise ValueError(f"unknown MCP server '{server_id}'")
        fields: list[str] = []
        values: list[Any] = []
        mapping = {
            "transport": ("transport", str),
            "command": ("command", str),
            "url": ("url", str),
            "description": ("description", str),
            "risk_level": ("risk_level", lambda v: str(v).lower()),
            "default_decision": ("default_decision", lambda v: str(v).lower()),
        }
        for key, (column, caster) in mapping.items():
            if key in patch:
                fields.append(f"{column} = ?")
                values.append(caster(patch[key]))
        if "args" in patch:
            fields.append("args_json = ?")
            values.append(json.dumps(list(patch.get("args") or []), ensure_ascii=False))
        if "env" in patch:
            fields.append("env_json = ?")
            values.append(json.dumps(dict(patch.get("env") or {}), ensure_ascii=False))
        if "headers" in patch:
            fields.append("headers_json = ?")
            values.append(json.dumps(dict(patch.get("headers") or {}), ensure_ascii=False))
        if "scope_param_names" in patch:
            fields.append("scope_param_names_json = ?")
            values.append(json.dumps(list(patch.get("scope_param_names") or []), ensure_ascii=False))
        for key, column in (
            ("enabled", "enabled"),
            ("network", "network"),
            ("tls_insecure", "tls_insecure"),
        ):
            if key in patch:
                fields.append(f"{column} = ?")
                values.append(1 if patch[key] else 0)
        if "timeout_sec" in patch:
            fields.append("timeout_sec = ?")
            values.append(float(patch["timeout_sec"]))
        if not fields:
            return row
        fields.append("updated_at = ?")
        values.append(utc_now_iso())
        values.append(server_id)
        with self.store.transaction() as conn:
            conn.execute(f"UPDATE mcp_servers SET {', '.join(fields)} WHERE server_id = ?", tuple(values))
        if "enabled" in patch:
            self._set_server_specs_enabled(server_id, bool(patch["enabled"]))
        return self.get_server(server_id, public=True)  # type: ignore[return-value]

    def delete_server(self, server_id: str) -> dict[str, Any]:
        tools = self.store.fetchall(
            "SELECT tool_name FROM mcp_tools WHERE server_id = ?", (server_id,)
        )
        with self.store.transaction() as conn:
            for tool in tools:
                conn.execute("DELETE FROM tool_specs WHERE tool_name = ?", (tool["tool_name"],))
            conn.execute("DELETE FROM mcp_tools WHERE server_id = ?", (server_id,))
            conn.execute("DELETE FROM mcp_servers WHERE server_id = ?", (server_id,))
        self.store.record_audit(
            task_id="global_system",
            actor="mcp_manager",
            event_type="mcp_server_deleted",
            payload={"server_id": server_id, "removed_tools": len(tools)},
        )
        return {"deleted": True, "server_id": server_id, "removed_tools": len(tools)}

    def get_server(self, server_id: str, *, public: bool = True) -> dict[str, Any] | None:
        row = self.store.fetchone("SELECT * FROM mcp_servers WHERE server_id = ?", (server_id,))
        if row is None:
            return None
        return self._server_public(row) if public else self._server_row_dict(row)

    def find_server_by_safe(self, safe: str) -> dict[str, Any] | None:
        row = self.store.fetchone("SELECT * FROM mcp_servers WHERE safe_name = ?", (safe,))
        return self._server_row_dict(row) if row else None

    def list_servers(self, *, public: bool = True) -> list[dict[str, Any]]:
        rows = self.store.fetchall("SELECT * FROM mcp_servers ORDER BY created_at ASC")
        counts = {
            str(r["server_id"]): int(r["c"])
            for r in self.store.fetchall(
                "SELECT server_id, COUNT(*) AS c FROM mcp_tools GROUP BY server_id"
            )
        }
        out = []
        for row in rows:
            item = self._server_public(row) if public else self._server_row_dict(row)
            item["tool_count"] = counts.get(str(row["server_id"]), 0)
            out.append(item)
        return out

    # ------------------------------------------------------------------ discovery
    def discover(self, server_id: str) -> dict[str, Any]:
        server = self.get_server(server_id, public=False)
        if server is None:
            raise ValueError(f"unknown MCP server '{server_id}'")
        started = time.monotonic()
        client = self._client_for(server)
        try:
            client.connect()
            tools = client.list_tools()
        finally:
            client.close()
        discovered = 0
        for tool in tools:
            name = str(tool.get("name") or "").strip()
            if not name:
                continue
            self._upsert_tool(server, tool)
            discovered += 1
        self._disable_missing_tools(server, {str(t.get("name")) for t in tools if t.get("name")})
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE mcp_servers SET last_status = 'ready', last_error = '', "
                "last_discovered_at = ?, updated_at = ? WHERE server_id = ?",
                (now, now, server_id),
            )
        self.store.record_audit(
            task_id="global_system",
            actor="mcp_manager",
            event_type="mcp_server_discovered",
            payload={"server_id": server_id, "tools": discovered},
        )
        return {
            "server_id": server_id,
            "discovered": discovered,
            "latency_ms": int((time.monotonic() - started) * 1000),
            "tools": self.list_tools(server_id=server_id),
        }

    def test_server(self, server_id: str) -> dict[str, Any]:
        server = self.get_server(server_id, public=False)
        if server is None:
            raise ValueError(f"unknown MCP server '{server_id}'")
        started = time.monotonic()
        client = self._client_for(server)
        try:
            client.connect()
            tools = client.list_tools()
            ok = True
            error = ""
        except Exception as exc:  # noqa: BLE001
            ok = False
            tools = []
            error = f"{type(exc).__name__}: {exc}"[:800]
        finally:
            client.close()
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE mcp_servers SET last_status = ?, last_error = ?, updated_at = ? "
                "WHERE server_id = ?",
                ("ready" if ok else "error", error, now, server_id),
            )
        return {
            "ok": ok,
            "tools": len(tools),
            "tool_names": [str(t.get("name")) for t in tools][:50],
            "error": error,
            "latency_ms": int((time.monotonic() - started) * 1000),
        }

    # ------------------------------------------------------------------ tools
    def list_tools(self, *, server_id: str = "", enabled_only: bool = False) -> list[dict[str, Any]]:
        sql = "SELECT * FROM mcp_tools"
        params: list[Any] = []
        clauses = []
        if server_id:
            clauses.append("server_id = ?")
            params.append(server_id)
        if enabled_only:
            clauses.append("enabled = 1")
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY tool_name ASC"
        rows = self.store.fetchall(sql, tuple(params))
        servers = {
            str(r["server_id"]): r for r in self.store.fetchall("SELECT * FROM mcp_servers")
        }
        out = []
        for row in rows:
            server = servers.get(str(row["server_id"])) or {}
            out.append(
                {
                    "tool_name": row["tool_name"],
                    "server_id": row["server_id"],
                    "server_name": server.get("name", ""),
                    "name": row["name"],
                    "safe_name": row["safe_name"],
                    "description": row["description"],
                    "input_schema": json.loads(row["input_schema_json"] or "{}"),
                    "enabled": bool(row["enabled"]),
                    "risk_level": row["risk_level"],
                    "default_decision": row["default_decision"],
                    "discovered_at": row["discovered_at"],
                }
            )
        return out

    def update_tool(self, tool_name: str, patch: dict[str, Any]) -> dict[str, Any]:
        row = self.store.fetchone("SELECT * FROM mcp_tools WHERE tool_name = ?", (tool_name,))
        if row is None:
            raise ValueError(f"unknown MCP tool '{tool_name}'")
        fields: list[str] = []
        values: list[Any] = []
        spec_patch: dict[str, Any] = {}
        if "enabled" in patch:
            fields.append("enabled = ?")
            values.append(1 if patch["enabled"] else 0)
            spec_patch["enabled"] = bool(patch["enabled"])
        if "risk_level" in patch:
            level = str(patch["risk_level"]).lower()
            fields.append("risk_level = ?")
            values.append(level)
            spec_patch["risk_level"] = level
        if "default_decision" in patch:
            decision = str(patch["default_decision"]).lower()
            fields.append("default_decision = ?")
            values.append(decision)
            spec_patch["default_decision"] = decision
        if not fields:
            return {"tool_name": tool_name, "updated": False}
        fields.append("updated_at = ?")
        values.append(utc_now_iso())
        values.append(tool_name)
        with self.store.transaction() as conn:
            conn.execute(f"UPDATE mcp_tools SET {', '.join(fields)} WHERE tool_name = ?", tuple(values))
        if spec_patch:
            self.tool_registry.update_spec(tool_name, spec_patch)
        self.store.record_audit(
            task_id="global_system",
            actor="mcp_manager",
            event_type="mcp_tool_updated",
            payload={"tool_name": tool_name, "patch": patch},
        )
        return {"tool_name": tool_name, "updated": True}

    def resolve_tool(self, full_name: str) -> tuple[dict[str, Any], dict[str, Any]]:
        row = self.store.fetchone("SELECT * FROM mcp_tools WHERE tool_name = ?", (full_name,))
        if row is None:
            raise MCPError(f"unknown MCP tool '{full_name}'")
        if not bool(row["enabled"]):
            raise MCPError(f"MCP tool '{full_name}' is disabled")
        server = self.store.fetchone(
            "SELECT * FROM mcp_servers WHERE server_id = ?", (row["server_id"],)
        )
        if server is None:
            raise MCPError(f"MCP server for tool '{full_name}' no longer exists")
        if not bool(server["enabled"]):
            raise MCPError(f"MCP server '{server['name']}' is disabled")
        return self._server_row_dict(server), self._tool_row_dict(row)

    def call_tool(self, full_name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        server, tool = self.resolve_tool(full_name)
        started = time.monotonic()
        persistent = (
            str(server.get("transport", "stdio")) == "stdio"
            and bool(server.get("persistent", True))
        )
        client = self._persistent_client(server) if persistent else self._client_for(server)
        try:
            client.connect()
            result = client.call_tool(str(tool["name"]), arguments or {})
        except Exception:
            if persistent:
                self._drop_persistent_client(str(server.get("server_id", "")))
            raise
        finally:
            if not persistent:
                client.close()
        is_error = bool(result.get("isError"))
        text = content_to_text(result)
        return {
            "mcp_server": server["name"],
            "mcp_tool": tool["name"],
            "is_error": is_error,
            "text": text,
            "latency_ms": int((time.monotonic() - started) * 1000),
        }

    def scope_param_names(self, server: dict[str, Any]) -> list[str]:
        try:
            names = json.loads(server.get("scope_param_names_json") or "[]")
        except ValueError:
            names = []
        return [str(n) for n in (names or DEFAULT_SCOPE_PARAM_NAMES)]

    # ------------------------------------------------------------------ internals
    def _persistent_client(self, server: dict[str, Any]) -> Any:
        server_id = str(server.get("server_id") or server.get("name") or "")
        with self._persistent_lock:
            cached = self._persistent_clients.get(server_id)
            if cached is not None:
                return cached
            client = self._client_for(server)
            self._persistent_clients[server_id] = client
            return client

    def _drop_persistent_client(self, server_id: str) -> None:
        with self._persistent_lock:
            client = self._persistent_clients.pop(server_id, None)
        if client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass

    def close_clients(self) -> None:
        """Stop all cached stateful MCP stdio sessions (app shutdown)."""
        with self._persistent_lock:
            clients = list(self._persistent_clients.values())
            self._persistent_clients.clear()
        for client in clients:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass

    def _client_for(self, server: dict[str, Any]) -> Any:
        transport = str(server.get("transport", "stdio"))
        return self.client_factory(
            transport=transport,
            name=str(server.get("name", "")),
            command=str(server.get("command", "")),
            args=list(server.get("args") or []),
            env=expand_mapping(server.get("env") or {}),
            url=str(server.get("url", "")),
            headers=expand_mapping(server.get("headers") or {}),
            timeout_sec=float(server.get("timeout_sec", self.default_timeout_sec)),
            tls_insecure=bool(server.get("tls_insecure")),
        )

    def _upsert_tool(self, server: dict[str, Any], tool: dict[str, Any]) -> None:
        name = str(tool.get("name") or "").strip()
        server_safe = str(server["safe_name"])
        tool_safe = safe_name(name, "tool")
        full_name = f"mcp__{server_safe}__{tool_safe}"
        # Ensure the tool name is unique even if two tools normalize to the same safe name.
        clash = self.store.fetchone(
            "SELECT tool_name, name FROM mcp_tools WHERE tool_name = ?", (full_name,)
        )
        if clash is not None and str(clash["name"]) != name:
            suffix = hashlib.sha1(name.encode("utf-8")).hexdigest()[:6]
            full_name = f"mcp__{server_safe}__{tool_safe}_{suffix}"
        input_schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {}
        description = str(tool.get("description") or "").strip() or f"MCP tool {name}"
        description = f"[MCP:{server['name']}] {description}"[:800]
        now = utc_now_iso()
        tool_id = "mcpt_" + hashlib.sha1(
            f"{server['server_id']}:{name}".encode("utf-8")
        ).hexdigest()[:16]
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO mcp_tools
                (tool_id, server_id, name, safe_name, tool_name, description,
                 input_schema_json, enabled, risk_level, default_decision,
                 discovered_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
                ON CONFLICT(server_id, name) DO UPDATE SET
                    description = excluded.description,
                    input_schema_json = excluded.input_schema_json,
                    updated_at = excluded.updated_at
                """,
                (
                    tool_id,
                    server["server_id"],
                    name,
                    tool_safe,
                    full_name,
                    description,
                    json.dumps(input_schema, ensure_ascii=False),
                    str(server.get("risk_level", "high")),
                    str(server.get("default_decision", "ask")),
                    now,
                    now,
                ),
            )
        row = self.store.fetchone(
            "SELECT * FROM mcp_tools WHERE server_id = ? AND name = ?", (server["server_id"], name)
        )
        if row is None:
            return
        self._sync_tool_spec(server, row)

    def _sync_tool_spec(self, server: dict[str, Any], tool_row: dict[str, Any]) -> None:
        input_schema = json.loads(tool_row["input_schema_json"] or "{}")
        properties = input_schema.get("properties") if isinstance(input_schema, dict) else {}
        properties = properties if isinstance(properties, dict) else {}
        required = [str(x) for x in (input_schema.get("required") or [])]
        params: dict[str, str] = {}
        for key, value in properties.items():
            if isinstance(value, dict):
                desc = str(value.get("description") or value.get("type") or "parameter")
            else:
                desc = str(value or "parameter")
            params[str(key)] = desc[:160]
        optional = [k for k in params if k not in required]
        spec = {
            "tool_name": tool_row["tool_name"],
            "display_name": f"MCP {server['name']} / {tool_row['name']}",
            "category": "mcp",
            "description": str(tool_row["description"]),
            "risk_level": str(tool_row["risk_level"]),
            "default_decision": str(tool_row["default_decision"]),
            "is_idempotent": False,
            "max_timeout_sec": max(30.0, float(server.get("timeout_sec", 30.0))),
            "rate_limit_rpm": 60,
            "max_output_bytes": 524288,
            "require_explanation": True,
            "require_cleanup_on_write": False,
            "allowed_channels": ["mcp"],
            "param_schema": {
                "required": required,
                "optional": optional,
                "properties": params,
            },
            "explanation_template": {
                "rationale": "说明调用该 MCP 工具的目标与预期",
                "expected_observation": "MCP 工具返回的结构化结果",
                "estimated_impact": "按 MCP 工具语义评估",
                "cleanup_plan": "如产生远端状态变更，说明清理方式",
            },
            "enabled": bool(tool_row["enabled"]),
        }
        spec_hash = hashlib.sha256(
            json.dumps(spec, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        self.tool_registry.sync_shipped_spec(
            spec, source="mcp", spec_hash=spec_hash, execution_mode="sync", adapter_meta={}
        )

    def _set_server_specs_enabled(self, server_id: str, enabled: bool) -> None:
        for row in self.store.fetchall(
            "SELECT tool_name FROM mcp_tools WHERE server_id = ?", (server_id,)
        ):
            spec = self.tool_registry.get_spec(str(row["tool_name"]))
            if spec and not spec.get("user_modified"):
                try:
                    self.tool_registry.update_spec(str(row["tool_name"]), {"enabled": enabled})
                except Exception:  # noqa: BLE001
                    continue

    def _disable_missing_tools(self, server: dict[str, Any], seen: set[str]) -> None:
        rows = self.store.fetchall(
            "SELECT * FROM mcp_tools WHERE server_id = ?", (server["server_id"],)
        )
        for row in rows:
            if str(row["name"]) in seen:
                continue
            with self.store.transaction() as conn:
                conn.execute(
                    "UPDATE mcp_tools SET enabled = 0, updated_at = ? WHERE tool_id = ?",
                    (utc_now_iso(), row["tool_id"]),
                )
            self._sync_tool_spec(server, {**row, "enabled": 0})

    def _server_row_dict(self, row: dict[str, Any]) -> dict[str, Any]:
        data = dict(row)
        defaults = {
            "args_json": "[]",
            "env_json": "{}",
            "headers_json": "{}",
            "scope_param_names_json": "[]",
        }
        targets = {
            "args_json": "args",
            "env_json": "env",
            "headers_json": "headers",
            "scope_param_names_json": "scope_param_names",
        }
        for key, target in targets.items():
            raw = data.pop(key, defaults[key]) or defaults[key]
            try:
                data[target] = json.loads(raw)
            except (TypeError, ValueError):
                data[target] = [] if defaults[key] == "[]" else {}
        data["enabled"] = bool(data.get("enabled"))
        data["network"] = bool(data.get("network"))
        data["tls_insecure"] = bool(data.get("tls_insecure"))
        return data

    def _tool_row_dict(self, row: dict[str, Any]) -> dict[str, Any]:
        data = dict(row)
        try:
            data["input_schema"] = json.loads(data.pop("input_schema_json", "{}") or "{}")
        except ValueError:
            data["input_schema"] = {}
        data["enabled"] = bool(data.get("enabled"))
        return data

    def _server_public(self, row: dict[str, Any]) -> dict[str, Any]:
        data = self._server_row_dict(row)
        for key in ("env", "headers"):
            values = data.get(key) or {}
            data[key] = {k: "***" for k in values}
        return data
