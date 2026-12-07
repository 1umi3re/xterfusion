"""Minimal stdlib MCP (Model Context Protocol) client: stdio / SSE / streamable HTTP.

Implements JSON-RPC 2.0 handshake (2024-11-05 / 2025-06-18), tools/list pagination and
tools/call.  No third-party dependency; every failure surfaces as ``MCPError`` so the
ToolBroker can record a failed (never silently successful) action.
"""

from __future__ import annotations

import http.client
import json
import os
import queue
import subprocess
import threading
import time
from typing import Any
from urllib.parse import urlparse


PROTOCOL_VERSION = "2024-11-05"
CLIENT_INFO = {"name": "xterfusion", "version": "1.0"}


class MCPError(RuntimeError):
    """Raised for transport/protocol/tool errors raised by an MCP server."""


def _expand_env(value: str, env: dict[str, str] | None = None) -> str:
    import re

    source = env or {}
    pattern = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")

    def repl(match: re.Match[str]) -> str:
        name, default = match.group(1), match.group(2)
        return str(source.get(name, os.environ.get(name, default or "")))

    return pattern.sub(repl, str(value or ""))


def expand_mapping(mapping: dict[str, str] | None, env: dict[str, str] | None = None) -> dict[str, str]:
    return {str(k): _expand_env(str(v), env) for k, v in (mapping or {}).items()}


class MCPClient:
    """One logical MCP server connection (transport-agnostic)."""

    def __init__(
        self,
        *,
        transport: str,
        name: str = "",
        command: str = "",
        args: list[str] | None = None,
        env: dict[str, str] | None = None,
        url: str = "",
        headers: dict[str, str] | None = None,
        timeout_sec: float = 30.0,
        tls_insecure: bool = False,
    ) -> None:
        self.transport = transport.strip().lower()
        self.name = name or "mcp"
        self.command = command
        self.args = list(args or [])
        self.env = dict(env or {})
        self.url = url
        self.headers = dict(headers or {})
        self.timeout_sec = float(timeout_sec or 30.0)
        self.tls_insecure = bool(tls_insecure)
        self._next_id = 1
        self._proc: subprocess.Popen[str] | None = None
        self._reader_thread: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None
        self._lines: "queue.Queue[str]" = queue.Queue()
        self._stderr_tail: list[str] = []
        self._closed = False
        self._session_id = ""
        self._initialized = False
        self.server_info: dict[str, Any] = {}

    # ------------------------------------------------------------------ helpers
    def _id(self) -> int:
        value = self._next_id
        self._next_id += 1
        return value

    def _rpc(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        message: dict[str, Any] = {"jsonrpc": "2.0", "id": self._id(), "method": method}
        if params is not None:
            message["params"] = params
        return message

    def _notify(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        message: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        return message

    # ------------------------------------------------------------------ connect
    def connect(self) -> dict[str, Any]:
        if self._closed:
            raise MCPError("client already closed")
        if self.transport == "stdio":
            self._start_stdio()
        elif self.transport in ("http", "sse", "streamable"):
            if not self.url:
                raise MCPError(f"{self.transport} transport requires url")
        else:
            raise MCPError(f"unsupported MCP transport '{self.transport}'")
        result = self.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": CLIENT_INFO,
            },
        )
        self.server_info = result or {}
        self._initialized = True
        try:
            self.notify("notifications/initialized", {})
        except MCPError:
            pass
        return self.server_info

    def close(self) -> None:
        self._closed = True
        proc = self._proc
        self._proc = None
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:  # noqa: BLE001
                try:
                    proc.kill()
                except Exception:
                    pass
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                try:
                    if stream is not None:
                        stream.close()
                except Exception:
                    pass

    # ------------------------------------------------------------------ stdio
    def _start_stdio(self) -> None:
        if not self.command:
            raise MCPError("stdio transport requires command")
        if self._proc is not None and self._proc.poll() is None:
            return  # keep the stateful session (e.g. browser) alive across calls
        merged_env = dict(os.environ)
        merged_env.update(self.env)
        try:
            self._proc = subprocess.Popen(
                [self.command, *self.args],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                env=merged_env,
            )
        except OSError as exc:
            raise MCPError(f"cannot start MCP stdio server '{self.command}': {exc}") from exc

        def _pump() -> None:
            proc = self._proc
            if proc is None or proc.stdout is None:
                return
            try:
                for line in proc.stdout:
                    if line.strip():
                        self._lines.put(line.strip())
            except Exception:  # noqa: BLE001
                return

        self._reader_thread = threading.Thread(target=_pump, daemon=True)
        self._reader_thread.start()

        def _drain_stderr() -> None:
            proc2 = self._proc
            if proc2 is None or proc2.stderr is None:
                return
            try:
                for line in proc2.stderr:
                    self._stderr_tail.append(line.rstrip())
                    if len(self._stderr_tail) > 50:
                        del self._stderr_tail[:10]
            except Exception:  # noqa: BLE001
                return

        self._stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
        self._stderr_thread.start()

    def _stdio_request(self, message: dict[str, Any]) -> dict[str, Any]:
        proc = self._proc
        if proc is None or proc.stdin is None:
            raise MCPError("stdio server is not running")
        try:
            proc.stdin.write(json.dumps(message, ensure_ascii=False) + "\n")
            proc.stdin.flush()
        except Exception as exc:  # noqa: BLE001
            raise MCPError(f"cannot write to MCP stdio server: {exc}") from exc
        deadline = time.monotonic() + self.timeout_sec
        wanted = message.get("id")
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise MCPError(f"MCP stdio request '{message.get('method')}' timed out")
            try:
                line = self._lines.get(timeout=remaining)
            except queue.Empty as exc:
                raise MCPError(f"MCP stdio request '{message.get('method')}' timed out") from exc
            try:
                payload = json.loads(line)
            except ValueError:
                continue
            if not isinstance(payload, dict):
                continue
            if payload.get("id") == wanted and ("result" in payload or "error" in payload):
                return payload
            if "method" in payload and "id" in payload:
                # Server-initiated request (sampling etc.) is unsupported: answer politely.
                self._reply_unsupported(payload)
                continue
            # Otherwise it is a notification; ignore.

    def _reply_unsupported(self, payload: dict[str, Any]) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None:
            return
        reply = {
            "jsonrpc": "2.0",
            "id": payload.get("id"),
            "error": {"code": -32601, "message": "client does not support server-initiated requests"},
        }
        try:
            proc.stdin.write(json.dumps(reply) + "\n")
            proc.stdin.flush()
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------------ http
    def _http_request(self, message: dict[str, Any]) -> dict[str, Any]:
        parsed = urlparse(self.url)
        if parsed.scheme not in ("http", "https"):
            raise MCPError(f"unsupported MCP url scheme '{parsed.scheme}'")
        # Both "http" (streamable) and "sse" servers are driven through a JSON-RPC POST;
        # the response may be a plain JSON body or an SSE stream (handled below).
        return self._http_post_streamable(message)

    def _connection(self) -> http.client.HTTPConnection:
        parsed = urlparse(self.url)
        timeout = self.timeout_sec
        if parsed.scheme == "https":
            import ssl

            ctx = ssl.create_default_context()
            if self.tls_insecure:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            return http.client.HTTPSConnection(
                parsed.hostname or "", parsed.port or 443, timeout=timeout, context=ctx
            )
        return http.client.HTTPConnection(
            parsed.hostname or "", parsed.port or 80, timeout=timeout
        )

    def _post_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        headers.update(self.headers)
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        if self._initialized:
            headers["MCP-Protocol-Version"] = PROTOCOL_VERSION
        return headers

    def _http_post_streamable(self, message: dict[str, Any]) -> dict[str, Any]:
        conn = self._connection()
        path = urlparse(self.url).path or "/"
        if urlparse(self.url).query:
            path += "?" + urlparse(self.url).query
        body = json.dumps(message, ensure_ascii=False).encode("utf-8")
        try:
            conn.request("POST", path, body=body, headers=self._post_headers())
            resp = conn.getresponse()
        except (OSError, http.client.HTTPException) as exc:
            conn.close()
            raise MCPError(f"MCP HTTP transport error: {type(exc).__name__}: {exc}") from exc
        try:
            ctype = str(resp.getheader("Content-Type") or "").lower()
            session = resp.getheader("Mcp-Session-Id")
            if session:
                self._session_id = session
            status = resp.status
            if status >= 400:
                detail = resp.read().decode("utf-8", errors="replace")[:800]
                raise MCPError(f"MCP HTTP {status}: {detail}")
            if "text/event-stream" in ctype:
                payload = self._read_sse_until_id(resp, message.get("id"))
            else:
                raw = resp.read().decode("utf-8", errors="replace")
                try:
                    payload = json.loads(raw)
                except ValueError as exc:
                    raise MCPError(f"MCP HTTP response is not JSON: {raw[:300]}") from exc
        finally:
            conn.close()
        self._check_error(payload)
        return payload

    def _http_post_sse(self, message: dict[str, Any]) -> dict[str, Any]:
        """Legacy SSE transport: POST the message and read the response from the event stream."""
        return self._http_post_streamable(message)

    @staticmethod
    def _read_sse_until_id(resp: http.client.HTTPResponse, wanted: Any) -> dict[str, Any]:
        data_lines: list[str] = []
        while True:
            line = resp.readline()
            if not line:
                break
            text = line.decode("utf-8", errors="replace").rstrip("\r\n")
            if not text:
                if data_lines:
                    raw = "\n".join(data_lines)
                    data_lines = []
                    try:
                        payload = json.loads(raw)
                    except ValueError:
                        continue
                    if payload.get("id") == wanted:
                        return payload
                continue
            if text.startswith(":"):
                continue
            if text.startswith("data:"):
                data_lines.append(text[5:].lstrip())
        raise MCPError("MCP SSE stream closed before a matching response arrived")

    @staticmethod
    def _check_error(payload: dict[str, Any]) -> None:
        error = payload.get("error")
        if isinstance(error, dict):
            raise MCPError(
                f"MCP error {error.get('code')}: {error.get('message')}"
            )

    # ------------------------------------------------------------------ public
    def request(self, method: str, params: dict[str, Any] | None = None) -> Any:
        message = self._rpc(method, params)
        if self.transport == "stdio":
            response = self._stdio_request(message)
        else:
            response = self._http_request(message)
        self._check_error(response)
        return response.get("result")

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        message = self._notify(method, params)
        if self.transport == "stdio":
            proc = self._proc
            if proc is not None and proc.stdin is not None:
                proc.stdin.write(json.dumps(message) + "\n")
                proc.stdin.flush()
        else:
            try:
                self._http_request(message)
            except MCPError:
                pass

    def list_tools(self) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        cursor: str | None = None
        for _ in range(50):
            params: dict[str, Any] = {}
            if cursor:
                params["cursor"] = cursor
            result = self.request("tools/list", params or None) or {}
            page = result.get("tools") or []
            if isinstance(page, list):
                tools.extend([t for t in page if isinstance(t, dict)])
            cursor = result.get("nextCursor") or None
            if not cursor:
                break
        return tools

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        result = self.request("tools/call", {"name": name, "arguments": arguments or {}}) or {}
        if not isinstance(result, dict):
            raise MCPError("tools/call returned a non-object result")
        return result


def content_to_text(result: dict[str, Any], max_chars: int = 120_000) -> str:
    """Flatten MCP content blocks into bounded text."""
    if not isinstance(result, dict):
        return json.dumps(result, ensure_ascii=False)[:max_chars]
    blocks = result.get("content")
    parts: list[str] = []
    if isinstance(blocks, list):
        for block in blocks:
            if not isinstance(block, dict):
                parts.append(str(block))
                continue
            btype = block.get("type")
            if btype == "text":
                parts.append(str(block.get("text", "")))
            elif btype == "resource":
                resource = block.get("resource") or {}
                parts.append(str(resource.get("text") or resource.get("uri") or ""))
            elif btype == "image":
                parts.append(f"[image {block.get('mimeType', '')} {len(str(block.get('data', '')))} bytes]")
            else:
                parts.append(json.dumps(block, ensure_ascii=False))
    if not parts and "toolResult" in result:
        parts.append(json.dumps(result["toolResult"], ensure_ascii=False))
    text = "\n".join(part for part in parts if part)
    if len(text) > max_chars:
        text = text[: max_chars // 2] + "\n... [truncated] ...\n" + text[-max_chars // 2 :]
    return text
