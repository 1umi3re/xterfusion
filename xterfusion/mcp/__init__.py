"""MCP client federation (stdio / HTTP-SSE), tool discovery and ToolSpec sync."""

from xterfusion.mcp.channel import MCPChannel
from xterfusion.mcp.manager import (
    DEFAULT_SCOPE_PARAM_NAMES,
    MCP_PRESETS,
    MCPManager,
    safe_name,
)
from xterfusion.mcp.protocol import (
    PROTOCOL_VERSION,
    MCPClient,
    MCPError,
    content_to_text,
    expand_mapping,
)

__all__ = [
    "DEFAULT_SCOPE_PARAM_NAMES",
    "MCPChannel",
    "MCPClient",
    "MCPError",
    "MCPManager",
    "MCP_PRESETS",
    "PROTOCOL_VERSION",
    "content_to_text",
    "expand_mapping",
    "safe_name",
]
