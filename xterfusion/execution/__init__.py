"""Tool Broker, HTTPS MITM Proxy, Managed Node Agent, Script VCS, Tool Specs, and Execution Channels."""

from .broker import ToolBroker
from .sandbox import ExecutionChannel, LocalSandboxChannel, ExecutionTimeoutError
from .channels import (
    ChannelRouter,
    DockerSandboxChannel,
    ManagedNodeChannel,
    PersistentKaliSessionChannel,
    truncate_head_tail,
)
from .node_agent import ManagedNodeAgentServer, compute_node_signature
from .proxy import TrafficRecordingProxy
from .script_vcs import ScriptVersionStore, check_forbidden_inline_execution
from .tls_ca import LocalTLSCAManager
from .tools_spec import (
    ToolRegistry,
    default_tool_catalog,
    normalize_tool_name,
    render_tool_catalog,
)
from .artifact_tools import (
    NEW_TOOL_NAMES,
    run_archive_extract,
    run_artifact_fetch,
    run_credential_reuse,
    run_hash_crack,
    run_sqlite_query,
    run_upload_exec,
    tool_output_cap,
)

__all__ = [
    "ToolBroker",
    "ExecutionChannel",
    "LocalSandboxChannel",
    "DockerSandboxChannel",
    "ManagedNodeChannel",
    "PersistentKaliSessionChannel",
    "truncate_head_tail",
    "ChannelRouter",
    "ManagedNodeAgentServer",
    "compute_node_signature",
    "ExecutionTimeoutError",
    "TrafficRecordingProxy",
    "LocalTLSCAManager",
    "ScriptVersionStore",
    "check_forbidden_inline_execution",
    "ToolRegistry",
    "NEW_TOOL_NAMES",
    "default_tool_catalog",
    "normalize_tool_name",
    "render_tool_catalog",
    "run_archive_extract",
    "run_artifact_fetch",
    "run_credential_reuse",
    "run_hash_crack",
    "run_sqlite_query",
    "run_upload_exec",
    "tool_output_cap",
]
