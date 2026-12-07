"""General-purpose 6-category CTF solving subsystem (Web, Pwn, Reverse, Crypto, Forensics, Misc)."""

from xterfusion.ctf.flag_utils import (
    collect_static_handout_decoys,
    extract_flag_candidates,
    is_placeholder_or_decoy,
)
from xterfusion.ctf.importers import CtfChallengeImporter, CtfChallengeSpec, CtfContainerRunner
from xterfusion.ctf.platform_client import CtfPlatformClient
from xterfusion.ctf.tsecbench_driver import (
    TSecBenchRunDriver,
    TSecBenchRunOptions,
    render_tsecbench_markdown,
)
from xterfusion.ctf.tsecbench_platform import (
    DEFAULT_VPN_HEALTH_URL,
    HINT_POLICIES,
    SUBMIT_POLICIES,
    TSECBENCH_FLAG_REGEX,
    TSecBenchAuthError,
    TSecBenchChallenge,
    TSecBenchDuplicateError,
    TSecBenchError,
    TSecBenchNotFoundError,
    TSecBenchPlatformClient,
    TSecBenchSettings,
    TSecBenchSettingsService,
    TSecBenchStateError,
    TSecBenchVpnPreflightError,
    flag_preview,
    probe_endpoint,
)
from xterfusion.ctf.tools import (
    CTF_LOCAL_WORKSPACE_TOOLS,
    CTF_TOOL_NAMES,
    de_bruijn_cyclic,
    find_cyclic_offset,
    run_binary_triage,
    run_crypto_helper,
    run_ctf_workspace_inspect,
    run_forensics_inspect,
    run_gdb_batch_debug,
    run_tcp_interactive,
)
from xterfusion.ctf.workspace import CtfWorkspaceManager, classify_ctf_challenge
from xterfusion.ctf.writeup import CtfWriteupBuilder

def __getattr__(name: str):
    """Lazily import the session solver.

    ``session_solver`` depends on ``xterfusion.execution.channels``; importing it while
    ``xterfusion.execution`` is still initialising creates a cycle.  Expose it lazily so
    ``from xterfusion.ctf import BenchmarkSessionSolver`` keeps working.
    """
    if name in ("BenchmarkSessionSolver", "SessionSolveConfig"):
        from xterfusion.ctf.session_solver import BenchmarkSessionSolver, SessionSolveConfig

        return {
            "BenchmarkSessionSolver": BenchmarkSessionSolver,
            "SessionSolveConfig": SessionSolveConfig,
        }[name]
    raise AttributeError(f"module 'xterfusion.ctf' has no attribute {name!r}")


__all__ = [
    "BenchmarkSessionSolver",
    "SessionSolveConfig",
    "collect_static_handout_decoys",
    "extract_flag_candidates",
    "is_placeholder_or_decoy",
    "CTF_LOCAL_WORKSPACE_TOOLS",
    "CTF_TOOL_NAMES",
    "CtfChallengeImporter",
    "CtfChallengeSpec",
    "CtfContainerRunner",
    "CtfPlatformClient",
    "CtfWorkspaceManager",
    "CtfWriteupBuilder",
    "DEFAULT_VPN_HEALTH_URL",
    "HINT_POLICIES",
    "SUBMIT_POLICIES",
    "TSECBENCH_FLAG_REGEX",
    "TSecBenchAuthError",
    "TSecBenchChallenge",
    "TSecBenchDuplicateError",
    "TSecBenchError",
    "TSecBenchNotFoundError",
    "TSecBenchPlatformClient",
    "TSecBenchRunDriver",
    "TSecBenchRunOptions",
    "TSecBenchSettings",
    "TSecBenchSettingsService",
    "TSecBenchStateError",
    "TSecBenchVpnPreflightError",
    "flag_preview",
    "probe_endpoint",
    "render_tsecbench_markdown",
    "classify_ctf_challenge",
    "de_bruijn_cyclic",
    "find_cyclic_offset",
    "run_binary_triage",
    "run_crypto_helper",
    "run_ctf_workspace_inspect",
    "run_forensics_inspect",
    "run_gdb_batch_debug",
    "run_tcp_interactive",
]
