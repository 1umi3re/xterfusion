"""Pluggable Agent Harnesses: native (自研), pi, dsh (DeepSeek Harness), and claude."""

from .base import (
    AgentHarness,
    HarnessActionSpec,
    HarnessAvailability,
    HarnessConfig,
    HarnessContext,
    HarnessRegistry,
    HarnessResult,
    build_harness_bridge_prompt,
    extract_json_payload,
)
from .native import NativeHarness
from .external import ClaudeHarness, DSHHarness, PiHarness, SubprocessBridgeHarness

__all__ = [
    "AgentHarness",
    "HarnessActionSpec",
    "HarnessAvailability",
    "HarnessConfig",
    "HarnessContext",
    "HarnessRegistry",
    "HarnessResult",
    "NativeHarness",
    "PiHarness",
    "DSHHarness",
    "ClaudeHarness",
    "SubprocessBridgeHarness",
    "build_harness_bridge_prompt",
    "extract_json_payload",
]
