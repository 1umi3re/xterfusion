"""Unified collaboration protocol and adapters for external specialized systems (§5)."""

from .protocol import CollaborationOrchestrator, ExternalSystemAdapter
from .adapters import (
    BinaryMindAdapter,
    ExploitAgentAdapter,
    IEASMAdapter,
    SOKAdapter,
    VulnHunterAdapter,
)

__all__ = [
    "CollaborationOrchestrator",
    "ExternalSystemAdapter",
    "IEASMAdapter",
    "SOKAdapter",
    "VulnHunterAdapter",
    "BinaryMindAdapter",
    "ExploitAgentAdapter",
]
