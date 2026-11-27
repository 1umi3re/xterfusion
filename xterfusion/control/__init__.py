"""Control Plane: scope enforcement, approval gate, budget, resource governance, campaigns, RBAC auth, and human control."""

from .scope import ScopeCheckResult, ScopeEnforcer, extract_host_port
from .approval import ApprovalEngine, ApprovalEvaluation
from .auth import AuthManager
from .budget import BudgetConfig, BudgetManager, EscalationDecision
from .campaign import CampaignManager
from .resource_governor import ResourceGovernor
from .controller import ControlPlane

__all__ = [
    "ScopeCheckResult",
    "ScopeEnforcer",
    "extract_host_port",
    "ApprovalEngine",
    "ApprovalEvaluation",
    "AuthManager",
    "BudgetConfig",
    "BudgetManager",
    "EscalationDecision",
    "CampaignManager",
    "ResourceGovernor",
    "ControlPlane",
]
