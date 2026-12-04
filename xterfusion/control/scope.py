"""Three-layer authorization scope enforcement and strict subset inheritance (§4.5, §5.1)."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from urllib.parse import urlparse

from xterfusion.models import ScopePolicy


@dataclass
class ScopeCheckResult:
    allowed: bool
    reason: str
    unknown_asset: bool = False
    resolved_host: str = ""
    resolved_port: int | None = None


def extract_host_port(target: str, port: int | None = None) -> tuple[str, int | None]:
    """Extract normalized (host, port) from URL, host:port, IP, or domain."""
    raw = (target or "").strip()
    if "://" in raw:
        parsed = urlparse(raw)
        host = (parsed.hostname or "").lower().rstrip(".")
        resolved_port = port if port is not None else parsed.port
        if resolved_port is None and parsed.scheme in ("http", "https"):
            resolved_port = 80 if parsed.scheme == "http" else 443
        return host, resolved_port

    if ":" in raw and raw.count(":") == 1:
        host_part, port_part = raw.rsplit(":", 1)
        try:
            p = int(port_part)
            return host_part.strip().lower().rstrip("."), port if port is not None else p
        except ValueError:
            pass

    return raw.lower().rstrip("."), port


def _matches_target_entry(host: str, raw_target: str, entry: str) -> bool:
    e = entry.strip().lower().rstrip(".")
    if not e:
        return False
    if host == e or raw_target.lower() == e:
        return True
    if host.endswith("." + e):
        return True
    try:
        net = ipaddress.ip_network(e, strict=False)
        ip_obj = ipaddress.ip_address(host)
        return ip_obj in net
    except ValueError:
        return False


class ScopeEnforcer:
    """Deterministic scope validator used at Context, Proposal, and Execution layers."""

    @staticmethod
    def is_local_workspace_target(target: str) -> bool:
        raw = (target or "").strip().lower()
        return raw in ("workspace://local", "local_workspace", "workspace") or raw.startswith("workspace://")

    @staticmethod
    def check_target(
        scope: ScopePolicy,
        target: str,
        port: int | None = None,
    ) -> ScopeCheckResult:
        if ScopeEnforcer.is_local_workspace_target(target):
            if scope.allow_local_workspace:
                return ScopeCheckResult(
                    allowed=True,
                    reason="Matched authorized local CTF challenge workspace.",
                    resolved_host="workspace",
                    resolved_port=None,
                )
            return ScopeCheckResult(
                allowed=False,
                reason="Local workspace execution is not enabled in ScopePolicy (allow_local_workspace=False).",
                unknown_asset=False,
                resolved_host="workspace",
                resolved_port=None,
            )

        host, resolved_port = extract_host_port(target, port)
        if not host:
            return ScopeCheckResult(
                allowed=False,
                reason="Empty or unparseable target.",
                unknown_asset=True,
            )

        # 1. Forbidden targets ALWAYS override allowed entries
        for forbidden in scope.forbidden_targets:
            if _matches_target_entry(host, target, forbidden):
                return ScopeCheckResult(
                    allowed=False,
                    reason=f"Target '{target}' matches forbidden entry '{forbidden}'.",
                    unknown_asset=False,
                    resolved_host=host,
                    resolved_port=resolved_port,
                )

        # 2. Forbidden ports ALWAYS override allowed ports
        if resolved_port is not None and resolved_port in scope.forbidden_ports:
            return ScopeCheckResult(
                allowed=False,
                reason=f"Port {resolved_port} is explicitly forbidden.",
                unknown_asset=False,
                resolved_host=host,
                resolved_port=resolved_port,
            )

        # 3. Allowed port filter (if configured)
        if resolved_port is not None and scope.allowed_ports:
            if resolved_port not in scope.allowed_ports:
                return ScopeCheckResult(
                    allowed=False,
                    reason=f"Port {resolved_port} is outside allowed_ports {scope.allowed_ports}.",
                    unknown_asset=False,
                    resolved_host=host,
                    resolved_port=resolved_port,
                )

        # 4. Allowed hosts / domains / CIDRs
        for h in scope.allowed_hosts:
            if host == h.strip().lower().rstrip("."):
                return ScopeCheckResult(
                    allowed=True,
                    reason=f"Matched allowed host '{h}'.",
                    resolved_host=host,
                    resolved_port=resolved_port,
                )

        for dom in scope.allowed_domains:
            d = dom.strip().lower().lstrip(".").rstrip(".")
            if host == d or host.endswith("." + d):
                return ScopeCheckResult(
                    allowed=True,
                    reason=f"Matched allowed domain '{dom}'.",
                    resolved_host=host,
                    resolved_port=resolved_port,
                )

        try:
            ip_obj = ipaddress.ip_address(host)
            for cidr in scope.allowed_cidrs:
                if ip_obj in ipaddress.ip_network(cidr, strict=False):
                    return ScopeCheckResult(
                        allowed=True,
                        reason=f"Matched allowed CIDR '{cidr}'.",
                        resolved_host=host,
                        resolved_port=resolved_port,
                    )
        except ValueError:
            pass

        # 5. Unattributed / out-of-scope target -> stop and report
        return ScopeCheckResult(
            allowed=False,
            reason=f"Target '{target}' (host='{host}') is not within authorized scope; stop and report.",
            unknown_asset=scope.stop_on_unknown_asset,
            resolved_host=host,
            resolved_port=resolved_port,
        )

    @staticmethod
    def validate_inheritance(parent: ScopePolicy, child: ScopePolicy) -> tuple[bool, str]:
        """Verify child scope is strictly contained in parent scope (never widens)."""
        # Forbidden entries from parent must be preserved
        parent_forb = {f.strip().lower().rstrip(".") for f in parent.forbidden_targets}
        child_forb = {f.strip().lower().rstrip(".") for f in child.forbidden_targets}
        missing_forb = parent_forb - child_forb
        if missing_forb:
            return (
                False,
                f"Child scope dropped parent forbidden targets: {sorted(missing_forb)}",
            )

        missing_forb_ports = set(parent.forbidden_ports) - set(child.forbidden_ports)
        if missing_forb_ports:
            return (
                False,
                f"Child scope dropped parent forbidden ports: {sorted(missing_forb_ports)}",
            )

        if parent.stop_on_unknown_asset and not child.stop_on_unknown_asset:
            return False, "Child scope cannot disable stop_on_unknown_asset."

        if child.allow_local_workspace and not parent.allow_local_workspace:
            return False, "Child scope cannot enable allow_local_workspace when parent disallows it."

        # Child allowed hosts must be allowed by parent
        for h in child.allowed_hosts:
            res = ScopeEnforcer.check_target(parent, h)
            if not res.allowed:
                return False, f"Child allowed_host '{h}' widens parent scope: {res.reason}"

        # Child allowed domains must be equal to or subdomain of parent allowed_domains
        parent_domains = [d.strip().lower().lstrip(".").rstrip(".") for d in parent.allowed_domains]
        for cd in child.allowed_domains:
            norm_cd = cd.strip().lower().lstrip(".").rstrip(".")
            if not any(norm_cd == pd or norm_cd.endswith("." + pd) for pd in parent_domains):
                return False, f"Child allowed_domain '{cd}' widens parent domains {parent.allowed_domains}."
            # Also ensure child domain is not forbidden in parent
            if any(_matches_target_entry(norm_cd, norm_cd, pf) for pf in parent.forbidden_targets):
                return False, f"Child allowed_domain '{cd}' conflicts with parent forbidden_targets."

        # Child allowed CIDRs must be subnets of parent allowed CIDRs
        parent_nets = [ipaddress.ip_network(c, strict=False) for c in parent.allowed_cidrs]
        for cc in child.allowed_cidrs:
            child_net = ipaddress.ip_network(cc, strict=False)
            if not any(
                child_net.version == pn.version and child_net.subnet_of(pn)
                for pn in parent_nets
            ):
                return False, f"Child allowed_cidr '{cc}' widens parent CIDRs {parent.allowed_cidrs}."

        # Child allowed ports must not exceed parent allowed ports
        if parent.allowed_ports:
            if not child.allowed_ports:
                return False, "Child scope removed parent allowed_ports restriction."
            extra_ports = set(child.allowed_ports) - set(parent.allowed_ports)
            if extra_ports:
                return False, f"Child allowed_ports {sorted(extra_ports)} widen parent allowed_ports."

        return True, "Scope inheritance verified (strict subset)."
