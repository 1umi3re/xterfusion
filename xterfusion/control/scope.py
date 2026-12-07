"""Three-layer authorization scope enforcement and strict subset inheritance (§4.5, §5.1).

Extended for universal pentest coverage:
  * CIDR targets (network scans) gated by ``allow_cidr_targets`` and subnet containment
  * host-list batch validation with a hard ``max_targets_per_action`` cap
  * explicit port ranges (``allowed_port_ranges``) with forbidden-port precedence
  * passive-OSINT gate (``allow_passive_osint``) carried through scope inheritance
"""

from __future__ import annotations

from dataclasses import dataclass, field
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


@dataclass
class ScopeBatchResult:
    allowed: bool
    reason: str
    checked: int = 0
    denied: list[str] = field(default_factory=list)
    results: list[ScopeCheckResult] = field(default_factory=list)


def extract_host_port(target: str, port: int | None = None) -> tuple[str, int | None]:
    """Extract normalized (host, port) from URL, host:port, IP, CIDR, or domain."""
    raw = (target or "").strip()
    if "://" in raw:
        parsed = urlparse(raw)
        host = (parsed.hostname or "").lower().rstrip(".")
        resolved_port = port if port is not None else parsed.port
        if resolved_port is None and parsed.scheme in ("http", "https"):
            resolved_port = 80 if parsed.scheme == "http" else 443
        return host, resolved_port

    if ":" in raw and raw.count(":") == 1 and not raw.endswith(":"):
        host_part, port_part = raw.rsplit(":", 1)
        try:
            p = int(port_part)
            return host_part.strip().lower().rstrip("."), port if port is not None else p
        except ValueError:
            pass

    return raw.lower().rstrip("."), port


def parse_port_range(spec: str) -> tuple[int, int] | None:
    """Parse ``80``, ``1-1024`` (or ``1:1024``) into an inclusive (low, high) pair."""
    raw = str(spec or "").strip()
    if not raw:
        return None
    sep = "-" if "-" in raw else (":" if ":" in raw else "")
    if sep:
        left, _, right = raw.partition(sep)
        try:
            low, high = int(left), int(right)
        except ValueError:
            return None
    else:
        try:
            low = high = int(raw)
        except ValueError:
            return None
    if not (0 <= low <= high <= 65535):
        return None
    return low, high


def _merge_intervals(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not intervals:
        return []
    ordered = sorted(intervals)
    merged: list[tuple[int, int]] = [ordered[0]]
    for low, high in ordered[1:]:
        last_low, last_high = merged[-1]
        if low <= last_high + 1:
            merged[-1] = (last_low, max(last_high, high))
        else:
            merged.append((low, high))
    return merged


def _allowed_intervals(scope: ScopePolicy) -> list[tuple[int, int]]:
    intervals: list[tuple[int, int]] = [(int(p), int(p)) for p in scope.allowed_ports]
    for raw in scope.allowed_port_ranges:
        parsed = parse_port_range(raw)
        if parsed:
            intervals.append(parsed)
    return _merge_intervals(intervals)


def _range_covered(low: int, high: int, intervals: list[tuple[int, int]]) -> bool:
    for i_low, i_high in intervals:
        if i_low <= low and high <= i_high:
            return True
    return False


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
    except ValueError:
        return False
    try:
        ip_obj = ipaddress.ip_address(host)
        return ip_obj in net
    except ValueError:
        pass
    try:
        host_net = ipaddress.ip_network(host, strict=False)
        return host_net.overlaps(net)
    except ValueError:
        return False


def _port_allowed(scope: ScopePolicy, port: int) -> tuple[bool, str]:
    if port in scope.forbidden_ports:
        return False, f"Port {port} is explicitly forbidden."
    if not scope.allowed_ports and not scope.allowed_port_ranges:
        return True, ""
    if port in scope.allowed_ports:
        return True, ""
    for raw in scope.allowed_port_ranges:
        parsed = parse_port_range(raw)
        if parsed and parsed[0] <= port <= parsed[1]:
            return True, ""
    return (
        False,
        f"Port {port} is outside allowed_ports {scope.allowed_ports} "
        f"and allowed_port_ranges {scope.allowed_port_ranges}.",
    )


def _check_cidr_target(scope: ScopePolicy, cidr_text: str) -> ScopeCheckResult:
    if not scope.allow_cidr_targets:
        return ScopeCheckResult(
            allowed=False,
            reason=(
                f"CIDR target '{cidr_text}' is not enabled "
                "(ScopePolicy.allow_cidr_targets=False)."
            ),
            resolved_host=cidr_text,
        )
    try:
        target_net = ipaddress.ip_network(cidr_text, strict=False)
    except ValueError:
        return ScopeCheckResult(
            allowed=False,
            reason=f"Unparseable CIDR target '{cidr_text}'.",
            unknown_asset=scope.stop_on_unknown_asset,
            resolved_host=cidr_text,
        )

    for forbidden in scope.forbidden_targets:
        entry = forbidden.strip().lower().rstrip(".")
        try:
            forb_net = ipaddress.ip_network(entry, strict=False)
            if target_net.version == forb_net.version and target_net.overlaps(forb_net):
                return ScopeCheckResult(
                    allowed=False,
                    reason=(
                        f"CIDR target '{cidr_text}' intersects forbidden entry "
                        f"'{forbidden}'."
                    ),
                    resolved_host=cidr_text,
                )
            continue
        except ValueError:
            pass
        try:
            forb_ip = ipaddress.ip_address(entry)
            if forb_ip.version == target_net.version and forb_ip in target_net:
                return ScopeCheckResult(
                    allowed=False,
                    reason=(
                        f"CIDR target '{cidr_text}' contains forbidden host "
                        f"'{forbidden}'."
                    ),
                    resolved_host=cidr_text,
                )
        except ValueError:
            continue

    for cidr in scope.allowed_cidrs:
        try:
            allowed_net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        if target_net.version == allowed_net.version and target_net.subnet_of(allowed_net):
            return ScopeCheckResult(
                allowed=True,
                reason=f"CIDR target '{cidr_text}' is a subnet of allowed CIDR '{cidr}'.",
                resolved_host=cidr_text,
            )

    return ScopeCheckResult(
        allowed=False,
        reason=(
            f"CIDR target '{cidr_text}' is not contained in any allowed_cidrs "
            f"{scope.allowed_cidrs}."
        ),
        unknown_asset=scope.stop_on_unknown_asset,
        resolved_host=cidr_text,
    )


def split_target_list(targets: str | list[str] | tuple[str, ...]) -> list[str]:
    """Split a batch target expression (comma/whitespace separated) into items."""
    if isinstance(targets, (list, tuple)):
        raw_items = [str(t) for t in targets]
    else:
        raw_items = str(targets or "").replace(",", " ").replace(";", " ").split()
    return [item.strip() for item in raw_items if item.strip()]


class ScopeEnforcer:
    """Deterministic scope validator used at Context, Proposal, and Execution layers."""

    @staticmethod
    def is_local_workspace_target(target: str) -> bool:
        raw = (target or "").strip().lower()
        return raw in ("workspace://local", "local_workspace", "workspace") or raw.startswith("workspace://")

    @staticmethod
    def check_port_range(scope: ScopePolicy, port_range: str) -> tuple[bool, str]:
        """Validate a whole port range against forbidden ports and allowed ranges."""
        parsed = parse_port_range(port_range)
        if parsed is None:
            return False, f"Invalid port range '{port_range}' (expected e.g. 80, 1-1024)."
        low, high = parsed
        forbidden_hits = [p for p in scope.forbidden_ports if low <= int(p) <= high]
        if forbidden_hits:
            return False, f"Port range '{port_range}' includes forbidden ports {forbidden_hits}."
        intervals = _allowed_intervals(scope)
        if intervals and not _range_covered(low, high, intervals):
            return False, (
                f"Port range '{port_range}' is not fully covered by allowed ports "
                f"{scope.allowed_ports} / ranges {scope.allowed_port_ranges}."
            )
        return True, f"Port range '{port_range}' is within authorized ports."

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

        # CIDR targets (network scans) take a dedicated containment path.
        if "/" in host:
            return _check_cidr_target(scope, host)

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

        # 2. Port checks (forbidden wins; allowed_ports/allowed_port_ranges filter)
        if resolved_port is not None:
            port_ok, port_reason = _port_allowed(scope, int(resolved_port))
            if not port_ok:
                return ScopeCheckResult(
                    allowed=False,
                    reason=port_reason,
                    unknown_asset=False,
                    resolved_host=host,
                    resolved_port=resolved_port,
                )

        # 3. Allowed hosts / domains / CIDRs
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

        # 4. Unattributed / out-of-scope target -> stop and report
        return ScopeCheckResult(
            allowed=False,
            reason=f"Target '{target}' (host='{host}') is not within authorized scope; stop and report.",
            unknown_asset=scope.stop_on_unknown_asset,
            resolved_host=host,
            resolved_port=resolved_port,
        )

    @staticmethod
    def check_targets(
        scope: ScopePolicy,
        targets: str | list[str] | tuple[str, ...],
        ports: list[int] | None = None,
        port_range: str = "",
        port_ranges: list[str] | None = None,
    ) -> ScopeBatchResult:
        """Validate a batch of targets (and optional port list/range) in one call.

        Used by external tool adapters (nmap host lists, scanner target lists) so a
        single action can never smuggle an out-of-scope host past the broker.
        """
        items = split_target_list(targets)
        if not items:
            return ScopeBatchResult(allowed=False, reason="Empty target list.")
        if len(items) > int(scope.max_targets_per_action):
            return ScopeBatchResult(
                allowed=False,
                reason=(
                    f"Target list has {len(items)} entries which exceeds "
                    f"max_targets_per_action={scope.max_targets_per_action}."
                ),
                checked=len(items),
                denied=items,
            )

        wanted_ports: list[int] = []
        for raw_port in ports or []:
            try:
                wanted_ports.append(int(raw_port))
            except (TypeError, ValueError):
                return ScopeBatchResult(
                    allowed=False,
                    reason=f"Invalid port value {raw_port!r}.",
                    checked=len(items),
                )
        for candidate_range in ([port_range] if port_range else []) + list(port_ranges or []):
            ok, reason = ScopeEnforcer.check_port_range(scope, candidate_range)
            if not ok:
                return ScopeBatchResult(
                    allowed=False,
                    reason=reason,
                    checked=len(items),
                    denied=items,
                )

        results: list[ScopeCheckResult] = []
        denied: list[str] = []
        for item in items:
            if wanted_ports:
                per_target = [ScopeEnforcer.check_target(scope, item, p) for p in wanted_ports]
            else:
                per_target = [ScopeEnforcer.check_target(scope, item)]
            results.extend(per_target)
            bad = [r for r in per_target if not r.allowed]
            if bad:
                denied.append(item)

        if denied:
            first_reason = next(
                (r.reason for r in results if not r.allowed and r.resolved_host in denied),
                "Target list contains out-of-scope entries.",
            )
            return ScopeBatchResult(
                allowed=False,
                reason=f"{len(denied)} target(s) denied: {first_reason}",
                checked=len(results),
                denied=denied,
                results=results,
            )
        return ScopeBatchResult(
            allowed=True,
            reason=f"All {len(items)} target(s) are within authorized scope.",
            checked=len(results),
            results=results,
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

        if child.allow_cidr_targets and not parent.allow_cidr_targets:
            return False, "Child scope cannot enable allow_cidr_targets when parent disallows it."

        if child.allow_passive_osint and not parent.allow_passive_osint:
            return False, "Child scope cannot enable allow_passive_osint when parent disallows it."

        if int(child.max_targets_per_action) > int(parent.max_targets_per_action):
            return (
                False,
                f"Child max_targets_per_action={child.max_targets_per_action} widens "
                f"parent max={parent.max_targets_per_action}.",
            )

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
        # NOTE: parent forbidden entries are always preserved (checked above) and are
        # evaluated at target-check time, so a child CIDR that geometrically contains a
        # forbidden host does not widen effective access; only dropping the forbidden
        # entry would (and that is rejected above).

        # Port restrictions: child explicit ports must be allowed by parent.
        parent_restricts_ports = bool(parent.allowed_ports or parent.allowed_port_ranges)
        if parent_restricts_ports and not (child.allowed_ports or child.allowed_port_ranges):
            return False, "Child scope removed parent allowed_ports/port_ranges restriction."
        if parent_restricts_ports:
            for p in child.allowed_ports:
                ok, reason = _port_allowed(parent, int(p))
                if not ok:
                    return False, f"Child allowed_port {p} widens parent scope: {reason}"
        # Child port ranges must be fully covered by parent restrictions.
        for raw_range in child.allowed_port_ranges:
            parsed = parse_port_range(raw_range)
            if parsed is None:
                return False, f"Child allowed_port_range '{raw_range}' is invalid."
            low, high = parsed
            forbidden_hits = [p for p in parent.forbidden_ports if low <= int(p) <= high]
            if forbidden_hits:
                return False, (
                    f"Child allowed_port_range '{raw_range}' includes parent forbidden "
                    f"ports {forbidden_hits}."
                )
            if parent_restricts_ports and not _range_covered(
                low, high, _allowed_intervals(parent)
            ):
                return False, (
                    f"Child allowed_port_range '{raw_range}' widens parent port "
                    f"restrictions ({parent.allowed_ports} / {parent.allowed_port_ranges})."
                )

        return True, "Scope inheritance verified (strict subset)."
