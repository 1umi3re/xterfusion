"""Extended ScopePolicy tests: CIDR targets, host lists, port ranges, OSINT gate, inheritance."""

from __future__ import annotations

import unittest

from xterfusion.control.scope import ScopeEnforcer, parse_port_range, split_target_list
from xterfusion.models import ScopePolicy


def _scope(**kwargs) -> ScopePolicy:
    base = dict(
        allowed_hosts=["127.0.0.1"],
        allowed_domains=["corp.local"],
        allowed_cidrs=["10.20.0.0/24", "2001:db8::/32"],
        allowed_ports=[80, 443],
        forbidden_targets=["10.20.0.1", "mgmt.corp.local"],
        forbidden_ports=[22],
    )
    base.update(kwargs)
    return ScopePolicy(**base)


class TestScopePolicyModel(unittest.TestCase):
    def test_roundtrip_with_new_fields(self) -> None:
        scope = ScopePolicy(
            allowed_ports=[80],
            allowed_port_ranges=["8000-8100"],
            allow_cidr_targets=True,
            allow_passive_osint=True,
            max_targets_per_action=12,
        )
        again = ScopePolicy.from_dict(scope.to_dict())
        self.assertEqual(again.allowed_port_ranges, ["8000-8100"])
        self.assertTrue(again.allow_cidr_targets)
        self.assertTrue(again.allow_passive_osint)
        self.assertEqual(again.max_targets_per_action, 12)

    def test_from_dict_backward_compatible(self) -> None:
        scope = ScopePolicy.from_dict({"allowed_hosts": ["a.test"], "allowed_ports": [80]})
        self.assertEqual(scope.allowed_port_ranges, [])
        self.assertFalse(scope.allow_cidr_targets)
        self.assertFalse(scope.allow_passive_osint)
        self.assertEqual(scope.max_targets_per_action, 256)


class TestCidrTargets(unittest.TestCase):
    def test_cidr_denied_unless_enabled(self) -> None:
        res = ScopeEnforcer.check_target(_scope(), "10.20.0.0/24")
        self.assertFalse(res.allowed)
        self.assertIn("allow_cidr_targets", res.reason)

    def test_cidr_subnet_allowed_when_enabled(self) -> None:
        scope = _scope(allow_cidr_targets=True)
        res = ScopeEnforcer.check_target(scope, "10.20.0.128/25")
        self.assertTrue(res.allowed)
        self.assertIn("subnet", res.reason)

    def test_cidr_outside_allowed_ranges_denied(self) -> None:
        scope = _scope(allow_cidr_targets=True)
        res = ScopeEnforcer.check_target(scope, "10.21.0.0/24")
        self.assertFalse(res.allowed)

    def test_cidr_intersecting_forbidden_network_denied(self) -> None:
        scope = _scope(
            allow_cidr_targets=True,
            forbidden_targets=["10.20.0.0/28"],
        )
        res = ScopeEnforcer.check_target(scope, "10.20.0.0/24")
        self.assertFalse(res.allowed)
        self.assertIn("forbidden", res.reason)

    def test_cidr_containing_forbidden_host_denied(self) -> None:
        scope = _scope(allow_cidr_targets=True)
        res = ScopeEnforcer.check_target(scope, "10.20.0.0/24")
        self.assertFalse(res.allowed)
        self.assertIn("10.20.0.1", res.reason)

    def test_ipv6_cidr_subnet(self) -> None:
        scope = _scope(allow_cidr_targets=True)
        res = ScopeEnforcer.check_target(scope, "2001:db8:1::/48")
        self.assertTrue(res.allowed)

    def test_plain_ip_still_uses_cidr_membership(self) -> None:
        res = ScopeEnforcer.check_target(_scope(), "10.20.0.5")
        self.assertTrue(res.allowed)


class TestPortRanges(unittest.TestCase):
    def test_single_port_inside_range_allowed(self) -> None:
        scope = _scope(allowed_ports=[], allowed_port_ranges=["8000-8100"])
        self.assertTrue(ScopeEnforcer.check_target(scope, "127.0.0.1", 8080).allowed)

    def test_single_port_outside_range_denied(self) -> None:
        scope = _scope(allowed_ports=[], allowed_port_ranges=["8000-8100"])
        res = ScopeEnforcer.check_target(scope, "127.0.0.1", 9000)
        self.assertFalse(res.allowed)
        self.assertIn("outside allowed_ports", res.reason)

    def test_forbidden_port_wins_over_range(self) -> None:
        scope = _scope(allowed_ports=[], allowed_port_ranges=["1-1024"], forbidden_ports=[22])
        res = ScopeEnforcer.check_target(scope, "127.0.0.1", 22)
        self.assertFalse(res.allowed)
        self.assertIn("forbidden", res.reason)

    def test_check_port_range_coverage(self) -> None:
        ranged = _scope(allowed_ports=[], allowed_port_ranges=["80-90"])
        ok, _ = ScopeEnforcer.check_port_range(ranged, "80-90")
        self.assertTrue(ok)
        # Explicit allowed_ports {80,443} cannot cover a whole 80-90 range.
        ok, _ = ScopeEnforcer.check_port_range(_scope(), "80-90")
        self.assertFalse(ok)
        ok_single, _ = ScopeEnforcer.check_port_range(_scope(), "80")
        self.assertTrue(ok_single)

    def test_check_port_range_not_covered(self) -> None:
        scope = _scope(allowed_ports=[], allowed_port_ranges=["8000-8100"])
        ok, reason = ScopeEnforcer.check_port_range(scope, "80-90")
        self.assertFalse(ok)
        self.assertIn("not fully covered", reason)

    def test_check_port_range_forbidden_and_invalid(self) -> None:
        scope = _scope(allowed_ports=[], allowed_port_ranges=["1-1024"], forbidden_ports=[22])
        ok, reason = ScopeEnforcer.check_port_range(scope, "20-25")
        self.assertFalse(ok)
        self.assertIn("forbidden", reason)
        ok, reason = ScopeEnforcer.check_port_range(scope, "nonsense")
        self.assertFalse(ok)

    def test_parse_port_range(self) -> None:
        self.assertEqual(parse_port_range("80"), (80, 80))
        self.assertEqual(parse_port_range("1-1024"), (1, 1024))
        self.assertEqual(parse_port_range("1:1024"), (1, 1024))
        self.assertIsNone(parse_port_range(""))
        self.assertIsNone(parse_port_range("5-1"))
        self.assertIsNone(parse_port_range("70000"))


class TestBatchTargets(unittest.TestCase):
    def test_split_target_list(self) -> None:
        self.assertEqual(split_target_list("a.test,b.test c.test"), ["a.test", "b.test", "c.test"])
        self.assertEqual(split_target_list(["a", " ", "b"]), ["a", "b"])

    def test_all_targets_allowed(self) -> None:
        res = ScopeEnforcer.check_targets(_scope(), ["127.0.0.1", "10.20.0.7"])
        self.assertTrue(res.allowed)
        self.assertEqual(res.checked, 2)

    def test_one_target_denied_blocks_batch(self) -> None:
        res = ScopeEnforcer.check_targets(_scope(), ["127.0.0.1", "evil.example"])
        self.assertFalse(res.allowed)
        self.assertEqual(res.denied, ["evil.example"])

    def test_target_cap(self) -> None:
        scope = _scope(max_targets_per_action=2)
        res = ScopeEnforcer.check_targets(scope, ["127.0.0.1", "10.20.0.2", "10.20.0.3"])
        self.assertFalse(res.allowed)
        self.assertIn("max_targets_per_action", res.reason)

    def test_ports_and_range_validated(self) -> None:
        scope = _scope(allowed_ports=[], allowed_port_ranges=["8000-8100"])
        ok = ScopeEnforcer.check_targets(scope, ["127.0.0.1"], port_range="8000-8099")
        self.assertTrue(ok.allowed)
        bad = ScopeEnforcer.check_targets(scope, ["127.0.0.1"], port_range="1-100")
        self.assertFalse(bad.allowed)

    def test_empty_batch_denied(self) -> None:
        self.assertFalse(ScopeEnforcer.check_targets(_scope(), "").allowed)


class TestScopeInheritance(unittest.TestCase):
    def test_parent_restriction_removal_denied(self) -> None:
        parent = _scope()
        child = ScopePolicy(
            allowed_hosts=["127.0.0.1"],
            allowed_domains=["corp.local"],
            allowed_cidrs=["10.20.0.0/24", "2001:db8::/32"],
            forbidden_targets=["10.20.0.1", "mgmt.corp.local"],
            forbidden_ports=[22],
        )
        ok, reason = ScopeEnforcer.validate_inheritance(parent, child)
        self.assertFalse(ok)
        self.assertIn("removed parent", reason)

    def test_narrower_ranges_allowed(self) -> None:
        parent = _scope(allowed_ports=[], allowed_port_ranges=["8000-8100"])
        child = _scope(allowed_ports=[], allowed_port_ranges=["8000-8050"])
        ok, reason = ScopeEnforcer.validate_inheritance(parent, child)
        self.assertTrue(ok, reason)

    def test_wider_ranges_denied(self) -> None:
        parent = _scope(allowed_ports=[], allowed_port_ranges=["8000-8100"])
        child = _scope(allowed_ports=[], allowed_port_ranges=["8000-9000"])
        ok, reason = ScopeEnforcer.validate_inheritance(parent, child)
        self.assertFalse(ok)
        self.assertIn("widens", reason)

    def test_forbidden_port_inside_child_range_denied(self) -> None:
        parent = _scope(allowed_ports=[], allowed_port_ranges=["1-1024"], forbidden_ports=[22])
        child = _scope(allowed_ports=[], allowed_port_ranges=["20-30"], forbidden_ports=[22])
        ok, reason = ScopeEnforcer.validate_inheritance(parent, child)
        self.assertFalse(ok)

    def test_passive_osint_and_cidr_flags_cannot_widen(self) -> None:
        parent = _scope()
        child = _scope(allow_passive_osint=True)
        ok, reason = ScopeEnforcer.validate_inheritance(parent, child)
        self.assertFalse(ok)
        self.assertIn("allow_passive_osint", reason)

        child2 = _scope(allow_cidr_targets=True)
        ok, reason = ScopeEnforcer.validate_inheritance(parent, child2)
        self.assertFalse(ok)
        self.assertIn("allow_cidr_targets", reason)

    def test_target_cap_cannot_widen(self) -> None:
        parent = _scope(max_targets_per_action=10)
        child = _scope(max_targets_per_action=20)
        ok, reason = ScopeEnforcer.validate_inheritance(parent, child)
        self.assertFalse(ok)
        self.assertIn("max_targets_per_action", reason)

    def test_child_cidr_with_preserved_forbidden_host_is_allowed(self) -> None:
        # Forbidden entries are preserved and evaluated at target time, so a child CIDR
        # that geometrically contains a forbidden host is not an escalation by itself.
        parent = _scope(allow_cidr_targets=True)
        child = _scope(
            allow_cidr_targets=True,
            allowed_cidrs=["10.20.0.0/24"],
            forbidden_targets=["10.20.0.1", "mgmt.corp.local"],
        )
        ok, reason = ScopeEnforcer.validate_inheritance(parent, child)
        self.assertTrue(ok, reason)
        self.assertFalse(ScopeEnforcer.check_target(child, "10.20.0.1").allowed)


if __name__ == "__main__":
    unittest.main()
