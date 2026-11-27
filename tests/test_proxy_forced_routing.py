"""Regression tests for forced MITM-proxy routing.

XterFusion's recording proxy enforces scope, decrypts TLS and records traffic.
``urllib``'s stock ``ProxyHandler`` silently connects directly when the target
matches the process-wide ``$no_proxy`` list, which would bypass all of that.
"""

from __future__ import annotations

import unittest
import urllib.request
from unittest import mock

from xterfusion.execution.sandbox import _ForcedProxyHandler


class ForcedProxyRoutingTests(unittest.TestCase):
    def test_forced_handler_routes_even_when_no_proxy_matches(self) -> None:
        req = urllib.request.Request("https://10.20.30.40:8443/api/secret")
        with mock.patch("urllib.request.proxy_bypass", return_value=True):
            _ForcedProxyHandler({}).proxy_open(req, "http://127.0.0.1:18088", "https")

        self.assertEqual(req.host, "127.0.0.1:18088")
        self.assertEqual(getattr(req, "_tunnel_host", None), "10.20.30.40:8443")

    def test_stock_handler_documents_the_bypass(self) -> None:
        req = urllib.request.Request("https://10.20.30.40:8443/api/secret")
        with mock.patch("urllib.request.proxy_bypass", return_value=True):
            urllib.request.ProxyHandler({}).proxy_open(req, "http://127.0.0.1:18088", "https")

        # The stock handler leaves the request pointing at the real target.
        self.assertEqual(req.host, "10.20.30.40:8443")


if __name__ == "__main__":
    unittest.main()