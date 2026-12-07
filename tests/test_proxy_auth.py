"""Recording-proxy authentication for containerized adapter egress."""

from __future__ import annotations

import base64
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from xterfusion.app import XterFusionApp


def _basic(user: str, password: str) -> str:
    raw = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {raw}"


class TestProxyAuth(unittest.TestCase):
    def test_proxy_auth_token_enforced_and_used_by_pentest_channel(self) -> None:
        with mock.patch.dict(
            "os.environ",
            {"XF_PROXY_AUTH_TOKEN": "s3cret", "XF_PENTEST_IMAGE": "xf-pentest:test"},
            clear=False,
        ):
            with tempfile.TemporaryDirectory() as tmp:
                app = XterFusionApp(Path(tmp) / "data", proxy_port=0)
                try:
                    self.assertEqual(app.proxy.auth_token, "s3cret")
                    self.assertTrue(app.proxy.proxy_auth_ok({"Proxy-Authorization": _basic("xf", "s3cret")}))
                    self.assertFalse(app.proxy.proxy_auth_ok({"Proxy-Authorization": _basic("xf", "wrong")}))
                    self.assertFalse(app.proxy.proxy_auth_ok({}))
                    self.assertFalse(app.proxy.proxy_auth_ok({"Proxy-Authorization": "Basic not-base64"}))
                    # The container proxy URL embeds the token so adapters authenticate.
                    self.assertIn("xf:s3cret@", app.pentest_channel.proxy_url)
                    status = app.proxy.get_status()
                    self.assertTrue(status["auth_required"])
                finally:
                    app.close()

    def test_no_token_means_loopback_style_access(self) -> None:
        with mock.patch.dict("os.environ", {"XF_PROXY_AUTH_TOKEN": ""}, clear=False):
            with tempfile.TemporaryDirectory() as tmp:
                app = XterFusionApp(Path(tmp) / "data", proxy_port=0)
                try:
                    self.assertEqual(app.proxy.auth_token, "")
                    self.assertTrue(app.proxy.proxy_auth_ok({}))
                    self.assertNotIn("@", app.pentest_channel.proxy_url)
                finally:
                    app.close()


if __name__ == "__main__":
    unittest.main()
