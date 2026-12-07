"""Browser MCP server protocol smoke test (no Chromium required)."""

from __future__ import annotations

from pathlib import Path
import shutil
import unittest

from xterfusion.mcp import MCPClient


NODE = shutil.which("node")
SCRIPT = Path(__file__).resolve().parents[1] / "xterfusion" / "browser_mcp" / "server.mjs"


@unittest.skipUnless(NODE, "node is required for the browser MCP smoke test")
class TestBrowserMCPServer(unittest.TestCase):
    def test_initialize_list_and_scheme_rejection(self) -> None:
        client = MCPClient(
            transport="stdio",
            command=NODE or "node",
            args=[str(SCRIPT)],
            timeout_sec=20.0,
        )
        try:
            info = client.connect()
            self.assertEqual(info["serverInfo"]["name"], "xterfusion-browser")
            tools = client.list_tools()
            names = {t["name"] for t in tools}
            self.assertTrue(
                {
                    "browser_open",
                    "browser_snapshot",
                    "browser_click",
                    "browser_fill",
                    "browser_requests",
                    "browser_screenshot",
                    "browser_evaluate",
                    "browser_close",
                }.issubset(names)
            )
            # file:// must be rejected before Playwright/browser startup.
            result = client.call_tool("browser_open", {"url": "file:///etc/passwd"})
            self.assertTrue(result.get("isError"))
            text = "\n".join(
                str(block.get("text", ""))
                for block in result.get("content", [])
                if isinstance(block, dict)
            )
            self.assertIn("http", text.lower())
            # Snapshot without a page is an actionable error, not a crash.
            snap = client.call_tool("browser_snapshot", {})
            self.assertTrue(snap.get("isError"))
        finally:
            client.close()


if __name__ == "__main__":
    unittest.main()
