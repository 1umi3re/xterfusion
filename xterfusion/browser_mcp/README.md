# XterFusion Browser MCP server

A small stdio MCP server that exposes Playwright browser automation to the XterFusion
MCP federation. It is **disabled by default** and must be registered explicitly:

```bash
curl -s -X POST http://127.0.0.1:8765/api/mcp/servers \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "browser",
    "transport": "stdio",
    "command": "node",
    "args": ["'$PWD'/xterfusion/browser_mcp/server.mjs"],
    "risk_level": "high",
    "default_decision": "ask",
    "network": true
  }'
```

Then refresh/discover tools:

```bash
curl -s -X POST http://127.0.0.1:8765/api/mcp/servers/<server_id>/refresh
```

## Requirements

- Node >= 20
- Playwright + Chromium:

```bash
npm i -g playwright
npx playwright install chromium
# if the module is not globally resolvable, point the server at it:
export XF_PLAYWRIGHT_PATH=/path/to/node_modules/playwright
```

## Tools

| Tool | Purpose |
| --- | --- |
| `browser_open` | open an authorized http(s) URL, returns title/url/status |
| `browser_snapshot` | visible text (≤20k), links and forms |
| `browser_click` / `browser_fill` / `browser_press` | UI interaction |
| `browser_requests` | recorded requests/responses (≤300) for API discovery |
| `browser_screenshot` | full-page PNG into `/work/screenshots` (or `XF_BROWSER_OUTPUT_DIR`) |
| `browser_evaluate` | evaluate JS in page (high risk; approval required) |
| `browser_cookies` | current context cookies |
| `browser_close` | close browser and reset state |

## Security notes

- Only `http://` / `https://` URLs are accepted; `file://` and other schemes are rejected.
- Headless Chromium with `--no-sandbox` is used because it runs inside the operator's
  container/session; XterFusion enforces target Scope *before* the MCP call (URL params are
  extracted and re-checked by the MCP channel).
- The server runs on the host (it needs Chromium); register it only on trusted operators.
- `browser_evaluate` and `browser_click` should stay at `default_decision=ask`.
