#!/usr/bin/env node
/**
 * XterFusion bundled Browser MCP server (stdio JSON-RPC 2.0).
 *
 * Exposes Playwright-driven browser automation to the XterFusion MCP federation:
 *   browser_open / browser_snapshot / browser_click / browser_fill / browser_press /
 *   browser_requests / browser_screenshot / browser_evaluate / browser_cookies /
 *   browser_close
 *
 * It is launched by the control plane as a stdio MCP server (see MCP presets) and is
 * DISABLED by default. Requirements:
 *   - Node >= 20
 *   - Playwright installed (set XF_PLAYWRIGHT_PATH to the module path, or install the
 *     `playwright` package next to this file / globally) and Chromium downloaded.
 *   - XF_BROWSER_OUTPUT_DIR (optional) for screenshots; defaults to /work/screenshots
 *     when the sandbox mount exists, else the OS temp dir.
 *
 * Security: http/https URLs only, no file://, headless Chromium, one browser context,
 * hard caps on text/requests/screenshot size. Scope is enforced by the XterFusion MCP
 * channel before a call reaches this server.
 */

import { createRequire } from "node:module";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";

const PROTOCOL_VERSION = "2024-11-05";
const require = createRequire(import.meta.url);

const state = {
  playwright: null,
  browser: null,
  context: null,
  page: null,
  requests: [],
  outputDir: "",
};

function log(message) {
  process.stderr.write(`[browser-mcp] ${message}\n`);
}

async function loadPlaywright() {
  if (state.playwright) return state.playwright;
  const candidates = [];
  if (process.env.XF_PLAYWRIGHT_PATH) candidates.push(process.env.XF_PLAYWRIGHT_PATH);
  candidates.push("playwright", "playwright-core");
  let lastError = null;
  for (const candidate of candidates) {
    try {
      const mod = require(candidate);
      state.playwright = mod;
      return mod;
    } catch (err) {
      lastError = err;
    }
  }
  throw new Error(
    `Playwright is not available (${lastError?.message || "module not found"}). ` +
      "Install it with `npm i -g playwright && npx playwright install chromium` " +
      "or set XF_PLAYWRIGHT_PATH to the playwright module directory."
  );
}

function resolveOutputDir() {
  if (process.env.XF_BROWSER_OUTPUT_DIR) return process.env.XF_BROWSER_OUTPUT_DIR;
  if (fs.existsSync("/work")) return "/work/screenshots";
  return path.join(os.tmpdir(), "xf-browser-screenshots");
}

async function ensurePage(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error(`invalid URL: ${url}`);
  }
  if (!["http:", "https:"].includes(parsed.protocol)) {
    throw new Error(`only http/https URLs are allowed, got ${parsed.protocol}`);
  }
  const pw = await loadPlaywright();
  if (!state.browser) {
    state.browser = await pw.chromium.launch({
      headless: true,
      args: ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
    });
  }
  if (!state.context) {
    state.context = await state.browser.newContext({
      ignoreHTTPSErrors: true,
      userAgent:
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124 Safari/537.36",
      viewport: { width: 1280, height: 900 },
    });
    state.context.setDefaultTimeout(30000);
  }
  if (!state.page) {
    state.page = await state.context.newPage();
    state.page.on("response", (response) => {
      if (state.requests.length >= 300) return;
      state.requests.push({
        method: response.request().method(),
        url: response.url(),
        status: response.status(),
        resource_type: response.request().resourceType(),
      });
    });
  }
  return state.page;
}

async function snapshot(page, selector) {
  const target = selector ? page.locator(selector).first() : page.locator("body");
  const text = (await target.innerText({ timeout: 15000 })).slice(0, 20000);
  const links = await page.$$eval("a[href]", (nodes) =>
    nodes.slice(0, 100).map((a) => ({ text: (a.innerText || "").slice(0, 100), href: a.href }))
  );
  const forms = await page.$$eval("form", (nodes) =>
    nodes.slice(0, 50).map((f) => ({
      action: f.action,
      method: f.method,
      inputs: Array.from(f.querySelectorAll("input,select,textarea"))
        .slice(0, 30)
        .map((i) => ({ name: i.name, type: i.type })),
    }))
  );
  return { title: await page.title(), url: page.url(), text, links, forms };
}

function textResult(payload) {
  return {
    content: [
      { type: "text", text: typeof payload === "string" ? payload : JSON.stringify(payload) },
    ],
    isError: false,
  };
}

function errorResult(message) {
  return { content: [{ type: "text", text: String(message) }], isError: true };
}

const TOOLS = [
  {
    name: "browser_open",
    description: "Open an authorized http(s) URL in headless Chromium and return title/url.",
    inputSchema: {
      type: "object",
      properties: { url: { type: "string", description: "target http/https URL" } },
      required: ["url"],
    },
  },
  {
    name: "browser_snapshot",
    description: "Return page title, visible text (<=20k chars), links and forms.",
    inputSchema: {
      type: "object",
      properties: { selector: { type: "string", description: "optional CSS selector" } },
    },
  },
  {
    name: "browser_click",
    description: "Click a CSS selector.",
    inputSchema: {
      type: "object",
      properties: { selector: { type: "string" } },
      required: ["selector"],
    },
  },
  {
    name: "browser_fill",
    description: "Fill an input/textarea CSS selector with a value.",
    inputSchema: {
      type: "object",
      properties: { selector: { type: "string" }, value: { type: "string" } },
      required: ["selector", "value"],
    },
  },
  {
    name: "browser_press",
    description: "Press a keyboard key (e.g. Enter).",
    inputSchema: {
      type: "object",
      properties: { key: { type: "string" } },
      required: ["key"],
    },
  },
  {
    name: "browser_requests",
    description: "Return recorded network requests/responses (method/url/status, <=300).",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "browser_screenshot",
    description: "Save a full-page PNG screenshot under the sandbox output dir.",
    inputSchema: {
      type: "object",
      properties: { name: { type: "string", description: "optional filename" } },
    },
  },
  {
    name: "browser_evaluate",
    description: "Evaluate a JavaScript expression in the page context (high risk).",
    inputSchema: {
      type: "object",
      properties: { expression: { type: "string" } },
      required: ["expression"],
    },
  },
  {
    name: "browser_cookies",
    description: "Return current browser cookies for the active context.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "browser_close",
    description: "Close the browser context/page and reset recorded requests.",
    inputSchema: { type: "object", properties: {} },
  },
];

async function callTool(name, args) {
  const a = args || {};
  if (name === "browser_close") {
    try {
      if (state.context) await state.context.close();
    } catch {}
    try {
      if (state.browser) await state.browser.close();
    } catch {}
    state.context = null;
    state.page = null;
    state.browser = null;
    state.requests = [];
    return textResult({ closed: true });
  }
  if (name === "browser_open") {
    const page = await ensurePage(String(a.url || ""));
    const response = await page.goto(String(a.url), {
      waitUntil: "domcontentloaded",
      timeout: 30000,
    });
    try {
      await page.waitForLoadState("networkidle", { timeout: 5000 });
    } catch {}
    return textResult({
      url: page.url(),
      title: await page.title(),
      status: response ? response.status() : null,
    });
  }
  if (name === "browser_requests") {
    return textResult({ count: state.requests.length, requests: state.requests.slice(-300) });
  }
  if (name === "browser_cookies") {
    if (!state.context) return errorResult("no browser context; call browser_open first");
    return textResult(await state.context.cookies());
  }
  if (!state.page) return errorResult("no open page; call browser_open first");
  const page = state.page;
  if (name === "browser_snapshot") {
    return textResult(await snapshot(page, a.selector ? String(a.selector) : ""));
  }
  if (name === "browser_click") {
    await page.locator(String(a.selector)).first().click({ timeout: 20000 });
    await page.waitForTimeout(500);
    return textResult({ clicked: String(a.selector), url: page.url(), title: await page.title() });
  }
  if (name === "browser_fill") {
    await page.locator(String(a.selector)).first().fill(String(a.value ?? ""));
    return textResult({ filled: String(a.selector), length: String(a.value ?? "").length });
  }
  if (name === "browser_press") {
    await page.keyboard.press(String(a.key));
    return textResult({ pressed: String(a.key) });
  }
  if (name === "browser_screenshot") {
    const dir = resolveOutputDir();
    fs.mkdirSync(dir, { recursive: true });
    const safe = String(a.name || `shot-${Date.now()}.png`).replace(/[^a-zA-Z0-9_.-]/g, "_");
    const target = path.join(dir, safe.endsWith(".png") ? safe : `${safe}.png`);
    await page.screenshot({ path: target, fullPage: true });
    const size = fs.statSync(target).size;
    return textResult({ path: target, size_bytes: size });
  }
  if (name === "browser_evaluate") {
    const value = await page.evaluate(String(a.expression));
    let serialized;
    try {
      serialized = JSON.stringify(value).slice(0, 20000);
    } catch {
      serialized = String(value).slice(0, 20000);
    }
    return textResult({ result: serialized });
  }
  return errorResult(`unknown tool: ${name}`);
}

function send(message) {
  process.stdout.write(JSON.stringify(message) + "\n");
}

async function handle(message) {
  const method = message.method;
  const id = message.id;
  if (method === "initialize") {
    send({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: { name: "xterfusion-browser", version: "1.0.0" },
      },
    });
    return;
  }
  if (method === "notifications/initialized") return;
  if (method === "tools/list") {
    send({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
    return;
  }
  if (method === "tools/call") {
    const params = message.params || {};
    try {
      const result = await callTool(String(params.name || ""), params.arguments || {});
      send({ jsonrpc: "2.0", id, result });
    } catch (err) {
      send({ jsonrpc: "2.0", id, result: errorResult(`${err?.name || "error"}: ${err?.message || err}`) });
    }
    return;
  }
  if (method === "ping") {
    send({ jsonrpc: "2.0", id, result: {} });
    return;
  }
  if (id !== undefined && id !== null) {
    send({ jsonrpc: "2.0", id, error: { code: -32601, message: `unknown method ${method}` } });
  }
}

function main() {
  state.outputDir = resolveOutputDir();
  log(`ready (output dir: ${state.outputDir})`);
  const rl = readline.createInterface({ input: process.stdin });
  rl.on("line", (line) => {
    const text = line.trim();
    if (!text) return;
    let message;
    try {
      message = JSON.parse(text);
    } catch {
      return;
    }
    handle(message).catch((err) => log(`handler error: ${err?.message || err}`));
  });
  process.on("SIGTERM", async () => {
    try {
      if (state.browser) await state.browser.close();
    } catch {}
    process.exit(0);
  });
}

main();
