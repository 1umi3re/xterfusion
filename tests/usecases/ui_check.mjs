// Real-browser UI smoke check for new Web Console tabs (run via node with Playwright).
// Usage: XF_PLAYWRIGHT_PATH=/path/to/playwright node ui_check.mjs http://127.0.0.1:PORT
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.XF_PLAYWRIGHT_PATH || 'playwright');

const url = process.argv[2];
const tabs = [
  ['武器库', '武器库（Adapters / MCP / Jobs / OSINT）'],
  ['知识与角色', '知识与角色（Skills / Roles / Knowledge Base）'],
  ['资产同步', '资产同步（Sources / Import / DSL / Enrich）'],
  ['通知', '通知中心（Channels / Events / Deliveries）'],
  ['模板与触发', '模板与触发（Templates / Triggers / Runs）'],
  ['WebShell', 'WebShell 注册表（只读）'],
];

(async () => {
  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  const consoleErrors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text().slice(0, 300));
  });
  page.on('pageerror', (err) => consoleErrors.push(String(err).slice(0, 300)));
  const results = [];
  let ok = true;
  try {
    await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 30000 });
    await page.waitForSelector('button:has-text("武器库")', { timeout: 20000 });
    for (const [nav, heading] of tabs) {
      const button = page.locator(`button:has-text("${nav}")`).first();
      await button.click({ timeout: 10000 });
      await page.waitForTimeout(600);
      const body = await page.locator('body').innerText();
      const present = body.includes(heading);
      results.push({ tab: nav, heading, present });
      if (!present) ok = false;
    }
    const title = await page.title();
    console.log(JSON.stringify({ ok, title, results, console_errors: consoleErrors }));
  } catch (err) {
    console.log(JSON.stringify({ ok: false, error: String(err).slice(0, 500), results, console_errors: consoleErrors }));
    ok = false;
  } finally {
    await browser.close();
  }
  process.exit(ok ? 0 : 1);
})();
