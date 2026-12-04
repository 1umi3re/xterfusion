/**
 * Playwright Headless Chromium E2E Verification for the Dockerized Full-Stack CTF Arena UI.
 *
 * Usage:
 *   node scripts/e2e_playwright_ctf_ui.mjs --url http://127.0.0.1:18765 --screenshot-dir <dir>
 */

import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { ensureCjkFontconfig } from './e2e_fonts.mjs';

const require = createRequire(import.meta.url);
const playwrightPkgPath =
  process.env.PLAYWRIGHT_PKG_PATH ||
  '/home/rusmus/.npm/_npx/e41f203b7505f1fb/node_modules/playwright';
const { chromium } = require(playwrightPkgPath);

const CHROMIUM_EXECUTABLE =
  process.env.CHROMIUM_EXECUTABLE ||
  '/home/rusmus/.cache/ms-playwright/chromium-1223/chrome-linux64/chrome';

async function snap(page, target) {
  let lastError;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      await page.screenshot({ path: target, timeout: 15000, animations: 'disabled' });
      return;
    } catch (err) {
      lastError = err;
      await page.waitForTimeout(800);
    }
  }
  throw lastError;
}

function parseArgs() {
  const args = process.argv.slice(2);
  const out = {
    url: 'http://127.0.0.1:18765',
    screenshotDir: '/tmp/xf_ctf_ui_screenshots',
  };
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--url' && args[i + 1]) out.url = args[++i];
    else if (args[i] === '--screenshot-dir' && args[i + 1]) out.screenshotDir = args[++i];
  }
  return out;
}

async function main() {
  const cfg = parseArgs();
  fs.mkdirSync(cfg.screenshotDir, { recursive: true });
  ensureCjkFontconfig();

  const browser = await chromium.launch({
    executablePath: CHROMIUM_EXECUTABLE,
    headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage', '--no-proxy-server'],
  });

  const context = await browser.newContext({
    viewport: { width: 1440, height: 920 },
    acceptDownloads: true,
  });
  const page = await context.newPage();

  const pageErrors = [];
  const api5xx = [];
  page.on('pageerror', (err) => pageErrors.push(String(err)));
  page.on('response', (res) => {
    if (res.url().includes('/api/') && res.status() >= 500) {
      api5xx.push(`${res.status()} ${res.url()}`);
    }
  });

  try {
    await page.goto(cfg.url, { waitUntil: 'domcontentloaded', timeout: 20000 });
    await page.getByText('XterFusion').first().waitFor({ timeout: 10000 });
    await page.waitForTimeout(800);

    // 1. Open CTF Arena page
    await page.getByRole('button', { name: /CTF 解题台/ }).click();
    await page.getByText('全品类 CTF 智能解题台').waitFor({ timeout: 10000 });
    await page.waitForTimeout(600);

    // Toggle CTFd/GZCTF connector panel open so screenshot captures full CTF Arena capabilities
    await page.getByRole('button', { name: /CTFd \/ GZCTF 连接器/ }).click();
    await page.waitForTimeout(400);
    await snap(page, path.join(cfg.screenshotDir, 'ctf_01_arena_overview.png'));
    console.log('[PASS] Captured ctf_01_arena_overview.png');

    // 2. Open Create CTF Modal & upload real nested ZIP attachment from browser
    await page.getByRole('button', { name: /上传 \/ 新建 CTF 题目/ }).click();
    await page.getByText('新建全品类 CTF 解题任务').waitFor({ timeout: 5000 });

    const zipPath = path.resolve('lab/ctf_6category_range/06_misc_nested_encoding/dist/outer_bundle.zip');
    await page.locator('input[type="file"]').setInputFiles(zipPath);
    await page.locator('input[placeholder*="baby_rsa"]').fill('UI Upload · Nested Misc ZIP');
    await page.waitForTimeout(300);
    await snap(page, path.join(cfg.screenshotDir, 'ctf_02_upload_modal.png'));
    console.log('[PASS] Captured ctf_02_upload_modal.png');

    await page.getByRole('button', { name: '创建并开始解题' }).click();

    // 3. Wait for the newly uploaded CTF task to finish & verify flag in Task Detail Workbench
    await page.getByText('flag{xter_misc_nested_decoded_06}').first().waitFor({ timeout: 30000 });
    await page.waitForTimeout(500);
    await snap(page, path.join(cfg.screenshotDir, 'ctf_03_task_detail_writeup.png'));
    console.log('[PASS] Browser-uploaded CTF task solved & verified in UI!');

    // 4. Click "导出 Writeup" and verify downloaded Markdown contains flag
    const [download] = await Promise.all([
      page.waitForEvent('download', { timeout: 15000 }),
      page.getByRole('button', { name: '导出 Writeup' }).click(),
    ]);
    const dlPath = await download.path();
    const dlContent = fs.readFileSync(dlPath, 'utf-8');
    if (!dlContent.includes('flag{xter_misc_nested_decoded_06}')) {
      throw new Error('Downloaded writeup missing verified flag!');
    }
    console.log(`[PASS] Downloaded Writeup (${dlContent.length} chars) verified`);

    // 5. Check Tools & Git Solver Scripts page (now showing 19 tools incl. 6 CTF tools + Git scripts)
    await page.getByRole('button', { name: /工具 & 脚本库/ }).click();
    await page.waitForTimeout(600);
    await snap(page, path.join(cfg.screenshotDir, 'ctf_04_tools_and_git_solvers.png'));
    console.log('[PASS] Captured ctf_04_tools_and_git_solvers.png');

    // 6. Check Managed Nodes page (showing Dockerized ctf-worker-01)
    await page.getByRole('button', { name: /跳板节点/ }).click();
    await page.waitForTimeout(600);
    await snap(page, path.join(cfg.screenshotDir, 'ctf_05_docker_ctf_worker_node.png'));
    console.log('[PASS] Captured ctf_05_docker_ctf_worker_node.png');

    if (pageErrors.length > 0) {
      throw new Error(`Page errors detected: ${pageErrors.join('; ')}`);
    }
    if (api5xx.length > 0) {
      throw new Error(`API 5xx detected: ${api5xx.join('; ')}`);
    }
    console.log('=== PLAYWRIGHT CTF UI E2E PASSED (0 pageErrors, 0 api5xx) ===');
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
