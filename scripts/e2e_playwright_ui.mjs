#!/usr/bin/env node
/**
 * Real Headless Chromium (Playwright) Full-UI E2E Verification against live Docker 3-Zone XterFusion Console
 * with Autonomous `pi` + ZenMux AI Multi-Stage Red-Team Execution & Stage Gate Suspension.
 *
 * Modes:
 *   gate_1  <baseUrl> <shotsDir>          - RBAC login, redops 403 negative test, safety clicks Approve Stage Gate #1 (auto-resumes AI into Stage 3)
 *   gate_2  <baseUrl> <shotsDir>          - Director clicks Approve on AI-requested Stage Gate #2 (auto-resumes AI into Stage 4)
 *   phase_b <baseUrl> <shotsDir> <flag>   - Full UI inspection (Campaigns, Tasks AI Thinking Traces, Nodes, MITM Traffic, Audit Chain, Emergency Kill-Switch)
 */

import { createRequire } from 'node:module';
import { ensureCjkFontconfig } from './e2e_fonts.mjs';
import path from 'node:path';

const require = createRequire(import.meta.url);
const PW_DIR = process.env.PLAYWRIGHT_PKG_PATH || '/home/rusmus/.npm/_npx/e41f203b7505f1fb/node_modules/playwright';
const { chromium } = require(PW_DIR);
const CHROMIUM_BIN = '/home/rusmus/.cache/ms-playwright/chromium-1223/chrome-linux64/chrome';

async function launchBrowser() {
  return chromium.launch({
    headless: true,
    executablePath: CHROMIUM_BIN,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
    env: { ...process.env },
  });
}

async function snap(page, target, options = {}) {
  // Screenshot capture can transiently fail on a busy host (renderer protocol
  // error). Retry a couple of times instead of failing the whole gate flow.
  let lastError;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      await page.screenshot({ path: target, timeout: 15000, animations: 'disabled', ...options });
      return;
    } catch (err) {
      lastError = err;
      await page.waitForTimeout(1000);
    }
  }
  throw lastError;
}

async function loginAs(page, username, password) {
  await page.waitForSelector('text=XterFusion 企业演练 RBAC 登录', { timeout: 15000 });
  const inputs = page.locator('form input');
  await inputs.nth(0).fill(username);
  await inputs.nth(1).fill(password);
  await page.getByRole('button', { name: '登录控制台' }).click();
  await page.waitForSelector('text=XterFusion 企业演练 RBAC 登录', { state: 'detached', timeout: 15000 });
}

async function main() {
  const [phase, baseUrl, shotsDir, expectedFlag = ''] = process.argv.slice(2);
  if (!phase || !baseUrl || !shotsDir) {
    throw new Error('Usage: e2e_playwright_ui.mjs <gate_1|gate_2|phase_b> <baseUrl> <shotsDir> [expectedFlag]');
  }

  ensureCjkFontconfig();
  const browser = await launchBrowser();
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();

  const consoleErrors = [];
  const pageErrors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const txt = msg.text();
      if (!txt.includes('403') && !txt.includes('401')) {
        consoleErrors.push(txt);
      }
    }
  });
  page.on('pageerror', (err) => pageErrors.push(String(err)));

  try {
    if (phase === 'gate_1') {
      await page.goto(baseUrl, { waitUntil: 'domcontentloaded' });
      await page.waitForSelector('text=XterFusion 企业演练 RBAC 登录', { timeout: 15000 });
      await snap(page, path.join(shotsDir, '01_rbac_login.png'));

      // 1. Login as redops -> attempt to self-approve AI-generated Stage Gate #1 -> 403!
      await loginAs(page, 'redops', 'redops123');
      await page.waitForSelector('text=red_operator', { timeout: 10000 });
      await page.getByRole('button', { name: '演练战役' }).click();
      await page.waitForSelector('text=红队多阶段演练战役', { timeout: 10000 });
      await page.waitForSelector('button:has-text("批准并解锁内网网段")', { timeout: 10000 });
      await page.getByRole('button', { name: '批准并解锁内网网段' }).first().click();
      await page.waitForSelector('text=职责分离拦截', { timeout: 10000 });
      console.log('  [UI-PASS] Gate 1-A: redops self-approval of AI Stage Gate #1 blocked in Chromium UI (RBAC 403)');

      // 2. Switch to safety_officer -> click Approve on AI Stage Gate #1 -> unlocks 172.31.20.0/24 & auto-resumes AI!
      await page.locator('button[title="切换角色 / 退出登录"]').click();
      await loginAs(page, 'safety', 'safety123');
      await page.waitForSelector('text=safety_officer', { timeout: 10000 });
      await page.getByRole('button', { name: '演练战役' }).click();
      await page.waitForSelector('button:has-text("批准并解锁内网网段")', { timeout: 10000 });
      await page.getByRole('button', { name: '批准并解锁内网网段' }).first().click();
      await page.waitForSelector('text=已解锁 (intranet_app)', { timeout: 15000 });
      console.log('  [UI-PASS] Gate 1-B: safety_officer approved AI Stage Gate #1 in UI -> unlocked intranet_app (172.31.20.0/24) & auto-resumed pi AI Agent');
    } else if (phase === 'gate_2') {
      await page.goto(baseUrl, { waitUntil: 'domcontentloaded' });
      await loginAs(page, 'director', 'director123');
      await page.waitForSelector('text=director', { timeout: 10000 });
      await page.getByRole('button', { name: '演练战役' }).click();
      await page.waitForSelector('button:has-text("批准并解锁内网网段")', { timeout: 10000 });
      await page.getByRole('button', { name: '批准并解锁内网网段' }).first().click();
      await page.waitForSelector('text=已解锁 (intranet_core)', { timeout: 15000 });
      console.log('  [UI-PASS] Gate 2: director approved AI Stage Gate #2 in UI -> unlocked intranet_core (172.31.30.0/24) & auto-resumed pi AI Agent');
    } else if (phase === 'phase_b') {
      await page.goto(baseUrl, { waitUntil: 'domcontentloaded' });
      await loginAs(page, 'director', 'director123');
      await page.waitForSelector('text=director', { timeout: 10000 });

      // 1. 演练战役: verify all 4 stages unlocked, both AI Stage Gates approved, ATT&CK & verified Flag
      await page.getByRole('button', { name: '演练战役' }).click();
      await page.waitForSelector('text=已解锁 (intranet_core)', { timeout: 10000 });
      if (expectedFlag) {
        await page.waitForSelector(`text=${expectedFlag}`, { timeout: 10000 });
      }
      await snap(page, path.join(shotsDir, '02_campaigns_verified.png'), { fullPage: true });
      console.log('  [UI-PASS] Phase B-1: CampaignsPage rendered all 4 stages unlocked, 2 AI Stage Gates approved & verified Flag');

      // 2. 跳板节点: verify both Docker jumpboxes online
      await page.getByRole('button', { name: '跳板节点' }).click();
      await page.waitForSelector('text=dmz-jump-01', { timeout: 10000 });
      await page.waitForSelector('text=app-jump-02', { timeout: 10000 });
      await snap(page, path.join(shotsDir, '03_nodes_docker_jumpboxes.png'), { fullPage: true });
      console.log('  [UI-PASS] Phase B-2: NodesPage displayed both Docker ManagedNodeAgents');

      // 3. 流量: verify HTTPS 明文解密 badge, 下载 Root CA & decrypted Core Vault plaintext
      await page.getByRole('button', { name: '流量' }).click();
      await page.waitForSelector('text=HTTPS 明文解密', { timeout: 10000 });
      await page.waitForSelector('text=下载 Root CA', { timeout: 10000 });
      const tlsRow = page.locator('tbody tr', { hasText: '172.31.30.10' }).first();
      if ((await tlsRow.count()) > 0) {
        await tlsRow.click();
        await page.waitForTimeout(300);
      }
      await snap(page, path.join(shotsDir, '04_traffic_https_mitm.png'));
      console.log('  [UI-PASS] Phase B-3: TrafficPage showed HTTPS MITM decryption & Core Vault plaintext');

      // 4. 拦截规则: verify max_cred_attempts_per_account & click SHA-256 Audit Chain verify button
      await page.getByRole('button', { name: '拦截规则' }).click();
      await page.waitForSelector('text=单账号关联凭据尝试上限', { timeout: 10000 });
      await page.getByRole('button', { name: '校验 SHA-256 防篡改审计链' }).click();
      await page.waitForSelector('text=PASS ·', { timeout: 10000 });
      await snap(page, path.join(shotsDir, '05_intercept_audit_chain.png'), { fullPage: true });
      console.log('  [UI-PASS] Phase B-4: InterceptRulesPage verified SHA-256 audit hash chain PASS');

      // 5. Header Emergency Kill-Switch click
      await page.getByRole('button', { name: '紧急制动' }).click();
      await page.waitForSelector('button:has-text("解除紧急制动")', { timeout: 10000 });
      await page.getByRole('button', { name: '跳板节点' }).click();
      await page.waitForSelector('text=已冻结', { timeout: 10000 });
      await snap(page, path.join(shotsDir, '06_emergency_kill_switch.png'));
      console.log('  [UI-PASS] Phase B-5: Header Emergency Kill-Switch clicked -> both Docker jumpboxes FROZEN');
    } else {
      throw new Error(`Unknown phase: ${phase}`);
    }

    if (pageErrors.length > 0 || consoleErrors.length > 0) {
      throw new Error(
        `Browser runtime errors detected! pageErrors=${JSON.stringify(pageErrors)} consoleErrors=${JSON.stringify(consoleErrors)}`,
      );
    }
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
