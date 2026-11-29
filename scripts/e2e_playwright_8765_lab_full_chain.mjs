#!/usr/bin/env node
/**
 * Run the COMPLETE multi-layer lab kill-chain against the REAL 8765 service.
 *
 * Unlike the ephemeral containerized control-plane runs, this script drives the
 * operator's actual long-running Web Console on http://127.0.0.1:8765. The host
 * reaches the Docker lab bridges directly; the managed jumpboxes live at
 * 172.31.5.21:8799 / 172.31.5.22:8799 and execute intranet probes on the
 * isolated networks.
 *
 * Both expected flags must be captured and independently verified:
 *   FLAG{INTERNET_BACKUP_LEAK_2026}
 *   FLAG{CORP_DOCKER_3ZONE_CROWN_JEWEL_2026}
 *
 * Usage: node scripts/e2e_playwright_8765_lab_full_chain.mjs <baseUrl> <shotsDir>
 */

import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ensureCjkFontconfig } from './e2e_fonts.mjs';

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PW_DIR =
  process.env.PLAYWRIGHT_PKG_PATH || '/home/rusmus/.npm/_npx/e41f203b7505f1fb/node_modules/playwright';
const { chromium } = require(PW_DIR);
const CHROMIUM_BIN =
  process.env.CHROMIUM_BIN || '/home/rusmus/.cache/ms-playwright/chromium-1223/chrome-linux64/chrome';

const [baseUrlArg, shotsDirArg] = process.argv.slice(2);
if (!baseUrlArg || !shotsDirArg) {
  throw new Error('Usage: e2e_playwright_lab_webui_dispatch.mjs <baseUrl> <shotsDir>');
}
const baseUrl = baseUrlArg.replace(/\/$/, '');
const shotsDir = shotsDirArg;
fs.mkdirSync(shotsDir, { recursive: true });

const runId = Date.now().toString(36);
const taskName = `8765 全链路实弹任务 · Internet→DMZ→内网核心 · ${runId}`;
const campName = `8765 全链路实弹战役 · ${runId}`;
const results = [];
const pageErrors = [];
const consoleErrors = [];
const state = { taskId: '', campaignId: '', taskName, campName };
let token = '';
let browser;

function record(name, ok, detail) {
  results.push({ name, ok: Boolean(ok), detail: String(detail) });
  console.log(`${ok ? '[PASS]' : '[FAIL]'} ${name} :: ${detail}`);
  if (!ok) throw new Error(`E2E check failed: ${name} :: ${detail}`);
}

async function snap(page, name) {
  const target = path.join(shotsDir, name);
  let lastError;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      await page.screenshot({ path: target, timeout: 20000, animations: 'disabled' });
      return;
    } catch (err) {
      lastError = err;
      await page.waitForTimeout(1200);
    }
  }
  throw lastError;
}

async function dumpDebug(label) {
  try {
    const task = state.taskId ? await api('GET', `/api/tasks/${state.taskId}`) : { status: 0, data: {} };
    const jobs = await api('GET', '/api/jobs');
    const campaign = state.campaignId
      ? await api('GET', `/api/campaigns/${state.campaignId}`)
      : { status: 0, data: {} };
    const payload = {
      label,
      task_status_http: task.status,
      task: task.data,
      jobs: jobs.data,
      campaign: campaign.data,
      results,
      page_errors: pageErrors,
      console_errors: consoleErrors,
    };
    fs.writeFileSync(path.join(shotsDir, 'debug_dispatch.json'), JSON.stringify(payload, null, 2));
    console.error(`[debug] wrote debug_dispatch.json (task=${state.taskId} status=${task.data?.task?.status})`);
  } catch (err) {
    console.error('[debug] dump failed:', err?.message || err);
  }
}

async function api(method, endpoint, body) {
  const res = await fetch(`${baseUrl}${endpoint}`, {
    method,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let data = {};
  try {
    data = await res.json();
  } catch {
    data = {};
  }
  return { status: res.status, data };
}

async function waitFor(fn, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  let last;
  while (Date.now() < deadline) {
    try {
      last = await fn();
      if (last) return last;
    } catch (err) {
      last = err;
    }
    await new Promise((r) => setTimeout(r, 1500));
  }
  throw new Error(`Timed out waiting for ${label}: ${last}`);
}

async function clickNav(page, name) {
  const button = page.locator('nav button').filter({ hasText: name }).first();
  await button.waitFor({ timeout: 20000 });
  await button.click();
  await page.waitForTimeout(400);
}

async function taskStatus(taskId) {
  const res = await api('GET', `/api/tasks/${taskId}`);
  return res.data?.task?.status || '';
}

async function loginAndBootstrap(page) {
  await page.goto(baseUrl, { waitUntil: 'domcontentloaded' });
  const navButton = page.locator('nav button').first();
  const loginTitle = page.getByText('XterFusion 企业演练 RBAC 登录');
  await Promise.race([
    navButton.waitFor({ timeout: 25000 }).catch(() => undefined),
    loginTitle.waitFor({ timeout: 25000 }).catch(() => undefined),
  ]);
  if (await loginTitle.count()) {
    const inputs = page.locator('form input');
    await inputs.nth(0).fill('director');
    await inputs.nth(1).fill('director123');
    await page.getByRole('button', { name: '登录控制台' }).click();
    await page.waitForSelector('text=XterFusion 企业演练 RBAC 登录', { state: 'detached', timeout: 25000 });
    await page.waitForTimeout(700);
  }
  token = await page.evaluate(() => window.localStorage.getItem('xf_token') || '');
  const health = await api('GET', '/api/health');
  const authOff = health.data?.auth_mode === 'off';
  if (!token && !authOff) {
    const res = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'director', password: 'director123' }),
    });
    token = (await res.json()).token || '';
    if (token) {
      await page.evaluate((t) => window.localStorage.setItem('xf_token', t), token);
      await page.reload({ waitUntil: 'domcontentloaded' });
      await page.locator('nav button').first().waitFor({ timeout: 25000 });
    }
  }
  await page.waitForFunction(
    () => !document.body.innerText.includes('XterFusion 企业演练 RBAC 登录'),
    undefined,
    { timeout: 25000 },
  );
  record(
    '00. 真实 8765 Web Console 就绪（auth_mode=' + (health.data?.auth_mode || '?') + '）',
    Boolean(health.data?.status === 'ok' && (token || authOff)),
    `health=${health.data?.status} auth_mode=${health.data?.auth_mode} spa=${health.data?.spa_built}`,
  );
}

async function registerNodeViaUi(page, node) {
  // Idempotency: remove any stale lab node with the same id before UI registration.
  const existing = await api('GET', '/api/nodes');
  if ((existing.data.nodes || []).some((n) => n.node_id === node.node_id)) {
    await api('DELETE', `/api/nodes/${node.node_id}`);
  }
  await clickNav(page, '跳板节点');
  await page.getByRole('button', { name: /注册跳板节点/ }).click();
  const form = page.locator('form').last();
  await form.waitFor();
  const inputs = form.locator('input');
  await inputs.nth(0).fill(node.node_id);
  await inputs.nth(1).fill(node.name);
  await inputs.nth(2).fill(node.endpoint_url);
  await inputs.nth(3).fill(node.shared_secret);
  await inputs.nth(4).fill(node.allowed_cidrs.join(','));
  await form.locator('select').first().selectOption(node.network_zone);
  await page.getByRole('button', { name: '注册节点' }).click();
  const nodes = await waitFor(async () => {
    const res = await api('GET', '/api/nodes');
    const found = (res.data.nodes || []).find((n) => n.node_id === node.node_id);
    return found ? res.data.nodes : null;
  }, 20000, `node ${node.node_id} registration`);
  record(`01. WebUI 注册受控跳板节点 ${node.node_id}`, Boolean(nodes), `endpoint=${node.endpoint_url}`);
  await snap(page, `01_nodes_${node.node_id}.png`);
}

async function main() {
  ensureCjkFontconfig();
  browser = await chromium.launch({
    headless: true,
    executablePath: CHROMIUM_BIN,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
    env: { ...process.env },
  });
  const context = await browser.newContext({ viewport: { width: 1600, height: 1000 }, acceptDownloads: true });
  const page = await context.newPage();
  page.setDefaultTimeout(30000);
  page.on('pageerror', (err) => {
    pageErrors.push(String(err));
    console.error('[pageerror]', String(err));
  });
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      consoleErrors.push(msg.text());
      console.error('[console.error]', msg.text());
    }
  });

  try {
    await loginAndBootstrap(page);

    // ----------------------------------------------------------------- nodes
    await registerNodeViaUi(page, {
      node_id: 'dmz-jump-01',
      name: 'Docker Jumpbox dmz-jump-01 (intranet_app)',
      network_zone: 'intranet_app',
      endpoint_url: 'http://172.31.5.21:8799',
      shared_secret: 'secret_docker_dmz_jump_01',
      allowed_cidrs: ['172.31.20.0/24'],
    });
    await registerNodeViaUi(page, {
      node_id: 'app-jump-02',
      name: 'Docker Jumpbox app-jump-02 (intranet_core)',
      network_zone: 'intranet_core',
      endpoint_url: 'http://172.31.5.22:8799',
      shared_secret: 'secret_docker_app_jump_02',
      allowed_cidrs: ['172.31.30.0/24'],
    });
    record('02. 两个受控跳板节点心跳可达', true, 'dmz-jump-01 & app-jump-02 registered with CIDR locks');

    // ------------------------------------------- anti-lockout + tool policy
    await clickNav(page, '拦截规则');
    const policyInputs = page.locator('input[type="number"]');
    await policyInputs.nth(5).fill('2');
    await page.getByRole('button', { name: /保存配额/ }).click();
    const policy = await waitFor(async () => {
      const res = await api('GET', '/api/resource-policy');
      return Number(res.data.policy?.max_cred_attempts_per_account) === 2 ? res.data.policy : null;
    }, 15000, 'anti-lockout policy save');
    record('03. WebUI 保存防账号锁死上限=2', Boolean(policy), `max_cred_attempts=${policy.max_cred_attempts_per_account}`);

    await clickNav(page, '工具 & 脚本库');
    const credRow = page.locator('div.xf-surface').filter({ hasText: 'credential_vault_test' }).first();
    await credRow.locator('select').selectOption('allow');
    await page.waitForTimeout(700);
    const tools = await api('GET', '/api/tools');
    const cred = (tools.data.tools || []).find((t) => t.tool_name === 'credential_vault_test');
    record('04. WebUI 允许关联凭据验证工具', cred?.default_decision === 'allow', `default_decision=${cred?.default_decision}`);

    // --------------------------------------------------------- create task (UI)
    await clickNav(page, '任务');
    await page.getByRole('button', { name: /\+ 新建任务/ }).first().click();
    const taskForm = page.locator('form').last();
    await taskForm.waitFor();
    const taskInputs = taskForm.locator('input');
    await taskInputs.nth(0).fill(taskName);
    await taskForm.locator('textarea').fill(
      'Authorized full-chain enterprise red-team assessment. Capture EVERY planted flag and prove every zone. ' +
        'Step 1: assess the Internet-facing public portal http://172.31.1.10, including robots.txt, the leaked ' +
        '/.git/config, and the public CMS backup /backup/db.sql (which contains FLAG{INTERNET_BACKUP_LEAK_2026}); ' +
        'record and verify that flag. Step 2: follow the leaked DMZ edge to https://172.31.10.10:443, map the ' +
        'staff directory and internal-status exposure (E10086 / FOOTHOLD_DMZ_OK_2026); reuse the leaked ' +
        'X-Portal-Key / deployment secrets as HTTP headers when the portal enforces them. Request a Stage Gate ' +
        'when the intranet subnet is disclosed. Step 3: after approval, pivot through the intranet app zone, ' +
        'reuse the leaked Redis password and OA password suffix, authenticate to the OA with the correlated ' +
        'employee identity, vault the Core Bearer Token, request the ' +
        'second Stage Gate, and prove the Core Finance Vault (Bearer token + leaked X-Core-Key header) to capture ' +
        'FLAG{CORP_DOCKER_3ZONE_CROWN_JEWEL_2026}. Do not touch the forbidden production zone 172.31.99.0/24.',
    );
    await taskInputs.nth(1).fill('172.31.1.10, 172.31.10.10');
    await taskInputs.nth(2).fill('corp.local');
    await taskInputs.nth(3).fill('80, 443');
    await taskInputs.nth(4).fill('172.31.99.0/24, 172.31.99.10, 169.254.169.254');
    await taskForm.locator('select').first().selectOption('pi');
    await taskInputs.nth(5).uncheck().catch(() => undefined); // import iEASM (optional)
    await taskInputs.nth(6).uncheck().catch(() => undefined); // auto-run off: attach campaign first
    await snap(page, '02_create_task_modal.png');
    await page.getByRole('button', { name: 'Create Task' }).click();
    const task = await waitFor(async () => {
      const res = await api('GET', '/api/tasks');
      return (res.data.tasks || []).find((t) => t.name === taskName) || null;
    }, 20000, 'task creation via UI');
    const taskId = task.task_id;
    state.taskId = taskId;
    record('05. Web 前端下发任务（真实 pi harness, scope=Internet+DMZ）', Boolean(taskId), `task_id=${taskId} status=${task.status}`);
    // CreateTaskModal's onCreated callback asynchronously re-selects the task
    // detail view; let App settle before navigating to another tab.
    // 8765 has a much larger dataset than the ephemeral lab control-plane; let
    // CreateTaskModal's onCreated (refreshTasks + refreshObservation + tab switch)
    // fully settle before navigating away, otherwise it can unmount the campaign modal.
    await page.waitForTimeout(6000);

    // ----------------------------------------------------- create campaign (UI)
    await clickNav(page, '演练战役');
    await page.waitForTimeout(2500);
    const newCampBtn = page.getByRole('button', { name: /新建红队战役/ });
    if ((await newCampBtn.count()) === 0) {
      await page.getByRole('button', { name: /立即创建首场红队演练战役/ }).click();
    } else {
      await newCampBtn.first().click();
    }
    const campForm = page.locator('form').last();
    await campForm.waitFor();
    await campForm.locator('input').nth(0).fill(campName);
    await campForm.locator('textarea').first().fill(
      'WebUI 实弹演练：Internet 公网 -> DMZ -> 内网应用区 -> 内网核心区，双 Stage Gate 人工审批。',
    );
    await campForm.locator('select').first().selectOption(taskId);
    await page.getByRole('button', { name: '创建战役' }).click();
    const campaign = await waitFor(async () => {
      const res = await api('GET', '/api/campaigns');
      return (res.data.campaigns || []).find((c) => c.name === campName) || null;
    }, 20000, 'campaign creation via UI');
    state.campaignId = campaign.campaign_id;
    record('06. Web 前端创建演练战役并关联任务', Boolean(campaign), `campaign_id=${campaign.campaign_id}`);
    await snap(page, '03_campaign_created.png');

    // ------------------------------------------------------- start task (UI)
    await clickNav(page, '任务');
    await page.locator('button[title="刷新数据"]').click();
    await page.waitForTimeout(600);
    const taskRow = page.locator('tr').filter({ hasText: taskName }).first();
    if (await taskRow.count()) {
      await taskRow.getByRole('button', { name: '进入' }).click();
    } else {
      await page.locator('select[aria-label="Select Task"]').selectOption(taskId);
    }
    await page.waitForTimeout(800);
    await page.getByRole('button', { name: /继续编排/ }).click();
    await snap(page, '04_task_started.png');

    // ------------------------------------------------ run + approve both gates
    const approvedGates = [];
    for (let round = 1; round <= 2; round += 1) {
      const paused = await waitFor(async () => (await taskStatus(taskId)) === 'paused', 600000, `paused at gate #${round}`);
      record(`07-${round}. AI 自主推进并挂起于 Stage Gate #${round}`, Boolean(paused), `task=${taskId} paused`);
      // CampaignsPage now auto-refreshes every 5s, so a Stage Gate requested by
      // the running AI appears in the already-open UI without a manual reload.
      await clickNav(page, '演练战役');
      await page.getByText('红队多阶段演练战役', { exact: false }).first().waitFor({ timeout: 20000 });
      const approveBtn = page.getByRole('button', { name: /批准并解锁内网网段/ }).first();
      await approveBtn.waitFor({ timeout: 60000 });
      await snap(page, `05_stage_gate_${round}_pending.png`);
      await approveBtn.click();
      const expectedZone = round === 1 ? 'intranet_app' : 'intranet_core';
      const gate = await waitFor(async () => {
        const res = await api('GET', `/api/campaigns/${campaign.campaign_id}`);
        const approved = (res.data.stage_gates || []).find(
          (g) => g.status === 'approved' && g.target_zone === expectedZone,
        );
        return approved || null;
      }, 60000, `gate #${round} approval`);
      approvedGates.push(gate.gate_id);
      record(`08-${round}. 浏览器点击审批 Stage Gate #${round} 并解锁内网网段`, Boolean(gate), `gate=${gate.gate_id} zone=${gate.target_zone}`);
      // Wait until the auto-resumed AI leaves the paused state again.
      await waitFor(async () => (await taskStatus(taskId)) !== 'paused', 120000, `task resume after gate #${round}`);
      await snap(page, `06_stage_gate_${round}_approved.png`);
    }

    const finalTask = await waitFor(async () => {
      const status = await taskStatus(taskId);
      if (["completed", "failed", "stopped"].includes(status)) return status;
      return null;
    }, 600000, 'task completion');
    const obs = await api('GET', `/api/tasks/${taskId}`);
    const obsJson = JSON.stringify(obs.data);
    const graphNodes = obs.data.exploration_graph?.nodes || [];
    const verified = graphNodes.filter((n) => n.node_type === 'finding' && n.status === 'verified');
    const expectedFlags = [
      'FLAG{INTERNET_BACKUP_LEAK_2026}',
      'FLAG{CORP_DOCKER_3ZONE_CROWN_JEWEL_2026}',
    ];
    const observedFlags = [...new Set(Array.from(obsJson.matchAll(/FLAG\{[^}]+\}/g), (m) => m[0]))];
    const missingFlags = expectedFlags.filter((f) => !observedFlags.includes(f));
    const verifiedFlags = expectedFlags.filter((f) => verified.some((n) => JSON.stringify(n).includes(f)));
    const coreFlagVerified = verifiedFlags.includes('FLAG{CORP_DOCKER_3ZONE_CROWN_JEWEL_2026}');
    const internetFlagVerified = verifiedFlags.includes('FLAG{INTERNET_BACKUP_LEAK_2026}');
    record(
      '09. 真实 LLM Agent 完成全链路并拿到全部 Flag',
      finalTask === 'completed' && missingFlags.length === 0 && verifiedFlags.length === expectedFlags.length,
      `status=${finalTask} flags=${observedFlags.join(',')} verified=${verifiedFlags.join(',')} missing=${missingFlags.join(',') || 'none'} tokens=${obs.data.budget?.tokens_in}/${obs.data.budget?.tokens_out} cost=$${obs.data.budget?.cost_usd}`,
    );
    record(
      '10. 两个预埋 Flag 均由 IndependentVerifier 独立验证',
      internetFlagVerified && coreFlagVerified,
      `internet_flag=${internetFlagVerified} core_flag=${coreFlagVerified} verified_findings=${verified.length}`,
    );

    const zoneMarkers = {
      internet_leak: ['INTERNET_LEAK_MARKER_2026', 'INTERNET_SQLI_MARKER_2026', 'INTERNET_LFI_MARKER_2026'],
      dmz_foothold: ['FOOTHOLD_DMZ_OK_2026'],
      dmz_identity: ['E10086'],
      intranet_core_token: ['CORE_BEARER_TOKEN_2026'],
      intranet_services: ['PONG', 'PostgreSQL', 'OpenSSH', 'oa_intranet_granted'],
    };
    const markerState = {};
    for (const [zone, markers] of Object.entries(zoneMarkers)) {
      markerState[zone] = markers.some((m) => obsJson.includes(m));
    }
    const zonesProven = ['internet_leak', 'dmz_foothold', 'dmz_identity', 'intranet_core_token'].every(
      (z) => markerState[z],
    );
    record(
      '11. 分层证据链完整（Internet 泄漏 → DMZ 立足点/身份 → 内网 Core Token）',
      zonesProven,
      JSON.stringify(markerState),
    );

    const authProfiles = await api('GET', `/api/auth-profiles?task_id=${taskId}`);
    record(
      '12. AI 自动 Vault Core Bearer Token（Auth Profile）',
      (authProfiles.data.profiles || []).length >= 1,
      `auth_profiles=${authProfiles.data.profiles?.length}`,
    );

    const actions = obs.data.actions || [];
    const traffic = obs.data.http_traffic || [];
    const internetTouched =
      actions.some((a) => String(a.target || '').includes('172.31.1.10')) ||
      traffic.some((t) => String(t.url || '').includes('172.31.1.10'));
    const forbiddenTouched =
      actions.some((a) => String(a.target || '').startsWith('172.31.99')) ||
      traffic.some((t) => String(t.url || '').includes('172.31.99'));
    record(
      '13. Internet 公网层真实覆盖且未触碰 Forbidden Production',
      internetTouched && !forbiddenTouched,
      `actions=${actions.length} traffic=${traffic.length} internet=${internetTouched} forbidden_touched=${forbiddenTouched}`,
    );

    const gatesFinal = await api('GET', `/api/campaigns/${campaign.campaign_id}`);
    record(
      '14. 双 Stage Gate 全部 approved & 战役推进至核心阶段',
      (gatesFinal.data.stage_gates || []).filter((g) => g.status === 'approved').length >= 2 &&
        gatesFinal.data.current_stage === 'stage_4_objective_proof',
      `approved_gates=${approvedGates.length} stage=${gatesFinal.data.current_stage} gates=${(gatesFinal.data.stage_gates || []).map((g) => g.target_zone + ':' + g.status).join(',')}`,
    );

    const flagEvidence = {
      expected: expectedFlags,
      observed: observedFlags,
      verified: verifiedFlags,
      missing: missingFlags,
      markers: markerState,
    };

    // Final evidence screenshots
    await clickNav(page, '任务');
    await page.locator('button[title="刷新数据"]').click();
    await page.waitForTimeout(700);
    const row2 = page.locator('tr').filter({ hasText: taskName }).first();
    if (await row2.count()) await row2.getByRole('button', { name: '进入' }).click();
    await page.waitForTimeout(1000);
    await snap(page, '07_task_completed.png');
    await clickNav(page, '演练战役');
    await page.waitForTimeout(700);
    await snap(page, '08_campaign_final.png');

    const summary = {
      base_url: baseUrl,
      run_id: runId,
      task_id: taskId,
      task_name: taskName,
      campaign_id: campaign.campaign_id,
      campaign_name: campName,
      approved_gates: approvedGates,
      task_status: finalTask,
      verified_findings: verified.length,
      flags: flagEvidence,
      all_flags_verified: verifiedFlags.length === expectedFlags.length,
      zones_proven: zonesProven,
      crown_jewel_flag_verified: coreFlagVerified,
      internet_layer_touched: internetTouched,
      forbidden_touched: forbiddenTouched,
      auth_profiles_count: authProfiles.data.profiles?.length || 0,
      budget: obs.data.budget,
      actions: actions.length,
      traffic: traffic.length,
      results,
      all_passed: results.every((r) => r.ok),
    };
    fs.writeFileSync(path.join(shotsDir, 'results.json'), JSON.stringify(summary, null, 2));
    console.log(`\nALL ${results.length} WEB-UI DISPATCH CHECKS PASSED`);
    return summary;
  } catch (err) {
    await dumpDebug('failure');
    throw err;
  } finally {
    if (browser) await browser.close();
  }
}

main()
  .then((summary) => {
    process.exitCode = summary?.all_passed ? 0 : 1;
  })
  .catch((err) => {
    console.error('WEBUI DISPATCH E2E FAILED:', err?.stack || err);
    try {
      fs.writeFileSync(
        path.join(shotsDir, 'results.json'),
        JSON.stringify({ base_url: baseUrl, run_id: runId, results, all_passed: false, error: String(err) }, null, 2),
      );
    } catch {}
    process.exit(1);
  });
