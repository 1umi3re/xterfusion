#!/usr/bin/env node
/**
 * Real headless-Chromium E2E for the XterFusion Web Console's three operator flows:
 *   1. LLM 配置  -> test connection + save/activate -> runtime hot-rebind (no restart)
 *   2. 工具审批配置 -> intercept rule (DENY) + per-tool default policy (ASK) enforced live
 *   3. 下发实际任务 -> create & run a real task through the UI, verify real LLM token usage
 *
 * Usage: node scripts/e2e_webui_llm_approval_task.mjs <baseUrl> <shotsDir>
 */

import { createRequire } from 'node:module';
import { ensureCjkFontconfig } from './e2e_fonts.mjs';
import fs from 'node:fs';
import path from 'node:path';

const require = createRequire(import.meta.url);
const PW_DIR =
  process.env.PLAYWRIGHT_PKG_PATH || '/home/rusmus/.npm/_npx/e41f203b7505f1fb/node_modules/playwright';
const { chromium } = require(PW_DIR);
const CHROMIUM_BIN =
  process.env.CHROMIUM_BIN || '/home/rusmus/.cache/ms-playwright/chromium-1223/chrome-linux64/chrome';

const [baseUrl, shotsDir] = process.argv.slice(2);
if (!baseUrl || !shotsDir) {
  throw new Error('Usage: e2e_webui_llm_approval_task.mjs <baseUrl> <shotsDir>');
}
fs.mkdirSync(shotsDir, { recursive: true });

const TARGET_HOST = '127.0.0.1';
const TARGET_PORT = 8099;
const results = [];
const runId = Date.now().toString(36);
const record = (name, ok, detail) => {
  results.push({ name, ok, detail });
  console.log(`${ok ? '[PASS]' : '[FAIL]'} ${name} :: ${detail}`);
  if (!ok) throw new Error(`E2E check failed: ${name} :: ${detail}`);
};

async function api(method, endpoint, body) {
  const res = await fetch(`${baseUrl}${endpoint}`, {
    method,
    headers: { 'Content-Type': 'application/json' },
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
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`Timed out waiting for ${label}: ${last}`);
}

async function clickNav(page, name) {
  const button = page.locator('nav button').filter({ hasText: name }).first();
  await button.waitFor({ timeout: 15000 });
  await button.click();
  await page.waitForTimeout(350);
}

async function preflightReset() {
  // Make the run deterministic even after an earlier failed E2E attempt.
  await api('PATCH', '/api/tools/http_probe', { default_decision: 'allow', enabled: true });
  const rules = await api('GET', '/api/rules');
  for (const rule of rules.data.rules || []) {
    if (String(rule.name).startsWith('WebUI ')) {
      await api('DELETE', `/api/rules/${rule.rule_id}`);
    }
  }
  const tasks = await api('GET', '/api/tasks');
  for (const t of tasks.data.tasks || []) {
    if (String(t.name).startsWith('WebUI ') && ['running', 'pending', 'paused'].includes(t.status)) {
      await api('POST', `/api/tasks/${t.task_id}/stop`, { reason: 'E2E preflight reset' });
    }
  }
  const approvals = await api('GET', '/api/approvals?status=pending');
  for (const a of approvals.data.approvals || []) {
    await api('POST', `/api/approvals/${a.approval_id}/decide`, {
      approve: false,
      note: 'E2E preflight reset',
      decided_by: 'e2e_preflight',
    });
  }
}

async function main() {
  await preflightReset();
  ensureCjkFontconfig();
  const browser = await chromium.launch({
    headless: true,
    executablePath: CHROMIUM_BIN,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
    env: { ...process.env },
  });
  const context = await browser.newContext({ viewport: { width: 1680, height: 1050 } });
  const page = await context.newPage();
  page.setDefaultTimeout(30000);

  try {
    await page.goto(baseUrl, { waitUntil: 'domcontentloaded' });
    await page.getByText('XterFusion', { exact: false }).first().waitFor({ timeout: 20000 });
    await page.waitForTimeout(1200);
    await page.screenshot({ path: path.join(shotsDir, '01_dashboard.png') });

    // ---------------------------------------------------------------- LLM page
    await clickNav(page, 'LLM');
    await page.getByText('运行时 LLM 绑定').waitFor({ timeout: 15000 });
    const llmPageText = await page.locator('main').innerText();
    record(
      'LLM 页面展示运行时绑定状态',
      /运行时已生效/.test(llmPageText) && /ProfileLLMProvider/.test(llmPageText),
      llmPageText.split('\n').slice(0, 8).join(' | ').slice(0, 220),
    );
    await page.screenshot({ path: path.join(shotsDir, '02_llm_config.png') });

    await page.getByRole('button', { name: /测试连接/ }).click();
    await page.getByText('连接测试通过').waitFor({ timeout: 90000 });
    const testText = await page.getByText('连接测试通过').locator('..').innerText();
    record('LLM 测试连接（真实 API 调用）', /deepseek/.test(testText), testText.replace(/\n/g, ' | ').slice(0, 200));
    await page.screenshot({ path: path.join(shotsDir, '03_llm_test_ok.png') });

    await page.getByRole('button', { name: /保存并激活/ }).click();
    await page.getByText('已保存并应用到运行时').waitFor({ timeout: 20000 });
    const status = await api('GET', '/api/llm/status');
    const runtime = status.data.runtime || {};
    record(
      'LLM 保存并激活后运行时热绑定',
      runtime.source === 'profile' && runtime.runtime_bound === true && runtime.provider_class === 'ProfileLLMProvider',
      `source=${runtime.source} model=${runtime.model_id} provider=${runtime.provider_class} bound=${runtime.runtime_bound}`,
    );
    await page.screenshot({ path: path.join(shotsDir, '04_llm_applied.png') });

    // ------------------------------------------------------- dispatch real task
    await clickNav(page, '任务');
    await page.getByRole('button', { name: '新建任务', exact: true }).click();
    const modal = page.locator('textarea').locator('xpath=ancestor::form');
    await modal.waitFor({ timeout: 10000 });
    const taskName = `WebUI 真实任务 · LLM 配置验证 · ${Date.now().toString(36)}`;
    const inputs = modal.locator('input');
    await inputs.nth(0).fill(taskName);
    await modal
      .locator('textarea')
      .fill('Authorized black-box assessment of the local staging service: map the exposed HTTP surface and verify findings.');
    await inputs.nth(1).fill(TARGET_HOST);
    await inputs.nth(2).fill('');
    await inputs.nth(3).fill(String(TARGET_PORT));
    await modal.locator('select').first().selectOption('native');
    await inputs.nth(6).check(); // Start orchestrator immediately
    await page.screenshot({ path: path.join(shotsDir, '05_create_task_modal.png') });
    await page.getByRole('button', { name: 'Create Task' }).click();

    const task = await waitFor(
      async () => {
        const res = await api('GET', '/api/tasks');
        return (res.data.tasks || []).find((t) => t.name === taskName);
      },
      30000,
      'created task',
    );
    record('WebUI 下发实际任务', Boolean(task.task_id), `task_id=${task.task_id} status=${task.status}`);

    const finished = await waitFor(
      async () => {
        const res = await api('GET', '/api/tasks');
        const t = (res.data.tasks || []).find((x) => x.task_id === task.task_id);
        if (t && ['completed', 'stopped', 'failed'].includes(t.status)) return t;
        return null;
      },
      360000,
      'task completion',
    );
    record(
      '真实 LLM 任务执行完成（非确定性引擎）',
      finished.status === 'completed' && finished.tokens_in > 0,
      `status=${finished.status} tokens_in=${finished.tokens_in} tokens_out=${finished.tokens_out} actions=${finished.action_count} todos=${finished.todos_done}/${finished.todos_total}`,
    );

    // Focus the task in the UI and capture its live thinking traces.
    await page.locator('select[aria-label="Select Task"]').selectOption(task.task_id);
    await page.waitForTimeout(1200);
    await page.screenshot({ path: path.join(shotsDir, '06_task_detail.png') });
    const pageText = await page.locator('main').innerText();
    record(
      '任务详情展示真实模型思考链与执行轨迹',
      pageText.includes('目标拆解') || pageText.includes('[thinking]') || pageText.includes('thinking'),
      pageText.slice(0, 160).replace(/\n/g, ' | '),
    );

    // ------------------------------------------------- gate-test task for approvals
    const gateTask = await api('POST', '/api/tasks', {
      name: 'WebUI 审批门验证任务',
      raw_goal: 'Authorized local approval-gate verification task created by the WebUI E2E.',
      scope: {
        allowed_cidrs: [],
        allowed_hosts: [TARGET_HOST],
        allowed_domains: [],
        allowed_ports: [TARGET_PORT],
        forbidden_targets: ['10.99.0.1'],
        forbidden_ports: [22],
        stop_on_unknown_asset: true,
        notes: 'approval gate e2e',
      },
    });
    const gateTaskId = gateTask.data.task_id;
    record('审批门验证任务创建', Boolean(gateTaskId), `task_id=${gateTaskId}`);

    // ----------------------------------------------- intercept rule via the UI
    await clickNav(page, '拦截规则');
    await page.getByRole('button', { name: '新建规则' }).click();
    const ruleModal = page.locator('form').last();
    const ruleInputs = ruleModal.locator('input');
    const denyRuleName = 'WebUI DENY __approval_deny__';
    await ruleInputs.nth(0).fill(denyRuleName);
    await ruleInputs.nth(1).fill('1');
    const ruleSelects = ruleModal.locator('select');
    await ruleSelects.nth(0).selectOption('http_path');
    await ruleSelects.nth(1).selectOption('substring');
    await ruleSelects.nth(2).selectOption('deny');
    await ruleInputs.nth(2).fill('__approval_deny__');
    await ruleInputs.nth(3).fill('http_probe');
    await ruleInputs.nth(4).fill(TARGET_HOST);
    await ruleInputs.nth(5).fill('WebUI 配置的 DENY 规则：命中演示路径即拦截');
    await page.getByRole('button', { name: '保存规则' }).click();
    await page.waitForTimeout(800);
    const rules = await api('GET', '/api/rules');
    const denyRule = (rules.data.rules || []).find((r) => r.name === denyRuleName);
    record(
      'WebUI 创建拦截规则并落入审批引擎',
      Boolean(denyRule) && denyRule.decision === 'deny' && denyRule.target_field === 'http_path',
      denyRule
        ? `rule_id=${denyRule.rule_id} decision=${denyRule.decision} path=${denyRule.target_field}=${denyRule.match_param_regex}`
        : 'rule not found',
    );
    await page.screenshot({ path: path.join(shotsDir, '07_intercept_rule.png') });

    const denied = await api('POST', `/api/tasks/${gateTaskId}/actions`, {
      tool_name: 'http_probe',
      target: TARGET_HOST,
      port: TARGET_PORT,
      params: { method: 'GET', path: '/__approval_deny__' },
      rationale: 'WebUI E2E verification of runtime DENY intercept rule.',
      estimated_impact: 'low',
      idempotency_key: `webui-deny-rule-${runId}`,
      expected_observation: 'Blocked by operator DENY rule',
    });
    record(
      'DENY 拦截规则实时落到 ToolBroker',
      denied.data.status === 'denied' && String(denied.data.reason || '').includes('DENY'),
      `status=${denied.data.status} reason=${String(denied.data.reason).slice(0, 120)}`,
    );

    // ------------------------------------------- per-tool ASK policy via the UI
    await clickNav(page, '工具 & 脚本库');
    const httpProbeRow = page.locator('div.xf-surface').filter({ hasText: 'http_probe' }).first();
    await httpProbeRow.locator('select').selectOption('ask');
    await page.waitForTimeout(700);
    const tools = await api('GET', '/api/tools');
    const spec = (tools.data.tools || []).find((t) => t.tool_name === 'http_probe');
    record('WebUI 工具默认策略修改（ASK）落入 ToolRegistry', spec?.default_decision === 'ask', `default_decision=${spec?.default_decision}`);
    await page.screenshot({ path: path.join(shotsDir, '08_tool_policy_ask.png') });

    const pending = await api('POST', `/api/tasks/${gateTaskId}/actions`, {
      tool_name: 'http_probe',
      target: TARGET_HOST,
      port: TARGET_PORT,
      params: { method: 'GET', path: '/__approval_ask__' },
      rationale: 'WebUI E2E verification of runtime ASK tool policy gate.',
      estimated_impact: 'low',
      idempotency_key: `webui-ask-policy-${runId}`,
      expected_observation: 'Pending human approval card',
    });
    record(
      '工具 ASK 策略实时落到审批门（产生待审批卡片）',
      pending.data.status === 'pending_approval',
      `status=${pending.data.status} approval_id=${pending.data.approval_id}`,
    );

    await clickNav(page, '审批记录');
    await page.getByRole('button', { name: '批准一次' }).first().waitFor({ timeout: 15000 });
    await page.screenshot({ path: path.join(shotsDir, '09_approval_pending.png') });
    await page.getByRole('button', { name: '批准一次' }).first().click();
    await page.waitForTimeout(1200);

    const pendingActionId = pending.data.action_id;
    const resolved = await waitFor(
      async () => {
        const res = await api('GET', `/api/tasks/${gateTaskId}`);
        const action = (res.data.actions || []).find((a) => a.action_id === pendingActionId);
        return action && action.status === 'succeeded' ? action : null;
      },
      30000,
      'approved action execution',
    );
    record(
      'WebUI 批准后动作真实执行（审批闭环）',
      resolved.status === 'succeeded',
      `action=${resolved.action_id} status=${resolved.status} evidence=${resolved.evidence_hash}`,
    );
    await page.screenshot({ path: path.join(shotsDir, '10_approval_approved.png') });

    // ---------------------------------------------------------------- cleanup
    await clickNav(page, '工具 & 脚本库');
    await page
      .locator('div.xf-surface')
      .filter({ hasText: 'http_probe' })
      .first()
      .locator('select')
      .selectOption('allow');
    await page.waitForTimeout(500);

    await clickNav(page, '拦截规则');
    await page
      .locator('tr')
      .filter({ hasText: denyRuleName })
      .locator('button[title="删除规则"]')
      .click();
    await page.waitForTimeout(800);
    const after = await api('GET', '/api/rules');
    record(
      'WebUI 删除临时拦截规则（环境恢复）',
      !(after.data.rules || []).some((r) => r.name === denyRuleName),
      `remaining_rules=${(after.data.rules || []).length}`,
    );
    await page.screenshot({ path: path.join(shotsDir, '11_cleanup_done.png') });

    const finalStatus = await api('GET', '/api/llm/status');
    record(
      '最终运行时 LLM 仍绑定 WebUI 激活配置',
      (finalStatus.data.runtime || {}).runtime_bound === true,
      `model=${(finalStatus.data.runtime || {}).model_id}`,
    );

    fs.writeFileSync(
      path.join(shotsDir, 'results.json'),
      JSON.stringify(
        {
          baseUrl,
          task_id: task.task_id,
          gate_task_id: gateTaskId,
          results,
          all_passed: results.every((r) => r.ok),
        },
        null,
        2,
      ),
    );
    console.log(`\nALL ${results.length} CHECKS PASSED`);
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  console.error('E2E FAILED:', err?.stack || err);
  try {
    fs.writeFileSync(
      path.join(shotsDir, 'results.json'),
      JSON.stringify({ baseUrl, results, all_passed: false, error: String(err) }, null, 2),
    );
  } catch {}
  process.exit(1);
});
