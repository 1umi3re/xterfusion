#!/usr/bin/env node
/**
 * Full Web Console all-tabs E2E: every visible tab must perform a REAL,
 * verifiable state change (not just render). Screenshots per tab are written to
 * <shotsDir>.
 *
 * Usage: node scripts/e2e_webui_all_tabs.mjs <baseUrl> <shotsDir> [targetPort]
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

const [baseUrl, shotsDir, rawTargetPort] = process.argv.slice(2);
if (!baseUrl || !shotsDir) {
  throw new Error('Usage: e2e_webui_all_tabs.mjs <baseUrl> <shotsDir> [targetPort]');
}
const TARGET_PORT = Number(rawTargetPort || 8099);
const TARGET_HOST = '127.0.0.1';
const runId = Date.now().toString(36);
const marker = `E2E-ALLTABS-${runId}`;
fs.mkdirSync(shotsDir, { recursive: true });

const results = [];
function record(name, ok, detail) {
  results.push({ name, ok, detail: String(detail) });
  console.log(`${ok ? '[PASS]' : '[FAIL]'} ${name} :: ${detail}`);
  if (!ok) throw new Error(`E2E check failed: ${name} :: ${detail}`);
}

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
  await page.waitForTimeout(400);
}

async function shot(page, name) {
  await page.screenshot({ path: path.join(shotsDir, name) });
}

function scopeForTask() {
  return {
    allowed_cidrs: [],
    allowed_hosts: [TARGET_HOST],
    allowed_domains: [],
    allowed_ports: [TARGET_PORT],
    forbidden_targets: ['10.99.0.1'],
    forbidden_ports: [22],
    stop_on_unknown_asset: true,
    notes: 'E2E all-tabs authorized local target',
  };
}

async function preflightReset() {
  await api('PATCH', '/api/tools/http_probe', { default_decision: 'allow', enabled: true });
  await api('PATCH', '/api/tools/dns_enum', { default_decision: 'allow', enabled: true });
  await api('PATCH', '/api/proxy/status', { recording_enabled: true });
  const rules = await api('GET', '/api/rules');
  for (const rule of rules.data.rules || []) {
    if (String(rule.name).startsWith('E2E-ALLTABS')) await api('DELETE', `/api/rules/${rule.rule_id}`);
  }
  const campaigns = await api('GET', '/api/campaigns');
  for (const camp of campaigns.data.campaigns || []) {
    if (String(camp.name).startsWith('E2E 全标签')) {
      await api('DELETE', `/api/campaigns/${camp.campaign_id}`);
    }
  }
  const nodes = await api('GET', '/api/nodes');
  for (const node of nodes.data.nodes || []) {
    if (String(node.node_id).startsWith('e2e-alltabs')) await api('DELETE', `/api/nodes/${node.node_id}`);
  }
  const enterprises = await api('GET', '/api/enterprises');
  for (const ent of enterprises.data.enterprises || []) {
    if (String(ent.name).startsWith('E2E 全标签企业')) await api('DELETE', `/api/enterprises/${ent.enterprise_id}`);
  }
  const agents = await api('GET', '/api/agents');
  for (const agent of agents.data.agents || []) {
    if (String(agent.slug).startsWith('e2e_alltabs') || String(agent.slug).startsWith('e2e-alltabs')) {
      await api('DELETE', `/api/agents/${agent.agent_id}`);
    }
  }
  const sessions = await api('GET', '/api/chat/sessions');
  for (const session of sessions.data.sessions || []) {
    if (String(session.title).startsWith('E2E 全标签对话')) {
      await api('DELETE', `/api/chat/sessions/${session.session_id}`);
    }
  }
  const tasks = await api('GET', '/api/tasks');
  for (const task of tasks.data.tasks || []) {
    if (String(task.name).startsWith('E2E 全标签') && ['running', 'pending', 'paused'].includes(task.status)) {
      await api('POST', `/api/tasks/${task.task_id}/stop`, { reason: 'E2E preflight reset' });
    }
  }
  const approvals = await api('GET', '/api/approvals?status=pending');
  for (const approval of approvals.data.approvals || []) {
    await api('POST', `/api/approvals/${approval.approval_id}/decide`, {
      approve: false,
      note: 'E2E preflight reset',
      decided_by: 'e2e_preflight',
    });
  }
}

async function pollTaskStatus(taskId, timeoutMs = 360000) {
  return waitFor(async () => {
    const res = await api('GET', '/api/tasks');
    const task = (res.data.tasks || []).find((t) => t.task_id === taskId);
    if (task && ['completed', 'stopped', 'failed'].includes(task.status)) return task;
    return null;
  }, timeoutMs, `task ${taskId} completion`);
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
  const context = await browser.newContext({ viewport: { width: 1680, height: 1050 }, acceptDownloads: true });
  const page = await context.newPage();
  page.setDefaultTimeout(30000);
  const created = {
    campaignId: '',
    chatSessionId: '',
    taskId: '',
    agentTaskId: '',
    enterpriseId: '',
    nodeId: '',
    ruleId: '',
    customAgentId: '',
  };

  try {
    await page.goto(baseUrl, { waitUntil: 'domcontentloaded' });
    await page.locator('nav button').first().waitFor({ timeout: 20000 });
    await page.waitForTimeout(1200);

    // ================================================================ 仪表盘
    await clickNav(page, '仪表盘');
    await page.getByText('全局多任务态势', { exact: false }).first().waitFor({ timeout: 15000 });
    const dashText = await page.locator('main').innerText();
    record(
      '仪表盘：全局 KPI/活动流真实渲染',
      /任务/.test(dashText) && /发现/.test(dashText) && /资产/.test(dashText) && /Token/.test(dashText),
      dashText.slice(0, 120).replace(/\n/g, ' | '),
    );
    await shot(page, '01_dashboard.png');

    // ================================================================ 演练战役
    await clickNav(page, '演练战役');
    await page.getByRole('button', { name: /新建红队战役/ }).first().click();
    const campForm = page.locator('form').last();
    await campForm.waitFor();
    const campName = `E2E 全标签战役 ${runId}`;
    await campForm.locator('input').nth(0).fill(campName);
    await campForm.locator('textarea').first().fill('E2E 全链路演练：验证战役创建、Stage Gate 申请与审批闭环。');
    await page.getByRole('button', { name: '创建战役' }).click();
    await page.locator('h2').filter({ hasText: campName }).first().waitFor({ timeout: 15000 });
    const camps = await api('GET', '/api/campaigns');
    const camp = (camps.data.campaigns || []).find((c) => c.name === campName);
    created.campaignId = camp?.campaign_id || '';
    record('演练战役：UI 创建战役落到数据库', Boolean(camp), `campaign_id=${created.campaignId} status=${camp?.status}`);

    await page.getByRole('button', { name: /申请跨网段 Stage Gate/ }).click();
    const gateForm = page.locator('form').last();
    await gateForm.waitFor();
    await gateForm.locator('input').nth(0).fill('10.50.0.0/24');
    await gateForm.locator('input').nth(1).fill('8080');
    await gateForm.locator('textarea').first().fill('E2E 验证：已有独立验证的立足点证据，申请解锁内网应用区网段。');
    await page.getByRole('button', { name: '提交审批门禁' }).click();
    await page.getByRole('button', { name: /批准并解锁内网网段/ }).first().waitFor({ timeout: 15000 });
    await page.getByRole('button', { name: /批准并解锁内网网段/ }).first().click();
    await page.waitForTimeout(1200);
    const campAfter = await api('GET', `/api/campaigns/${created.campaignId}`);
    const gates = campAfter.data.stage_gates || [];
    const approvedGate = gates.find((g) => g.status === 'approved');
    record(
      '演练战役：Stage Gate 申请→批准并推进阶段',
      Boolean(approvedGate) && campAfter.data.current_stage !== camp?.current_stage,
      `gate=${approvedGate?.status} stage=${camp?.current_stage}->${campAfter.data.current_stage}`,
    );
    await shot(page, '02_campaigns.png');

    // ================================================================ 对话
    const profiles = await api('GET', '/api/llm-profiles');
    const activeProfile = (profiles.data.profiles || []).find((p) => p.is_active) || profiles.data.profiles?.[0];
    const activeModel = activeProfile?.model_id || '';
    await clickNav(page, '对话');
    const sessionsBefore = await api('GET', '/api/chat/sessions');
    const beforeIds = new Set((sessionsBefore.data.sessions || []).map((s) => s.session_id));
    await page.getByRole('button', { name: /新建对话/ }).click();
    await page.waitForTimeout(1200);
    const chatSelects = page.locator('main select');
    await chatSelects.nth(0).selectOption('mainagent');
    await chatSelects.nth(1).selectOption(activeModel);
    await page.waitForTimeout(400);
    await page
      .getByPlaceholder(/询问实时任务/)
      .fill('请基于当前实时上下文，总结任务与发现数量，并给出下一步验证建议。');
    await page.getByRole('button', { name: '发送' }).click();
    const chatSession = await waitFor(async () => {
      const sessions = await api('GET', '/api/chat/sessions');
      const fresh = (sessions.data.sessions || []).find((s) => !beforeIds.has(s.session_id));
      if (!fresh) return null;
      const detail = await api('GET', `/api/chat/sessions/${fresh.session_id}`);
      const assistant = (detail.data.messages || []).find((m) => m.role === 'assistant');
      if (assistant && assistant.content) return { session: fresh, assistant };
      return null;
    }, 240000, 'real chat reply');
    created.chatSessionId = chatSession.session.session_id;
    record(
      '对话：真实 LLM 回复并持久化模型/tokens',
      (chatSession.assistant.tokens_in || 0) > 0 &&
        Boolean(chatSession.assistant.model_name) &&
        chatSession.assistant.model_name !== 'deterministic-offline' &&
        chatSession.assistant.content.length > 20,
      `model=${chatSession.assistant.model_name} tokens=${chatSession.assistant.tokens_in}/${chatSession.assistant.tokens_out} chars=${chatSession.assistant.content.length}`,
    );
    await shot(page, '03_chat.png');

    // ================================================================ 任务（转向 + 真实编排 + 报告下载）
    const taskName = `E2E 全标签任务 ${runId}`;
    const createdTask = await api('POST', '/api/tasks', {
      name: taskName,
      raw_goal: 'Authorized black-box assessment of the local staging service on 127.0.0.1:8099: map HTTP surface and verify findings.',
      scope: scopeForTask(),
    });
    created.taskId = createdTask.data.task_id;
    record('任务：预置待编排任务', Boolean(created.taskId), `task_id=${created.taskId}`);

    await clickNav(page, '任务');
    // The header task select is populated from the App-level task refresh; refresh
    // before selecting the task created via API so the option really exists.
    await page.locator('button[title="刷新数据"]').click();
    await waitFor(async () => {
      const options = await page.locator('select[aria-label="Select Task"] option').count();
      const values = await page.locator('select[aria-label="Select Task"] option').evaluateAll((els) =>
        els.map((el) => el.value),
      );
      return values.includes(created.taskId) ? options : null;
    }, 20000, 'task option in header select');
    await page.locator('select[aria-label="Select Task"]').selectOption(created.taskId);
    await page.waitForTimeout(1000);
    const steerInput = page.getByPlaceholder(/转向提示/);
    await steerInput.fill('优先验证 / 与 /server-status 的响应头与可访问性。');
    await page.getByRole('button', { name: /发送指令/ }).click();
    await page.waitForTimeout(800);
    const obsAfterSteer = await api('GET', `/api/tasks/${created.taskId}`);
    record(
      '任务：人工转向提示落库（Planner 下一轮消费）',
      (obsAfterSteer.data.human_hints || []).length >= 1,
      `hints=${(obsAfterSteer.data.human_hints || []).length}`,
    );

    await page.getByRole('button', { name: /继续编排/ }).click();
    const finishedTask = await pollTaskStatus(created.taskId);
    record(
      '任务：真实 LLM 编排执行完成（tokens/actions>0）',
      finishedTask.status === 'completed' && (finishedTask.tokens_in || 0) > 0 && (finishedTask.action_count || 0) > 0,
      `status=${finishedTask.status} tokens=${finishedTask.tokens_in}/${finishedTask.tokens_out} actions=${finishedTask.action_count} findings=${finishedTask.verified_findings_count}`,
    );

    const probeAction = await api('POST', `/api/tasks/${created.taskId}/actions`, {
      tool_name: 'http_probe',
      target: TARGET_HOST,
      port: TARGET_PORT,
      params: { method: 'GET', path: '/' },
      rationale: 'E2E all-tabs authorized evidence probe for report/findings verification.',
      expected_observation: 'HTTP 200 response recorded as SHA-256 evidence',
      idempotency_key: `e2e-alltabs-evidence-${runId}`,
      estimated_impact: 'low',
    });
    const evidenceHash = probeAction.data.evidence_hash || '';
    const createdFinding = await api('POST', `/api/tasks/${created.taskId}/findings`, {
      title: `E2E evidence-backed finding ${runId}`,
      summary: 'Authorized local probe returned a well-formed HTTP response, recorded as SHA-256 evidence.',
      evidence_hashes: evidenceHash ? [evidenceHash] : [],
      source: 'http_probe',
      strength: 'direct_observation',
      confidence: 0.95,
      invalidation_conditions: 'Local target stopped or patched',
      verify_now: true,
    });
    record(
      '任务：动作证据 + 独立验证发现落库（供发现/报告使用）',
      Boolean(evidenceHash) && Boolean(createdFinding.data.node_id),
      `evidence=${evidenceHash.slice(0, 12)} finding=${createdFinding.data.node_id} verdict=${createdFinding.data.verification?.verdict}`,
    );

    await page.getByRole('button', { name: /拦截审批 & 报告/ }).click();
    await page.getByText('任务评估报告导出').waitFor({ timeout: 15000 });
    const downloadPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: /Markdown 报告/ }).click();
    const download = await downloadPromise;
    const downloadPath = path.join(shotsDir, `task_report_${runId}.md`);
    await download.saveAs(downloadPath);
    const reportText = fs.readFileSync(downloadPath, 'utf8');
    record(
      '任务：UI 下载确定性 Markdown 报告（含证据/审计链）',
      reportText.includes(created.taskId) && reportText.includes('SHA-256') && reportText.includes('审计链'),
      `file=${path.basename(downloadPath)} chars=${reportText.length}`,
    );
    await shot(page, '04_task_report.png');

    // ================================================================ 发现
    await clickNav(page, '发现');
    await page.waitForTimeout(800);
    const findingRows = page.locator('tbody tr');
    const findingCount = await findingRows.count();
    await page.locator('main input').first().fill(taskName.split(' ').pop());
    await page.waitForTimeout(500);
    record('发现：跨任务发现列表与搜索可用', findingCount > 0, `rows=${findingCount}`);
    const evidenceBtn = page.getByRole('button', { name: /证据/ }).first();
    if (await evidenceBtn.count()) {
      await evidenceBtn.click();
      await page.getByText(/SHA-256 Evidence Replay|证据回放|证据/i).first().waitFor({ timeout: 10000 });
      await page.waitForTimeout(600);
      const drawerText = await page.locator('aside').last().innerText();
      record('发现：证据回放抽屉展示 SHA-256 内容', /sha256|SHA-256/i.test(drawerText), drawerText.slice(0, 100).replace(/\n/g, ' | '));
      await page.mouse.click(10, 600);
      await page.waitForTimeout(400);
    } else {
      record('发现：证据回放抽屉展示 SHA-256 内容', false, 'no evidence button found');
    }
    await shot(page, '05_findings.png');

    // ================================================================ 流量
    await clickNav(page, '流量');
    await page.waitForTimeout(700);
    const recordingBefore = await api('GET', '/api/proxy/status');
    if (!recordingBefore.data.recording_enabled) {
      await api('PATCH', '/api/proxy/status', { recording_enabled: true });
      await page.reload({ waitUntil: 'domcontentloaded' });
      await page.locator('nav button').first().waitFor({ timeout: 15000 });
      await clickNav(page, '流量');
      await page.waitForTimeout(700);
    }
    await page.getByRole('button', { name: /暂停录制/ }).click();
    const paused = await waitFor(async () => {
      const res = await api('GET', '/api/proxy/status');
      return res.data.recording_enabled === false ? res.data : null;
    }, 20000, 'proxy pause');
    await page.getByRole('button', { name: /恢复录制/ }).click();
    const resumed = await waitFor(async () => {
      const res = await api('GET', '/api/proxy/status');
      return res.data.recording_enabled === true ? res.data : null;
    }, 20000, 'proxy resume');
    record(
      '流量：录制代理暂停/恢复真实生效',
      Boolean(paused) && Boolean(resumed),
      `recording_enabled=${resumed?.recording_enabled}`,
    );
    await shot(page, '06_traffic.png');

    // ================================================================ 资产
    await clickNav(page, '资产');
    await page.getByRole('button', { name: /新增企业/ }).click();
    const enterpriseName = `E2E 全标签企业 ${runId}`;
    await page.getByPlaceholder(/企业名称/).fill(enterpriseName);
    await page.getByPlaceholder(/授权目标域名/).fill('127.0.0.1, corp.local');
    await page.getByRole('button', { name: '保存企业' }).click();
    const enterprises = await waitFor(async () => {
      const res = await api('GET', '/api/enterprises');
      const ent = (res.data.enterprises || []).find((e) => e.name === enterpriseName);
      return ent ? res.data.enterprises : null;
    }, 15000, 'enterprise create');
    const enterprise = enterprises.find((e) => e.name === enterpriseName);
    created.enterpriseId = enterprise.enterprise_id;
    record('资产：UI 新建企业资产空间落库', Boolean(enterprise), `enterprise_id=${created.enterpriseId} targets=${enterprise?.targets}`);
    const entRow = page.locator('div.xf-surface').filter({ hasText: enterpriseName }).first();
    await entRow.locator('button[title="删除企业"]').click();
    await page.waitForTimeout(800);
    const afterDelete = await api('GET', '/api/enterprises');
    record(
      '资产：UI 删除企业资产空间',
      !(afterDelete.data.enterprises || []).some((e) => e.enterprise_id === created.enterpriseId),
      `remaining=${(afterDelete.data.enterprises || []).length}`,
    );
    await shot(page, '07_assets.png');

    // ================================================================ LLM
    await clickNav(page, 'LLM');
    await page.getByText('运行时 LLM 绑定').waitFor({ timeout: 15000 });
    await page.getByRole('button', { name: /测试连接/ }).click();
    await page.getByText('连接测试通过').waitFor({ timeout: 120000 });
    const llmStatus = await api('GET', '/api/llm/status');
    record(
      'LLM：真实连通性测试 + 运行时绑定',
      llmStatus.data.runtime?.runtime_bound === true,
      `model=${llmStatus.data.runtime?.model_id} source=${llmStatus.data.runtime?.source}`,
    );
    await shot(page, '08_llm.png');

    // ================================================================ Agent
    await clickNav(page, 'Agent');
    await page.getByText('Agent 管理').first().waitFor({ timeout: 15000 });
    const workerCard = page.locator('div.xf-surface').filter({ hasText: 'Work Agent' }).first();
    await workerCard.click();
    const agentModal = page.locator('div.relative.z-10').last();
    await agentModal.waitFor();
    const agentInputs = agentModal.locator('input');
    await agentInputs.nth(1).fill('port_check');
    await page.getByRole('button', { name: /保存并生效/ }).click();
    await page.waitForTimeout(900);
    const agentsAfterSave = await api('GET', '/api/agents');
    const workerAgent = (agentsAfterSave.data.agents || []).find((a) => a.slug === 'worker');
    record(
      'Agent：UI 修改 Worker 工具白名单实时落库',
      JSON.stringify(workerAgent?.tools) === JSON.stringify(['port_check']),
      `worker_tools=${JSON.stringify(workerAgent?.tools)} runtime=${workerAgent?.runtime_role}`,
    );
    await page.getByRole('button', { name: '关闭', exact: true }).click();
    await page.waitForTimeout(300);

    // Trigger a real native task; LLM will propose http_probe, which must be
    // blocked by the edited allow-list and audited.
    const agentTaskName = `E2E 全标签白名单任务 ${runId}`;
    const agentTask = await api('POST', '/api/tasks', {
      name: agentTaskName,
      raw_goal: 'Authorized localhost assessment to verify Agent tool allow-list enforcement.',
      scope: scopeForTask(),
      harness: 'native',
      auto_run: true,
      max_rounds: 3,
    });
    created.agentTaskId = agentTask.data.task_id;
    const allowlistTask = await pollTaskStatus(created.agentTaskId);
    const allowlistObs = await api('GET', `/api/tasks/${created.agentTaskId}`);
    const blockedEvents = (allowlistObs.data.recent_audit_events || []).filter(
      (e) => e.event_type === 'action_blocked_agent_tool_policy',
    );
    record(
      'Agent：工具白名单在 NativeHarness 运行时真实拦截并审计',
      blockedEvents.length > 0,
      `task=${allowlistTask.status} blocked_events=${blockedEvents.length} reason=${blockedEvents[0]?.payload?.reason?.slice(0, 80) || ''}`,
    );

    await clickNav(page, 'Agent');
    await page.locator('div.xf-surface').filter({ hasText: 'Work Agent' }).first().click();
    await page.getByRole('button', { name: /恢复默认/ }).click();
    await page.waitForTimeout(800);
    const agentsReset = await api('GET', '/api/agents');
    const workerReset = (agentsReset.data.agents || []).find((a) => a.slug === 'worker');
    record(
      'Agent：恢复默认提示词/白名单生效',
      JSON.stringify(workerReset?.tools) === JSON.stringify(['*']),
      `worker_tools=${JSON.stringify(workerReset?.tools)}`,
    );
    await page.getByRole('button', { name: '关闭', exact: true }).click();
    await page.waitForTimeout(300);

    await page.getByRole('button', { name: /新建 Agent/ }).click();
    const createAgentForm = page.locator('div.relative.z-10').last();
    const agInputs = createAgentForm.locator('input');
    await agInputs.nth(0).fill(`E2E 全标签分析角色 ${runId}`);
    await agInputs.nth(1).fill(`e2e_alltabs_${runId}`);
    await agInputs.nth(2).fill('E2E 自定义对话分析角色');
    await agInputs.nth(3).fill('http_probe, repo_inspect');
    await createAgentForm.locator('textarea').fill('你是 E2E 自定义安全分析角色，只基于实时上下文回答。');
    await page.getByRole('button', { name: '创建 Agent' }).click();
    await page.waitForTimeout(1000);
    const agentsAfterCreate = await api('GET', '/api/agents');
    const customAgent = (agentsAfterCreate.data.agents || []).find(
      (a) => a.slug === `e2e_alltabs_${runId}`,
    );
    created.customAgentId = customAgent?.agent_id || '';
    record(
      'Agent：UI 创建自定义对话 Agent',
      Boolean(customAgent) && customAgent.kind === 'custom',
      `agent_id=${created.customAgentId} tools=${JSON.stringify(customAgent?.tools)}`,
    );
    await shot(page, '09_agents.png');

    // ================================================================ 工具 & 脚本库
    await clickNav(page, '工具 & 脚本库');
    await page.waitForTimeout(800);
    const dnsRow = page.locator('div.xf-surface').filter({ hasText: 'dns_enum' }).first();
    await dnsRow.locator('select').selectOption('ask');
    await page.waitForTimeout(600);
    const toolsAsk = await api('GET', '/api/tools');
    record(
      '工具：UI 修改工具默认策略为 ASK',
      (toolsAsk.data.tools || []).find((t) => t.tool_name === 'dns_enum')?.default_decision === 'ask',
      `dns_enum=${(toolsAsk.data.tools || []).find((t) => t.tool_name === 'dns_enum')?.default_decision}`,
    );
    await page.getByRole('button', { name: '写入受控脚本 (Git)' }).click();
    const scriptForm = page.locator('form').last();
    if (created.taskId) {
      await scriptForm.locator('select').nth(0).selectOption(created.taskId).catch(() => undefined);
    }
    await scriptForm.locator('input').nth(0).fill(`e2e-alltabs/${runId}/probe.py`);
    await scriptForm.locator('input').nth(1).fill('E2E 受控脚本：验证 Git 版本入库与静态扫描。');
    await scriptForm.locator('input').nth(2).fill('脚本输出 JSON ok 摘要');
    await scriptForm.locator('textarea').fill('import json, sys\nprint(json.dumps({"ok": True, "args": sys.argv[1:]}))\n');
    await page.getByRole('button', { name: '写入并提交 Git 版本' }).click();
    await page.waitForTimeout(1500);
    const scripts = await api('GET', '/api/scripts');
    const e2eScript = (scripts.data.scripts || []).find((s) => String(s.rel_path).includes(`e2e-alltabs/${runId}`));
    const scriptVersions = e2eScript ? await api('GET', `/api/scripts/${e2eScript.script_id}/versions`) : { data: {} };
    record(
      '工具：UI 写入受控脚本并入库 Git 版本',
      Boolean(e2eScript) && (scriptVersions.data.versions || []).length >= 1,
      `script_id=${e2eScript?.script_id} versions=${(scriptVersions.data.versions || []).length}`,
    );
    await page.waitForTimeout(600);
    await page.getByRole('button', { name: /受控工具规范与调用说明/ }).click();
    await page.waitForTimeout(600);
    const dnsRowAfter = page.locator('div.xf-surface').filter({ hasText: 'dns_enum' }).first();
    await dnsRowAfter.locator('select').selectOption('allow');
    await page.waitForTimeout(500);
    await shot(page, '10_tools_scripts.png');

    // ================================================================ 跳板节点
    await clickNav(page, '跳板节点');
    await page.getByRole('button', { name: /注册跳板节点/ }).click();
    const nodeForm = page.locator('form').last();
    const nodeInputs = nodeForm.locator('input');
    created.nodeId = `e2e-alltabs-node-${runId}`;
    await nodeInputs.nth(0).fill(created.nodeId);
    await nodeInputs.nth(1).fill(`E2E 全标签跳板 ${runId}`);
    await nodeInputs.nth(2).fill('http://127.0.0.1:9');
    await nodeInputs.nth(4).fill('10.50.0.0/24');
    await page.getByRole('button', { name: '注册节点' }).click();
    const registeredNodes = await waitFor(async () => {
      const res = await api('GET', '/api/nodes');
      const node = (res.data.nodes || []).find((n) => n.node_id === created.nodeId);
      return node ? res.data.nodes : null;
    }, 15000, 'node register');
    record('跳板节点：UI 注册节点落库', Boolean(registeredNodes), `node_id=${created.nodeId}`);
    await page.getByText(created.nodeId).first().waitFor({ timeout: 15000 });
    await page.waitForTimeout(600);

    const nodeCard = page
      .locator('div.xf-surface')
      .filter({ hasText: created.nodeId })
      .filter({ has: page.getByRole('button', { name: /心跳探活/ }) })
      .first();
    await nodeCard.getByRole('button', { name: /心跳探活/ }).click();
    await page.waitForTimeout(2000);
    const nodesAfterHb = await api('GET', '/api/nodes');
    const hbNode = (nodesAfterHb.data.nodes || []).find((n) => n.node_id === created.nodeId);
    record('跳板节点：心跳探活真实调用远端端点', hbNode?.status === 'offline', `status=${hbNode?.status}`);
    await page.waitForTimeout(800);
    await page
      .locator('div.xf-surface')
      .filter({ hasText: created.nodeId })
      .filter({ has: page.getByRole('button', { name: /冻结节点/ }) })
      .first()
      .getByRole('button', { name: /冻结节点/ })
      .click();
    await page.waitForTimeout(1000);
    const nodesAfterFreeze = await api('GET', '/api/nodes');
    const frozenNode = (nodesAfterFreeze.data.nodes || []).find((n) => n.node_id === created.nodeId);
    record('跳板节点：冻结开关落库生效', frozenNode?.frozen === true, `frozen=${frozenNode?.frozen}`);
    await shot(page, '11_nodes.png');

    // ================================================================ 拦截规则
    await clickNav(page, '拦截规则');
    await page.getByRole('button', { name: '新建规则' }).click();
    const ruleForm = page.locator('form').last();
    const ruleInputs = ruleForm.locator('input');
    const ruleSelects = ruleForm.locator('select');
    const ruleName = `E2E-ALLTABS 规则 ${runId}`;
    await ruleInputs.nth(0).fill(ruleName);
    await ruleInputs.nth(1).fill('1');
    await ruleSelects.nth(0).selectOption('http_path');
    await ruleSelects.nth(1).selectOption('substring');
    await ruleSelects.nth(2).selectOption('deny');
    await ruleInputs.nth(2).fill('__e2e_alltabs_deny__');
    await ruleInputs.nth(3).fill('http_probe');
    await ruleInputs.nth(4).fill(TARGET_HOST);
    await ruleInputs.nth(5).fill('E2E 全标签 DENY 规则');
    await page.getByRole('button', { name: '保存规则' }).click();
    await page.waitForTimeout(1000);
    const rulesNow = await api('GET', '/api/rules');
    const rule = (rulesNow.data.rules || []).find((r) => r.name === ruleName);
    created.ruleId = rule?.rule_id || '';
    record('拦截规则：UI 创建 DENY 规则落库', Boolean(rule), `rule_id=${created.ruleId}`);

    const rpsInput = page.locator('input[type="number"]').nth(1);
    await rpsInput.fill('25');
    await page.getByRole('button', { name: /保存配额/ }).click();
    await page.waitForTimeout(900);
    const policy = await api('GET', '/api/resource-policy');
    record(
      '拦截规则：四维资源配额保存并实时生效',
      Number(policy.data.policy?.max_http_rps) === 25,
      `max_http_rps=${policy.data.policy?.max_http_rps}`,
    );
    await page.locator('tr').filter({ hasText: ruleName }).locator('button[title="删除规则"]').click();
    await page.waitForTimeout(800);
    const rulesAfterDelete = await api('GET', '/api/rules');
    record(
      '拦截规则：UI 删除规则真实生效',
      !(rulesAfterDelete.data.rules || []).some((r) => r.name === ruleName),
      `remaining=${(rulesAfterDelete.data.rules || []).length}`,
    );
    await shot(page, '12_intercept_rules.png');

    // ================================================================ 审批记录
    await clickNav(page, '审批记录');
    await page.getByText('审批记录', { exact: false }).first().waitFor({ timeout: 15000 });
    const approvalsPage = await api('GET', '/api/approvals');
    record('审批记录：审批中心可加载', Array.isArray(approvalsPage.data.approvals), `approvals=${approvalsPage.data.approvals?.length}`);
    await shot(page, '13_approvals.png');

    // ================================================================ 日志
    await clickNav(page, '日志');
    await page.waitForTimeout(800);
    const logSearch = page.locator('main input').first();
    await logSearch.fill('agent_config_updated');
    await page.waitForTimeout(600);
    const logs = await api('GET', '/api/logs');
    record(
      '日志：审计日志包含本轮真实 Agent 配置事件',
      (logs.data.logs || []).some((l) => l.event_type === 'agent_config_updated'),
      `logs=${(logs.data.logs || []).length}`,
    );
    await shot(page, '14_logs.png');

    // ================================================================ 测评与协同
    await clickNav(page, '测评与协同');
    await page.getByRole('button', { name: /Release Gates \+ 6 Collab/ }).click();
    const smokeJob = await waitFor(async () => {
      const res = await api('GET', '/api/benchmarks/jobs');
      const job = (res.data.jobs || []).find((j) => j.target_id === 'smoke' && ['running', 'completed', 'failed'].includes(j.status));
      return job && job.status !== 'running' ? job : null;
    }, 240000, 'smoke benchmark job');
    const reports = await api('GET', '/api/reports');
    record(
      '测评与协同：真实运行 Release Gate 套件并产出报告',
      smokeJob.status === 'completed' &&
        (reports.data.reports || []).some((r) => r.name === 'release_gate_smoke'),
      `job=${smokeJob.status} reports=${(reports.data.reports || []).length}`,
    );
    await shot(page, '15_benchmarks.png');

    fs.writeFileSync(
      path.join(shotsDir, 'results.json'),
      JSON.stringify({ baseUrl, runId, created, results, all_passed: results.every((r) => r.ok) }, null, 2),
    );
    console.log(`\nALL ${results.length} TAB CHECKS PASSED`);
  } finally {
    // Best-effort cleanup of disposable artifacts (keep tasks/findings/report evidence).
    try {
      if (created.campaignId) await api('DELETE', `/api/campaigns/${created.campaignId}`);
      if (created.chatSessionId) await api('DELETE', `/api/chat/sessions/${created.chatSessionId}`);
      if (created.nodeId) await api('DELETE', `/api/nodes/${created.nodeId}`);
      if (created.enterpriseId) await api('DELETE', `/api/enterprises/${created.enterpriseId}`);
      if (created.customAgentId) await api('DELETE', `/api/agents/${created.customAgentId}`);
      if (created.ruleId) await api('DELETE', `/api/rules/${created.ruleId}`);
      await api('PATCH', '/api/tools/dns_enum', { default_decision: 'allow', enabled: true });
      await api('PATCH', '/api/proxy/status', { recording_enabled: true });
    } catch (cleanupErr) {
      console.error('cleanup warning:', cleanupErr?.message || cleanupErr);
    }
    await browser.close();
  }
}

main().catch((err) => {
  console.error('E2E FAILED:', err?.stack || err);
  try {
    fs.writeFileSync(
      path.join(shotsDir, 'results.json'),
      JSON.stringify({ baseUrl, runId, results, all_passed: false, error: String(err) }, null, 2),
    );
  } catch {}
  process.exit(1);
});
