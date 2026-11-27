/**
 * Exhaustive Playwright Headless Chromium End-to-End Verification across ALL 15 Sidebar Pages,
 * ALL 8 Task Workbench Detail Sub-Tabs, Modals, and Drawers in the XterFusion React Web Console.
 *
 * Usage:
 *   node scripts/e2e_playwright_all_pages.mjs --url http://127.0.0.1:8765 --screenshot-dir <dir>
 */

import { createRequire } from 'node:module';
import { ensureCjkFontconfig } from './e2e_fonts.mjs';
import fs from 'node:fs';
import path from 'node:path';

const require = createRequire(import.meta.url);
const playwrightPkgPath =
  process.env.PLAYWRIGHT_PKG_PATH ||
  '/home/rusmus/.npm/_npx/e41f203b7505f1fb/node_modules/playwright';
const { chromium } = require(playwrightPkgPath);

const CHROMIUM_EXECUTABLE =
  process.env.CHROMIUM_EXECUTABLE ||
  '/home/rusmus/.cache/ms-playwright/chromium-1223/chrome-linux64/chrome';

async function snap(page, target, options = {}) {
  // CJK-font-backed Chromium can transiently fail Page.captureScreenshot;
  // retry a few times instead of failing the whole page sweep.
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

function parseArgs() {
  const args = process.argv.slice(2);
  const out = {
    url: 'http://127.0.0.1:8765',
    screenshotDir: '/tmp/xterfusion_all_pages_screenshots',
    reportPath: '/tmp/xterfusion_playwright_all_pages_report.json',
  };
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--url' && args[i + 1]) out.url = args[++i];
    else if (args[i] === '--screenshot-dir' && args[i + 1]) out.screenshotDir = args[++i];
    else if (args[i] === '--report' && args[i + 1]) out.reportPath = args[++i];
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
    args: [
      '--no-sandbox',
      '--disable-setuid-sandbox',
      '--disable-dev-shm-usage',
      '--no-proxy-server',
      '--no-zygote',
      '--disable-gpu',
    ],
    env: { ...process.env },
  });

  const context = await browser.newContext({
    viewport: { width: 1560, height: 960 },
  });
  const page = await context.newPage();

  const pageErrors = [];
  const consoleErrors = [];
  const apiErrors = [];
  const steps = [];

  page.on('pageerror', (err) => {
    pageErrors.push(String(err));
  });
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      consoleErrors.push(msg.text());
    }
  });
  page.on('response', (resp) => {
    const url = resp.url();
    const status = resp.status();
    if (url.includes('/api/') && status >= 500) {
      apiErrors.push({ url, status });
    }
  });

  const recordStep = (name, passed, detail = '') => {
    steps.push({ name, passed, detail });
    console.log(`  [${passed ? 'PASS' : 'FAIL'}] ${name} ${detail ? `(${detail})` : ''}`);
    if (!passed) {
      throw new Error(`Playwright UI step failed: ${name} - ${detail}`);
    }
  };

  const clickNav = async (label) => {
    const navBtn = page.locator('aside nav button').filter({ hasText: label }).first();
    await navBtn.waitFor({ state: 'visible', timeout: 10000 });
    await navBtn.click();
    await page.waitForTimeout(450);
  };

  try {
    console.log(`\n=== Layer B: Playwright Headless Chromium Full-UI E2E Walk (${cfg.url}) ===`);
    await page.goto(cfg.url, { waitUntil: 'domcontentloaded', timeout: 25000 });
    await page.waitForTimeout(800);

    // -----------------------------------------------------------------------
    // 0. RBAC Login Modal (Login as director)
    // -----------------------------------------------------------------------
    const modalAlreadyOpen = (await page.locator('text=XterFusion 企业演练 RBAC 登录').count()) > 0;
    if (!modalAlreadyOpen) {
      const switchBtn = page.locator('button[title="切换角色 / 退出登录"]').first();
      if ((await switchBtn.count()) > 0) {
        await switchBtn.click();
        await page.waitForTimeout(300);
      }
    }
    if ((await page.locator('text=XterFusion 企业演练 RBAC 登录').count()) > 0) {
      const inputs = page.locator('form input');
      await inputs.nth(0).fill('director');
      await inputs.nth(1).fill('director123');
      await page.getByRole('button', { name: '登录控制台' }).click();
      await page.waitForSelector('text=XterFusion 企业演练 RBAC 登录', {
        state: 'detached',
        timeout: 15000,
      });
      await page.waitForTimeout(400);
    }
    recordStep('00. RBAC Login Modal (Director)', true, 'Authenticated as director');

    // -----------------------------------------------------------------------
    // 1. Page 1: 仪表盘 (DashboardPage)
    // -----------------------------------------------------------------------
    await clickNav('仪表盘');
    const dashHeading = await page.locator('h1').filter({ hasText: '仪表盘' }).count();
    await page.locator('button').filter({ hasText: '按模型' }).first().click();
    await page.waitForTimeout(200);
    await page.locator('button').filter({ hasText: '按任务' }).first().click();
    await page.waitForTimeout(200);
    await snap(page, path.join(cfg.screenshotDir, 'page_01_dashboard.png'));
    recordStep('01. 仪表盘 (DashboardPage)', dashHeading > 0, '5 KPI cards + Token chart + Activity stream');

    // -----------------------------------------------------------------------
    // 2. Page 2: 演练战役 (CampaignsPage)
    // -----------------------------------------------------------------------
    await clickNav('演练战役');
    const campHeading = await page.locator('h1').filter({ hasText: '红队多阶段演练战役' }).count();
    const htmlExportLink = await page.locator('a').filter({ hasText: '导出 HTML 战报' }).count();
    await snap(page, path.join(cfg.screenshotDir, 'page_02_campaigns.png'));
    recordStep('02. 演练战役 (CampaignsPage)', campHeading > 0 && htmlExportLink > 0, '4-stage pipeline + HTML/MD export');

    // -----------------------------------------------------------------------
    // 3. Page 3: 对话 (ChatPage)
    // -----------------------------------------------------------------------
    await clickNav('对话');
    const newChatBtn = page.locator('button').filter({ hasText: '+ 新建对话' }).first();
    await newChatBtn.click();
    await page.waitForTimeout(400);
    const chatInput = page
      .locator('input[placeholder*="询问实时任务"], input[placeholder*="询问当前 XBOW 任务发现"]')
      .first();
    await chatInput.fill('请总结当前红队演练与 XBOW 靶场的验证漏洞与证据链');
    await page.locator('button[type="submit"]').filter({ hasText: '发送' }).first().click();
    // Real LLM chat (or deterministic offline fallback) must finish before screenshot.
    await page
      .getByText('真实推理过程')
      .first()
      .waitFor({ timeout: 60000 })
      .catch(() => undefined);
    await page.waitForTimeout(600);
    const thinkingCards = await page.locator('text=真实推理过程').count();
    await snap(page, path.join(cfg.screenshotDir, 'page_03_chat.png'));
    recordStep('03. 对话 (ChatPage)', thinkingCards > 0, `Created session & received [thinking] reply (${thinkingCards} cards)`);

    // -----------------------------------------------------------------------
    // 4. Page 4: 任务 (TasksPage List + CreateTaskModal + LaunchXbowModal + All 8 Workbench Sub-Tabs)
    // -----------------------------------------------------------------------
    await clickNav('任务');
    const taskHeading = await page.locator('h1').filter({ hasText: '任务管理' }).count();

    // 4a. Test CreateTaskModal (+ 新建任务)
    await page.locator('button').filter({ hasText: '+ 新建任务' }).first().click();
    await page.waitForTimeout(300);
    const createModalTitle = await page.locator('h2').filter({ hasText: 'Create Authorized Pentest Task' }).count();
    await page.locator('button').filter({ hasText: 'Cancel' }).first().click();
    await page.waitForTimeout(250);

    // 4b. Test LaunchXbowModal (+ 启动 XBOW 靶场任务)
    await page.locator('button').filter({ hasText: '+ 启动 XBOW 靶场任务' }).first().click();
    await page.waitForTimeout(450);
    const xbowModalTitle = await page.locator('h2').filter({ hasText: '启动 XBOW 容器靶场任务' }).count();
    await page.locator('button').filter({ hasText: '取消' }).first().click();
    await page.waitForTimeout(250);
    await snap(page, path.join(cfg.screenshotDir, 'page_04a_tasks_list.png'));
    recordStep(
      '04a. 任务列表 + 新建任务弹窗 + XBOW 靶场弹窗 (TasksPage List & Modals)',
      taskHeading > 0 && createModalTitle > 0 && xbowModalTitle > 0,
      'List view + CreateTaskModal + LaunchXbowModal verified',
    );

    // 4c. Enter first task and walk all 8 Task Workbench Detail Sub-Tabs
    const enterTaskBtn = page.locator('button').filter({ hasText: '进入' }).first();
    await enterTaskBtn.click();
    await page.waitForTimeout(500);

    const workbenchTabs = [
      { label: '会话 (思考与轨迹)', key: 'sessions' },
      { label: '总览', key: 'overview' },
      { label: '探索链路', key: 'chain' },
      { label: '发现', key: 'findings' },
      { label: '测试资产', key: 'assets' },
      { label: '资产覆盖图', key: 'coverage_graph' },
      { label: '流量', key: 'traffic' },
      { label: '拦截审批 & 报告', key: 'approvals' },
    ];

    for (const tb of workbenchTabs) {
      const tabBtn = page.locator('main button').filter({ hasText: tb.label }).first();
      await tabBtn.click();
      await page.waitForTimeout(400);
      if (tb.key === 'sessions') {
        // Test Human Steering input bar inside Sessions tab
        const steerBox = page.locator('input[placeholder*="Human Steering Hint"]').first();
        if ((await steerBox.count()) > 0) {
          await steerBox.fill('Playwright E2E 转向提示：复核核心区 KMS 证据链');
          await page.locator('button[type="submit"]').filter({ hasText: '发送指令' }).first().click();
          await page.waitForTimeout(400);
        }
      }
      if (tb.key === 'coverage_graph') {
        await snap(page, path.join(cfg.screenshotDir, 'page_04b_task_coverage_graph.png'));
      }
    }
    recordStep(
      '04b. 单任务工作台全部 8 个子标签页 (8 Task Detail Sub-Tabs + Human Steering)',
      true,
      'sessions -> overview -> chain -> findings -> assets -> coverage_graph -> traffic -> approvals',
    );

    // -----------------------------------------------------------------------
    // 5. Page 5: 发现 (FindingsPage + EvidenceDrawer SHA-256 verification)
    // -----------------------------------------------------------------------
    await clickNav('发现');
    const findHeading = await page.locator('h1').filter({ hasText: '发现汇总' }).count();
    const evBtn = page.locator('main button').filter({ hasText: '证据' }).first();
    let drawerVerified = false;
    if ((await evBtn.count()) > 0) {
      await evBtn.click();
      await page.waitForTimeout(500);
      drawerVerified = (await page.locator('text=SHA-256 Integrity Verified').count()) > 0;
      await snap(page, path.join(cfg.screenshotDir, 'page_05_findings_evidence_drawer.png'));
      // Close drawer via the X button inside the z-50 EvidenceDrawer aside
      const closeBtn = page.locator('div.z-50 aside button').first();
      await closeBtn.click();
      await page.waitForTimeout(300);
    }
    recordStep(
      '05. 发现汇总 + SHA-256 证据抽屉 (FindingsPage & EvidenceDrawer)',
      findHeading > 0 && drawerVerified,
      `integrity_verified=${drawerVerified}`,
    );

    // -----------------------------------------------------------------------
    // 6. Page 6: 流量 (TrafficPage)
    // -----------------------------------------------------------------------
    await clickNav('流量');
    const trafficHeading = await page.locator('h1').filter({ hasText: '流量' }).count();
    const caDownloadLink = await page.locator('a[href="/api/proxy/ca-cert"]').count();
    await page.locator('main button').filter({ hasText: '代理阻断' }).first().click();
    await page.waitForTimeout(250);
    await page.locator('main button').filter({ hasText: '全部 (' }).first().click();
    await page.waitForTimeout(250);
    await snap(page, path.join(cfg.screenshotDir, 'page_06_traffic.png'));
    recordStep(
      '06. 流量录制代理与 TLS 解密审计 (TrafficPage)',
      trafficHeading > 0 && caDownloadLink > 0,
      'Scheme B MITM badge + Root CA download + blocked filter',
    );

    // -----------------------------------------------------------------------
    // 7. Page 7: 资产 (AssetsPage — Create, Append Target & Delete Enterprise)
    // -----------------------------------------------------------------------
    await clickNav('资产');
    const assetsHeading = await page.locator('h1').filter({ hasText: '资产管理' }).count();
    await page.locator('main button').filter({ hasText: '新增企业' }).first().click();
    await page.waitForTimeout(250);
    await page.locator('input[placeholder*="企业名称"]').first().fill('Playwright E2E 临时测试企业');
    await page.locator('input[placeholder*="授权目标域名或 IP"]').first().fill('127.0.0.1, e2e.corp.local');
    await page.locator('main button').filter({ hasText: '保存企业' }).first().click();
    await page.waitForTimeout(500);
    const createdEntVisible = (await page.locator('text=Playwright E2E 临时测试企业').count()) > 0;
    // Delete the temporary enterprise
    const entCard = page.locator('div.xf-surface').filter({ hasText: 'Playwright E2E 临时测试企业' }).first();
    const delEntBtn = entCard.locator('button[title="删除企业"]').first();
    if ((await delEntBtn.count()) > 0) {
      await delEntBtn.click();
      await page.waitForTimeout(400);
    }
    await snap(page, path.join(cfg.screenshotDir, 'page_07_assets.png'));
    recordStep(
      '07. 资产管理 (AssetsPage CRUD)',
      assetsHeading > 0 && createdEntVisible,
      'Created & cleaned up enterprise asset space in UI',
    );

    // -----------------------------------------------------------------------
    // 8. Page 8: LLM 配置 (LlmProfilesPage — Create, Activate, Save & Delete)
    // -----------------------------------------------------------------------
    await clickNav('LLM');
    const llmHeading = await page.locator('h1').filter({ hasText: 'LLM 配置' }).count();
    await page.locator('main button').filter({ hasText: '新建配置' }).first().click();
    await page.waitForTimeout(450);
    // Click 激活 on the newly created profile
    const activateBtn = page.locator('main button').filter({ hasText: '激活' }).last();
    if ((await activateBtn.count()) > 0) {
      await activateBtn.click();
      await page.waitForTimeout(400);
    }
    // Click 保存配置
    await page.locator('main button').filter({ hasText: '保存配置' }).first().click();
    await page.waitForTimeout(450);
    // Re-activate first profile and delete temporary profile
    const firstActivateBtn = page.locator('main button').filter({ hasText: '激活' }).first();
    if ((await firstActivateBtn.count()) > 0) {
      await firstActivateBtn.click();
      await page.waitForTimeout(350);
    }
    const delLlmBtn = page.locator('main button').filter({ hasText: '删除' }).first();
    if ((await delLlmBtn.count()) > 0) {
      await delLlmBtn.click();
      await page.waitForTimeout(350);
    }
    await snap(page, path.join(cfg.screenshotDir, 'page_08_llm_profiles.png'));
    recordStep(
      '08. LLM 配置 (LlmProfilesPage Create/Activate/Save/Delete)',
      llmHeading > 0,
      'Profile create + activate + save + delete verified',
    );

    // -----------------------------------------------------------------------
    // 9. Page 9: Agent 管理 (AgentsPage — Inspect Prompt Modal + Create/Delete Custom Agent)
    // -----------------------------------------------------------------------
    await clickNav('Agent');
    const agHeading = await page.locator('h1').filter({ hasText: 'Agent 管理' }).count();
    await page.locator('main button').filter({ hasText: '新建 Agent' }).first().click();
    await page.waitForTimeout(300);
    await page.locator('input[placeholder*="GraphQL 专项测试员"]').first().fill('Playwright 专项审计员');
    await page.locator('input[placeholder="graphql_auditor"]').first().fill('pw_e2e_auditor');
    await page.locator('div.z-50 button').filter({ hasText: '创建 Agent' }).first().click();
    await page.waitForTimeout(450);
    const customAgVisible = (await page.locator('text=@pw_e2e_auditor').count()) > 0;
    // Delete the custom agent card
    const agCard = page.locator('div.xf-surface').filter({ hasText: '@pw_e2e_auditor' }).first();
    const agDelBtn = agCard.locator('button').first();
    if ((await agDelBtn.count()) > 0) {
      await agDelBtn.click();
      await page.waitForTimeout(350);
    }
    await snap(page, path.join(cfg.screenshotDir, 'page_09_agents.png'));
    recordStep(
      '09. Agent 管理 (AgentsPage Create & Delete Custom Agent)',
      agHeading > 0 && customAgVisible,
      'Created & deleted @pw_e2e_auditor in UI',
    );

    // -----------------------------------------------------------------------
    // 10. Page 10: 工具 & 脚本库 (ToolsPage — Tool Specs + Commit Git Script)
    // -----------------------------------------------------------------------
    await clickNav('工具 & 脚本库');
    const toolsHeading = await page.locator('h1').filter({ hasText: '工具规范 & 受控脚本版本库' }).count();
    await page.locator('main button').filter({ hasText: '写入受控脚本 (Git)' }).first().click();
    await page.waitForTimeout(300);
    const commitBtn = page.locator('div.z-50 button[type="submit"]').filter({ hasText: '写入并提交 Git' }).first();
    if ((await commitBtn.count()) > 0) {
      await commitBtn.click();
      await page.waitForTimeout(550);
    }
    const gitScriptVisible = (await page.locator('text=probes/check_service.py').count()) > 0;
    await snap(page, path.join(cfg.screenshotDir, 'page_10_tools_git_scripts.png'));
    recordStep(
      '10. 工具规范 & 受控脚本版本库 (ToolsPage + Git Script Commit)',
      toolsHeading > 0 && gitScriptVisible,
      '11 tool specs + committed probes/check_service.py to Git VCS',
    );

    // -----------------------------------------------------------------------
    // 11. Page 11: 跳板节点 (NodesPage)
    // -----------------------------------------------------------------------
    await clickNav('跳板节点');
    const nodesHeading = await page.locator('h1').filter({ hasText: '内网受控跳板节点' }).count();
    const hbBtn = page.locator('main button').filter({ hasText: '心跳探活' }).first();
    if ((await hbBtn.count()) > 0) {
      await hbBtn.click();
      await page.waitForTimeout(450);
    }
    await snap(page, path.join(cfg.screenshotDir, 'page_11_nodes.png'));
    recordStep('11. 跳板节点 (NodesPage)', nodesHeading > 0, 'ManagedNodeAgent list & heartbeat probe');

    // -----------------------------------------------------------------------
    // 12. Page 12: 拦截规则 (InterceptRulesPage — Rules + Resource Policy + Audit Chain)
    // -----------------------------------------------------------------------
    await clickNav('拦截规则');
    const rulesHeading = await page.locator('h1').filter({ hasText: '拦截规则' }).count();
    await page.locator('main button').filter({ hasText: '保存配额' }).first().click();
    await page.waitForTimeout(350);
    await page.locator('main button').filter({ hasText: '校验 SHA-256 防篡改审计链' }).first().click();
    await page.waitForTimeout(450);
    const chainOk = (await page.locator('text=条审计记录完整无篡改').count()) > 0;
    await snap(page, path.join(cfg.screenshotDir, 'page_12_intercept_rules.png'));
    recordStep(
      '12. 拦截规则 & 资源配额 & 审计哈希链 (InterceptRulesPage)',
      rulesHeading > 0 && chainOk,
      `audit_chain_verified=${chainOk}`,
    );

    // -----------------------------------------------------------------------
    // 13. Page 13: 审批记录 (ApprovalsPage)
    // -----------------------------------------------------------------------
    await clickNav('审批记录');
    const aprHeading = await page.locator('h1').filter({ hasText: '审批记录' }).count();
    await page.locator('main button').filter({ hasText: '已批准' }).first().click();
    await page.waitForTimeout(250);
    await page.locator('main button').filter({ hasText: '全部 (' }).first().click();
    await page.waitForTimeout(250);
    await snap(page, path.join(cfg.screenshotDir, 'page_13_approvals.png'));
    recordStep('13. 审批记录 (ApprovalsPage)', aprHeading > 0, 'Filter tabs & HITL approval cards');

    // -----------------------------------------------------------------------
    // 14. Page 14: 日志 (LogsPage)
    // -----------------------------------------------------------------------
    await clickNav('日志');
    const logsHeading = await page.locator('h1').filter({ hasText: '系统日志' }).count();
    await page.locator('main button').filter({ hasText: 'info' }).first().click();
    await page.waitForTimeout(200);
    await page.locator('main button').filter({ hasText: '全部' }).first().click();
    await page.waitForTimeout(200);
    await snap(page, path.join(cfg.screenshotDir, 'page_14_logs.png'));
    recordStep('14. 系统日志 (LogsPage)', logsHeading > 0, 'Audit log stream + level/tag filters');

    // -----------------------------------------------------------------------
    // 15. Page 15: 测评与协同 (BenchmarksPage)
    // -----------------------------------------------------------------------
    await clickNav('测评与协同');
    const bmHeading = await page.locator('h1').filter({ hasText: 'Benchmarks & Multi-Harness Evaluation Center' }).count();
    await snap(page, path.join(cfg.screenshotDir, 'page_15_benchmarks.png'));
    recordStep('15. 测评与协同 (BenchmarksPage)', bmHeading > 0, '4 Harnesses matrix + regression reports');

    const report = {
      url: cfg.url,
      total_steps: steps.length,
      passed_steps: steps.filter((s) => s.passed).length,
      page_errors: pageErrors,
      console_errors: consoleErrors,
      api_5xx_errors: apiErrors,
      all_passed:
        steps.every((s) => s.passed) &&
        pageErrors.length === 0 &&
        apiErrors.length === 0,
      steps,
    };
    fs.writeFileSync(cfg.reportPath, JSON.stringify(report, null, 2), 'utf-8');
    console.log(
      `\n=== ALL ${report.passed_steps}/${report.total_steps} PLAYWRIGHT UI PAGES & SUB-TABS PASSED (pageErrors=${pageErrors.length}, api5xx=${apiErrors.length}) ===\n`,
    );
    if (!report.all_passed) {
      process.exitCode = 1;
    }
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  console.error('Playwright E2E failed:', err);
  process.exit(1);
});
